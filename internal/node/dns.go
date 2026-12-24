package node

import (
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"github.com/trentas/ptop/internal/bpf"
	"github.com/trentas/ptop/pkg/collector"
	pb "github.com/trentas/ptop/pkg/streampb"
)

const (
	// maxDNSNames is how many rows of failures name what was asked, and
	// maxDNSRows how many there are.
	maxDNSNames = 4096
	maxDNSRows  = 2 * maxDNSNames
	// dnsBefore is how far back a gap reaches: a name that did not exist then
	// was waiting to be told from a step of a walk.
	dnsBefore = collector.DNSHeldMost
	// dnsSettle is how long before now every message has been read, while the
	// ring is empty or its records are of now.
	dnsSettle = 100 * time.Millisecond
)

// dnsLane reads the DNS messages of the machine, and counts the queries that
// failed by interval, as the kernel does the failures of connections (#237).
type dnsLane struct {
	src     source
	every   time.Duration
	flushed chan struct{}
	done    chan struct{}
	records atomic.Uint64

	mu      sync.Mutex
	match   *collector.DNSMatcher
	rows    map[dnsRow]*bpf.NodeAggregate
	now     time.Duration // up to which the waits were ended
	flush   time.Duration // when the flush in progress was asked for
	decided time.Duration // when the last failure was told
	dropped uint64        // failures there was no room for
	dropOut uint64        // of them and the queries not followed, taken
}

type dnsRow struct {
	interval time.Duration
	cgroup   uint64
	bpf.NodeDNSCount
}

func newDNSLane(src source) *dnsLane {
	l := &dnsLane{src: src, every: src.AggInterval(), flushed: make(chan struct{}, 1), done: make(chan struct{}),
		rows: map[dnsRow]*bpf.NodeAggregate{}}
	l.match = collector.NewDNSMatcher(l.failed)
	go l.read()
	return l
}

func sinceBoot() time.Duration { return time.Since(bootWall()) }

func (l *dnsLane) read() {
	defer close(l.done)
	for {
		e, err := l.src.NextDNS()
		switch {
		case errors.Is(err, io.EOF):
			return
		case errors.Is(err, bpf.ErrNodeFlushed):
			l.mu.Lock()
			l.advance(l.flush)
			l.mu.Unlock()
			select {
			case l.flushed <- struct{}{}:
			default:
			}
		case errors.Is(err, bpf.ErrNodeDNSIdle):
			l.mu.Lock()
			l.advance(sinceBoot() - dnsSettle)
			l.mu.Unlock()
		case err == nil:
			l.records.Add(1)
			l.mu.Lock()
			l.match.Add(e)
			if at := time.Duration(e.TsNs) - dnsSettle; at > l.now+dnsSettle {
				l.advance(at)
			}
			l.mu.Unlock()
		}
	}
}

func (l *dnsLane) advance(now time.Duration) {
	if now > l.now {
		l.now = now
		l.match.Advance(uint64(now))
	}
}

// failed counts a failure. The caller holds mu.
func (l *dnsLane) failed(f collector.DNSFailed) {
	at := time.Duration(f.At)
	k := dnsRow{interval: at.Truncate(l.every), cgroup: f.CgroupID, NodeDNSCount: bpf.NodeDNSCount{
		Outcome: f.Outcome.String(), Rcode: f.Rcode, Errno: f.Errno, Type: f.QType, Resolver: f.Resolver, Name: f.Name,
	}}
	a := l.rows[k]
	if a == nil && len(l.rows) >= maxDNSNames {
		k.Name, k.NameOmitted = "", true
		a = l.rows[k]
	}
	if a == nil {
		if len(l.rows) >= maxDNSRows {
			l.dropped++
			return
		}
		a = &bpf.NodeAggregate{Kind: bpf.NodeDNSFailure, CgroupID: f.CgroupID, Interval: k.interval, First: at, Last: at, DNS: k.NodeDNSCount}
		l.rows[k] = a
	}
	a.Count++
	a.DNS.Estimated += uint64(f.Weight)
	a.First, a.Last = min(a.First, at), max(a.Last, at)
	l.decided = max(l.decided+1, sinceBoot())
	a.DNS.Decided = l.decided
}

// aggregates takes the counts of the intervals that were over by done and can
// gain no more, and returns those of the rest if they are wanted.
func (l *dnsLane) aggregates(done time.Duration, wanted bool) (ended, open []bpf.NodeAggregate) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for k, a := range l.rows {
		if k.interval+l.every+collector.DNSHeldMost <= min(done, l.now) {
			ended = append(ended, *a)
			delete(l.rows, k)
		} else if wanted {
			open = append(open, *a)
		}
	}
	return ended, open
}

// flushing notes when a flush is asked for: once it is through, every message
// of before has been read.
func (l *dnsLane) flushing() {
	select { // one that arrived after its dump gave up
	case <-l.flushed:
	default:
	}
	l.mu.Lock()
	l.flush = sinceBoot()
	l.mu.Unlock()
}

// forget lets go of the queries under way: an answer was not seen, or will not
// be.
func (l *dnsLane) forget() {
	l.mu.Lock()
	l.match.Forget(uint64(sinceBoot()))
	l.mu.Unlock()
}

// HoldDNSForSelftest stops the reading of the DNS messages until the returned
// func is called, so that the kernel's ring fills.
func (r *Recorder) HoldDNSForSelftest() func() {
	r.dns.mu.Lock()
	return r.dns.mu.Unlock
}

// clear is forget, with what was counted.
func (l *dnsLane) clear() {
	l.forget()
	l.mu.Lock()
	clear(l.rows)
	l.mu.Unlock()
}

// takeDropped is what had no room in ptop since the last call.
func (l *dnsLane) takeDropped() uint64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := l.dropped + l.match.Untracked()
	gained := n - l.dropOut
	l.dropOut = n
	return gained
}

// undecided is whose names did not exist, in a window, and may yet be steps of
// a walk.
func (r *Recorder) undecided(from, to time.Time) (out []*pb.NodeOwner) {
	boot := bootWall()
	r.dns.mu.Lock()
	defer r.dns.mu.Unlock()
	r.dns.match.Held(func(f collector.DNSFailed) bool {
		if at := boot.Add(time.Duration(f.At)); !at.Before(from) && !at.After(to) {
			out = append(out, r.owners.of(f.CgroupID))
		}
		return true
	})
	return out
}
