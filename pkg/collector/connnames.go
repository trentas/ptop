package collector

import (
	"net/netip"
	"slices"
	"sort"
	"sync"
	"time"
)

// Which name a connection's peer was resolved from (#217). The dns collector
// says what address each answer gave to which process, and the network
// collector asks when it shows a connection that process opened. Neither
// address nor name leaves here but beside a peer ptop shows anyway.

// How a connection got its names.
const (
	// ConnNameUnknown: nothing can be said. The connection is older than the
	// capture or was accepted, the dns probe was not running, or an answer that
	// might have named it was not read.
	ConnNameUnknown = ""
	// ConnNameResolved: one name, that the process that opened the connection
	// had resolved to this address, and whose time to live was not over.
	ConnNameResolved = "resolved"
	// ConnNameAmbiguous: several, any of which it may be. One address of a CDN
	// serves many names.
	ConnNameAmbiguous = "ambiguous"
	// ConnNameExpired: the time to live of every such name was over.
	ConnNameExpired = "expired"
	// ConnNameUnresolved: the process read no answer with this address since the
	// attach.
	ConnNameUnresolved = "unresolved"
)

const (
	// connNameGrace is how long a name counts as live whatever its time to
	// live: a library resolves, and then connects. A TTL of 0 is common.
	connNameGrace = 30 * time.Second
	// connNamesMost is how many names a connection or a peer lists.
	connNamesMost = 4
	// connNameWait is how long a failed connect waits for the answers read
	// before it: the dns ring is read every 50ms.
	connNameWait = 500 * time.Millisecond
	// connNameEntries bounds the table: (process, address, name).
	connNameEntries = 16384
	connNamesOfOne  = 64 // names of one process and address
)

var connNameGraceForSelftest time.Duration

// ConnNameGraceForSelftest shortens how long a name past its time to live is
// live, until the returned function is called.
func ConnNameGraceForSelftest(d time.Duration) func() {
	connNameGraceForSelftest = d
	return func() { connNameGraceForSelftest = 0 }
}

type connNameKey struct {
	tgid uint32
	addr netip.Addr
}

// resolvedName is a stretch of time in which a name was live for an address.
// Each answer read within it extends it, and one read after it is another: a
// program that resolves before each connect must not lose the first one's name
// to the second one's answer.
type resolvedName struct {
	name  string
	at    uint64 // when its first answer was read, CLOCK_MONOTONIC
	last  uint64 // when its latest was
	until uint64 // live until
}

// connNames is the table. The dns collector writes it and the network
// collector reads it.
type connNames struct {
	mu      sync.Mutex
	names   map[connNameKey][]resolvedName // by answer, oldest first
	entries int
	since   uint64 // answers are read since; 0: they are not
	upTo    uint64 // every answer read by the target before this is in
	// blind is since when an answer may have been missed, or an entry was
	// dropped; 0: never. No connection after it is said to be unresolved.
	blind uint64
}

func newConnNames() *connNames {
	return &connNames{names: map[connNameKey][]resolvedName{}}
}

// begin says answers are read from now on.
func (t *connNames) begin(now uint64) {
	if t == nil {
		return
	}
	t.mu.Lock()
	t.since = now
	t.mu.Unlock()
}

func (t *connNames) advance(now uint64) {
	if t == nil {
		return
	}
	t.mu.Lock()
	t.upTo = max(t.upTo, now)
	t.mu.Unlock()
}

// missed says an answer read at a time, or after it, is not in the table.
func (t *connNames) missed(at uint64) {
	if t == nil {
		return
	}
	t.mu.Lock()
	if t.blind == 0 || at < t.blind {
		t.blind = max(at, 1)
	}
	t.mu.Unlock()
}

// resolved takes the addresses of one answer.
func (t *connNames) resolved(tgid uint32, name string, at uint64, addrs []dnsAddress) {
	if t == nil || name == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	grace := connNameGrace
	if connNameGraceForSelftest != 0 {
		grace = connNameGraceForSelftest
	}
	for _, a := range addrs {
		k := connNameKey{tgid, a.addr}
		n := resolvedName{name, at, at, at + uint64(max(time.Duration(a.ttl)*time.Second, grace))}
		list := t.names[k]
		for i := len(list) - 1; i >= 0; i-- {
			if e := list[i]; e.name == name && at <= e.until && e.at <= n.until {
				n.at, n.last, n.until = min(e.at, at), max(e.last, at), max(e.until, n.until)
				list = append(list[:i], list[i+1:]...) // to the end: the last answer is the latest
				t.entries--
				break
			}
		}
		if len(list) >= connNamesOfOne {
			list = append(list[:0], list[1:]...)
			t.entries-- // the address has other names: nothing is unresolved for it
		}
		t.names[k] = append(list, n)
		t.entries++
	}
	if t.entries > connNameEntries {
		t.shrink()
	}
}

// shrink drops the older half, by answer.
func (t *connNames) shrink() {
	ats := make([]uint64, 0, t.entries)
	for _, l := range t.names {
		for _, n := range l {
			ats = append(ats, n.last)
		}
	}
	sort.Slice(ats, func(i, j int) bool { return ats[i] < ats[j] })
	cut := ats[len(ats)/2]
	t.entries, t.blind = 0, 1
	for k, l := range t.names {
		kept := l[:0]
		for _, n := range l {
			if n.last > cut {
				kept = append(kept, n)
			}
		}
		if t.entries += len(kept); len(kept) == 0 {
			delete(t.names, k)
		} else {
			t.names[k] = kept
		}
	}
}

// of names the peer of a connection that a process opened at a time: the
// latest name first. An answer read after the connect did not lead to it.
func (t *connNames) of(tgid uint32, addr netip.Addr, connectNs uint64) ([]string, string) {
	if t == nil || tgid == 0 || connectNs == 0 {
		return nil, ConnNameUnknown
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.since == 0 || connectNs < t.since {
		return nil, ConnNameUnknown
	}
	// An answer still in the ring can add a name, so not even the ones that are
	// here can be told yet.
	if t.upTo < connectNs {
		return nil, ConnNameUnknown
	}
	var live, dead []string
	list := t.names[connNameKey{tgid, addr.Unmap()}]
	for i := len(list) - 1; i >= 0; i-- {
		switch n := list[i]; {
		case n.at > connectNs:
		case n.until >= connectNs:
			live = append(live, n.name)
		case !slices.Contains(dead, n.name):
			dead = append(dead, n.name)
		}
	}
	switch {
	case len(live) == 1:
		return live, ConnNameResolved
	case len(live) > 1:
		return live[:min(len(live), connNamesMost)], ConnNameAmbiguous
	case len(dead) > 0:
		return dead[:min(len(dead), connNamesMost)], ConnNameExpired
	case t.blind != 0 && t.blind <= connectNs:
		return nil, ConnNameUnknown
	}
	return nil, ConnNameUnresolved
}

// wait returns once every answer read before a moment is in the table, or
// after a while.
func (t *connNames) wait(ns uint64) {
	if t == nil || ns == 0 {
		return
	}
	for end := time.Now().Add(connNameWait); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		t.mu.Lock()
		done := t.since == 0 || ns < t.since || t.upTo >= ns
		t.mu.Unlock()
		if done {
			return
		}
	}
}

// end says no more answers are read.
func (t *connNames) end() {
	if t == nil {
		return
	}
	t.mu.Lock()
	t.since = 0
	t.mu.Unlock()
}

// peers is, for each address, every name any process of the target resolved to
// it, in order, and how many.
func (t *connNames) peers(want map[netip.Addr]struct{}) map[netip.Addr][]string {
	if t == nil || len(want) == 0 {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	out := map[netip.Addr][]string{}
	for k, l := range t.names {
		if _, ok := want[k.addr]; !ok {
			continue
		}
		for _, n := range l {
			out[k.addr] = append(out[k.addr], n.name)
		}
	}
	for a, l := range out {
		sort.Strings(l)
		kept := l[:0]
		for i, n := range l {
			if i == 0 || n != l[i-1] {
				kept = append(kept, n)
			}
		}
		out[a] = kept
	}
	return out
}

// dnsAddress is an address in an answer, and its time to live in seconds.
type dnsAddress struct {
	addr netip.Addr
	ttl  uint32
}

// parseDNSAnswers reads the addresses among the first count records of b,
// which begins where the question ends. It says whether it read them all: b is
// cut, or damaged, when it did not.
func parseDNSAnswers(b []byte, count int) ([]dnsAddress, bool) {
	var out []dnsAddress
	for ; count > 0; count-- {
		// The name: labels, and a pointer to an earlier one or the end.
		for {
			if len(b) == 0 {
				return out, false
			}
			n := int(b[0])
			if n >= 0xc0 {
				b = b[min(2, len(b)):]
				break
			}
			if n > 63 || n+1 > len(b) {
				return out, false
			}
			b = b[n+1:]
			if n == 0 {
				break
			}
		}
		if len(b) < 10 {
			return out, false
		}
		typ, class := uint16(b[0])<<8|uint16(b[1]), uint16(b[2])<<8|uint16(b[3])
		ttl := uint32(b[4])<<24 | uint32(b[5])<<16 | uint32(b[6])<<8 | uint32(b[7])
		size := int(b[8])<<8 | int(b[9])
		if b = b[10:]; size > len(b) {
			return out, false
		}
		if ttl > 1<<31-1 {
			ttl = 0 // RFC 2181, 8
		}
		switch {
		case class != 1:
		case typ == 1 && size == 4:
			out = append(out, dnsAddress{netip.AddrFrom4([4]byte(b[:4])), ttl})
		case typ == 28 && size == 16:
			out = append(out, dnsAddress{netip.AddrFrom16([16]byte(b[:16])).Unmap(), ttl})
		}
		b = b[size:]
	}
	return out, true
}
