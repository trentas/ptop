//go:build linux && ebpf

package collector

import (
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"time"

	"github.com/cilium/ebpf/ringbuf"

	"github.com/trentas/ptop/internal/bpf"
)

// ResolverEBPFCollector publishes Resolver every second (#217).
type ResolverEBPFCollector struct {
	pid     int
	tracer  *bpf.ResolverTracer
	attach  string
	gaps    []string
	listCap int
	ch      chan interface{}
	stop    chan struct{}
	wg      sync.WaitGroup
	once    sync.Once

	mu    sync.Mutex
	agg   *resolverAgg
	names *connNames // may be nil
	// When the program's losses were last read, and how many. readLoop-only.
	lostAt, lost uint64
	conf         os.FileInfo // the target's resolv.conf as last read; publishLoop-only
}

const resolverInterval = time.Second

// resolverListCap is how many names are listed.
const resolverListCap = 8

func NewResolverEBPFCollector() *ResolverEBPFCollector {
	return &ResolverEBPFCollector{listCap: resolverListCap, ch: make(chan interface{}, 8), stop: make(chan struct{})}
}

// SetListCap raises the names listed (0: the default).
func (c *ResolverEBPFCollector) SetListCap(n int) {
	if n > 0 {
		c.listCap = n
	}
}

// Start returns an error wrapping bpf.ErrNoResolver for a target with neither a
// libc nor a Go dialer.
func (c *ResolverEBPFCollector) Start(pid int) error {
	t, err := bpf.OpenResolverTracer(pid)
	if err != nil {
		return fmt.Errorf("resolver eBPF: %w", err)
	}
	c.pid, c.tracer, c.attach, c.gaps = pid, t, t.AttachMode(), t.CoverageGaps()
	c.agg = newResolverAgg(c.names)
	c.readSearch()
	c.names.begin(nameLaneResolver, monotonicNs())
	c.publish() // the baseline a report subtracts
	c.wg.Add(2)
	go c.readLoop()
	go c.publishLoop()
	return nil
}

// Stop interrupts the reader, waits for both loops, and then closes the tracer
// they were using.
func (c *ResolverEBPFCollector) Stop() {
	c.once.Do(func() {
		close(c.stop)
		if c.tracer == nil {
			return
		}
		c.tracer.Interrupt()
		c.wg.Wait()
		c.names.end(nameLaneResolver)
		_ = c.tracer.Close()
	})
}

func (c *ResolverEBPFCollector) Subscribe() <-chan interface{} { return c.ch }

// UprobeAttach is the path the probe's uprobes took (#218), read at Start.
func (c *ResolverEBPFCollector) UprobeAttach() string { return c.attach }

// CoverageGaps is what the probe attached without.
func (c *ResolverEBPFCollector) CoverageGaps() []string { return c.gaps }

func (c *ResolverEBPFCollector) readLoop() {
	defer c.wg.Done()
	var rec ringbuf.Record
	for {
		before := monotonicNs() // the ring empty, everything before this has been read
		err := c.tracer.ReadRaw(&rec)
		if errors.Is(err, io.EOF) {
			return
		}
		if errors.Is(err, bpf.ErrResolverIdle) {
			c.advance(before)
			continue
		}
		if err != nil {
			continue
		}
		if e, err := bpf.ParseResolverEvent(rec.RawSample); err == nil {
			c.mu.Lock()
			c.agg.add(e)
			c.mu.Unlock()
			c.advance(e.TsNs - uint64(dnsReorder))
		}
		clear(rec.RawSample) // an address goes no further than the table
	}
}

// advance is DNSEBPFCollector.advanceNames for this source: the losses are read
// before the table is said to hold everything up to a moment. A dial whose
// dialer could not be read is one.
func (c *ResolverEBPFCollector) advance(upTo uint64) {
	now := monotonicNs()
	if c.names == nil || now-c.lostAt < uint64(dnsReorder)/4 {
		return
	}
	counts, err := c.tracer.Counts()
	if err != nil {
		return
	}
	if lost := counts.RingLost + counts.DialUnknown; lost > c.lost {
		c.names.missed(c.lostAt - min(c.lostAt, uint64(dnsReorder)))
		c.lost = lost
	}
	c.lostAt = now
	c.names.advance(nameLaneResolver, upTo)
}

func (c *ResolverEBPFCollector) publishLoop() {
	defer c.wg.Done()
	tick := time.NewTicker(resolverInterval)
	defer tick.Stop()
	for {
		select {
		case <-c.stop:
			return
		case <-tick.C:
			c.readSearch()
			c.publish()
		}
	}
}

// readSearch reads the target's search domains again when its resolv.conf
// changed.
func (c *ResolverEBPFCollector) readSearch() {
	if c.names == nil {
		return
	}
	path := fmt.Sprintf("/proc/%d/root/etc/resolv.conf", c.pid)
	st, err := os.Stat(path)
	if err != nil || c.conf != nil && os.SameFile(st, c.conf) && st.ModTime().Equal(c.conf.ModTime()) && st.Size() == c.conf.Size() {
		return
	}
	if b, err := readFileMost(path, 64<<10); err == nil {
		c.conf = st
		c.names.searchDomains(searchDomains(string(b)))
	}
}

func readFileMost(path string, most int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, most))
}

func (c *ResolverEBPFCollector) publish() {
	counts, err := c.tracer.Counts()
	c.mu.Lock()
	snap := c.agg.snapshot(c.listCap)
	c.mu.Unlock()
	snap.Timestamp = time.Now()
	snap.LibC, snap.Go = c.tracer.LibC, c.tracer.Go
	if err == nil {
		snap.KernelKnown = true
		snap.RingLost, snap.DialUnknown = counts.RingLost, counts.DialUnknown
	}
	publish(c.ch, snap)
}
