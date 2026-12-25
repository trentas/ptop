//go:build linux && ebpf

package collector

import (
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/cilium/ebpf/ringbuf"

	"github.com/trentas/ptop/internal/bpf"
)

// DNSEBPFCollector publishes DNS every second (#237).
type DNSEBPFCollector struct {
	tracer  *bpf.DNSTracer
	listCap int
	ch      chan interface{}
	stop    chan struct{}
	wg      sync.WaitGroup
	once    sync.Once

	mu    sync.Mutex
	agg   *dnsAgg
	names *connNames // told the addresses answered (#217); may be nil
	// When the program's losses were last read, and how many. readLoop-only.
	lostAt, lost uint64
}

const dnsInterval = time.Second

// dnsListCap is how many names of each kind of failure are listed.
const dnsListCap = 8

func NewDNSEBPFCollector() *DNSEBPFCollector {
	return &DNSEBPFCollector{listCap: dnsListCap, ch: make(chan interface{}, 64), stop: make(chan struct{})}
}

// SetListCap raises the names listed of each kind of failure (0: the default).
func (c *DNSEBPFCollector) SetListCap(n int) {
	if n > 0 {
		c.listCap = n
	}
}

func (c *DNSEBPFCollector) Start(pid int) error { return c.start(bpf.TargetPID(pid)) }

func (c *DNSEBPFCollector) StartCgroup(spec string) error {
	return c.start(bpf.TargetCgroup(spec))
}

func (c *DNSEBPFCollector) startTree(t bpf.Target) error { return c.start(t) }

func (c *DNSEBPFCollector) start(target bpf.Target) error {
	tracer, err := bpf.OpenDNSTracer(target)
	if err != nil {
		return fmt.Errorf("dns eBPF: %w", err)
	}
	c.tracer, c.agg = tracer, newTargetDNSAgg(c.names)
	c.names.begin(nameLaneWire, monotonicNs())
	c.publish() // the baseline a report subtracts
	c.wg.Add(2)
	go c.readLoop()
	go c.publishLoop()
	return nil
}

// Stop interrupts the reader, waits for both loops, and then closes the
// tracer they were using.
func (c *DNSEBPFCollector) Stop() {
	c.once.Do(func() {
		close(c.stop)
		if c.tracer == nil {
			return
		}
		c.tracer.Interrupt()
		c.wg.Wait()
		c.names.end(nameLaneWire)
		_ = c.tracer.Close()
	})
}

func (c *DNSEBPFCollector) Subscribe() <-chan interface{} { return c.ch }

// dnsReorder is how far behind the record just read an earlier one can still
// be: a program preempted between its clock and its reservation.
const dnsReorder = 100 * time.Millisecond

func (c *DNSEBPFCollector) readLoop() {
	defer c.wg.Done()
	var rec ringbuf.Record
	for {
		// The ring empty, everything before this moment has been read.
		before := monotonicNs()
		err := c.tracer.ReadRaw(&rec)
		if errors.Is(err, io.EOF) {
			return
		}
		c.mu.Lock()
		if errors.Is(err, bpf.ErrDNSIdle) {
			c.agg.advance(before)
			c.advanceNames(before)
		} else if err == nil {
			if e, err := bpf.ParseDNSEvent(rec.RawSample); err == nil {
				c.agg.add(e)
				if e.Kind != bpf.DNSUnsent {
					c.agg.advance(e.TsNs - uint64(dnsReorder))
					c.advanceNames(e.TsNs - uint64(dnsReorder))
				}
				clear(e.Answers) // parsed: an address goes no further than the table
			}
		}
		c.mu.Unlock()
	}
}

// advanceNames says every answer read by the target before a moment is in the
// table, or is lost. The losses are read first: a connection told to have no
// name is not asked about again.
func (c *DNSEBPFCollector) advanceNames(upTo uint64) {
	now := monotonicNs()
	if c.names == nil || now-c.lostAt < uint64(dnsReorder)/4 {
		return
	}
	counts, err := c.tracer.Counts()
	if err != nil {
		return
	}
	if counts.RingLost > c.lost {
		c.names.missed(c.lostAt - min(c.lostAt, uint64(dnsReorder)))
	}
	c.lostAt, c.lost = now, counts.RingLost
	c.names.advance(nameLaneWire, upTo)
}

func (c *DNSEBPFCollector) publishLoop() {
	defer c.wg.Done()
	tick := time.NewTicker(dnsInterval)
	defer tick.Stop()
	for {
		select {
		case <-c.stop:
			return
		case <-tick.C:
			c.publish()
		}
	}
}

func (c *DNSEBPFCollector) publish() {
	counts, err := c.tracer.Counts()
	c.mu.Lock()
	snap := c.agg.snapshot(c.listCap)
	c.mu.Unlock()
	snap.Timestamp = time.Now()
	if err == nil {
		snap.KernelKnown = true
		snap.RingLost, snap.Encrypted = counts.RingLost, counts.Encrypted
		snap.Unread += counts.Unread
	}
	publish(c.ch, snap)
}
