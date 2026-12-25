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

// TLSMetaEBPFCollector publishes TLSHandshakes every second (#215).
type TLSMetaEBPFCollector struct {
	tracer *bpf.TLSMetaTracer
	ch     chan interface{}
	stop   chan struct{}
	wg     sync.WaitGroup
	once   sync.Once

	mu  sync.Mutex
	agg *tlsMetaAgg
}

const tlsMetaInterval = time.Second

func NewTLSMetaEBPFCollector() *TLSMetaEBPFCollector {
	return &TLSMetaEBPFCollector{ch: make(chan interface{}, 64), stop: make(chan struct{})}
}

func (c *TLSMetaEBPFCollector) Start(pid int) error { return c.start(bpf.TargetPID(pid)) }

func (c *TLSMetaEBPFCollector) StartCgroup(spec string) error {
	return c.start(bpf.TargetCgroup(spec))
}

func (c *TLSMetaEBPFCollector) startTree(t bpf.Target) error { return c.start(t) }

func (c *TLSMetaEBPFCollector) start(target bpf.Target) error {
	tracer, err := bpf.OpenTLSMetaTracer(target)
	if err != nil {
		return fmt.Errorf("tlsmeta eBPF: %w", err)
	}
	c.tracer, c.agg = tracer, newTLSMetaAgg()
	c.publish() // the baseline a report subtracts
	c.wg.Add(2)
	go c.readLoop()
	go c.publishLoop()
	return nil
}

// Stop interrupts the reader, waits for both loops, and then closes the
// tracer they were using.
func (c *TLSMetaEBPFCollector) Stop() {
	c.once.Do(func() {
		close(c.stop)
		if c.tracer == nil {
			return
		}
		c.tracer.Interrupt()
		c.wg.Wait()
		_ = c.tracer.Close()
	})
}

func (c *TLSMetaEBPFCollector) Subscribe() <-chan interface{} { return c.ch }

// tlsMetaReorder is how far behind the record just read an earlier one can still
// be: a program preempted between its clock and its reservation.
const tlsMetaReorder = 100 * time.Millisecond

func (c *TLSMetaEBPFCollector) readLoop() {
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
		if errors.Is(err, bpf.ErrTLSMetaIdle) {
			c.agg.advance(before)
		} else if err == nil {
			if e, err := bpf.ParseTLSMetaEvent(rec.RawSample); err == nil {
				c.agg.add(e)
				c.agg.advance(e.TsNs - uint64(tlsMetaReorder))
			}
		}
		c.mu.Unlock()
	}
}

func (c *TLSMetaEBPFCollector) publishLoop() {
	defer c.wg.Done()
	tick := time.NewTicker(tlsMetaInterval)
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

func (c *TLSMetaEBPFCollector) publish() {
	counts, err := c.tracer.Counts()
	c.mu.Lock()
	snap := c.agg.snapshot()
	c.mu.Unlock()
	snap.Timestamp = time.Now()
	if err == nil {
		snap.KernelKnown, snap.RingLost = true, counts.RingLost
	}
	publish(c.ch, snap)
}
