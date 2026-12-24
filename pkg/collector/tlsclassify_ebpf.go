//go:build linux && ebpf

package collector

import (
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/cilium/ebpf/ringbuf"
	"golang.org/x/sys/unix"

	"github.com/trentas/ptop/internal/bpf"
)

// TLSClassifyCollector is --tls-classify (#216): the TLS tracer copies each
// call's plaintext, up to the record's cap, and this collector counts what it
// holds, by class and destination, then zeroes it. It publishes
// TLSClassification every second, and never a TLSPayload: nothing here holds
// the text past the record it came in.
type TLSClassifyCollector struct {
	tracer *bpf.TLSTracer
	attach string
	gaps   []string
	ch     chan interface{}
	stop   chan struct{}
	wg     sync.WaitGroup
	once   sync.Once

	mu        sync.Mutex
	agg       *tlsClassAgg
	listeners *tlsListeners
}

// tlsClassifyInterval is how often the counts are published, and
// tlsListenerRescan how often the listener table is read regardless.
const (
	tlsClassifyInterval = time.Second
	tlsListenerRescan   = 5 * time.Second
	tlsListenerMinGap   = 100 * time.Millisecond
)

func NewTLSClassifyCollector() *TLSClassifyCollector {
	return &TLSClassifyCollector{
		ch:   make(chan interface{}, 64),
		stop: make(chan struct{}),
	}
}

func (c *TLSClassifyCollector) Start(pid int) error {
	tracer, err := bpf.OpenTLSTracer(pid, bpf.TLSClassifyBytes)
	if err != nil {
		return fmt.Errorf("tls eBPF: %w", err)
	}
	c.tracer = tracer
	c.attach, c.gaps = tracer.AttachMode(), tracer.CoverageGaps()
	c.listeners = &tlsListeners{
		read:   func() []netEndpoint { return readListeners(pid) },
		now:    monotonicNs,
		minGap: uint64(tlsListenerMinGap),
	}
	c.listeners.refresh()
	c.agg = newTLSClassAgg(c.listeners.accepted)
	// The baseline: a report subtracts the first reading.
	c.publish()
	c.wg.Add(2)
	go c.readLoop()
	go c.publishLoop()
	return nil
}

// Stop runs once: it interrupts the reader, waits for both loops, and only
// then closes the tracer they were using.
func (c *TLSClassifyCollector) Stop() {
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

func (c *TLSClassifyCollector) Subscribe() <-chan interface{} { return c.ch }

// UprobeAttach is the path the probe's uprobes took (#218), read at Start.
func (c *TLSClassifyCollector) UprobeAttach() string { return c.attach }

// CoverageGaps is what the probe attached without, read at Start.
func (c *TLSClassifyCollector) CoverageGaps() []string { return c.gaps }

// readLoop counts each record into the aggregate. One record buffer is
// reused, and consume zeroes it after each record.
func (c *TLSClassifyCollector) readLoop() {
	defer c.wg.Done()
	var rec ringbuf.Record
	defer func() { clear(rec.RawSample) }()
	for {
		if err := c.tracer.ReadRaw(&rec); err != nil {
			if errors.Is(err, io.EOF) {
				return
			}
			clear(rec.RawSample)
			continue
		}
		c.mu.Lock()
		c.agg.consume(rec.RawSample)
		c.mu.Unlock()
	}
}

func (c *TLSClassifyCollector) publishLoop() {
	defer c.wg.Done()
	tick := time.NewTicker(tlsClassifyInterval)
	defer tick.Stop()
	last := time.Now()
	for {
		select {
		case <-c.stop:
			return
		case <-tick.C:
			if time.Since(last) >= tlsListenerRescan {
				c.mu.Lock()
				c.listeners.refresh()
				c.mu.Unlock()
				last = time.Now()
			}
			c.publish()
		}
	}
}

func (c *TLSClassifyCollector) publish() {
	c.mu.Lock()
	snap := c.agg.snapshot()
	c.mu.Unlock()
	snap.Timestamp = time.Now()
	if lost, err := c.tracer.Lost(); err == nil {
		snap.LostCalls, snap.LostBytes, snap.LostKnown = lost.Calls, lost.Bytes, true
	}
	publish(c.ch, snap)
}

// readListeners is every TCP listener in the target's network namespace.
// A connection's local endpoint is a listener's only when the listener
// accepted it (listensOn), whoever's the listener is, short of SO_REUSEPORT.
func readListeners(pid int) []netEndpoint {
	all := map[uint64]SocketInfo{}
	dir := fmt.Sprintf("/proc/%d/net", pid)
	parseInetFile(dir+"/tcp", "TCP", true, all)
	parseInetFile(dir+"/tcp6", "TCP", false, all)
	var out []netEndpoint
	for _, s := range all {
		if s.StateNum == tcpStateLISTEN {
			out = append(out, netEndpoint{family: s.AF, addr: s.SAddr, port: s.SPort})
		}
	}
	return out
}

// monotonicNs is CLOCK_MONOTONIC, bpf_ktime_get_ns's clock.
func monotonicNs() uint64 {
	var ts unix.Timespec
	if unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts) != nil {
		return 0
	}
	return uint64(ts.Nano())
}
