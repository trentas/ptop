//go:build linux && ebpf

package collector

import (
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/trentas/ptop/internal/bpf"
)

// MemEBPFCollector is a hybrid /proc + eBPF collector:
//
//   - /proc/<pid>/{statm,status,stat} → RSS, its anonymous part, the data
//     segment, page faults
//   - eBPF mem_counters               → mmap+brk calls
//
// mmap and brk calls are counted, and named for what they are: a mapping of a
// file is one too, and an allocator reusing memory makes none (#205).
type MemEBPFCollector struct {
	tracer *bpf.MemoryTracer
	pid    int
	ch     chan interface{}
	stop   chan struct{}

	mu           sync.Mutex
	prev         bpf.MemCounters
	lastFaults   uint64
	lastSampleAt time.Time
}

func NewMemEBPFCollector() *MemEBPFCollector {
	return &MemEBPFCollector{
		ch:   make(chan interface{}, 4),
		stop: make(chan struct{}),
	}
}

func (c *MemEBPFCollector) Start(pid int) error {
	if _, err := os.Stat(fmt.Sprintf("/proc/%d/statm", pid)); err != nil {
		return fmt.Errorf("process %d not found: %w", pid, err)
	}
	tracer, err := bpf.OpenMemoryTracer(bpf.TargetPID(pid))
	if err != nil {
		return fmt.Errorf("memory eBPF: %w", err)
	}
	c.tracer = tracer
	c.pid = pid
	// The first read is the baseline: without one the first published rates
	// are structural zeros (#156).
	if _, err := c.sample(); err != nil {
		_ = tracer.Close()
		c.tracer = nil
		return fmt.Errorf("memory eBPF: %w", err)
	}
	go c.loop()
	return nil
}

func (c *MemEBPFCollector) Stop() {
	close(c.stop)
	if c.tracer != nil {
		_ = c.tracer.Close()
		c.tracer = nil
	}
}

func (c *MemEBPFCollector) Subscribe() <-chan interface{} {
	return c.ch
}

func (c *MemEBPFCollector) loop() {
	t := time.NewTicker(1 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-c.stop:
			return
		case <-t.C:
			if s, err := c.sample(); err == nil {
				publish(c.ch, s)
			}
		}
	}
}

func (c *MemEBPFCollector) sample() (MemStats, error) {
	s, err := readProcMem(c.pid)
	if err != nil {
		return MemStats{}, err
	}
	cnt, err := c.tracer.Stats()
	if err != nil {
		return MemStats{}, err
	}
	s.MapCallsKnown = true

	c.mu.Lock()
	defer c.mu.Unlock()

	now := time.Now()
	s.FaultsPerS = faultRate(s.PageFaults, c.lastFaults, now, c.lastSampleAt)
	if !c.lastSampleAt.IsZero() {
		if elapsed := now.Sub(c.lastSampleAt).Seconds(); elapsed > 0 {
			calls := (cnt.MmapCount - c.prev.MmapCount) + (cnt.BrkCount - c.prev.BrkCount)
			s.MapCallsPerS = uint64(float64(calls) / elapsed)
		}
	}
	c.prev, c.lastFaults = cnt, s.PageFaults
	c.lastSampleAt = now

	s.AllocsPerS = s.MapCallsPerS // still sent, deprecated (#205)
	return s, nil
}
