//go:build linux && ebpf

package collector

import (
	"fmt"
	"runtime"
	"sort"
	"sync"
	"time"

	"github.com/trentas/ptop/internal/bpf"
)

// SyscallsEBPFCollector consumes the syscall_count map from the eBPF
// syscalls program (internal/bpf/syscalls.go) and publishes a []SyscallEvent
// snapshot — count and summed latency per syscall, and its failed calls by
// errno and target class (#242) — every 500ms.
//
// Runs only on Linux with -tags=ebpf. In other builds, the non-Linux Stub
// returns nil from New and Start always fails.
type SyscallsEBPFCollector struct {
	tracer *bpf.SyscallTracer
	ch     chan interface{}
	stop   chan struct{}

	mu    sync.Mutex
	names []string // syscall number → name, for the architecture this binary runs on
}

func NewSyscallsEBPFCollector() *SyscallsEBPFCollector {
	return &SyscallsEBPFCollector{
		ch:    make(chan interface{}, 16),
		stop:  make(chan struct{}),
		names: syscallTable(runtime.GOARCH),
	}
}

func (c *SyscallsEBPFCollector) Start(pid int) error { return c.start(bpf.TargetPID(pid)) }

// StartCgroup counts syscalls across a whole cgroup subtree instead of one pid
// (#94). Implements CgroupTargeter.
func (c *SyscallsEBPFCollector) StartCgroup(spec string) error {
	return c.start(bpf.TargetCgroup(spec))
}

func (c *SyscallsEBPFCollector) start(t bpf.Target) error {
	tracer, err := bpf.OpenSyscallTracer(t)
	if err != nil {
		return fmt.Errorf("syscalls eBPF: %w", err)
	}
	c.tracer = tracer
	go c.loop()
	return nil
}

func (c *SyscallsEBPFCollector) Stop() {
	close(c.stop)
	if c.tracer != nil {
		_ = c.tracer.Close()
		c.tracer = nil
	}
}

func (c *SyscallsEBPFCollector) Subscribe() <-chan interface{} {
	return c.ch
}

func (c *SyscallsEBPFCollector) loop() {
	t := time.NewTicker(500 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-c.stop:
			return
		case <-t.C:
			if snap, err := c.snapshot(); err == nil {
				publish(c.ch, snap)
			}
		}
	}
}

// snapshot reads the syscall_count map and returns one row per syscall,
// busiest first. The kernel bumps both counters at the same exit, since attach,
// so each row's LatencyNs covers exactly its Count calls (#139).
func (c *SyscallsEBPFCollector) snapshot() ([]SyscallEvent, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.tracer == nil {
		return nil, fmt.Errorf("tracer not open")
	}
	// The keys first: the kernel counts a failure in its syscall's row before
	// its key, so a row read after its keys is never short of them.
	failures, err := c.failures()
	if err != nil {
		return nil, err
	}
	stats, err := c.tracer.Stats()
	if err != nil {
		return nil, err
	}
	classes, _ := c.tracer.FdClassStats() // nil from an object without the map: no split, as before
	out := make([]SyscallEvent, 0, len(stats))
	for id, st := range stats {
		ev := SyscallEvent{
			Name:          syscallName(id, c.names),
			Count:         st.Count,
			LatencyNs:     st.TotalLatNs,
			Errors:        st.Errors,
			Failures:      failures[id],
			UnkeyedErrors: st.Unkeyed,
		}
		for name, cs := range classes[id] {
			ev.FdClasses = append(ev.FdClasses, FdClassStat{Class: name, Count: cs.Count, LatencyNs: cs.TotalLatNs})
		}
		sort.Slice(ev.FdClasses, func(i, j int) bool { return ev.FdClasses[i].Class < ev.FdClasses[j].Class })
		out = append(out, ev)
	}
	sortSyscallRows(out)
	return out, nil
}

// failures reads the failure keys, by syscall id. The kernel stamps a key
// with CLOCK_MONOTONIC, so each time is placed on the wall clock by its
// distance from now on both clocks.
func (c *SyscallsEBPFCollector) failures() (map[uint32][]SyscallFailure, error) {
	keys, err := c.tracer.ErrorStats()
	if err != nil {
		return nil, err
	}
	monoNow, err := bpf.MonotonicNanos()
	if err != nil {
		return nil, err
	}
	wallNow := time.Now()
	wall := func(ns uint64) time.Time {
		if ns >= monoNow {
			return wallNow
		}
		return wallNow.Add(-time.Duration(monoNow - ns))
	}
	out := map[uint32][]SyscallFailure{}
	for k, v := range keys {
		if v.Count == 0 {
			continue // created, not yet counted into
		}
		name := syscallName(k.SyscallID, c.names)
		fdClass := ""
		if k.FdClass != 0 {
			fdClass = bpf.FdClassName(uint32(k.FdClass))
		}
		family, class := errorFamily(name, fdClass)
		nonblock := k.Flags&bpf.SyscallErrNonblock != 0
		errno := errnoName(int(k.Errno))
		out[k.SyscallID] = append(out[k.SyscallID], SyscallFailure{
			Errno:     int(k.Errno),
			ErrnoName: errno,
			Family:    family,
			Class:     class,
			Nonblock:  nonblock,
			Verdict:   judgeError(name, errno, class, nonblock),
			Count:     v.Count,
			First:     wall(v.FirstNs),
			Last:      wall(v.LastNs),
		})
	}
	for _, f := range out {
		sortFailures(f)
	}
	return out, nil
}
