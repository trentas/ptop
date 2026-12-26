//go:build linux && ebpf

package collector

import (
	"fmt"
	"os"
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

	pid       int       // 0 in cgroup mode, which has no one mount table
	pathsRead time.Time // when the path classes were last written
}

func NewSyscallsEBPFCollector() *SyscallsEBPFCollector {
	return &SyscallsEBPFCollector{
		ch:    make(chan interface{}, 16),
		stop:  make(chan struct{}),
		names: syscallTable(runtime.GOARCH),
	}
}

func (c *SyscallsEBPFCollector) Start(pid int) error {
	c.pid = pid
	return c.start(bpf.TargetPID(pid))
}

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
	c.writePathClasses(time.Now())
	go c.loop()
	return nil
}

// writePathClasses gives the probe the prefixes a failed path call's path is
// classed by (#242): the system directories, and in pid mode the target's
// kubelet volumes, read from its mount table again every configRescan. A
// table that cannot be read leaves every path outside the system
// directories unclassified, and so does cgroup mode, where a subtree has no
// one mount table.
func (c *SyscallsEBPFCollector) writePathClasses(now time.Time) {
	c.pathsRead = now
	var vols []string
	read := false
	if c.pid > 0 {
		if target, hosts, err := readMountTables(c.pid); err == nil {
			vols, read = volumePoints(target, hosts), true
		}
	}
	if err := c.tracer.SetPathClasses(pathClassEntries(vols, read)); err != nil {
		fmt.Fprintf(os.Stderr, "syscalls eBPF: path classes: %v\n", err)
	}
}

func (c *SyscallsEBPFCollector) Stop() {
	close(c.stop)
	c.mu.Lock() // snapshot and Trampolines read the tracer from other goroutines
	defer c.mu.Unlock()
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
		case now := <-t.C:
			if c.pid > 0 && now.Sub(c.pathsRead) >= configRescan {
				c.writePathClasses(now)
			}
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
	out, _ = splitTrampolines(out)
	sortSyscallRows(out)
	return out, nil
}

// Trampolines is the target's syscalls that are a probe's (#336), which the
// published rows leave out. false once the collector stopped.
func (c *SyscallsEBPFCollector) Trampolines() (TrampolineSyscalls, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.tracer == nil {
		return TrampolineSyscalls{}, false
	}
	stats, err := c.tracer.Stats()
	if err != nil {
		return TrampolineSyscalls{}, false
	}
	rows := make([]SyscallEvent, 0, len(stats))
	for id, st := range stats {
		rows = append(rows, SyscallEvent{Name: syscallName(id, c.names), Count: st.Count, LatencyNs: st.TotalLatNs})
	}
	_, t := splitTrampolines(rows)
	return t, true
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
		fdClass, pathClass := "", ""
		switch {
		case k.Flags&bpf.SyscallErrPath != 0:
			pathClass = bpf.PathClassName(k.Class)
		case k.Class != 0:
			fdClass = bpf.FdClassName(uint32(k.Class))
		}
		family, class := errorFamily(name, fdClass, pathClass)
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

			NetworkKind: networkKind(name, errno, class),
		})
	}
	for _, f := range out {
		sortFailures(f)
	}
	return out, nil
}
