//go:build linux && ebpf

package bpf

import (
	"bytes"
	"errors"
	"fmt"
	"os"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
)

// MemCounters mirrors `struct mem_counters` in programs/memory.bpf.c 1:1.
// 32 bytes (4 × u64).
type MemCounters struct {
	PageFaults  uint64
	MmapCount   uint64
	MunmapCount uint64
	BrkCount    uint64
}

// MemoryTracer loads memory.bpf.o, attaches kprobe handle_mm_fault and one
// raw_syscalls/sys_enter program that counts mmap, munmap and brk by number
// (#264), and exposes Stats() to read counters.
type MemoryTracer struct {
	coll  *ebpf.Collection
	links []link.Link
	cmap  *ebpf.Map
}

func OpenMemoryTracer(target Target) (*MemoryTracer, error) {
	if err := target.validate(); err != nil {
		return nil, err
	}
	if !target.IsCgroup() {
		if err := refuseCompatTarget(target.PID, "memory"); err != nil {
			return nil, err
		}
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("rlimit: %w", err)
	}

	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(memoryBPFObj))
	if err != nil {
		return nil, fmt.Errorf("parse memory BPF object: %w", err)
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		return nil, kprobeLoadError("load memory collection", err)
	}
	t := &MemoryTracer{coll: coll}

	targetMap := coll.Maps["mem_target_pid"]
	if targetMap == nil {
		t.Close()
		return nil, errors.New("mem_target_pid map missing")
	}
	tf, err := resolveTarget(target)
	if err != nil {
		t.Close()
		return nil, err
	}
	if err := writeTargetFilter(coll, targetMap, tf); err != nil {
		t.Close()
		return nil, fmt.Errorf("set mem_target_pid: %w", err)
	}

	t.cmap = coll.Maps["mem_counters"]
	if t.cmap == nil {
		t.Close()
		return nil, errors.New("mem_counters map missing")
	}

	// kprobe: may fail on quirky kernels (handle_mm_fault inlined or
	// renamed). We log a warning and proceed without it: the collector takes
	// page faults from /proc either way (#205), and mmap+brk calls keep
	// working via syscall tracepoints.
	if prog := coll.Programs["kp_handle_mm_fault"]; prog != nil {
		if l, err := link.Kprobe("handle_mm_fault", prog, nil); err == nil {
			t.links = append(t.links, l)
		} else {
			fmt.Fprintf(os.Stderr, "warning: kprobe handle_mm_fault failed: %v (page faults via /proc fallback)\n", err)
		}
	}

	// mmap, munmap and brk, matched by number on raw_syscalls: from 7.2 a
	// per-syscall event's program can be skipped without a trace (#261, #264).
	p := coll.Programs["handle_mem_sys_enter"]
	if p == nil {
		t.Close()
		return nil, errors.New("program handle_mem_sys_enter missing")
	}
	l, err := link.Tracepoint("raw_syscalls", "sys_enter", p, nil)
	if err != nil {
		t.Close()
		return nil, fmt.Errorf("attach raw_syscalls/sys_enter: %w", err)
	}
	t.links = append(t.links, l)

	return t, nil
}

// Stats reads slot 0 of the mem_counters ARRAY (always present).
func (t *MemoryTracer) Stats() (MemCounters, error) {
	if t == nil || t.cmap == nil {
		return MemCounters{}, errors.New("tracer not initialized")
	}
	var key uint32 = 0
	var c MemCounters
	if err := t.cmap.Lookup(&key, &c); err != nil {
		return MemCounters{}, fmt.Errorf("lookup mem_counters: %w", err)
	}
	return c, nil
}

func (t *MemoryTracer) Close() error {
	if t == nil {
		return nil
	}
	for _, l := range t.links {
		_ = l.Close()
	}
	t.links = nil
	if t.coll != nil {
		t.coll.Close()
		t.coll = nil
		t.cmap = nil
	}
	return nil
}
