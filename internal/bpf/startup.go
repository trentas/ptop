//go:build linux && ebpf

package bpf

import (
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
)

// StartupTracer loads startup.bpf.o: one start of a program, from its exec to
// the first connection a listener of its own takes (#243).
type StartupTracer struct {
	coll  *ebpf.Collection
	links []link.Link
	limit uint64
}

// startupPeersForSelftest and the rest, when > 0, size the maps, so the
// selftest can fill them and see what did not fit counted.
var startupPeersForSelftest, startupThreadsForSelftest uint32

// ShrinkStartupForSelftest makes every startup tracer opened from now on hold
// at most this many peers and threads (0: as built), until restore is called.
func ShrinkStartupForSelftest(peers, threads uint32) (restore func()) {
	p, t := startupPeersForSelftest, startupThreadsForSelftest
	startupPeersForSelftest, startupThreadsForSelftest = peers, threads
	return func() { startupPeersForSelftest, startupThreadsForSelftest = p, t }
}

// OpenStartupTracer waits for the first exec inside target, a cgroup or a tree
// whose command has not been started, and follows it for limit at most.
//
// In a tree the kernel follows, the lifecycle probe takes the root in at the
// very tracepoint this one opens its window at. A tracepoint runs its programs
// in the order they attached, so that probe attaches first.
func OpenStartupTracer(target Target, limit time.Duration) (*StartupTracer, error) {
	if err := target.validate(); err != nil {
		return nil, err
	}
	if target.IsPID() {
		return nil, errors.New("a start is followed from its exec, and a pid is running already")
	}
	if limit <= 0 {
		return nil, fmt.Errorf("startup window of %v", limit)
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("rlimit: %w", err)
	}
	spec, _, err := loadCollectionSpec(startupBPFObj, "startup")
	if err != nil {
		return nil, err
	}
	if err := spec.Variables["limit_ns"].Set(uint64(limit)); err != nil {
		return nil, fmt.Errorf("startup: set limit_ns: %w", err)
	}
	if n := startupPeersForSelftest; n > 0 {
		spec.Maps["su_peers"].MaxEntries = n
	}
	if n := startupThreadsForSelftest; n > 0 {
		spec.Maps["su_threads"].MaxEntries = n
	}
	coll, err := newTargetCollection(spec, target, ebpf.CollectionOptions{})
	if err != nil {
		return nil, fmt.Errorf("load startup collection: %w", needsTaskPtRegs(err))
	}
	t := &StartupTracer{coll: coll, limit: uint64(limit)}
	rt, err := resolveTarget(target)
	if err == nil {
		err = writeTargetFilter(coll, coll.Maps["su_target_pid"], rt)
	}
	if err != nil {
		t.Close()
		return nil, err
	}
	// The exec last: it opens the window, and by then the rest watch.
	for _, a := range []struct{ group, event, prog string }{
		{"sched", "sched_process_fork", "startup_fork"},
		{"sched", "sched_process_exit", "startup_exit"},
		{"sched", "sched_switch", "startup_switch"},
		{"sched", "sched_wakeup", "startup_wakeup"},
		{"sock", "inet_sock_set_state", "startup_sock"},
		{"raw_syscalls", "sys_enter", "startup_sys_enter"},
		{"sched", "sched_process_exec", "startup_exec"},
	} {
		l, err := link.Tracepoint(a.group, a.event, coll.Programs[a.prog], nil)
		if err != nil {
			t.Close()
			return nil, fmt.Errorf("attach %s/%s: %w", a.group, a.event, err)
		}
		t.links = append(t.links, l)
	}
	return t, nil
}

// Ended reports whether the window is over: the kernel ended it, or its time
// ran out. False too while no exec has opened it.
func (t *StartupTracer) Ended() (bool, error) {
	_, end, err := t.window()
	return end != 0, err
}

// window reads su_window, and when the window ended: 0 while it has not.
func (t *StartupTracer) window() (w StartupWindow, end uint64, err error) {
	if err := t.coll.Maps["su_window"].Lookup(uint32(0), &w); err != nil {
		return w, 0, fmt.Errorf("read the startup window: %w", err)
	}
	if w.Marks == 0 || w.EndNs != 0 {
		return w, w.EndNs, nil
	}
	now, err := monotonicNanos()
	if err != nil {
		return w, 0, err
	}
	if limit := w.MarkNs[0] + t.limit; now >= limit {
		end = limit
	}
	return w, end, nil
}

// Read detaches the programs and returns the ended window. Nothing runs while
// it reads, and nothing the programs saw after the end is in the maps, so an
// interval is in the totals or open, never both.
func (t *StartupTracer) Read() (StartupReading, error) {
	r := StartupReading{Waits: map[OffCPUClass]StartupPhases{}, Peers: map[StartupPeerKey]StartupPeer{}}
	if ended, err := t.Ended(); err != nil || !ended {
		return r, errors.Join(err, errors.New("the startup window has not ended"))
	}
	t.detach()
	w, end, err := t.window()
	if err != nil {
		return r, err
	}
	r.Window, r.EndNs = w, end

	marks, err := dumpMap[uint32, StartupMark](t.coll.Maps["su_marks"])
	if err != nil {
		return r, err
	}
	for slot := range uint32(StartupMarks) {
		if m, ok := marks[slot]; ok {
			r.Marks = append(r.Marks, m)
		}
	}
	var cpus []startupTime
	if err := t.coll.Maps["su_time"].Lookup(uint32(0), &cpus); err != nil {
		return r, fmt.Errorf("read the startup times: %w", err)
	}
	for _, c := range cpus {
		r.OnCPU.add(c.OnCPU)
		r.Runnable.add(c.Runnable)
		r.Unclassified.add(c.Unclassified)
	}
	if r.Waits, err = dumpMap[OffCPUClass, StartupPhases](t.coll.Maps["su_waits"]); err != nil {
		return r, err
	}
	if r.Peers, err = dumpMap[StartupPeerKey, StartupPeer](t.coll.Maps["su_peers"]); err != nil {
		return r, err
	}
	threads, err := dumpMap[uint32, startupThread](t.coll.Maps["su_threads"])
	if err != nil {
		return r, err
	}
	for _, th := range threads {
		r.addOpen(th)
	}
	socks, err := dumpMap[uint64, startupSock](t.coll.Maps["su_socks"])
	if err != nil {
		return r, err
	}
	for _, s := range socks {
		r.addConnecting(s)
	}
	return r, nil
}

func (t *StartupTracer) detach() {
	for _, l := range slices.Backward(t.links) {
		_ = l.Close()
	}
	t.links = nil
}

func (t *StartupTracer) Close() error {
	t.detach()
	t.coll.Close()
	return nil
}
