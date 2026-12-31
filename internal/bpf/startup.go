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
	// What only node mode has.
	delete(spec.Programs, "startup_container")
	spec.Maps["su_window"].MaxEntries, spec.Maps["su_time"].MaxEntries, spec.Maps["su_new"].MaxEntries = 1, 1, 1
	coll, err := newTargetCollection(spec, target, ebpf.CollectionOptions{})
	if err != nil {
		return nil, fmt.Errorf("load startup collection: %w", needsTaskPtRegs(err))
	}
	t := &StartupTracer{coll: coll, limit: uint64(limit)}
	rt, err := resolveTarget(target)
	if err == nil {
		err = coll.Maps["su_window"].Put(uint32(0), StartupWindow{ID: startupFirst})
	}
	if err == nil {
		err = writeTargetFilter(coll, coll.Maps["su_target_pid"], rt)
	}
	if err != nil {
		t.Close()
		return nil, err
	}
	// The exec last: it opens the window, and by then the rest watch.
	if t.links, err = attachStartup(coll, append(slices.Clone(startupFollowers), startupExec)); err != nil {
		t.Close()
		return nil, err
	}
	return t, nil
}

// SetPathClasses gives the start the prefixes its files' paths are classed by, as
// SyscallTracer's does. They are the command's to be: it has not begun.
func (t *StartupTracer) SetPathClasses(classes map[string]uint8) error {
	return writeStartupPaths(t.coll, 0, classes)
}

// writeStartupPaths gives a slot's window its prefixes. "/" goes last, and only if the rest
// had room: with a volume missing, its files would be told as others.
func writeStartupPaths(coll *ebpf.Collection, slot uint32, classes map[string]uint8) error {
	var errs []error
	put := func(prefix string, class uint8) {
		if len(prefix) >= startupPathLen {
			errs = append(errs, fmt.Errorf("a path class prefix of %d bytes", len(prefix)))
		} else if err := coll.Maps["su_paths"].Put(startupPath(slot, prefix), uint32(class)); err != nil {
			errs = append(errs, fmt.Errorf("a path class prefix: %w", err))
		}
	}
	for prefix, class := range classes {
		if prefix != "/" {
			put(prefix, class)
		}
	}
	if class, ok := classes["/"]; ok && len(errs) == 0 {
		put("/", class)
	}
	return errors.Join(errs...)
}

type startupHook struct{ group, event, prog string }

var (
	startupExec      = startupHook{"sched", "sched_process_exec", "startup_exec"}
	startupFollowers = []startupHook{
		{"sched", "sched_process_fork", "startup_fork"},
		{"sched", "sched_process_exit", "startup_exit"},
		{"sched", "sched_switch", "startup_switch"},
		{"sched", "sched_wakeup", "startup_wakeup"},
		{"sock", "inet_sock_set_state", "startup_sock"},
		{"raw_syscalls", "sys_exit", "startup_sys_exit"},
		{"raw_syscalls", "sys_enter", "startup_sys_enter"},
	}
)

// attachStartup attaches all of hooks, or none.
func attachStartup(coll *ebpf.Collection, hooks []startupHook) (links []link.Link, err error) {
	for _, h := range hooks {
		l, err := link.Tracepoint(h.group, h.event, coll.Programs[h.prog], nil)
		if err != nil {
			for _, l := range links {
				_ = l.Close()
			}
			return nil, fmt.Errorf("attach %s/%s: %w", h.group, h.event, err)
		}
		links = append(links, l)
	}
	return links, nil
}

// readStartup is what the maps have of the window w, which ended at end. With free it is
// taken out of them, and the slot is another window's.
func readStartup(coll *ebpf.Collection, w StartupWindow, end uint64, free bool) (StartupReading, error) {
	r := StartupReading{Window: w, EndNs: end, Waits: map[OffCPUClass]StartupPhases{}, Peers: map[StartupPeerKey]StartupPeer{}, Files: map[StartupFile]StartupFileCount{}}
	marks := map[uint32]StartupMark{}
	slot := w.ID % StartupSlots
	var cpus []startupTime
	err := errors.Join(
		ofWindow(coll, "su_marks", free, func(k startupOnce, m StartupMark) bool {
			if k.Win == w.ID {
				marks[k.What] = m
			}
			return k.Win == w.ID
		}),
		coll.Maps["su_time"].Lookup(slot, &cpus),
		ofWindow(coll, "su_waits", free, func(k startupWaitKey, v StartupPhases) bool {
			if k.Win == w.ID {
				r.Waits[k.Class] = v
			}
			return k.Win == w.ID
		}),
		ofWindow(coll, "su_peers", free, func(k startupWinPeer, v StartupPeer) bool {
			if k.Win == w.ID {
				r.Peers[k.Peer] = v
			}
			return k.Win == w.ID
		}),
		ofWindow(coll, "su_files", free, func(k startupFileKey, v StartupFileCount) bool {
			if k.Win == w.ID {
				r.Files[StartupFile{Class: k.Class, Err: k.Err}] = v
			}
			return k.Win == w.ID
		}),
	)
	for i := range uint32(StartupMarks) {
		if m, ok := marks[i]; ok {
			r.Marks = append(r.Marks, m)
		}
	}
	for _, c := range cpus {
		r.OnCPU.add(c.OnCPU)
		r.Runnable.add(c.Runnable)
		r.Unclassified.add(c.Unclassified)
	}
	// What was open at the end, once the rows it adds to are read.
	err = errors.Join(err,
		ofWindow(coll, "su_threads", free, func(_ uint32, th startupThread) bool {
			if th.Win == w.ID {
				r.addOpen(th)
			}
			return th.Win == w.ID
		}),
		ofWindow(coll, "su_socks", free, func(_ uint64, s startupSock) bool {
			if s.Win == w.ID {
				r.addConnecting(s)
			}
			return s.Win == w.ID
		}),
	)
	if !free {
		return r, err
	}
	win := func(_ startupEndpoint, id uint32) bool { return id == w.ID }
	return r, errors.Join(err,
		ofWindow(coll, "su_listen", true, win),
		ofWindow(coll, "su_self", true, win),
		ofWindow(coll, "su_open", true, func(_ uint64, o startupOpen) bool { return o.Win == w.ID }),
		ofWindow(coll, "su_once", true, func(k startupOnce, _ uint8) bool { return k.Win == w.ID }),
		coll.Maps["su_time"].Put(slot, make([]startupTime, len(cpus))),
		coll.Maps["su_window"].Put(slot, StartupWindow{ID: w.ID + StartupSlots}),
		coll.Maps["su_slots"].Delete(slot),
	)
}

// ofWindow gives each entry of a map to mine, and with free takes out the ones it says are.
func ofWindow[K comparable, V any](coll *ebpf.Collection, name string, free bool, mine func(K, V) bool) error {
	m := coll.Maps[name]
	all, err := dumpMap[K, V](m)
	if err != nil {
		return fmt.Errorf("read %s: %w", name, err)
	}
	for k, v := range all {
		if !mine(k, v) || !free {
			continue
		}
		if err := m.Delete(k); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return fmt.Errorf("clear %s: %w", name, err)
		}
	}
	return nil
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
	return w, w.end(now, t.limit), nil
}

// Read detaches the programs and returns the ended window. Nothing runs while
// it reads, and nothing the programs saw after the end is in the maps, so an
// interval is in the totals or open, never both.
func (t *StartupTracer) Read() (StartupReading, error) {
	if ended, err := t.Ended(); err != nil || !ended {
		return StartupReading{}, errors.Join(err, errors.New("the startup window has not ended"))
	}
	t.detach()
	w, end, err := t.window()
	if err != nil {
		return StartupReading{}, err
	}
	return readStartup(t.coll, w, end, false)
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
