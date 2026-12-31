//go:build linux && ebpf

package bpf

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
)

const (
	// startupSettle is how long after its end a window is read: a program that had found
	// it open on another CPU is done by then.
	startupSettle = 50 * time.Millisecond
	// startupIdle is how long the programs that follow a tree stay with nothing to follow.
	// They run at every switch of the machine, and a pod's containers come one by one.
	startupIdle = 30 * time.Second
	// startupSoon is how long the programs are kept for a container that has not run, and
	// startupUnborn how long it is remembered: one that runs in between is counted as late.
	startupSoon   = time.Minute
	startupUnborn = 10 * time.Minute
)

// NodeStartupTracer follows the start of each new container of the machine (#243):
// startup.bpf.o with no target, and StartupSlots windows. Two of its programs are always
// attached, at a cgroup's making and at an exec. The rest are while a container is starting.
type NodeStartupTracer struct {
	coll  *ebpf.Collection
	limit uint64
	base  []link.Link
	tree  []link.Link // nil: detached
	rb    *ringbuf.Reader
	made  chan struct{}
	idle  time.Time // since when nothing starts; zero: something does
}

// OpenNodeStartupTracer follows each start for limit at most.
func OpenNodeStartupTracer(limit time.Duration) (*NodeStartupTracer, error) {
	if limit <= 0 {
		return nil, fmt.Errorf("startup window of %v", limit)
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("rlimit: %w", err)
	}
	view, err := loadKernelView(nil)
	if err != nil {
		return nil, err
	}
	ap, _ := attachPointFor("startup_container")
	if v := view.check(ap); v.Refused != "" {
		return nil, fmt.Errorf("startup: %s: %s", v.Point(), v.Refused)
	}
	spec, _, err := loadCollectionSpec(startupBPFObj, "startup")
	if err != nil {
		return nil, err
	}
	if err := errors.Join(spec.Variables["limit_ns"].Set(uint64(limit)), spec.Variables["node_wide"].Set(uint32(1))); err != nil {
		return nil, fmt.Errorf("startup: %w", err)
	}
	for name, n := range map[string]uint32{"su_marks": StartupMarks * StartupSlots, "su_waits": 4096, "su_peers": 4096, "su_listen": 2048, "su_once": 2048} {
		spec.Maps[name].MaxEntries = n
	}
	coll, err := ebpf.NewCollectionWithOptions(spec, ebpf.CollectionOptions{Cache: view.cache})
	if err != nil {
		return nil, fmt.Errorf("load startup collection: %w", needsTaskPtRegs(err))
	}
	t := &NodeStartupTracer{coll: coll, limit: uint64(limit), made: make(chan struct{}, 1)}
	fail := func(err error) (*NodeStartupTracer, error) {
		_ = t.Close()
		return nil, err
	}
	for slot := range uint32(StartupSlots) {
		if err := coll.Maps["su_window"].Put(slot, StartupWindow{ID: startupFirst + slot}); err != nil {
			return fail(fmt.Errorf("startup: a window's slot: %w", err))
		}
	}
	if t.rb, err = ringbuf.NewReader(coll.Maps["su_made"]); err != nil {
		return fail(fmt.Errorf("startup: %w", err))
	}
	if t.base, err = attachStartup(coll, []startupHook{startupExec}); err != nil {
		return fail(err)
	}
	l, err := link.AttachTracing(link.TracingOptions{Program: coll.Programs["startup_container"]})
	if err != nil {
		return fail(fmt.Errorf("attach cgroup/cgroup_mkdir: %w", err))
	}
	t.base = append(t.base, l)
	go t.wait(t.rb)
	return t, nil
}

func (t *NodeStartupTracer) wait(rb *ringbuf.Reader) {
	var rec ringbuf.Record
	for {
		if err := rb.ReadInto(&rec); err != nil {
			if !errors.Is(err, os.ErrClosed) {
				fmt.Fprintf(os.Stderr, "[ptop] node: a container's making is not told any more, and its start is not followed: %v\n", err)
			}
			close(t.made)
			return
		}
		select {
		case t.made <- struct{}{}:
		default:
		}
	}
}

// Made tells that a container was made: Poll is to be called at once, so that its start is
// followed from its exec.
func (t *NodeStartupTracer) Made() <-chan struct{} { return t.made }

// Poll attaches the programs that follow a tree when a container is starting, detaches them
// when none has for a while, and returns the windows that have ended.
func (t *NodeStartupTracer) Poll(now time.Time) (ended []NodeStart, open int, err error) {
	mono, err := monotonicNanos()
	if err != nil {
		return nil, 0, err
	}
	unborn, err := dumpMap[uint64, uint64](t.coll.Maps["su_new"])
	if err != nil {
		return nil, 0, fmt.Errorf("read su_new: %w", err)
	}
	soon := false
	for id, at := range unborn {
		soon = soon || mono <= at+uint64(startupSoon)
		if mono > at+uint64(startupUnborn) {
			_ = t.coll.Maps["su_new"].Delete(id) // it never ran, or it is gone
		}
	}
	slots, err := dumpMap[uint32, uint32](t.coll.Maps["su_slots"])
	if err != nil {
		return nil, 0, fmt.Errorf("read su_slots: %w", err)
	}
	if soon || len(slots) > 0 {
		t.idle = time.Time{}
		if err := t.follow(); err != nil {
			return nil, 0, err
		}
	} else if t.idle.IsZero() {
		t.idle = now
	} else if now.Sub(t.idle) >= startupIdle {
		t.unfollow()
	}
	var ws []StartupWindow
	for slot := range slots {
		var w StartupWindow
		if err := t.coll.Maps["su_window"].Lookup(slot, &w); err != nil {
			return ended, open, fmt.Errorf("read the startup window: %w", err)
		}
		if end := w.end(mono, t.limit); end == 0 || mono < end+uint64(startupSettle) {
			open++
			continue
		}
		ws = append(ws, w)
	}
	slices.SortFunc(ws, func(a, b StartupWindow) int { return int(int64(a.MarkNs[0]) - int64(b.MarkNs[0])) })
	for _, w := range ws {
		r, e := readStartup(t.coll, w, w.end(mono, t.limit), true)
		if e != nil {
			err = errors.Join(err, e)
			continue
		}
		ended = append(ended, NodeStart{CgroupID: w.CgroupID, Ago: time.Duration(mono - w.MarkNs[0]), Reading: r})
	}
	return ended, open, err
}

func (t *NodeStartupTracer) follow() (err error) {
	if t.tree != nil {
		return nil
	}
	if t.tree, err = attachStartup(t.coll, startupFollowers); err != nil {
		return err
	}
	return t.coll.Variables["following"].Set(uint32(1))
}

func (t *NodeStartupTracer) unfollow() {
	if t.tree == nil {
		return
	}
	_ = t.coll.Variables["following"].Set(uint32(0))
	for _, l := range t.tree {
		_ = l.Close()
	}
	t.tree = nil
}

// Following is whether the programs that follow a tree are attached.
func (t *NodeStartupTracer) Following() bool { return t.tree != nil }

// Counts is the starts that no window followed.
func (t *NodeStartupTracer) Counts() (c NodeStartupCounts, err error) {
	return c, t.coll.Maps["su_counts"].Lookup(uint32(0), &c)
}

// RunTime is what the programs ran for, and how often, while the kernel timed them
// (CountRunTime).
func (t *NodeStartupTracer) RunTime() (time.Duration, uint64) { return runTime(t.coll) }

// MapBytes is the kernel memory the maps are charged.
func (t *NodeStartupTracer) MapBytes() uint64 { return memlock(t.coll) }

func (t *NodeStartupTracer) Close() error {
	t.unfollow()
	for _, l := range t.base {
		_ = l.Close()
	}
	if t.rb != nil {
		_ = t.rb.Close()
	}
	t.coll.Close()
	return nil
}
