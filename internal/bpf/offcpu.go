//go:build linux && ebpf

package bpf

import (
	"errors"
	"fmt"
	"sync/atomic"

	"github.com/cilium/ebpf"
)

// offcpuStackDepth matches OFFCPU_STACK_DEPTH in programs/offcpu.bpf.c.
const offcpuStackDepth = 32

// offcpuStacksForSelftest, when > 0, sizes the classifier's stack map, so the
// selftest can fill it and see the waits whose stack did not fit counted.
var offcpuStacksForSelftest atomic.Int64

// ShrinkOffCPUStacksForSelftest makes every offcpu classifier loaded from now
// on keep at most n stacks, until restore is called. For the selftest's offcpu
// case (#228): a full stack map must leave its waits counted, never dropped.
func ShrinkOffCPUStacksForSelftest(n int) (restore func()) {
	prev := offcpuStacksForSelftest.Swap(int64(n))
	return func() { offcpuStacksForSelftest.Store(prev) }
}

// offcpuSitesForSelftest is the same for the (class, stack) rows.
var offcpuSitesForSelftest atomic.Int64

// ShrinkOffCPUSitesForSelftest makes every threads tracer loaded from now on
// keep at most n (class, stack) rows, until restore is called.
func ShrinkOffCPUSitesForSelftest(n int) (restore func()) {
	prev := offcpuSitesForSelftest.Swap(int64(n))
	return func() { offcpuSitesForSelftest.Store(prev) }
}

// loadOffCPU loads the classifier with the threads object's tid_state and
// offcpu_pending, puts it in the slot the sched_switch program tail-calls,
// and turns the accounting on. It runs before the tracepoints attach.
func (t *ThreadsTracer) loadOffCPU() error {
	spec, _, err := loadCollectionSpec(offcpuBPFObj, "offcpu")
	if err != nil {
		return err
	}
	if n := offcpuStacksForSelftest.Load(); n > 0 {
		if ms := spec.Maps["offcpu_stacks"]; ms != nil {
			ms.MaxEntries = uint32(n)
		}
	}
	copies, err := prepareStackCopies(spec, t.target, false)
	if err != nil {
		return err
	}
	repl := map[string]*ebpf.Map{}
	// The threads program's own state, and its filter: the classifier asks it
	// before it reads the target's memory.
	for _, name := range []string{"tid_state", "offcpu_pending", "threads_target_pid", targetCgroupMap, treeMap} {
		m := t.coll.Maps[name]
		if m == nil {
			return fmt.Errorf("threads object has no %s map", name)
		}
		repl[name] = m
	}
	coll, err := ebpf.NewCollectionWithOptions(spec, ebpf.CollectionOptions{MapReplacements: repl})
	if err != nil {
		return fmt.Errorf("load offcpu classifier: %w", needsTaskPtRegs(err))
	}
	if t.offcpuCopies, err = openStackCopies(coll, copies); err != nil {
		coll.Close()
		return err
	}
	prog := coll.Programs["offcpu_classify"]
	progs, cfg, classes := t.coll.Maps["offcpu_progs"], t.coll.Maps["offcpu_cfg"], t.coll.Maps["offcpu_classes"]
	if prog == nil || progs == nil || cfg == nil || classes == nil {
		t.offcpuCopies.close()
		coll.Close()
		return errors.New("offcpu program or maps missing")
	}
	if err := progs.Put(uint32(0), prog); err != nil {
		t.offcpuCopies.close()
		coll.Close()
		return fmt.Errorf("install offcpu classifier: %w", err)
	}
	// The entry a wait falls back to when the class table is full.
	if err := classes.Update(OffCPUClassFull, OffCPUClassStat{}, ebpf.UpdateNoExist); err != nil {
		t.offcpuCopies.close()
		coll.Close()
		return fmt.Errorf("offcpu_classes: %w", err)
	}
	if err := cfg.Put(uint32(0), uint32(1)); err != nil {
		t.offcpuCopies.close()
		coll.Close()
		return fmt.Errorf("enable offcpu: %w", err)
	}
	t.offcpu = coll
	return nil
}

// OffCPUErr is why the classifier did not load when it was asked for, or nil.
func (t *ThreadsTracer) OffCPUErr() error {
	if t == nil {
		return errors.New("tracer not initialized")
	}
	return t.offcpuErr
}

// OffCPUActive reports whether the classifier loaded.
func (t *ThreadsTracer) OffCPUActive() bool { return t != nil && t.offcpu != nil }

// OffCPU reads the offcpu maps (#228): every wait that ended since the probe
// started, by class and by (class, stack), and every wait still open at At,
// read from tid_state.
func (t *ThreadsTracer) OffCPU() (OffCPUReading, error) {
	r := OffCPUReading{
		Classes: map[OffCPUClass]OffCPUClassStat{},
		Sites:   map[OffCPUSiteKey]OffCPUSiteStat{},
		Known:   map[uint32]bool{},
	}
	if t == nil || t.coll == nil || t.offcpu == nil {
		return r, errors.New("offcpu not running")
	}
	// The ended waits first, then the open ones: a wait that ends in between
	// is then in neither (the next reading has it) rather than in both. A
	// reading may come out short; it never counts a wait twice, so a
	// high-water mark downstream never keeps a count that was not there.
	var cls OffCPUClass
	var cs OffCPUClassStat
	ci := t.coll.Maps["offcpu_classes"].Iterate()
	for ci.Next(&cls, &cs) {
		r.Classes[cls] = cs
	}
	if err := ci.Err(); err != nil {
		return r, err
	}
	var sk OffCPUSiteKey
	var ss OffCPUSiteStat
	si := t.coll.Maps["offcpu_sites"].Iterate()
	for si.Next(&sk, &ss) {
		r.Sites[sk] = ss
	}
	if err := si.Err(); err != nil {
		return r, err
	}

	// The copies after the rows: every copied wait in the rows is in them.
	copies, err := dumpMap[uint64, uint64](t.coll.Maps["offcpu_copies"])
	if err != nil {
		return r, err
	}
	r.Copies = copies

	at, err := monotonicNanos()
	if err != nil {
		return r, err
	}
	var tid uint32
	var st ThreadState
	iter := t.stateMap.Iterate()
	for iter.Next(&tid, &st) {
		r.Known[tid] = true
		if ns, ok := st.openAsleep(at); ok {
			r.Open = append(r.Open, OffCPUOpen{TID: tid, Class: OffCPUClass(st.OffClass), Stack: st.OffStack, Ns: ns, Copy: st.OffCopy})
		}
	}
	if err := iter.Err(); err != nil {
		return r, err
	}
	r.At = at
	return r, nil
}

// OffCPUCopies is the waits' copied stacks (#221): Aux is the OffCPUClass.
func (t *ThreadsTracer) OffCPUCopies() *StackCopies {
	if t == nil {
		return nil
	}
	return t.offcpuCopies
}

// ForgetOffCPUCopies drops ended waits from OffCPUReading.Copies.
func (t *ThreadsTracer) ForgetOffCPUCopies(ids []uint64) {
	if t == nil || t.coll == nil {
		return
	}
	forgetKeys(t.coll.Maps["offcpu_copies"], ids)
}

// ResolveOffCPUStack returns the leaf-first user stack the classifier took,
// nil for a sentinel.
func (t *ThreadsTracer) ResolveOffCPUStack(stackID int32) ([]uint64, error) {
	if stackID < 0 {
		return nil, nil
	}
	if t == nil || t.offcpu == nil {
		return nil, errors.New("offcpu not running")
	}
	m := t.offcpu.Maps["offcpu_stacks"]
	if m == nil {
		return nil, errors.New("offcpu_stacks map missing")
	}
	var frames [offcpuStackDepth]uint64
	if err := m.Lookup(uint32(stackID), &frames); err != nil {
		return nil, err
	}
	n := len(frames)
	for n > 0 && frames[n-1] == 0 {
		n--
	}
	return frames[:n], nil
}
