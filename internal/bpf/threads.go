//go:build linux && ebpf

package bpf

import (
	"errors"
	"fmt"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
)

// ThreadsTracer loads threads.bpf.o, attaches sched:sched_switch and
// sched:sched_wakeup, and exposes Totals() to read tid_state (keyed by the
// target's namespace-local TIDs) and RunqHistogram(). With the offcpu probe
// (#228) it also loads offcpu.bpf.o, the classifier its sched_switch program
// tail-calls, and exposes OffCPU().
type ThreadsTracer struct {
	coll     *ebpf.Collection
	links    []link.Link
	stateMap *ebpf.Map
	histMap  *ebpf.Map
	root2ns  *ebpf.Map // written only when the filter matched a switch-out

	offcpu    *ebpf.Collection // the classifier; nil when the probe is off or failed
	offcpuErr error            // why the classifier did not load, when it was asked for

	target       Target
	offcpuCopies *StackCopies // the classifier's copied stacks (#221); nil when off

	// attachedAt is CLOCK_MONOTONIC once sched_switch was attached: a thread
	// with no tid_state entry has not switched out since, so it has been
	// asleep (or running) at least since then (#244). Taken after the attach,
	// so the bound it gives is never longer than the truth.
	attachedAt uint64
}

// ThreadsOptions says what a ThreadsTracer loads beyond the threads probe.
type ThreadsOptions struct {
	// OffCPU loads the offcpu classifier and has the threads program charge
	// every asleep interval to what it waited on (#228). The classifier is
	// running before the tracepoints attach, so no wait the threads program
	// sees begin goes unclassified. A classifier that fails to load leaves the
	// threads probe running: OffCPUErr says why.
	OffCPU bool
}

func OpenThreadsTracer(target Target) (*ThreadsTracer, error) {
	return OpenThreadsTracerWith(target, ThreadsOptions{})
}

func OpenThreadsTracerWith(target Target, opts ThreadsOptions) (*ThreadsTracer, error) {
	if err := target.validate(); err != nil {
		return nil, err
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("rlimit: %w", err)
	}

	spec, _, err := loadCollectionSpec(threadsBPFObj, "threads")
	if err != nil {
		return nil, err
	}
	if n := offcpuSitesForSelftest.Load(); n > 0 && spec.Maps["offcpu_sites"] != nil {
		spec.Maps["offcpu_sites"].MaxEntries = uint32(n)
	}
	coll, err := newTargetCollection(spec, target, ebpf.CollectionOptions{})
	if err != nil {
		return nil, fmt.Errorf("load threads collection: %w", err)
	}
	t := &ThreadsTracer{coll: coll, target: target}

	targetMap := coll.Maps["threads_target_pid"]
	if targetMap == nil {
		t.Close()
		return nil, errors.New("threads_target_pid map missing")
	}
	tf, err := resolveTarget(target)
	if err != nil {
		t.Close()
		return nil, err
	}
	if err := writeTargetFilter(coll, targetMap, tf); err != nil {
		t.Close()
		return nil, fmt.Errorf("set threads_target_pid: %w", err)
	}

	t.stateMap = coll.Maps["tid_state"]
	if t.stateMap == nil {
		t.Close()
		return nil, errors.New("tid_state map missing")
	}

	t.histMap = coll.Maps["runq_hist"]
	if t.histMap == nil {
		t.Close()
		return nil, errors.New("runq_hist map missing")
	}
	t.root2ns = coll.Maps["root2ns"]
	if t.root2ns == nil {
		t.Close()
		return nil, errors.New("root2ns map missing")
	}

	// The classifier reads the syscall a thread slept in by the 64-bit table's
	// numbers, so a 32-bit target is refused, as io and futex refuse one. The
	// threads probe itself reads no syscall and runs either way.
	if opts.OffCPU {
		if target.IsPID() {
			t.offcpuErr = refuseCompatTarget(target.PID, "offcpu")
		}
		if t.offcpuErr == nil {
			t.offcpuErr = t.loadOffCPU()
		}
	}

	// sched_wakeup ends a sleep where it ends, so the wait for a CPU after it
	// is run-queue time (#151).
	for _, tp := range []struct{ name, prog string }{
		{"sched_switch", "handle_sched_switch"},
		{"sched_wakeup", "handle_sched_wakeup"},
	} {
		prog := coll.Programs[tp.prog]
		if prog == nil {
			t.Close()
			return nil, fmt.Errorf("%s program missing", tp.prog)
		}
		l, err := link.Tracepoint("sched", tp.name, prog, nil)
		if err != nil {
			t.Close()
			return nil, fmt.Errorf("attach sched/%s: %w", tp.name, err)
		}
		t.links = append(t.links, l)
	}
	at, err := monotonicNanos()
	if err != nil {
		t.Close()
		return nil, err
	}
	t.attachedAt = at
	return t, nil
}

// AsleepSince reads, for every thread the tracer has seen switch out, when
// its open asleep interval began; a thread it knows with no open asleep
// interval is running or runnable. At is the reading's moment, AttachedAt the
// tracer's (#244).
func (t *ThreadsTracer) AsleepSince() (ThreadsAsleep, error) {
	r := ThreadsAsleep{Since: map[uint32]uint64{}, Known: map[uint32]bool{}}
	if t == nil || t.stateMap == nil {
		return r, errors.New("tracer not initialized")
	}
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
			r.Since[tid] = at - ns
		}
	}
	if err := iter.Err(); err != nil {
		return r, err
	}
	r.At, r.AttachedAt = at, t.attachedAt
	return r, nil
}

// PruneDeadTIDs deletes tid_state entries for TIDs no longer alive, so a
// recycled TID does not inherit stale counters. `live` holds the
// namespace-local TIDs currently present under /proc/<pid>/task/.
//
// The root2ns map is intentionally left unpruned: it is an LRU_HASH that
// evicts dead entries on its own, and a stale entry at worst produces a
// tid_state row the collector never publishes (it only emits TIDs found
// under /proc/<pid>/task/).
func (t *ThreadsTracer) PruneDeadTIDs(live []int) error {
	if t == nil || t.stateMap == nil {
		return errors.New("tracer not initialized")
	}
	alive := make(map[uint32]struct{}, len(live))
	for _, tid := range live {
		if tid > 0 {
			alive[uint32(tid)] = struct{}{}
		}
	}
	var dead []uint32
	var k uint32
	var v ThreadState // unused; the Iterate API requires a value pointer
	iter := t.stateMap.Iterate()
	for iter.Next(&k, &v) {
		if _, ok := alive[k]; !ok {
			dead = append(dead, k)
		}
	}
	if err := iter.Err(); err != nil {
		return err
	}
	for i := range dead {
		_ = t.stateMap.Delete(&dead[i])
	}
	return nil
}

// Totals returns each known thread's on-CPU, asleep and run-queue time since
// the tracer attached, with the interval still open added up to the moment
// that thread's entry was read (ThreadTotals.At). Keyed by the target's
// namespace-local TIDs. A thread absent from the result has not been switched
// out since the attach (see threads.bpf.c).
//
// The clock is read right after each entry is copied, so every stamp in it
// is at or before At and the open part is never negative.
func (t *ThreadsTracer) Totals() (map[uint32]ThreadTotals, error) {
	if t == nil || t.stateMap == nil {
		return nil, errors.New("tracer not initialized")
	}
	out := make(map[uint32]ThreadTotals, 64)
	var k uint32
	var v ThreadState
	iter := t.stateMap.Iterate()
	for iter.Next(&k, &v) {
		at, err := monotonicNanos()
		if err != nil {
			return out, err
		}
		out[k] = v.closeAt(at)
	}
	if err := iter.Err(); err != nil {
		return out, err
	}
	return out, nil
}

// ClosedAsleepNs is the asleep time charged so far, every known thread's,
// without the intervals still open: what the offcpu classes add up to (#228),
// since the kernel charges both at the same points. The selftest grades that.
func (t *ThreadsTracer) ClosedAsleepNs() (uint64, error) {
	if t == nil || t.stateMap == nil {
		return 0, errors.New("tracer not initialized")
	}
	var sum uint64
	var k uint32
	var v ThreadState
	iter := t.stateMap.Iterate()
	for iter.Next(&k, &v) {
		sum += v.OffCpuNsTotal
	}
	return sum, iter.Err()
}

// RunqHistogram sums the per-CPU run-queue histogram: every wait for a CPU
// the target's threads finished since the attach (#151).
func (t *ThreadsTracer) RunqHistogram() (RunqHist, error) {
	var out RunqHist
	if t == nil || t.histMap == nil {
		return out, errors.New("tracer not initialized")
	}
	var key uint32
	var perCPU []RunqHist
	if err := t.histMap.Lookup(&key, &perCPU); err != nil {
		return out, err
	}
	for _, h := range perCPU {
		for i := range out.Bucket {
			out.Bucket[i] += h.Bucket[i]
		}
		out.Count += h.Count
		out.SumNs += h.SumNs
	}
	return out, nil
}

// FilterMatched reports whether the target filter has matched a task being
// switched out since the tracer attached, the same witness as
// CPUTracer.FilterMatched (#199): root2ns is written there and nowhere else,
// and never pruned.
func (t *ThreadsTracer) FilterMatched() (bool, error) {
	if t == nil || t.root2ns == nil {
		return false, errors.New("tracer not initialized")
	}
	return mapHasEntry(t.root2ns)
}

func (t *ThreadsTracer) Close() error {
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
		t.stateMap = nil
	}
	t.offcpuCopies.close()
	if t.offcpu != nil {
		t.offcpu.Close()
		t.offcpu = nil
	}
	return nil
}
