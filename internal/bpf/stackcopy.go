//go:build linux && ebpf

package bpf

import (
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/features"
	"github.com/cilium/ebpf/ringbuf"
)

// StackCopies reads the stacks a tracer's programs copied
// (programs/stackcopy.bpf.h, #221). A nil one, or one that is off, drains
// nothing. One goroutine at a time.
type StackCopies struct {
	r     *ringbuf.Reader
	state *ebpf.Map
	rec   ringbuf.Record
	c     StackCopy
}

// stackCopyState mirrors struct stackcopy_state. Keep byte-for-byte.
type stackCopyState struct {
	Cap, Taken       uint32
	Started          uint64
	N, PrevN         uint64
	Bytes, PrevBytes uint64
	Seq              uint64
	TakenTotal       uint64
	Lost             uint64
}

// stackCopyConfig is what prepareStackCopies decided, for openStackCopies.
type stackCopyConfig struct {
	budget uint32 // copies per CPU per window; 0: off
}

// prepareStackCopies sizes spec's copy ring and sets its constants, before the
// load. Copies are off for a target that is not one process, which has no one
// memory map to unwind against, and for a tracepoint's program on a kernel
// without bpf_task_pt_regs (before 5.15), where the user registers are out of
// reach: the events keep their frame-pointer stacks. ctxRegs says the
// program's context is the registers, a uretprobe's.
func prepareStackCopies(spec *ebpf.CollectionSpec, target Target, ctxRegs bool) (stackCopyConfig, error) {
	var cfg stackCopyConfig
	if !target.IsPID() {
		return cfg, nil
	}
	if !ctxRegs {
		if noTaskRegsForSelftest ||
			features.HaveProgramHelper(ebpf.TracePoint, asm.FnGetCurrentTaskBtf) != nil ||
			features.HaveProgramHelper(ebpf.TracePoint, asm.FnTaskPtRegs) != nil {
			return cfg, nil
		}
		v := spec.Variables["stackcopy_task_regs"]
		if v == nil {
			return cfg, errors.New("stackcopy_task_regs missing")
		}
		if err := v.Set(uint32(1)); err != nil {
			return cfg, fmt.Errorf("set stackcopy_task_regs: %w", err)
		}
	}
	ring := spec.Maps["stack_copies"]
	if ring == nil {
		return cfg, errors.New("stack_copies map missing")
	}
	cpus, err := onlineCPUs()
	if err != nil {
		return cfg, err
	}
	ring.MaxEntries = stackCopyRingBytes(len(cpus))
	cfg.budget = stackCopyBudget(len(cpus))
	if n := stackCopyBudgetForSelftest; n > 0 {
		cfg.budget = n
	}
	return cfg, nil
}

// openStackCopies turns the copies on. Call it before the programs attach: a
// copy taken before the reader exists would be read all the same, but an
// event before the budget is set is not copied, and a census would miss it.
func openStackCopies(coll *ebpf.Collection, cfg stackCopyConfig) (*StackCopies, error) {
	if cfg.budget == 0 {
		return nil, nil
	}
	state, ring := coll.Maps["stackcopy_state"], coll.Maps["stack_copies"]
	if state == nil || ring == nil {
		return nil, errors.New("stack copy maps missing")
	}
	perCPU := make([]stackCopyState, ebpf.MustPossibleCPU())
	for i := range perCPU {
		perCPU[i].Cap = cfg.budget
	}
	var key uint32
	if err := state.Put(&key, perCPU); err != nil {
		return nil, fmt.Errorf("set the stack copies' budget: %w", err)
	}
	r, err := ringbuf.NewReader(ring)
	if err != nil {
		return nil, fmt.Errorf("stack copy ring: %w", err)
	}
	// Always past: a drain takes what is there and never waits.
	r.SetDeadline(time.Unix(1, 0))
	return &StackCopies{r: r, state: state}, nil
}

// On says whether stacks are copied.
func (s *StackCopies) On() bool { return s != nil && s.r != nil }

// Drain calls fn with each copy in the ring, oldest first, and returns when
// the ring is empty. fn returning false ends it early; the rest stays.
func (s *StackCopies) Drain(fn func(*StackCopy) bool) error {
	if !s.On() {
		return nil
	}
	for {
		err := s.r.ReadInto(&s.rec)
		if errors.Is(err, os.ErrDeadlineExceeded) {
			return nil
		}
		if err != nil {
			return err
		}
		if err := parseStackCopy(s.rec.RawSample, &s.c); err != nil {
			return err
		}
		if !fn(&s.c) {
			return nil
		}
	}
}

// StackCopyStats is the copies taken since the attach, and those the ring had
// no room for.
type StackCopyStats struct {
	Taken, Lost uint64
}

// Stats sums the CPUs' counts.
func (s *StackCopies) Stats() (StackCopyStats, error) {
	var out StackCopyStats
	if !s.On() {
		return out, nil
	}
	var key uint32
	var perCPU []stackCopyState
	if err := s.state.Lookup(&key, &perCPU); err != nil {
		return out, err
	}
	for _, c := range perCPU {
		out.Taken += c.TakenTotal
		out.Lost += c.Lost
	}
	return out, nil
}

func (s *StackCopies) close() {
	if s.On() {
		_ = s.r.Close()
	}
}

// stackCopyBudgetForSelftest overrides each CPU's budget when it is not 0.
var stackCopyBudgetForSelftest uint32

// StackCopyBudgetForSelftest is that, for the selftest's sampled case: a
// budget small enough that a planted workload runs past it.
func StackCopyBudgetForSelftest(n uint32) (restore func()) {
	prev := stackCopyBudgetForSelftest
	stackCopyBudgetForSelftest = n
	return func() { stackCopyBudgetForSelftest = prev }
}

// dumpMap reads a whole hash. In batches where the kernel has them (5.6+):
// the copies' maps are read every half second, and a syscall an entry would
// cost ptop a point of a core.
func dumpMap[K comparable, V any](m *ebpf.Map) (map[K]V, error) {
	if m == nil {
		return nil, errors.New("map missing")
	}
	out := map[K]V{}
	const chunk = 512
	keys, vals := make([]K, chunk), make([]V, chunk)
	var cur ebpf.MapBatchCursor
	for {
		n, err := m.BatchLookup(&cur, keys, vals, nil)
		for i := 0; i < n; i++ {
			out[keys[i]] = vals[i]
		}
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			return out, nil
		}
		if err != nil {
			break // no batches here, or a bucket larger than the chunk
		}
	}
	var k K
	var v V
	it := m.Iterate()
	for it.Next(&k, &v) {
		out[k] = v
	}
	return out, it.Err()
}

// forgetKeys deletes keys, whatever of them is still there.
func forgetKeys[K any](m *ebpf.Map, keys []K) {
	if m == nil || len(keys) == 0 {
		return
	}
	for i := range keys {
		_ = m.Delete(&keys[i])
	}
}
