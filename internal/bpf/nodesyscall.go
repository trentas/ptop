//go:build linux && ebpf

package bpf

import (
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/features"
	"github.com/cilium/ebpf/link"
)

// nodeSyscalls is node mode's count of the syscalls that failed (#242): a
// collection of its own, loaded once somebody wants it.
type nodeSyscalls struct {
	coll *ebpf.Collection
	args bool // a call's arguments are read

	// aggregates' alone, which has one caller at a time.
	keys []nodeSerrKey
	vals []nodeSerrVal
	last uint64 // the first interval that had not ended at the last reading
}

const nodeSyscallProgram = "handle_node_syscall"

var (
	nodeSyscallKeys   atomic.Uint32
	nodeSyscallNoArgs atomic.Bool
)

// NodeSyscallKeysForSelftest makes the next tracers' table hold n keys. The
// returned func undoes it.
func NodeSyscallKeysForSelftest(n uint32) func() {
	nodeSyscallKeys.Store(n)
	return func() { nodeSyscallKeys.Store(0) }
}

// NodeSyscallsWithoutArgsForSelftest makes the next tracers do as on a kernel
// before 5.15.
func NodeSyscallsWithoutArgsForSelftest() func() {
	nodeSyscallNoArgs.Store(true)
	return func() { nodeSyscallNoArgs.Store(false) }
}

func openNodeSyscalls(every time.Duration) (*nodeSyscalls, error) {
	spec, _, err := loadCollectionSpec(nodeSyscallBPFObj, "node syscalls")
	if err != nil {
		return nil, err
	}
	s := &nodeSyscalls{args: !nodeSyscallNoArgs.Load() && features.HaveProgramHelper(ebpf.TracePoint, asm.FnTaskPtRegs) == nil}
	if err := spec.Variables["agg_interval_ns"].Set(uint64(every)); err != nil {
		return nil, err
	}
	if s.args {
		if err := spec.Variables["has_task_pt_regs"].Set(uint32(1)); err != nil {
			return nil, err
		}
	}
	if n := nodeSyscallKeys.Load(); n != 0 {
		spec.Maps["node_serr"].MaxEntries = n
	}
	if s.coll, err = ebpf.NewCollection(spec); err != nil {
		return nil, fmt.Errorf("load: %w", err)
	}
	return s, nil
}

func (s *nodeSyscalls) attach() (link.Link, error) {
	return link.Tracepoint("raw_syscalls", "sys_exit", s.coll.Programs[nodeSyscallProgram], nil)
}

// aggregates reads the counts as NodeTracer.Aggregates does. Unless the open
// intervals are wanted, once an interval.
func (s *nodeSyscalls) aggregates(last uint64, every time.Duration, wanted bool) (ended, open []NodeAggregate, err error) {
	if s == nil || last == s.last && !wanted {
		return nil, nil, nil
	}
	m := s.coll.Maps["node_serr"]
	// In one call: a busy machine's rows are thousands, and one at a time each
	// is two.
	if s.keys == nil {
		s.keys, s.vals = make([]nodeSerrKey, m.MaxEntries()), make([]nodeSerrVal, m.MaxEntries())
	}
	keys, vals := s.keys, s.vals
	var at ebpf.MapBatchCursor
	n, err := m.BatchLookup(&at, keys, vals, nil)
	if errors.Is(err, ebpf.ErrKeyNotExist) { // that was all
		err = nil
	}
	if err == nil {
		s.last = last
	}
	for i, k := range keys[:n] {
		v := vals[i]
		if k.Slot >= last {
			if wanted {
				open = append(open, k.aggregate(v, every))
			}
			continue
		}
		// Read again as it goes: a run that began in the interval may have
		// counted since.
		_ = m.LookupAndDelete(&k, &v)
		ended = append(ended, k.aggregate(v, every))
	}
	return ended, open, err
}

func (s *nodeSyscalls) lost() (n uint64) {
	if s != nil {
		_ = s.coll.Maps["serr_lost"].Lookup(uint32(0), &n)
	}
	return n
}

func (s *nodeSyscalls) skipped() uint64 {
	if s == nil {
		return 0
	}
	st, err := s.coll.Programs[nodeSyscallProgram].Stats()
	if err != nil {
		return 0
	}
	return st.RecursionMisses
}

func (s *nodeSyscalls) close() {
	if s != nil {
		s.coll.Close()
	}
}
