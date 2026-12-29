package node

import (
	"cmp"
	"slices"
	"time"

	"github.com/trentas/ptop/internal/bpf"
	"github.com/trentas/ptop/pkg/collector"
	pb "github.com/trentas/ptop/pkg/streampb"
)

// The syscalls that failed (#242): a class of its own, since every syscall of the
// machine pays for it, and since its rows, in the failures' ring, would shorten
// what that one covers.

// maxSyscallKinds is how many kinds of failed call of one cgroup are kept from
// an interval. The rest are counted, by verdict.
const maxSyscallKinds = 16

// failedCall is a kind of failed call, named and judged.
type failedCall struct {
	bpf.NodeAggregate
	syscall string
	failure collector.SyscallFailure
}

var verdicts = map[collector.ErrorExpectation]pb.ErrorExpectation{
	collector.ErrorUndetermined: pb.ErrorExpectation_ERROR_EXPECTATION_UNDETERMINED,
	collector.ErrorUnexpected:   pb.ErrorExpectation_ERROR_EXPECTATION_UNEXPECTED,
	collector.ErrorExpected:     pb.ErrorExpectation_ERROR_EXPECTATION_EXPECTED,
}

// verdictRank orders them by what they say: the unexpected first.
func verdictRank(v pb.ErrorExpectation) int {
	return slices.Index([]pb.ErrorExpectation{
		pb.ErrorExpectation_ERROR_EXPECTATION_UNEXPECTED, pb.ErrorExpectation_ERROR_EXPECTATION_UNDETERMINED, pb.ErrorExpectation_ERROR_EXPECTATION_EXPECTED,
	}, v)
}

// syscallError is a failed call on the wire's terms, but for its count.
func syscallError(a bpf.NodeAggregate) *pb.NodeSyscallError {
	if n := a.SyscallOmitted; n > 0 {
		return &pb.NodeSyscallError{OmittedKinds: n, Call: &pb.SyscallErrorStat{Verdict: verdicts[collector.ErrorExpectation(a.Syscall.Number)]}}
	}
	name, f := collector.NodeSyscallFailure(a.Errno, a.Syscall)
	return &pb.NodeSyscallError{Call: &pb.SyscallErrorStat{
		Syscall: name, Errno: uint32(f.Errno), ErrnoName: f.ErrnoName, Family: f.Family, TargetClass: f.Class,
		Nonblocking: f.Nonblock, Verdict: verdicts[f.Verdict], NetworkKind: f.NetworkKind,
	}}
}

// countedRow is a row, and whether it is left out of the ring.
type countedRow struct {
	bpf.NodeAggregate
	cut bool
}

// cutSyscalls cuts the kinds of failed call past maxSyscallKinds of each cgroup's
// interval, and adds a row for each verdict that lost any, which stands for them.
func cutSyscalls(rows []bpf.NodeAggregate) (out []countedRow) {
	type of struct {
		interval time.Duration
		cgroup   uint64
	}
	calls := map[of][]failedCall{}
	for _, a := range rows {
		if a.Kind != bpf.NodeSyscallError {
			out = append(out, countedRow{a, false})
			continue
		}
		c := failedCall{NodeAggregate: a}
		c.syscall, c.failure = collector.NodeSyscallFailure(a.Errno, a.Syscall)
		k := of{a.Interval, a.CgroupID}
		calls[k] = append(calls[k], c)
	}
	for _, all := range calls {
		if len(all) > maxSyscallKinds {
			slices.SortFunc(all, func(a, b failedCall) int {
				return cmp.Or(cmp.Compare(verdictRank(verdicts[a.failure.Verdict]), verdictRank(verdicts[b.failure.Verdict])),
					cmp.Compare(b.Count, a.Count), cmp.Compare(a.syscall, b.syscall), cmp.Compare(a.Errno, b.Errno))
			})
		}
		rest := map[collector.ErrorExpectation]*bpf.NodeAggregate{}
		for n, c := range all {
			out = append(out, countedRow{c.NodeAggregate, n >= maxSyscallKinds})
			if n < maxSyscallKinds {
				continue
			}
			o := rest[c.failure.Verdict]
			if o == nil {
				o = &bpf.NodeAggregate{Kind: c.Kind, CgroupID: c.CgroupID, Interval: c.Interval, First: c.First,
					Syscall: bpf.NodeSyscallCount{Number: uint32(c.failure.Verdict)}}
				rest[c.failure.Verdict] = o
			}
			o.SyscallOmitted++
			o.Count += c.Count
			o.First, o.Last = min(o.First, c.First), max(o.Last, c.Last)
		}
		for _, o := range rest {
			out = append(out, countedRow{*o, false})
		}
	}
	return out
}

// syscallErrors says how they were judged. Nil: the class is off.
func (r *Recorder) syscallErrors(v *window) *pb.NodeSyscallErrors {
	if _, on := v.since[syscalls]; !on {
		return nil
	}
	out := &pb.NodeSyscallErrors{ExpectedTableVersion: collector.ExpectedErrorsVersion}
	out.ClassifiedFamilies, out.UnclassifiedFamilies = collector.NodeErrorFamilies(r.src.SyscallArgs())
	return out
}

var syscallFamilies = map[pb.NodeSyscallFamily]string{
	pb.NodeSyscallFamily_NODE_SYSCALL_FAMILY_FD: "fd", pb.NodeSyscallFamily_NODE_SYSCALL_FAMILY_PATH: "path",
	pb.NodeSyscallFamily_NODE_SYSCALL_FAMILY_PROCESS: "process", pb.NodeSyscallFamily_NODE_SYSCALL_FAMILY_MEMORY: "memory",
	pb.NodeSyscallFamily_NODE_SYSCALL_FAMILY_OTHER: "other",
}

// syscallFailed is a syscall_error trigger's condition.
func syscallFailed(t *pb.NodeTrigger) func(*pb.NodeEvent) bool {
	return func(ev *pb.NodeEvent) bool {
		c := ev.GetSyscallError().GetCall()
		return c.GetErrnoName() == t.SyscallErrno && c.GetVerdict() != pb.ErrorExpectation_ERROR_EXPECTATION_EXPECTED &&
			(t.SyscallFamily == pb.NodeSyscallFamily_NODE_SYSCALL_FAMILY_ANY || c.GetFamily() == syscallFamilies[t.SyscallFamily])
	}
}
