package node

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/trentas/ptop/internal/bpf"
	"github.com/trentas/ptop/pkg/collector"
	pb "github.com/trentas/ptop/pkg/streampb"
)

const tSyscall = pb.NodeTriggerKind_NODE_TRIGGER_KIND_SYSCALL_ERROR

// failedCalls are n calls that failed on what was not an fd at all; number is no
// syscall of any architecture's.
func failedCalls(cgroup uint64, number uint32, errno int32, n uint64) bpf.NodeAggregate {
	now := sinceBoot()
	return bpf.NodeAggregate{
		Interval: now.Truncate(aggEvery), Kind: bpf.NodeSyscallError, CgroupID: cgroup, Count: n, First: now, Last: now, Errno: errno,
		Syscall: bpf.NodeSyscallCount{Number: number},
	}
}

// Of each cgroup's interval the kinds past the most go, the expected first; every
// call is in what is left, under its own verdict.
func TestTheKindsOfFailedCallPastTheMostAreCounted(t *testing.T) {
	const eintr, einval, extra = 4, 22, 5
	var rows []bpf.NodeAggregate
	for i := range uint32(maxSyscallKinds + extra) {
		rows = append(rows, failedCalls(9, 100000+i, einval, uint64(i+1)))
	}
	rows = append(rows, failedCalls(9, 100000, eintr, 1000), failedCalls(10, 100000, eintr, 7), failed(bpf.NodeConnectFailure, 9, 3, 1, 2))
	var kept, cut int
	rest := map[collector.ErrorExpectation]string{}
	for _, r := range cutSyscalls(rows) {
		switch {
		case r.CgroupID == 10 || r.Kind != bpf.NodeSyscallError:
			if r.cut || r.SyscallOmitted != 0 {
				t.Errorf("cut: %+v", r)
			}
		case r.SyscallOmitted > 0:
			rest[collector.ErrorExpectation(r.Syscall.Number)] = fmt.Sprintf("%d of %d kinds", r.Count, r.SyscallOmitted)
		case r.cut:
			cut++
		default:
			if kept++; r.Errno != einval || r.Count <= extra {
				t.Errorf("kept: errno %d ×%d", r.Errno, r.Count)
			}
		}
	}
	if kept != maxSyscallKinds || cut != extra+1 || len(rest) != 2 ||
		rest[collector.ErrorUnexpected] != "15 of 5 kinds" || rest[collector.ErrorExpected] != "1000 of 1 kinds" {
		t.Errorf("%d kept, %d cut, %v", kept, cut, rest)
	}
}

// A program that polls fails all day as it should: it does not come before one
// that is in trouble.
func TestExpectedFailuresDoNotRankAWorkload(t *testing.T) {
	r, f := testRecorder(t, Options{Watch: bpf.NodeOptions{Syscalls: true}})
	plantPod(f)
	f.mu.Lock()
	f.aggs = []bpf.NodeAggregate{failedCalls(10, 100000, 4, 1e6), failedCalls(9, 100000, 22, 2)}
	f.mu.Unlock()
	time.Sleep(time.Millisecond)
	s := summarize(t, r, &pb.SummarizeRequest{})
	if len(s.Workloads) != 2 || s.Workloads[0].Owner.PodUid != podUID {
		t.Fatalf("workloads: %v", s.Workloads)
	}
	if got := say(countOf(t, s.Workloads[1], kSyscall)); got != "1000000" {
		t.Errorf("the expected ones: %s", got)
	}
	if e := s.SyscallErrors; e.GetExpectedTableVersion() != collector.ExpectedErrorsVersion || !slices.Contains(e.GetUnclassifiedFamilies(), "path") {
		t.Errorf("how they were judged: %v", e)
	}
}

// Every syscall of the machine pays for the class, so no other trigger keeps it.
func TestTheSyscallClassIsLentToItsTriggersAlone(t *testing.T) {
	r, f := podRecorder(t, Options{Watch: bpf.NodeOptions{Core: true}})
	f.WatchFailures(false)
	trigger := func(errno string, enable bool) *pb.NodeTrigger {
		return podTrigger(tSyscall, func(t *pb.NodeTrigger) {
			t.SyscallErrno, t.SyscallFamily, t.EnableCollectors = errno, pb.NodeSyscallFamily_NODE_SYSCALL_FAMILY_OTHER, enable
		})
	}
	for reason, tr := range map[string]*pb.NodeTrigger{"COLLECTOR_OFF": trigger("EINVAL", false), "INVALID_PARAMETER": trigger("EWHAT", true)} {
		if _, err := r.Arm(&pb.ArmRequest{Trigger: tr}); !refusedWith(err, reason) {
			t.Errorf("want %s: %v", reason, err)
		}
	}
	exit := arm(t, r, podTrigger(tExit, func(t *pb.NodeTrigger) { t.EnableCollectors = true }))
	if f.Attached(bpf.NodeHookSyscalls) {
		t.Error("an exit's trigger turned the syscalls on")
	}
	call := arm(t, r, trigger("EINVAL", true))
	if !f.Attached(bpf.NodeHookSyscalls) {
		t.Error("the class is still off")
	}
	f.mu.Lock()
	f.aggs = []bpf.NodeAggregate{failedCalls(9, 100000, 22, 2)}
	f.mu.Unlock()
	if ev := ready(t, r, 1)[0].Event; ev.GetSyscallError().GetCall().GetErrnoName() != "EINVAL" {
		t.Errorf("fired on %v", ev)
	}
	r.Disarm(call)
	if f.Attached(bpf.NodeHookSyscalls) || r.rings[syscalls] != nil || !f.Attached(bpf.NodeHookExit) || r.rings[failures] == nil {
		t.Error("the syscalls stayed on, or the failures went with them")
	}
	r.Disarm(exit)
	if f.Attached(bpf.NodeHookExit) || r.rings[failures] != nil {
		t.Error("the failures stayed on with no trigger left")
	}
}
