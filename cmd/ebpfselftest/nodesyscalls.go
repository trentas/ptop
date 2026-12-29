//go:build linux && ebpf

package main

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/trentas/ptop/internal/bpf"
	"github.com/trentas/ptop/internal/node"
	pb "github.com/trentas/ptop/pkg/streampb"
)

// ─── nodesyscalls: the failed syscalls of every pod (#242) ──────────────────
//
// The errors case's program in one pod, told by cgroup and not by pid; one that
// fails in more ways than are kept; one whose calls are of another table; and one
// that fails at nothing.

//go:embed testdata/nodesyscalls.c
var nodeSyscallsSource []byte

const (
	manyBad        = 19 // kinds of EBADF, of 1, 2, 3… calls
	manyWouldBlock = 50 // expected, and the most
	manyCompat     = 7
	manyKept       = 16 // node mode's, of a cgroup's interval

	kSyscallError = pb.NodeEventKind_NODE_EVENT_KIND_SYSCALL_ERROR
)

func checkNodeSyscalls(g *grader, _ int) {
	const axis = "nodesyscalls"
	broken := func(what string, err error) { g.broken(axis, what, err) }
	ctrl, err := os.ReadFile("/sys/fs/cgroup/cgroup.subtree_control")
	if err != nil {
		g.skip(axis, "failed syscalls by cgroup", "no cgroup v2 hierarchy at /sys/fs/cgroup")
		return
	}
	clone, mode := hasField(string(ctrl), "pids"), "clone"
	if !clone {
		mode = "noclone"
		g.skip(axis, "clone at pids.max", "the pids controller is not handed to /sys/fs/cgroup's children")
	}
	dir, err := os.MkdirTemp("", "ptop-selftest-nodesyscalls-")
	if err != nil {
		broken("a scratch directory", err)
		return
	}
	defer os.RemoveAll(dir)
	planted, err1 := buildC(dir, "syserrors", sysErrorsSource, append([]string{"-O1", "-fno-builtin"}, sysErrorsDefines()...))
	many, err2 := buildC(dir, "nodesyscalls", nodeSyscallsSource, []string{"-O1", fmt.Sprintf("-DN_BAD=%d", manyBad),
		fmt.Sprintf("-DN_WOULDBLOCK=%d", manyWouldBlock), fmt.Sprintf("-DN_COMPAT=%d", manyCompat)})
	fill, volume := filepath.Join(dir, "tmpfs"), filepath.Join(dir, "volume")
	if err := errors.Join(err1, err2, os.Mkdir(fill, 0o755), os.Mkdir(volume, 0o755)); err != nil {
		broken("the planted programs", err)
		return
	}
	if err := unix.Mount("tmpfs", fill, "tmpfs", 0, "size=64k"); err != nil {
		broken("mount a 64 KiB tmpfs", err)
		return
	}
	defer unix.Unmount(fill, unix.MNT_DETACH)

	base := fmt.Sprintf("/sys/fs/cgroup/ptop-selftest-nodesyscalls-%d", os.Getpid())
	defer removeCgroups(base)
	type plant struct {
		name string
		bin  string
		args []string
		pod  nodePod
		run  *runningPod
		none bool // there is no such call here
	}
	plants := []*plant{
		{name: "planted", bin: planted, args: []string{fill, mode, volume}},
		{name: "many", bin: many, args: []string{"kinds"}},
		{name: "compat", bin: many, args: []string{"compat"}},
		{name: "quiet", bin: many, args: []string{"idle"}},
	}
	errs, kinds, compat, quiet := plants[0], plants[1], plants[2], plants[3]
	for i, p := range plants {
		p.pod = nodePod{base: base, uid: fmt.Sprintf("%08x-0242-4b10-8c4e-d0000000000%d", os.Getpid(), i), cid: strings.Repeat(fmt.Sprintf("0242ca%02d", i), 8)}
		defer p.pod.rmdir()
		if err := p.pod.mkdir(); err != nil {
			broken("the pods' cgroups", err)
			return
		}
	}
	if clone {
		var why []error
		for _, d := range []string{base, errs.pod.slice()} {
			why = append(why, os.WriteFile(filepath.Join(d, "cgroup.subtree_control"), []byte("+pids"), 0))
		}
		if err := errors.Join(append(why, os.WriteFile(filepath.Join(errs.pod.dir(), "pids.max"), []byte("1"), 0))...); err != nil {
			broken("a pod at pids.max 1", err)
			return
		}
	}
	start := func(p *plant) bool {
		run, err := startIn(p.pod, p.bin, p.args...)
		if err != nil {
			broken("the pod "+p.name, err)
			return false
		}
		p.run = run
		return true
	}
	// plantNow has pods plant, in one interval or two, and is the window of it.
	plantNow := func(ps ...*plant) *pb.SummarizeRequest {
		nextInterval()
		req := &pb.SummarizeRequest{From: timestamppb.Now(), Classes: []pb.NodeEventClass{pb.NodeEventClass_NODE_EVENT_CLASS_SYSCALL_ERROR}}
		for _, p := range ps {
			req.PodUids = append(req.PodUids, p.pod.uid)
			_, err := io.WriteString(p.run.in, "g")
			var said string
			if err == nil {
				said, err = p.run.line()
			}
			if p.none = said == "none"; err != nil || said != "done" && !p.none {
				broken("the pod "+p.name, fmt.Errorf("it said %q: %v", said, err))
				return nil
			}
		}
		req.To = timestamppb.Now()
		return req
	}
	sum := func(rec *node.Recorder, req *pb.SummarizeRequest) *pb.SummarizeResponse {
		s, err := rec.Summarize(context.Background(), req)
		if err != nil || len(s.Workloads) != len(req.PodUids) {
			broken("a summary", fmt.Errorf("%d workloads: %v", len(s.GetWorkloads()), err))
			return nil
		}
		return s
	}
	watch := bpf.NodeOptions{Syscalls: true, AggInterval: failEvery}
	open := func(what string) *node.Recorder {
		rec, err := node.Start(node.Options{Budget: noBudget, Watch: watch})
		if err != nil {
			broken(what, err)
		}
		return rec
	}

	rec := open("start the recorder")
	if rec == nil {
		return
	}
	defer func() { _ = rec.Close() }()
	for _, p := range plants {
		if !start(p) {
			return
		}
		defer p.run.stop()
	}
	req := plantNow(plants...)
	if req == nil {
		return
	}
	s := sum(rec, req)
	if s == nil {
		return
	}
	args := len(s.GetSyscallErrors().GetUnclassifiedFamilies()) == 2
	count := failCount(s.Workloads[0], kSyscallError)
	want, total := plantedNodeErrors(clone, args)
	g.check(axis, "a pod's failed calls, by call, errno and what it was made on, and no other: "+
		"the calls the kernel re-ran are none", failIs(s, count, total) && (sayCalls(count) == want || count.Count == nil),
		fmt.Sprintf("%d: %s", total, want), failSay(count)+": "+sayCalls(count))
	g.check(axis, "  the unexpected first", verdictsInOrder(count), "unexpected, undetermined, expected", sayVerdicts(count))
	refused := ""
	for _, r := range count.Rows {
		if e := r.GetSyscallError(); e.GetSyscall() == "connect" {
			refused = e.NetworkKind
		}
	}
	g.check(axis, "  the refused connects say they are the network's too", refused == "refused", "refused", refused)

	// Of 21 kinds, 16 are kept: the 5 cut are the expected one, though it is the
	// most, and the 4 unexpected of the fewest calls (EBADF of 1, 2 and 3, and the
	// ENOTSOCK).
	c := failCount(s.Workloads[1], kSyscallError)
	const cutBad = 1 + 2 + 3 + 1
	bad, omitted := 0, map[pb.ErrorExpectation]uint64{}
	for _, r := range c.Rows {
		if e := r.GetSyscallError(); e.Syscall == "" {
			omitted[e.Verdict] += r.Count
		} else if e.ErrnoName == "EBADF" && r.Count > 3 {
			bad++
		}
	}
	// Whether an EAGAIN is expected takes the fd's flags.
	wouldBlock, fired := pb.ErrorExpectation_ERROR_EXPECTATION_EXPECTED, uint32(0)
	if !args {
		wouldBlock, fired = pb.ErrorExpectation_ERROR_EXPECTATION_UNDETERMINED, 1
	}
	sums := manyBad*(manyBad+1)/2 + 1 + manyWouldBlock
	g.check(axis, "of a pod that fails in 21 ways, 16 are kept, the unexpected first, and the calls of the rest are counted",
		failIs(s, c, uint64(sums)) && (c.Count == nil || bad == manyKept && len(c.Rows) == manyKept+2 &&
			omitted[pb.ErrorExpectation_ERROR_EXPECTATION_UNEXPECTED] == cutBad && omitted[wouldBlock] == manyWouldBlock),
		fmt.Sprintf("%d: 16 of EBADF, %d unexpected and %d %s in others", sums, cutBad, manyWouldBlock, sayVerdict(wouldBlock)),
		fmt.Sprintf("%s: %d of EBADF in %d rows, others %v", failSay(c), bad, len(c.Rows), omitted))
	h, events, err := nodeDump(rec, &pb.DumpRequest{From: req.From, To: req.To, PodUids: []string{kinds.pod.uid}, Kinds: []pb.NodeEventKind{kSyscallError}})
	var ways uint64
	for _, e := range events {
		ways += e.GetSyscallError().GetOmittedKinds()
	}
	g.check(axis, "  a dump says how many kinds those are", err == nil && ways == 5 && h.SyscallErrors != nil, "5", fmt.Sprintf("%d, %v", ways, err))

	if compat.none {
		g.skip(axis, "a call of another table has no name", "no 32-bit entry on this machine")
	} else {
		c := failCount(s.Workloads[2], kSyscallError)
		want := fmt.Sprintf("%d×compat_6 EBADF other/unclassified undetermined", manyCompat)
		g.check(axis, "a call of another table has no name, and is not judged", failIs(s, c, manyCompat) && (sayCalls(c) == want || c.Count == nil),
			want, failSay(c)+": "+sayCalls(c))
	}
	c = failCount(s.Workloads[3], kSyscallError)
	g.check(axis, "a pod whose calls all worked has none", failIs(s, c, 0), "0", failSay(c))

	// Before 5.15.
	if args {
		restore := bpf.NodeSyscallsWithoutArgsForSelftest()
		_ = rec.Close()
		rec = open("start a recorder without the arguments")
		restore()
		if rec == nil || !func() bool { errs.run.stop(); return start(errs) }() {
			return
		}
		defer errs.run.stop()
		if req = plantNow(errs); req == nil {
			return
		}
		if s = sum(rec, req); s == nil {
			return
		}
		c = failCount(s.Workloads[0], kSyscallError)
		want, total = plantedNodeErrors(clone, false)
		g.check(axis, "before 5.15 what a call was made on is not known, nor what its EAGAIN means",
			failIs(s, c, total) && (sayCalls(c) == want || c.Count == nil) && len(s.SyscallErrors.UnclassifiedFamilies) == 3,
			fmt.Sprintf("%d: %s", total, want), failSay(c)+": "+sayCalls(c))
	}

	// A table with room for less than there is.
	restore := bpf.NodeSyscallKeysForSelftest(3)
	_ = rec.Close()
	rec = open("start a recorder with a table of 3")
	restore()
	if rec == nil {
		return
	}
	if req = plantNow(kinds); req == nil {
		return
	}
	if s = sum(rec, req); s == nil {
		return
	}
	c = failCount(s.Workloads[0], kSyscallError)
	g.check(axis, "a full table takes the count away, and says so", c.Count == nil && c.Absence == pb.NodeCountAbsence_NODE_COUNT_ABSENCE_LOST, "LOST", failSay(c))

	// Off, unless something asks.
	_ = rec.Close()
	watch = bpf.NodeOptions{Core: true, Failures: true, AggInterval: failEvery}
	if rec = open("start a recorder without the class"); rec == nil {
		return
	}
	state := func() string {
		if s := sum(rec, &pb.SummarizeRequest{PodUids: []string{quiet.pod.uid}}); s != nil {
			return failSay(failCount(s.Workloads[0], kSyscallError))
		}
		return ""
	}
	off := state()
	g.check(axis, "the class is off unless asked for", off == "DISABLED", "DISABLED", off)
	arm := func(p *plant, errno string, enable bool) (uint64, error) {
		return rec.Arm(&pb.ArmRequest{Trigger: &pb.NodeTrigger{
			Kind: pb.NodeTriggerKind_NODE_TRIGGER_KIND_SYSCALL_ERROR, Scope: &pb.NodeTrigger_PodUid{PodUid: p.pod.uid},
			SyscallErrno: errno, SyscallFamily: pb.NodeSyscallFamily_NODE_SYSCALL_FAMILY_FD, EnableCollectors: enable,
			TtlSeconds: 600, CooldownSeconds: proto.Uint32(0), PostSeconds: proto.Uint32(0),
		}})
	}
	_, err = arm(kinds, "ENOTSOCK", false)
	var no *node.Refusal
	g.check(axis, "a trigger that needs it is refused", errors.As(err, &no) && no.Reason == "COLLECTOR_OFF", "COLLECTOR_OFF", fmt.Sprint(err))
	cutOne, err1 := arm(kinds, "ENOTSOCK", true) // of the kinds that are cut
	expected, err2 := arm(kinds, "EAGAIN", true)
	other, err3 := arm(quiet, "ENOTSOCK", true)
	exit, err4 := rec.Arm(&pb.ArmRequest{Trigger: &pb.NodeTrigger{
		Kind: pb.NodeTriggerKind_NODE_TRIGGER_KIND_EXIT, Scope: &pb.NodeTrigger_PodUid{PodUid: quiet.pod.uid},
		ExitCause: pb.NodeExitCause_NODE_EXIT_CAUSE_ANY, TtlSeconds: 600,
	}})
	if err := errors.Join(err1, err2, err3, err4); err != nil {
		broken("arm the triggers", err)
		return
	}
	if plantNow(kinds, quiet) == nil {
		return
	}
	fires := func() map[uint64]uint32 {
		out := map[uint64]uint32{}
		for _, t := range rec.ListTriggers().Triggers {
			out[t.TriggerId] = t.Fires
		}
		return out
	}
	for end := time.Now().Add(5 * time.Second); fires()[cutOne] == 0 && time.Now().Before(end); {
		time.Sleep(50 * time.Millisecond)
	}
	time.Sleep(failEvery + 500*time.Millisecond) // the interval ends, and it must not fire again
	got := fires()
	g.check(axis, "with enable_collectors it turns the class on, and fires on a kind that is cut", got[cutOne] == 1, "1 fire", fmt.Sprint(got[cutOne]))
	g.check(axis, "  what is expected fires nothing, nor what is another pod's", got[expected] == fired && got[other] == 0, fmt.Sprintf("%d, 0", fired), fmt.Sprintf("%d, %d", got[expected], got[other]))
	on := state()
	for _, id := range []uint64{cutOne, expected, other} {
		rec.Disarm(id)
	}
	off = state()
	g.check(axis, "  and once the last is disarmed it is off, whatever else is armed", on != "DISABLED" && off == "DISABLED" && len(fires()) == 1 && exit != 0,
		"not DISABLED, then DISABLED", on+", then "+off)
}

// plantedNodeErrors is what node mode says of plantedErrors: the same, but for
// the class of a path; and for an fd's where the arguments are not read.
func plantedNodeErrors(clone, args bool) (rows string, total uint64) {
	type key struct{ call, verdict string }
	sum := map[key]uint64{}
	for _, p := range plantedErrors(clone) {
		verdict := verdictNames[p.verdict]
		switch {
		case p.family == "path":
			if p.class = "unclassified"; p.errno == "ENOENT" {
				verdict = "undetermined"
			}
		case p.family == "fd" && !args:
			if p.class = "unclassified"; p.errno == "EAGAIN" {
				verdict, p.nonblock = "undetermined", false
			}
		}
		call := fmt.Sprintf("%s %s %s/%s", p.syscall, p.errno, p.family, p.class)
		if p.nonblock {
			call += " nonblock"
		}
		sum[key{call, verdict}] += p.count
		total += p.count
	}
	var out []string
	for k, n := range sum {
		out = append(out, fmt.Sprintf("%d×%s %s", n, k.call, k.verdict))
	}
	sort.Strings(out)
	return strings.Join(out, ", "), total
}

func sayVerdict(v pb.ErrorExpectation) string {
	return strings.ToLower(strings.TrimPrefix(v.String(), "ERROR_EXPECTATION_"))
}

// sayCalls is a count's rows in plantedNodeErrors's words.
func sayCalls(c *pb.NodeKindCount) string {
	var out []string
	for _, r := range c.Rows {
		e := r.GetSyscallError()
		s := fmt.Sprintf("%d×%s %s %s/%s", r.Count, e.GetSyscall(), e.GetErrnoName(), e.GetFamily(), e.GetTargetClass())
		if e.GetNonblocking() {
			s += " nonblock"
		}
		out = append(out, s+" "+sayVerdict(e.GetVerdict()))
	}
	sort.Strings(out)
	return strings.Join(out, ", ")
}

func sayVerdicts(c *pb.NodeKindCount) string {
	var out []string
	for _, r := range c.Rows {
		if v := sayVerdict(r.GetSyscallError().GetVerdict()); len(out) == 0 || out[len(out)-1] != v {
			out = append(out, v)
		}
	}
	return strings.Join(out, ", ")
}

func verdictsInOrder(c *pb.NodeKindCount) bool {
	return sayVerdicts(c) == "unexpected, undetermined, expected"
}
