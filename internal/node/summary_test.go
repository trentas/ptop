package node

import (
	"context"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/trentas/ptop/internal/bpf"
	pb "github.com/trentas/ptop/pkg/streampb"
)

const (
	kExec     = pb.NodeEventKind_NODE_EVENT_KIND_EXEC
	kExit     = pb.NodeEventKind_NODE_EVENT_KIND_EXIT
	kClean    = pb.NodeEventKind_NODE_EVENT_KIND_CLEAN_EXIT
	kSignal   = pb.NodeEventKind_NODE_EVENT_KIND_SIGNAL
	kOOM      = pb.NodeEventKind_NODE_EVENT_KIND_OOM_KILL
	kConnect  = pb.NodeEventKind_NODE_EVENT_KIND_CONNECT_FAILURE
	kReset    = pb.NodeEventKind_NODE_EVENT_KIND_RESET
	kSyscall  = pb.NodeEventKind_NODE_EVENT_KIND_SYSCALL_ERROR
	kOverflow = pb.NodeEventKind_NODE_EVENT_KIND_ACCEPT_OVERFLOW
	kLate     = pb.NodeEventKind_NODE_EVENT_KIND_HANDSHAKE_LATE
)

func summarize(t *testing.T, r *Recorder, req *pb.SummarizeRequest) *pb.SummarizeResponse {
	t.Helper()
	if err := CheckSummary(req); err != nil {
		t.Fatal(err)
	}
	s, err := r.Summarize(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func countOf(t *testing.T, w *pb.NodeWorkload, k pb.NodeEventKind) *pb.NodeKindCount {
	t.Helper()
	for _, c := range w.Counts {
		if c.Kind == k {
			return c
		}
	}
	t.Fatalf("%v is not in the summary", k)
	return nil
}

// say is a count as one line: its value, or the reason and the bounds.
func say(c *pb.NodeKindCount) string {
	if c.Count != nil {
		return fmt.Sprint(*c.Count)
	}
	s := c.Absence.String()[len("NODE_COUNT_ABSENCE_"):]
	if c.AtLeast != nil {
		s += fmt.Sprint(" >=", *c.AtLeast)
	}
	if c.AtMost != nil {
		s += fmt.Sprint(" <=", *c.AtMost)
	}
	return s
}

// plantPod is a pod of one container, cgroup 9, beside a container, cgroup 10.
func plantPod(f *fake) {
	f.recs <- bpf.NodeRecord{Kind: bpf.NodeMkdir, CgroupID: 8, Path: "/kubepods/pod" + podUID}
	f.recs <- bpf.NodeRecord{Kind: bpf.NodeMkdir, CgroupID: 9, Path: "/kubepods/pod" + podUID + "/" + cid}
	f.recs <- bpf.NodeRecord{Kind: bpf.NodeMkdir, CgroupID: 10, Path: "/docker/ff" + cid[2:]}
}

func failed(kind bpf.NodeKind, cgroup, n uint64, first, last time.Duration) bpf.NodeAggregate {
	return bpf.NodeAggregate{
		Interval: first.Truncate(aggEvery), Kind: kind, CgroupID: cgroup, Count: n, First: first, Last: last,
		Errno: 111, Handshake: true, Peer: netip.MustParseAddrPort("192.0.2.9:5432"),
	}
}

func TestSummaryCountsByWorkload(t *testing.T) {
	r, f := testRecorder(t, Options{})
	began := time.Now()
	plantPod(f)
	exit := func(cgroup uint64, status int32, nspid uint32) bpf.NodeRecord {
		e := record(bpf.NodeExit, cgroup)
		e.Status, e.NamespacePID = status, nspid
		return e
	}
	f.recs <- exit(9, 9, 1) // SIGKILL ended the container's first process
	f.recs <- exit(9, 3<<8, 5)
	f.recs <- exit(9, 3<<8, 6)
	f.recs <- exit(10, 1<<8, 5)
	f.recs <- record(bpf.NodeExec, 9)
	kill := record(bpf.NodeSignal, 9)
	kill.Signal = bpf.NodeSignalInfo{Number: 9, SenderPID: 77, SenderComm: "runc", SenderCgroupID: 10}
	f.recs <- kill
	now := sinceBoot()
	f.mu.Lock()
	full := failed(bpf.NodeAcceptOverflow, 9, 7, now, now)
	full.Listener = bpf.NodeListenerCount{Port: 8080, Answered: true}
	f.aggs = []bpf.NodeAggregate{failed(bpf.NodeConnectFailure, 9, 40, now, now+time.Microsecond), full}
	f.mu.Unlock()
	time.Sleep(time.Millisecond)

	s := summarize(t, r, &pb.SummarizeRequest{From: timestamppb.New(began), PodUids: []string{podUID}, CgroupIds: []uint64{10, 9, 8}})
	if len(s.Workloads) != 4 {
		t.Fatalf("%d workloads", len(s.Workloads))
	}
	for _, c := range []struct {
		w    int // in the order asked: the cgroups, then the pod
		kind pb.NodeEventKind
		want string
	}{
		{3, kExit, "3"}, {1, kExit, "3"}, {0, kExit, "1"},
		{2, kExit, "3"}, // the pod's own cgroup: what is below it
		{3, kClean, "0"}, {3, kExec, "1"}, {3, kSignal, "1"}, {3, kOOM, "0"},
		{3, kConnect, "40"}, {0, kConnect, "0"}, {3, kReset, "0"},
		{3, kOverflow, "7"}, {0, kOverflow, "0"}, {3, kLate, "0"},
		{3, kSyscall, "DISABLED"},
	} {
		if got := say(countOf(t, s.Workloads[c.w], c.kind)); got != c.want {
			t.Errorf("workload %d, %v: %s, want %s", c.w, c.kind, got, c.want)
		}
	}
	pod := s.Workloads[3]
	if pod.Owner.PodUid != podUID || pod.Owner.ContainerId != "" || pod.Owner.CgroupPath != "" {
		t.Errorf("the pod's owner: %v", pod.Owner)
	}
	exits := countOf(t, pod, kExit)
	if len(exits.Rows) != 2 || exits.Rows[0].Count != 2 || exits.Rows[0].GetExit().GetStatus() != 3 || exits.Rows[0].ContainerId != cid {
		t.Errorf("exits: %v", exits.Rows)
	} else if x := exits.Rows[1].GetExit(); x.Signal != "SIGKILL" || x.Status != nil || !x.NamespaceInit {
		t.Errorf("the killed one: %v", x)
	}
	if g := countOf(t, pod, kSignal).Rows[0].GetSignal(); g.SenderComm != "runc" || g.SenderSameWorkload ||
		g.SenderAttribution != pb.NodeAttribution_NODE_ATTRIBUTION_CONTAINER {
		t.Errorf("the signal: %v", g)
	}
	if c := countOf(t, pod, kConnect).Rows[0].GetConnection(); c.Reason != "refused" || c.Errno != "ECONNREFUSED" || !c.Handshake {
		t.Errorf("the connections: %v", c)
	}
	if in := countOf(t, pod, kOverflow).Rows[0].GetInbound(); in.LocalPort != 8080 || !in.ClientAnswered {
		t.Errorf("the full queue: %v", in)
	}
	if len(countOf(t, pod, kExec).Rows) != 0 {
		t.Error("an exec has a row")
	}

	// What is known of a pod alone may be any of its containers'.
	f.mu.Lock()
	whole := failed(bpf.NodeAcceptOverflow, 8, 1, now, now)
	f.aggs = append(f.aggs, whole)
	f.mu.Unlock()
	s = summarize(t, r, &pb.SummarizeRequest{From: timestamppb.New(began), PodUids: []string{podUID}, CgroupIds: []uint64{10, 9}})
	for w, want := range []string{"0", "UNRESOLVED >=7", "8"} {
		if got := say(countOf(t, s.Workloads[w], kOverflow)); got != want {
			t.Errorf("a pod's own, in workload %d: %s, want %s", w, got, want)
		}
	}
	f.mu.Lock()
	f.aggs = f.aggs[:2]
	f.mu.Unlock()

	// With none named: the pod first, by its events, and a class alone.
	s = summarize(t, r, &pb.SummarizeRequest{From: timestamppb.New(began), Classes: []pb.NodeEventClass{failures}})
	if len(s.Workloads) != 2 || s.Workloads[0].Owner.PodUid != podUID || s.Workloads[1].Owner.CgroupId != 10 {
		t.Errorf("%v", s.Workloads)
	}
	if len(s.Coverage) != 1 || s.Coverage[0].Class != failures {
		t.Errorf("coverage: %v", s.Coverage)
	}
}

// Every way a count can be short takes its number away, and says which way.
func TestSummaryGivesNoCountItCannotStandBehind(t *testing.T) {
	r, f := testRecorder(t, Options{})
	f.missing = map[bpf.NodeHook]string{bpf.NodeHookOOM: "oom/mark_victim not attached"}
	began := time.Now()
	plantPod(f)
	e := record(bpf.NodeExit, 9)
	e.Status = 256
	f.recs <- e
	from := timestamppb.New(began)
	check := func(name string, req *pb.SummarizeRequest, kind pb.NodeEventKind, want string) {
		t.Helper()
		s := summarize(t, r, req)
		if got := say(countOf(t, s.Workloads[0], kind)); got != want {
			t.Errorf("%s: %s, want %s", name, got, want)
		}
	}
	pod := []string{podUID}
	check("whole", &pb.SummarizeRequest{From: from, PodUids: pod}, kExit, "1")
	check("no hook", &pb.SummarizeRequest{From: from, PodUids: pod}, kOOM, "UNSUPPORTED_KERNEL")
	check("before the ring", &pb.SummarizeRequest{From: timestamppb.New(began.Add(-time.Hour)), PodUids: pod}, kExit, "NOT_COVERED >=1")
	check("the future", &pb.SummarizeRequest{From: from, To: timestamppb.New(began.Add(time.Hour)), PodUids: pod}, kReset, "NOT_COVERED >=0")
	check("a pod nobody saw", &pb.SummarizeRequest{From: from, PodUids: []string{"none"}}, kExit, "UNKNOWN_WORKLOAD >=0")
	check("a cgroup nobody saw", &pb.SummarizeRequest{From: from, CgroupIds: []uint64{404}}, kExit, "UNKNOWN_WORKLOAD >=0")

	stray := record(bpf.NodeExit, 404)
	stray.Status = 256
	f.recs <- stray
	check("an unresolved exit", &pb.SummarizeRequest{From: from, PodUids: pod}, kExit, "UNRESOLVED >=1")
	check("which is no reset", &pb.SummarizeRequest{From: from, PodUids: pod}, kReset, "0")
	s := summarize(t, r, &pb.SummarizeRequest{From: from})
	for _, w := range s.Workloads {
		want := "UNRESOLVED >=1"
		if w.Owner.Attribution == pb.NodeAttribution_NODE_ATTRIBUTION_UNRESOLVED {
			want = "1"
		}
		if got := say(countOf(t, w, kExit)); got != want {
			t.Errorf("with none named, %v: %s, want %s", w.Owner, got, want)
		}
	}

	f.lose(bpf.NodeReset, 1)
	check("lost", &pb.SummarizeRequest{From: from, PodUids: pod}, kReset, "LOST >=0")
	check("lost, of another kind", &pb.SummarizeRequest{From: from, PodUids: pod}, kConnect, "0")
	f.mu.Lock()
	f.skipped = map[bpf.NodeHook]uint64{bpf.NodeHookSignal: 2}
	f.mu.Unlock()
	check("a run skipped", &pb.SummarizeRequest{From: from, PodUids: pod}, kSignal, "LOST >=0")
	s = summarize(t, r, &pb.SummarizeRequest{From: from})
	if l := s.Coverage[1].Losses; len(l) != 2 || l[0].SkippedRuns || !l[1].SkippedRuns || len(s.Coverage[0].Losses) != 0 {
		t.Errorf("losses: %v", s.Coverage)
	}
}

func TestSummaryOfAClassThatIsOff(t *testing.T) {
	r, f := testRecorder(t, Options{Watch: bpf.NodeOptions{Core: true}})
	plantPod(f)
	s := summarize(t, r, &pb.SummarizeRequest{PodUids: []string{podUID}})
	if got := say(countOf(t, s.Workloads[0], kExit)); got != "DISABLED" {
		t.Errorf("an exit: %s", got)
	}
	if got := say(countOf(t, s.Workloads[0], kExec)); got != "0" {
		t.Errorf("an exec: %s", got)
	}
	if h, _ := dump(t, r, &pb.DumpRequest{}); !h.Complete {
		t.Error("a dump of the security core is not whole")
	}
	if h, _ := dump(t, r, &pb.DumpRequest{Kinds: []pb.NodeEventKind{kExit}}); h.Complete {
		t.Error("a dump of what is off reads whole")
	}
}

// Failures counted together across an edge of the window are bounded, not
// guessed: the first and the last have a time, and no other has.
func TestSummaryBoundsWhatAnEdgeCuts(t *testing.T) {
	r, f := testRecorder(t, Options{})
	plantPod(f)
	boot, now := r.clock.base, sinceBoot()
	at := func(d time.Duration) *timestamppb.Timestamp { return timestamppb.New(boot.Add(now + d)) }
	const ms = time.Millisecond
	time.Sleep(60 * ms)
	for _, c := range []struct {
		name        string
		n           uint64
		first, last time.Duration
		want        string
	}{
		{"inside", 9, 20 * ms, 30 * ms, "9"},
		{"over the start", 9, 5 * ms, 30 * ms, "INTERVAL_CUT >=1 <=8"},
		{"over the end", 9, 20 * ms, 50 * ms, "INTERVAL_CUT >=1 <=8"},
		{"over both", 9, 5 * ms, 50 * ms, "INTERVAL_CUT >=0 <=7"},
		{"two, one in", 2, 5 * ms, 30 * ms, "1"},
		{"before it", 9, 1 * ms, 5 * ms, "0"},
	} {
		f.mu.Lock()
		f.aggs = []bpf.NodeAggregate{failed(bpf.NodeConnectFailure, 9, c.n, now+c.first, now+c.last)}
		f.mu.Unlock()
		s := summarize(t, r, &pb.SummarizeRequest{From: at(10 * ms), To: at(40 * ms), PodUids: []string{podUID}})
		if got := say(countOf(t, s.Workloads[0], kConnect)); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
}

// What was counted in an interval that is over is in the ring, once, and is
// found by a window that holds its first alone.
func TestCountedFailuresAreFiledOnce(t *testing.T) {
	r, f := testRecorder(t, Options{})
	plantPod(f)
	boot := r.clock.base
	ago := sinceBoot() - time.Minute
	r.mu.Lock()
	r.rings[failures].since = boot // as if it had run all along
	r.mu.Unlock()
	f.mu.Lock()
	f.aggs = []bpf.NodeAggregate{failed(bpf.NodeConnectFailure, 9, 5, ago, ago+8*time.Second)}
	f.mu.Unlock()
	req := &pb.SummarizeRequest{
		From: timestamppb.New(boot.Add(ago - time.Second)), To: timestamppb.New(boot.Add(ago + time.Second)),
		PodUids: []string{podUID}, Classes: []pb.NodeEventClass{failures},
	}
	for range 2 {
		if got := say(countOf(t, summarize(t, r, req).Workloads[0], kConnect)); got != "INTERVAL_CUT >=1 <=4" {
			t.Errorf("%s", got)
		}
	}
	req.To = timestamppb.New(boot.Add(ago + 9*time.Second))
	if got := say(countOf(t, summarize(t, r, req).Workloads[0], kConnect)); got != "5" {
		t.Errorf("%s", got)
	}
	_, evs := dump(t, r, &pb.DumpRequest{From: req.From, To: req.To, Kinds: []pb.NodeEventKind{kConnect}})
	if len(evs) != 1 || evs[0].Counted.Count != 5 || evs[0].GetConnectionFailure().Remote != "192.0.2.9:5432" {
		t.Errorf("%v", evs)
	}
}

func TestSummarySaysWhatWasShed(t *testing.T) {
	r, f := testRecorder(t, Options{Budget: Budget{MaxCPUPct: 50, Every: 10 * time.Millisecond, Cooldown: 50 * time.Millisecond}})
	plantPod(f)
	from := timestamppb.Now()
	f.load(130)
	waitFor(t, func() bool { return !f.Attached(bpf.NodeHookOOM) && !f.Attached(bpf.NodeHookCred) })
	s := summarize(t, r, &pb.SummarizeRequest{From: from, PodUids: []string{podUID}})
	for k, want := range map[pb.NodeEventKind]string{kExit: "SHED >=0", kOOM: "SHED >=0", kExec: "0"} {
		if got := say(countOf(t, s.Workloads[0], k)); got != want {
			t.Errorf("%v: %s, want %s", k, got, want)
		}
	}
	if len(s.Coverage[0].Sheds) != 2 || len(s.Coverage[1].Sheds) != 6 {
		t.Errorf("sheds: %v", s.Coverage)
	}
}

func TestCheckSummary(t *testing.T) {
	now := timestamppb.Now()
	for name, req := range map[string]*pb.SummarizeRequest{
		"an empty uid":     {PodUids: []string{""}},
		"cgroup 0":         {CgroupIds: []uint64{0}},
		"an unknown class": {Classes: []pb.NodeEventClass{9}},
		"no class":         {Classes: []pb.NodeEventClass{0}},
		"backwards":        {From: now, To: timestamppb.New(now.AsTime().Add(-time.Second))},
		"too many":         {CgroupIds: make([]uint64, maxWorkloads+1)},
	} {
		if CheckSummary(req) == nil {
			t.Errorf("%s was taken", name)
		}
	}
}
