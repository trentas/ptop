package node

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/trentas/ptop/internal/bpf"
	pb "github.com/trentas/ptop/pkg/streampb"
)

const (
	tExit     = pb.NodeTriggerKind_NODE_TRIGGER_KIND_EXIT
	tSignal   = pb.NodeTriggerKind_NODE_TRIGGER_KIND_SIGNAL_RECEIVED
	tOOM      = pb.NodeTriggerKind_NODE_TRIGGER_KIND_OOM_KILL
	tConnect  = pb.NodeTriggerKind_NODE_TRIGGER_KIND_CONNECT_FAILURE
	tReset    = pb.NodeTriggerKind_NODE_TRIGGER_KIND_RESET_RECEIVED
	tOverflow = pb.NodeTriggerKind_NODE_TRIGGER_KIND_ACCEPT_OVERFLOW
	tDrop     = pb.NodeTriggerKind_NODE_TRIGGER_KIND_PACKET_DROP
)

// podTrigger is a trigger on plantPod's pod, whose window ends at once.
func podTrigger(kind pb.NodeTriggerKind, more func(*pb.NodeTrigger)) *pb.NodeTrigger {
	t := &pb.NodeTrigger{
		Kind: kind, Scope: &pb.NodeTrigger_PodUid{PodUid: podUID}, TtlSeconds: 60,
		CooldownSeconds: proto.Uint32(0), PostSeconds: proto.Uint32(0),
	}
	if kind == tExit {
		t.ExitCause = pb.NodeExitCause_NODE_EXIT_CAUSE_ANY
	}
	if more != nil {
		more(t)
	}
	return t
}

func arm(t *testing.T, r *Recorder, tr *pb.NodeTrigger) uint64 {
	t.Helper()
	id, err := r.Arm(&pb.ArmRequest{Trigger: tr})
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// podRecorder is a recorder that has read plantPod's cgroups.
func podRecorder(t *testing.T, opts Options) (*Recorder, *fake) {
	r, f := testRecorder(t, opts)
	plantPod(f)
	waitFor(t, func() bool { return r.owners.find(func(o *pb.NodeOwner) bool { return o.CgroupId == 10 }) != nil })
	return r, f
}

func fires(r *Recorder) (out []*pb.NodeTriggerFire) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, f := range r.fires {
		out = append(out, f.wire())
	}
	return out
}

func ready(t *testing.T, r *Recorder, n int) []*pb.NodeTriggerFire {
	t.Helper()
	waitFor(t, func() bool {
		all := fires(r)
		return len(all) == n && !slices.ContainsFunc(all, func(f *pb.NodeTriggerFire) bool { return !f.Ready })
	})
	return fires(r)
}

func exitOf(cgroup uint64, status int32) bpf.NodeRecord {
	e := record(bpf.NodeExit, cgroup)
	e.Status = status
	return e
}

func signalTo(cgroup uint64, n int32) bpf.NodeRecord {
	s := record(bpf.NodeSignal, cgroup)
	s.Signal = bpf.NodeSignalInfo{Number: n, SenderPID: 77, SenderComm: "runc", SenderCgroupID: 10}
	return s
}

func TestCheckTriggerRefusals(t *testing.T) {
	good := func() *pb.NodeTrigger { return podTrigger(tExit, nil) }
	unknown := protowire.AppendVarint(protowire.AppendTag(nil, 99, protowire.VarintType), 1)
	for _, c := range []struct {
		reason string
		change func(*pb.NodeTrigger)
	}{
		{"", func(*pb.NodeTrigger) {}},
		{"UNKNOWN_KIND", func(t *pb.NodeTrigger) { t.Kind = 0 }},
		{"UNKNOWN_KIND", func(t *pb.NodeTrigger) { t.Kind = 77 }},
		{"MISSING_PARAMETER", func(t *pb.NodeTrigger) { t.Kind, t.ExitCause = pb.NodeTriggerKind_NODE_TRIGGER_KIND_LATENCY_ABOVE, 0 }},
		{"UNKNOWN_FIELD", func(t *pb.NodeTrigger) { t.ProtoReflect().SetUnknown(unknown) }},
		{"UNKNOWN_FIELD", func(t *pb.NodeTrigger) {
			t.Capture = &pb.NodeTriggerCapture{}
			t.Capture.ProtoReflect().SetUnknown(unknown)
		}},
		{"MISSING_PARAMETER", func(t *pb.NodeTrigger) { t.ExitCause = 0 }},
		{"MISSING_PARAMETER", func(t *pb.NodeTrigger) { t.Kind, t.ExitCause = tSignal, 0 }},
		{"UNEXPECTED_PARAMETER", func(t *pb.NodeTrigger) { t.Signal = "SIGTERM" }}, // the cause is any
		{"UNEXPECTED_PARAMETER", func(t *pb.NodeTrigger) { t.ResetPhase = 1 }},
		{"UNEXPECTED_PARAMETER", func(t *pb.NodeTrigger) { t.Kind = tOOM }},
		{"INVALID_PARAMETER", func(t *pb.NodeTrigger) { t.ExitCause = 50 }},
		{"INVALID_PARAMETER", func(t *pb.NodeTrigger) { t.Kind, t.ExitCause, t.Signal = tSignal, 0, "SIGCHLD" }},
		{"", func(t *pb.NodeTrigger) { t.ExitCause, t.Signal = pb.NodeExitCause_NODE_EXIT_CAUSE_SIGNAL, "SIGSEGV" }},
		{"", func(t *pb.NodeTrigger) {
			t.Kind, t.ExitCause, t.ResetPhase = tReset, 0, pb.NodeResetPhase_NODE_RESET_PHASE_AFTER_IDLE
		}},
		{"", func(t *pb.NodeTrigger) { t.Kind, t.ExitCause = tOverflow, 0 }}, // any port
		{"INVALID_PARAMETER", func(t *pb.NodeTrigger) { t.Kind, t.ExitCause, t.ListenPort = tOverflow, 0, 65536 }},
		{"UNEXPECTED_PARAMETER", func(t *pb.NodeTrigger) { t.ListenPort = 80 }},
		{"", func(t *pb.NodeTrigger) { t.Kind, t.ExitCause = tDrop, 0 }}, // any reason
		{"", func(t *pb.NodeTrigger) { t.Kind, t.ExitCause, t.DropReason = tDrop, 0, "netfilter_drop" }},
		{"INVALID_PARAMETER", func(t *pb.NodeTrigger) { t.Kind, t.ExitCause, t.DropReason = tDrop, 0, "queue_purge" }},
		{"INVALID_PARAMETER", func(t *pb.NodeTrigger) { t.Kind, t.ExitCause, t.DropReason = tDrop, 0, "not_specified" }},
		{"UNEXPECTED_PARAMETER", func(t *pb.NodeTrigger) { t.DropReason = "netfilter_drop" }},
		{"MISSING_SCOPE", func(t *pb.NodeTrigger) { t.Scope = nil }},
		{"MISSING_SCOPE", func(t *pb.NodeTrigger) { t.Scope = &pb.NodeTrigger_CgroupId{} }},
		{"MISSING_TTL", func(t *pb.NodeTrigger) { t.TtlSeconds = 0 }},
		{"", func(t *pb.NodeTrigger) { t.TtlSeconds = 14 * 86400 }},
		{"TTL_TOO_LONG", func(t *pb.NodeTrigger) { t.TtlSeconds = 14*86400 + 1 }},
		{"INVALID_PARAMETER", func(t *pb.NodeTrigger) { t.MaxFires = 101 }},
		{"INVALID_PARAMETER", func(t *pb.NodeTrigger) { t.PreSeconds = proto.Uint32(901) }},
		{"INVALID_PARAMETER", func(t *pb.NodeTrigger) { t.PostSeconds = proto.Uint32(301) }},
		{"INVALID_PARAMETER", func(t *pb.NodeTrigger) { t.Capture = &pb.NodeTriggerCapture{Seconds: 301} }},
		{"INVALID_PARAMETER", func(t *pb.NodeTrigger) { t.Capture = &pb.NodeTriggerCapture{Probes: []string{"heap"}} }},
		{"INVALID_PARAMETER", func(t *pb.NodeTrigger) { t.Capture = &pb.NodeTriggerCapture{Probes: []string{"cpus"}} }},
	} {
		tr := good()
		c.change(tr)
		_, no := CheckTrigger(&pb.ArmRequest{Trigger: tr})
		got := ""
		if no != nil {
			got = no.Reason
		}
		if got != c.reason {
			t.Errorf("%v: refused with %q (%v), want %q", tr, got, no, c.reason)
		}
	}
	tr, _ := CheckTrigger(&pb.ArmRequest{Trigger: &pb.NodeTrigger{Kind: tOOM, Scope: &pb.NodeTrigger_PodUid{PodUid: podUID}, TtlSeconds: 1,
		Capture: &pb.NodeTriggerCapture{}}})
	if tr.MaxFires != 3 || *tr.CooldownSeconds != 60 || *tr.PreSeconds != 60 || *tr.PostSeconds != 10 ||
		tr.Capture.Seconds != 30 || len(tr.Capture.Probes) != 6 {
		t.Errorf("the defaults: %v", tr)
	}
}

// Every kind there is is either evaluated or listed as one that is not.
func TestEveryTriggerKindIsAccountedFor(t *testing.T) {
	if n := len(supportedTriggers) + len(unsupportedTriggers()); n != len(pb.NodeTriggerKind_name)-1 {
		t.Errorf("%d kinds are listed, of %d", n, len(pb.NodeTriggerKind_name)-1)
	}
}

// Each condition fires on its own event, in its own pod, and on nothing else.
func TestEachConditionFiresOnItsOwnEvent(t *testing.T) {
	r, f := podRecorder(t, Options{})
	exit := func(cause pb.NodeExitCause, signal string) func(*pb.NodeTrigger) {
		return func(t *pb.NodeTrigger) { t.ExitCause, t.Signal = cause, signal }
	}
	connect := func(k pb.NodeConnectFailureKind) func(*pb.NodeTrigger) {
		return func(t *pb.NodeTrigger) { t.ConnectFailure = k }
	}
	names := map[uint64]string{}
	for _, c := range []struct {
		name string
		t    *pb.NodeTrigger
	}{
		{"any exit", podTrigger(tExit, nil)},
		{"nonzero", podTrigger(tExit, exit(pb.NodeExitCause_NODE_EXIT_CAUSE_NONZERO, ""))},
		{"SIGSEGV", podTrigger(tExit, exit(pb.NodeExitCause_NODE_EXIT_CAUSE_SIGNAL, "SIGSEGV"))},
		{"oom exit", podTrigger(tExit, exit(pb.NodeExitCause_NODE_EXIT_CAUSE_OOM, ""))},
		{"SIGTERM", podTrigger(tSignal, func(t *pb.NodeTrigger) { t.Signal = "SIGTERM" })},
		{"oom kill", podTrigger(tOOM, nil)},
		{"refused", podTrigger(tConnect, connect(pb.NodeConnectFailureKind_NODE_CONNECT_FAILURE_KIND_REFUSED))},
		{"timeout", podTrigger(tConnect, connect(pb.NodeConnectFailureKind_NODE_CONNECT_FAILURE_KIND_TIMEOUT))},
		{"any connect", podTrigger(tConnect, connect(pb.NodeConnectFailureKind_NODE_CONNECT_FAILURE_KIND_ANY))},
		{"reset", podTrigger(tReset, func(t *pb.NodeTrigger) { t.ResetPhase = pb.NodeResetPhase_NODE_RESET_PHASE_ESTABLISHED })},
		{"reset SYN", podTrigger(tReset, func(t *pb.NodeTrigger) { t.ResetPhase = pb.NodeResetPhase_NODE_RESET_PHASE_HANDSHAKE })},
		{"overflow", podTrigger(tOverflow, nil)},
		{"overflow of 80", podTrigger(tOverflow, func(t *pb.NodeTrigger) { t.ListenPort = 80 })},
		{"drop", podTrigger(tDrop, nil)},
		{"drop by a rule", podTrigger(tDrop, func(t *pb.NodeTrigger) { t.DropReason = "netfilter_drop" })},
	} {
		c.t.MaxFires = 100
		names[arm(t, r, c.t)] = c.name
	}
	oomExit := exitOf(9, 9)
	oomExit.OOMKilled = true
	count := func(kind bpf.NodeKind, cgroup uint64, n int32) func() {
		return func() {
			now := sinceBoot()
			a := failed(kind, cgroup, 3, now, now)
			a.Drop.Reason = map[int32]string{1: "netfilter_drop", 2: "no_socket"}[n]
			a.Errno, a.Handshake, a.Listener.Port = n, kind == bpf.NodeConnectFailure, uint16(n)
			f.mu.Lock()
			f.aggs = append(f.aggs, a)
			f.mu.Unlock()
			time.Sleep(time.Millisecond)
			summarize(t, r, &pb.SummarizeRequest{}) // reads the counts
			f.mu.Lock()
			f.aggs = nil
			f.mu.Unlock()
		}
	}
	rec := func(e bpf.NodeRecord) func() { return func() { f.recs <- e } }
	seen := 0
	for _, c := range []struct {
		what string
		do   func()
		want string
	}{
		{"another workload's exit", rec(exitOf(10, 3<<8)), ""},
		{"a container's clean end", rec(exitOf(9, 0)), ""},
		{"code 3", rec(exitOf(9, 3<<8)), "any exit, nonzero"},
		{"a SIGSEGV", rec(exitOf(9, 11)), "SIGSEGV, any exit"},
		{"a SIGABRT", rec(exitOf(9, 6)), "any exit"},
		{"an OOM exit", rec(oomExit), "any exit, oom exit"},
		{"SIGTERM", rec(signalTo(9, 15)), "SIGTERM"},
		{"SIGHUP", rec(signalTo(9, 1)), ""},
		{"an OOM kill", rec(record(bpf.NodeOOM, 9)), "oom kill"},
		{"refused", count(bpf.NodeConnectFailure, 9, 111), "any connect, refused"},
		{"refused elsewhere", count(bpf.NodeConnectFailure, 10, 111), ""},
		{"given up", count(bpf.NodeConnectFailure, 9, 0), ""},
		{"timed out", count(bpf.NodeConnectFailure, 9, 110), "any connect, timeout"},
		{"a SYN reset", count(bpf.NodeConnectFailure, 9, 104), "any connect, reset SYN"},
		{"a reset", count(bpf.NodeReset, 9, 104), "reset"},
		{"a full queue", count(bpf.NodeAcceptOverflow, 9, 80), "overflow, overflow of 80"},
		{"another port's", count(bpf.NodeAcceptOverflow, 9, 81), "overflow"},
		{"another workload's", count(bpf.NodeAcceptOverflow, 10, 80), ""},
		{"a packet dropped by a rule", count(bpf.NodePacketDrop, 9, 1), "drop, drop by a rule"},
		{"one for nobody", count(bpf.NodePacketDrop, 9, 2), "drop"},
		{"another workload's packet", count(bpf.NodePacketDrop, 10, 1), ""},
		{"one let go of", count(bpf.NodePacketFreed, 9, 1), ""},
		{"a late handshake", count(bpf.NodeHandshakeLate, 9, 80), ""},
	} {
		c.do()
		dump(t, r, &pb.DumpRequest{}) // everything sent has been read
		all := fires(r)
		var got []string
		for _, f := range all[seen:] {
			got = append(got, names[f.TriggerId])
		}
		seen = len(all)
		slices.Sort(got)
		if s := strings.Join(got, ", "); s != c.want {
			t.Errorf("%s fired %q, want %q", c.what, s, c.want)
		}
	}
}

func TestATriggerStopsAtItsMostAndAtItsTTL(t *testing.T) {
	r, f := podRecorder(t, Options{MaxTriggers: 2})
	id := arm(t, r, podTrigger(tExit, func(t *pb.NodeTrigger) { t.MaxFires = 2 }))
	slow := arm(t, r, podTrigger(tExit, func(t *pb.NodeTrigger) { t.CooldownSeconds = proto.Uint32(60) }))
	if _, err := r.Arm(&pb.ArmRequest{Trigger: podTrigger(tOOM, nil)}); !refusedWith(err, "TOO_MANY_TRIGGERS") {
		t.Errorf("a third trigger: %v", err)
	}
	for range 5 {
		f.recs <- exitOf(9, 1<<8)
	}
	n := map[uint64]int{}
	for _, f := range ready(t, r, 3) {
		n[f.TriggerId]++
	}
	if n[id] != 2 || n[slow] != 1 {
		t.Errorf("fires by trigger: %v", n)
	}
	l := r.ListTriggers()
	if len(l.Triggers) != 2 || !l.Triggers[0].Exhausted || l.Triggers[0].Fires != 2 || l.Triggers[1].Exhausted || len(l.Unsupported) != 0 || len(l.Supported) != len(pb.NodeTriggerKind_name)-1 {
		t.Errorf("the list: %v", l)
	}
	if !r.Disarm(id) || r.Disarm(id) || !r.Disarm(slow) {
		t.Error("disarming")
	}
	arm(t, r, podTrigger(tExit, func(t *pb.NodeTrigger) { t.TtlSeconds = 1 }))
	time.Sleep(1050 * time.Millisecond)
	f.recs <- exitOf(9, 1<<8)
	dump(t, r, &pb.DumpRequest{})
	if len(fires(r)) != 3 || len(r.ListTriggers().Triggers) != 0 {
		t.Errorf("after its TTL: %d fires, armed %v", len(fires(r)), r.ListTriggers().Triggers)
	}
}

func refusedWith(err error, reason string) bool {
	var no *Refusal
	return errors.As(err, &no) && no.Reason == reason
}

func TestArmingForAWorkloadThatIsNotThereIsRefused(t *testing.T) {
	r, _ := podRecorder(t, Options{})
	for _, s := range []*pb.NodeTrigger{
		podTrigger(tExit, func(t *pb.NodeTrigger) { t.Scope = &pb.NodeTrigger_PodUid{PodUid: "2" + podUID[1:]} }),
		podTrigger(tExit, func(t *pb.NodeTrigger) { t.Scope = &pb.NodeTrigger_CgroupId{CgroupId: 999} }),
	} {
		if _, err := r.Arm(&pb.ArmRequest{Trigger: s}); !refusedWith(err, "INVALID_PARAMETER") {
			t.Errorf("%v: %v", s.Scope, err)
		}
	}
}

// The window of a fire outlives the ring it was in, counts each failure once,
// and says what it covers.
func TestTheWindowOfAFireIsKept(t *testing.T) {
	r, f := podRecorder(t, Options{RingBytes: MinRingBytes})
	arm(t, r, podTrigger(tExit, func(t *pb.NodeTrigger) { t.PostSeconds, t.PreSeconds = proto.Uint32(1), proto.Uint32(60) }))
	named := func(cgroup uint64, path string) bpf.NodeRecord {
		e := record(bpf.NodeExec, cgroup)
		e.Path = path
		return e
	}
	now := sinceBoot()
	f.mu.Lock()
	f.aggs = []bpf.NodeAggregate{failed(bpf.NodeConnectFailure, 9, 7, now, now)} // its interval has not ended
	f.mu.Unlock()
	f.recs <- named(9, "/before")
	f.recs <- named(10, "/other")
	f.recs <- named(77, "/whose") // no such cgroup
	f.recs <- exitOf(9, 1<<8)
	f.recs <- named(9, "/after")
	for range 3000 {
		f.recs <- named(10, "/flood")
	}
	if _, evs := dump(t, r, &pb.DumpRequest{PodUids: []string{podUID}}); len(evs) != 0 {
		t.Fatalf("the ring still holds %d of the pod's", len(evs))
	}
	if err := r.Dump(context.Background(), &pb.DumpRequest{FireId: 1}, nil); !refusedWith(err, "NOT_READY") {
		t.Errorf("a window not over yet: %v", err)
	}
	ready(t, r, 1)
	h, evs := dump(t, r, &pb.DumpRequest{FireId: 1})
	var got []string
	for _, e := range evs {
		switch {
		case e.GetExec() != nil:
			got = append(got, e.GetExec().Path)
		case e.Counted != nil:
			got = append(got, fmt.Sprint(e.Counted.Count, " refused"))
		default:
			got = append(got, "exit")
		}
	}
	slices.Sort(got)
	if s := strings.Join(got, " "); s != "/after /before /whose 7 refused exit" {
		t.Errorf("kept: %s", s)
	}
	// The recorder is younger than the window's start.
	if h.Complete || h.Events != 5 || h.Unresolved != 1 || !h.CoveredFrom.AsTime().Equal(r.started) {
		t.Errorf("header: %v", h)
	}
	if h, evs := dump(t, r, &pb.DumpRequest{FireId: 1, Kinds: []pb.NodeEventKind{kExec}}); h.Events != 3 || len(evs) != 3 {
		t.Errorf("its execs alone: %v", h)
	}
	if err := r.Dump(context.Background(), &pb.DumpRequest{FireId: 5}, nil); !refusedWith(err, "NOT_FOUND") {
		t.Errorf("no such fire: %v", err)
	}
	if CheckRequest(&pb.DumpRequest{FireId: 1, From: timestamppb.Now()}) == nil {
		t.Error("a fire's window with a time of its own passed")
	}
}

func TestWhatIsKeptIsBounded(t *testing.T) {
	r, _ := testRecorder(t, Options{})
	r.mu.Lock()
	defer r.mu.Unlock()
	for i := range 6 {
		r.fires = append(r.fires, &fire{id: uint64(i), window: &pb.DumpHeader{}, events: []event1{{msg: make([]byte, 2<<20)}}})
		r.fitKept()
	}
	for i, f := range r.fires {
		if f.dropped != (i < 2) || (f.events == nil) != (i < 2) {
			t.Errorf("window %d: dropped %v", i, f.dropped)
		}
	}
}

func TestFiresAreSentAsTheyHappenAndOnceReady(t *testing.T) {
	r, f := podRecorder(t, Options{})
	arm(t, r, podTrigger(tExit, func(t *pb.NodeTrigger) { t.PostSeconds = proto.Uint32(1) }))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	got := make(chan string, 10)
	watch := func(after uint64) {
		_ = r.WatchFires(ctx, after, func(f *pb.NodeTriggerFire) error {
			got <- fmt.Sprint(after, ":", f.FireId, " ", f.Ready)
			return nil
		})
	}
	go watch(0)
	f.recs <- exitOf(9, 1<<8)
	next := func(want string) {
		t.Helper()
		select {
		case s := <-got:
			if s != want {
				t.Errorf("sent %q, want %q", s, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("nothing sent, want %q", want)
		}
	}
	next("0:1 false")
	next("0:1 true")
	go watch(0) // a client that comes late has it once, whole
	next("0:1 true")
	go watch(1)
	f.recs <- exitOf(9, 1<<8)
	all := []string{<-got, <-got, <-got, <-got, <-got, <-got}
	slices.Sort(all)
	if s := strings.Join(all, ", "); s != "0:2 false, 0:2 false, 0:2 true, 0:2 true, 1:2 false, 1:2 true" {
		t.Errorf("sent %s", s)
	}
}

// A condition whose class is off is refused, or turns it on until the last
// trigger is gone.
func TestTheFailureClassIsLentToATrigger(t *testing.T) {
	r, f := podRecorder(t, Options{Watch: bpf.NodeOptions{Core: true}})
	f.WatchFailures(false)
	if _, err := r.Arm(&pb.ArmRequest{Trigger: podTrigger(tExit, nil)}); !refusedWith(err, "COLLECTOR_OFF") {
		t.Fatalf("armed with the class off: %v", err)
	}
	enable := podTrigger(tExit, func(t *pb.NodeTrigger) { t.EnableCollectors = true })
	id := arm(t, r, enable)
	if !f.Attached(bpf.NodeHookExit) {
		t.Error("the class is still off")
	}
	f.recs <- exitOf(9, 1<<8)
	ready(t, r, 1)
	r.Disarm(id)
	if f.Attached(bpf.NodeHookExit) || r.rings[failures] != nil {
		t.Error("the class stayed on with no trigger left")
	}
	f.mu.Lock()
	f.missing = map[bpf.NodeHook]string{bpf.NodeHookExit: "no such event"}
	f.mu.Unlock()
	if _, err := r.Arm(&pb.ArmRequest{Trigger: enable}); !refusedWith(err, "UNSUPPORTED_KERNEL") || f.Attached(bpf.NodeHookExit) {
		t.Errorf("a hook this kernel lacks: %v", err)
	}
}

// captureScript is a stand-in for ptop: a capture's outcome is what it prints
// and how it ends.
func captureScript(t *testing.T, body string) []string {
	p := filepath.Join(t.TempDir(), "capture.sh")
	if err := os.WriteFile(p, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	return []string{"/bin/sh", p}
}

func TestCapturesOutcomes(t *testing.T) {
	refused := func(f *fake) {
		now := sinceBoot()
		f.mu.Lock()
		f.aggs = []bpf.NodeAggregate{failed(bpf.NodeConnectFailure, 9, 1, now, now)}
		f.mu.Unlock()
	}
	// Room for the 0.3s it takes to attach, and no more than 0.05s beyond.
	small := Budget{Every: 100 * time.Millisecond, MaxCPUPct: 35}
	for _, c := range []struct {
		name, script string
		budget       Budget
		seconds      uint32
		want         pb.NodeCaptureOutcome
		detail       string
	}{
		{"done", `echo '{}'`, noLimit, 30, pb.NodeCaptureOutcome_NODE_CAPTURE_OUTCOME_DONE, ""},
		{"target gone first", `echo '{}'; exit 3`, noLimit, 30, pb.NodeCaptureOutcome_NODE_CAPTURE_OUTCOME_DONE, ""},
		{"nothing attached", `echo '{}'; exit 4`, noLimit, 30, pb.NodeCaptureOutcome_NODE_CAPTURE_OUTCOME_FAILED, "no probe"},
		{"no report", `echo why >&2; exit 1`, noLimit, 30, pb.NodeCaptureOutcome_NODE_CAPTURE_OUTCOME_FAILED, "why"},
		{"no room for it", `echo '{}'`, Budget{MaxCPUPct: 0.5}, 30, pb.NodeCaptureOutcome_NODE_CAPTURE_OUTCOME_SKIPPED_BUDGET, "over the budget"},
		{"no memory for it", `echo '{}'`, Budget{MaxCPUPct: 100, MaxMemoryBytes: 64 << 20}, 1, pb.NodeCaptureOutcome_NODE_CAPTURE_OUTCOME_SKIPPED_BUDGET, "MiB"},
		{"over the budget", `trap 'echo {}; exit 130' TERM; while :; do :; done`, small, 1, pb.NodeCaptureOutcome_NODE_CAPTURE_OUTCOME_STOPPED_BUDGET, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			r, f := podRecorder(t, Options{Budget: c.budget, CaptureCommand: captureScript(t, c.script)})
			arm(t, r, podTrigger(tConnect, func(t *pb.NodeTrigger) {
				t.ConnectFailure, t.MaxFires = pb.NodeConnectFailureKind_NODE_CONNECT_FAILURE_KIND_REFUSED, 1
				t.Capture = &pb.NodeTriggerCapture{Seconds: c.seconds}
			}))
			refused(f)
			got := ready(t, r, 1)[0]
			if got.Capture != c.want || !strings.Contains(got.CaptureDetail, c.detail) {
				t.Errorf("%v (%s), want %v (%s)", got.Capture, got.CaptureDetail, c.want, c.detail)
			}
			if done := got.Report != nil; done != (c.want != pb.NodeCaptureOutcome_NODE_CAPTURE_OUTCOME_SKIPPED_BUDGET && c.name != "no report") {
				t.Errorf("a report: %v", done)
			}
		})
	}
}

var noLimit = Budget{MaxCPUPct: 1e6, MaxMemoryBytes: 4 << 30}

func TestACaptureIsOfOneAtATimeAndOfWhatIsAlive(t *testing.T) {
	r, f := podRecorder(t, Options{Budget: noLimit, CaptureCommand: captureScript(t, `sleep 0.3; echo '{}'`)})
	for _, k := range []pb.NodeTriggerKind{tConnect, tConnect, tExit} {
		arm(t, r, podTrigger(k, func(t *pb.NodeTrigger) {
			t.MaxFires, t.Capture = 1, &pb.NodeTriggerCapture{}
			if k == tConnect {
				t.ConnectFailure = pb.NodeConnectFailureKind_NODE_CONNECT_FAILURE_KIND_ANY
			}
		}))
	}
	now := sinceBoot()
	f.mu.Lock()
	f.aggs = []bpf.NodeAggregate{failed(bpf.NodeConnectFailure, 9, 1, now, now)}
	f.mu.Unlock()
	f.recs <- exitOf(9, 1<<8)
	got := map[pb.NodeCaptureOutcome]int{}
	for _, f := range ready(t, r, 3) {
		got[f.Capture]++
	}
	if got[pb.NodeCaptureOutcome_NODE_CAPTURE_OUTCOME_DONE] != 1 || got[pb.NodeCaptureOutcome_NODE_CAPTURE_OUTCOME_SKIPPED_BUSY] != 1 ||
		got[pb.NodeCaptureOutcome_NODE_CAPTURE_OUTCOME_SKIPPED_PROCESS_GONE] != 1 {
		t.Errorf("outcomes: %v", got)
	}
}

// A capture is given up before anything of the recording is.
func TestTheGovernorSparesTheRecording(t *testing.T) {
	g := testGovernor()
	spared := 0
	g.spare = func() bool { spared++; return spared == 1 }
	moves, _ := drive(g, 12, func(int, int) float64 { return 4 * g.MaxCPUPct })
	if spared < 2 || len(moves) == 0 || moves[0].at < 5 {
		t.Errorf("spared %d times, moved %v", spared, moves)
	}
}

func TestCloseEndsACapture(t *testing.T) {
	r, f := podRecorder(t, Options{Budget: noLimit, CaptureCommand: captureScript(t, `trap 'exit 1' TERM; while :; do sleep 0.01; done`)})
	arm(t, r, podTrigger(tConnect, func(t *pb.NodeTrigger) {
		t.ConnectFailure, t.Capture = pb.NodeConnectFailureKind_NODE_CONNECT_FAILURE_KIND_ANY, &pb.NodeTriggerCapture{}
		t.PostSeconds = proto.Uint32(300)
	}))
	now := sinceBoot()
	f.mu.Lock()
	f.aggs = []bpf.NodeAggregate{failed(bpf.NodeConnectFailure, 9, 1, now, now)}
	f.mu.Unlock()
	waitFor(t, func() bool { return len(fires(r)) == 1 })
	began := time.Now()
	_ = r.Close()
	if d := time.Since(began); d > 3*time.Second {
		t.Errorf("Close took %v", d)
	}
}

// What a capture takes is its own: rusage gives a child its parent's peak, and
// a recorder with full rings would then find no room for a second one.
func TestACapturesMemoryIsItsOwn(t *testing.T) {
	big := make([]byte, 200<<20)
	for i := 0; i < len(big); i += 4096 {
		big[i] = 1
	}
	budget := noLimit
	budget.Every = 20 * time.Millisecond
	r, f := podRecorder(t, Options{Budget: budget, CaptureCommand: captureScript(t, `sleep 0.5; echo '{}'`)})
	arm(t, r, podTrigger(tConnect, func(t *pb.NodeTrigger) {
		t.ConnectFailure, t.Capture = pb.NodeConnectFailureKind_NODE_CONNECT_FAILURE_KIND_ANY, &pb.NodeTriggerCapture{}
	}))
	now := sinceBoot()
	f.mu.Lock()
	f.aggs = []bpf.NodeAggregate{failed(bpf.NodeConnectFailure, 9, 1, now, now)}
	f.mu.Unlock()
	ready(t, r, 1)
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.captureRSS == 0 || r.captureRSS > 50<<20 {
		t.Errorf("a shell took %d MiB, with %d MiB of the recorder's", r.captureRSS>>20, len(big)>>20)
	}
}
