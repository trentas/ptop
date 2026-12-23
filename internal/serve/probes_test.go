package serve

import (
	"os"
	"strings"
	"testing"

	"github.com/trentas/ptop/pkg/collector"
	pb "github.com/trentas/ptop/pkg/streampb"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

// The handshake carries the probe set alongside the scope (#112). A subscriber
// that only sees events cannot tell a probe that never attached from a target
// that never did the thing; TargetInfo is where that gets said.
func TestHandshakeReportsTheProbeSet(t *testing.T) {
	set := collector.NewSet(collector.SetConfig{PID: os.Getpid(), NoEBPF: true})
	defer set.Stop()

	ti := NewHub(TargetPID(os.Getpid()), "", set).targetInfo()
	if len(ti.GetProbes()) == 0 {
		t.Fatal("handshake carried no probe set")
	}

	seen := map[string]*pb.ProbeInfo{}
	for _, p := range ti.GetProbes() {
		if p.GetState() == pb.ProbeState_PROBE_STATE_UNSPECIFIED {
			t.Errorf("%s reported UNSPECIFIED — a state the wire reserves for a server that does not know", p.GetName())
		}
		seen[p.GetName()] = p
	}

	// --no-ebpf removes the heap probe rather than degrading it, and the
	// handshake must say disabled — the case that turns a no-op deploy into a
	// −100% regression on every heap call site when it goes unrecorded.
	heap, ok := seen[collector.SubsystemHeap]
	if !ok {
		t.Fatalf("heap absent from the handshake: %v", seen)
	}
	if heap.GetState() != pb.ProbeState_PROBE_STATE_DISABLED {
		t.Errorf("heap state = %v, want DISABLED", heap.GetState())
	}
	if heap.GetDetail() == "" {
		t.Error("a disabled probe must carry why")
	}
}

// A hub built without a Set reports no probes at all. Empty means "this server
// does not say", which is what an older ptop looks like on the wire — never
// "every probe ran".
func TestHandshakeWithoutASetCarriesNoProbes(t *testing.T) {
	if got := NewHub(TargetPID(7), "", nil).targetInfo().GetProbes(); got != nil {
		t.Errorf("probes = %v, want nil for a hub with no collectors", got)
	}
}

// Cgroup mode gets the probe set too: its structural omissions are exactly the
// ones a consumer would otherwise read as the subtree having gone quiet.
func TestCgroupHandshakeReportsTheProbeSet(t *testing.T) {
	set := collector.NewSet(collector.SetConfig{Cgroup: "/sys/fs/cgroup/nonexistent.scope"})
	defer set.Stop()

	ti := NewHub(TargetCgroup("/sys/fs/cgroup/nonexistent.scope", 7), "", set).targetInfo()
	if ti.GetMode() != pb.TargetMode_TARGET_MODE_CGROUP {
		t.Fatalf("mode = %v, want CGROUP", ti.GetMode())
	}
	for _, p := range ti.GetProbes() {
		if p.GetName() == collector.SubsystemHeap {
			if p.GetState() != pb.ProbeState_PROBE_STATE_UNSUPPORTED {
				t.Errorf("heap state = %v, want UNSUPPORTED in cgroup scope", p.GetState())
			}
			return
		}
	}
	t.Fatalf("heap absent from the cgroup handshake: %v", ti.GetProbes())
}

// A probe that was asked for and did not attach must be loud at the moment the
// server announces itself, not only in whatever the collector printed while
// attaching. The measured cost of it being quiet: 9 of 10 collectors dead on
// every capture of a service, with nothing downstream able to tell.
func TestProbeSummaryNamesEveryFailedCollector(t *testing.T) {
	h := &Hub{probes: []*pb.ProbeInfo{
		{Name: "cpu", State: pb.ProbeState_PROBE_STATE_ACTIVE, Source: "eBPF"},
		{Name: "heap", State: pb.ProbeState_PROBE_STATE_DISABLED, Detail: "--disable heap"},
		{Name: "syscalls", State: pb.ProbeState_PROBE_STATE_FAILED, Detail: "open tracefs: no such file or directory"},
	}}
	lines := h.probeSummary()
	if len(lines) != 2 {
		t.Fatalf("expected a census and a warning, got %q", lines)
	}
	if !strings.Contains(lines[0], "1 active") || !strings.Contains(lines[0], "1 failed") || !strings.Contains(lines[0], "1 disabled") {
		t.Errorf("census does not count the states: %q", lines[0])
	}
	if !strings.Contains(lines[1], "syscalls") || !strings.Contains(lines[1], "no such file or directory") {
		t.Errorf("warning does not name the failure: %q", lines[1])
	}
	if strings.Contains(lines[1], "heap") {
		t.Errorf("a disabled probe is not a failure and must not be warned about: %q", lines[1])
	}
}

// Nothing is printed when the server has no probe set to report — silence is
// what an older server says, and inventing a census for it would be a claim.
func TestProbeSummarySilentWithoutAProbeSet(t *testing.T) {
	if lines := (&Hub{}).probeSummary(); lines != nil {
		t.Errorf("expected no output, got %q", lines)
	}
}

// Every state the collector package records has its wire state: one missing
// here reaches a consumer as UNSPECIFIED, "this server does not know".
func TestEveryProbeStateHasAWireState(t *testing.T) {
	for _, st := range []collector.ProbeState{collector.ProbeActive, collector.ProbePartial,
		collector.ProbeDisabled, collector.ProbeFailed, collector.ProbeUnsupported} {
		if w, ok := probeStates[st]; !ok || w == pb.ProbeState_PROBE_STATE_UNSPECIFIED {
			t.Errorf("%s has no wire state", st)
		}
	}
	if probeStates[collector.ProbePartial] != pb.ProbeState_PROBE_STATE_PARTIAL {
		t.Errorf("partial maps to %v", probeStates[collector.ProbePartial])
	}
}

// The wire form of partial (#210), pinned: number 5 in the binary encoding,
// PROBE_STATE_PARTIAL in protojson, the detail beside it. witness switches on
// the state, so renumbering or renaming it would read every partial probe as
// something else.
func TestPartialProbeWireForm(t *testing.T) {
	if n := pb.ProbeState_PROBE_STATE_PARTIAL.Number(); n != 5 {
		t.Fatalf("PROBE_STATE_PARTIAL = %d, want 5", n)
	}
	ti := &pb.TargetInfo{Probes: []*pb.ProbeInfo{{Name: "network", State: pb.ProbeState_PROBE_STATE_PARTIAL,
		Source: "eBPF", Detail: "tcp:tcp_receive_reset not attached"}}}
	js, err := protojson.Marshal(ti)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(js), `"state":"PROBE_STATE_PARTIAL"`) && !strings.Contains(string(js), `"state": "PROBE_STATE_PARTIAL"`) {
		t.Errorf("protojson = %s", js)
	}
	raw, err := proto.Marshal(ti)
	if err != nil {
		t.Fatal(err)
	}
	var back pb.TargetInfo
	if err := proto.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	if p := back.GetProbes()[0]; p.GetState() != pb.ProbeState_PROBE_STATE_PARTIAL || p.GetDetail() == "" {
		t.Errorf("round trip: %v", p)
	}
}

// A partial probe is counted, and named on a line of its own: its zeros are
// the ones that read as a target that stopped.
func TestProbeSummaryNamesEveryPartialCollector(t *testing.T) {
	h := &Hub{probes: []*pb.ProbeInfo{
		{Name: "cpu", State: pb.ProbeState_PROBE_STATE_ACTIVE, Source: "eBPF"},
		{Name: "network", State: pb.ProbeState_PROBE_STATE_PARTIAL, Source: "eBPF", Detail: "bytes ride kprobes"},
	}}
	lines := h.probeSummary()
	if len(lines) != 2 {
		t.Fatalf("expected a census and a warning, got %q", lines)
	}
	if !strings.Contains(lines[0], "1 active, 1 partial") {
		t.Errorf("census does not count partial: %q", lines[0])
	}
	if !strings.Contains(lines[1], "network (bytes ride kprobes)") || !strings.Contains(lines[1], "zero is not proof") {
		t.Errorf("warning does not name the partial probe: %q", lines[1])
	}
}

// A command's tree (#226) is its own mode on the wire, with how membership was
// decided and the command, and the cgroup scope's omissions, but for the
// lifecycle probe, which a tree runs.
func TestTreeHandshake(t *testing.T) {
	const cg = "/sys/fs/cgroup/nonexistent.scope"
	set := collector.NewSet(collector.SetConfig{Cgroup: cg, Tree: true})
	defer set.Stop()

	ti := NewHub(TargetTree(cg, 7, "/usr/bin/make"), "", set).targetInfo()
	if ti.GetMode() != pb.TargetMode_TARGET_MODE_TREE {
		t.Fatalf("mode = %v, want TREE", ti.GetMode())
	}
	if tr := ti.GetTree(); tr.GetMembership() != pb.TreeMembership_TREE_MEMBERSHIP_CGROUP || tr.GetCommand() != "/usr/bin/make" {
		t.Errorf("tree = %v, want the cgroup membership and /usr/bin/make", tr)
	}
	if ti.GetCgroupPath() != cg || ti.GetCgroupId() != 7 || ti.GetPid() != 0 {
		t.Errorf("cgroup %q id %d pid %d", ti.GetCgroupPath(), ti.GetCgroupId(), ti.GetPid())
	}
	states := map[string]*pb.ProbeInfo{}
	for _, p := range ti.GetProbes() {
		states[p.GetName()] = p
	}
	if h := states[collector.SubsystemHeap]; h.GetState() != pb.ProbeState_PROBE_STATE_UNSUPPORTED ||
		!strings.HasPrefix(h.GetDetail(), "tree scope:") {
		t.Errorf("heap = %v, want UNSUPPORTED in the tree scope", h)
	}
	// Without eBPF in the build it is unsupported for that reason, never for
	// the scope's.
	if l := states[collector.SubsystemLifecycle]; l == nil || strings.HasPrefix(l.GetDetail(), "tree scope") || strings.HasPrefix(l.GetDetail(), "cgroup scope") {
		t.Errorf("lifecycle = %v: a tree runs it", l)
	}
}

// A tree the kernel follows (#226) names that membership and no cgroup, and
// carries the limits of ptop's own cgroup, where the tree runs.
func TestTreeTrackedHandshake(t *testing.T) {
	set := collector.NewSet(collector.SetConfig{})
	defer set.Stop()
	target := TargetTreeTracked("/usr/bin/make")
	if target.IsCgroup() || !target.IsTree() {
		t.Fatalf("target %v: a tree, and no cgroup", target)
	}

	ti := NewHub(target, "", set).targetInfo()
	if ti.GetMode() != pb.TargetMode_TARGET_MODE_TREE {
		t.Fatalf("mode = %v, want TREE", ti.GetMode())
	}
	if tr := ti.GetTree(); tr.GetMembership() != pb.TreeMembership_TREE_MEMBERSHIP_TRACKING || tr.GetCommand() != "/usr/bin/make" {
		t.Errorf("tree = %v, want the kernel's tracking and /usr/bin/make", tr)
	}
	if ti.GetCgroupPath() != "" || ti.GetCgroupId() != 0 || ti.GetPid() != 0 {
		t.Errorf("cgroup %q id %d pid %d: a tree the kernel follows has none", ti.GetCgroupPath(), ti.GetCgroupId(), ti.GetPid())
	}
	own, err := collector.CgroupOf(os.Getpid())
	if err != nil || own == "" {
		if ti.GetLimits() != nil {
			t.Errorf("limits %v, where ptop's own cgroup cannot be read (%v)", ti.GetLimits(), err)
		}
		return
	}
	if got := ti.GetLimits().GetCgroup(); got != own {
		t.Errorf("limits of %q, want ptop's own cgroup %q", got, own)
	}
}
