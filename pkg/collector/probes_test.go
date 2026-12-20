package collector

import (
	"errors"
	"os"
	"testing"
)

func statusMap(t *testing.T, sts []ProbeStatus) map[string]ProbeStatus {
	t.Helper()
	m := make(map[string]ProbeStatus, len(sts))
	for _, st := range sts {
		if _, dup := m[st.Name]; dup {
			t.Fatalf("subsystem %q reported twice: %+v", st.Name, sts)
		}
		m[st.Name] = st
	}
	return m
}

// A Set that started nothing reports NO probes — not a set of inactive ones.
// The distinction is the whole contract: an empty list means "this server does
// not say", and a consumer must not read it as "nothing ran".
func TestProbesEmptyForNonPositivePID(t *testing.T) {
	for _, pid := range []int{0, -1} {
		s := NewSet(SetConfig{PID: pid})
		defer s.Stop()
		if got := s.Probes(); len(got) != 0 {
			t.Errorf("pid=%d: expected no probe statuses, got %+v", pid, got)
		}
	}
	var nilSet *Set
	if got := nilSet.Probes(); got != nil {
		t.Errorf("nil Set: expected nil, got %+v", got)
	}
}

// --disable names a subsystem, and the status says so with the flag that would
// undo it. This is the case #112 opens with: capture v1 with heap on and v2
// with it off, and every heap call site reads as removed unless the signature
// records that the probe was switched off.
func TestDisabledSubsystemIsReportedAsDisabled(t *testing.T) {
	s := NewSet(SetConfig{PID: os.Getpid(), Disable: map[string]bool{SubsystemHeap: true}})
	defer s.Stop()
	st, ok := statusMap(t, s.Probes())[SubsystemHeap]
	if !ok {
		t.Fatalf("heap absent from the probe set: %+v", s.Probes())
	}
	if st.State != ProbeDisabled {
		t.Errorf("heap state = %q, want %q", st.State, ProbeDisabled)
	}
	if st.Detail == "" {
		t.Error("a disabled probe must say what switched it off")
	}
}

// Degraded mode removes the eBPF-only subsystems rather than degrading them, so
// each is reported disabled — not simply absent, which is what an idle target
// looks like.
func TestNoEBPFReportsTheEBPFOnlySubsystemsDisabled(t *testing.T) {
	s := NewSet(SetConfig{PID: os.Getpid(), NoEBPF: true})
	defer s.Stop()
	m := statusMap(t, s.Probes())
	for _, name := range ebpfOnlySubsystems {
		st, ok := m[name]
		if !ok {
			t.Errorf("%s absent from the probe set", name)
			continue
		}
		if st.State != ProbeDisabled {
			t.Errorf("%s state = %q, want %q", name, st.State, ProbeDisabled)
		}
	}
}

// A cgroup subtree structurally cannot carry the per-process probes, and says
// so rather than staying silent: "this scope cannot observe heap" and "heap was
// switched off" are different facts, and only the second is actionable.
func TestCgroupScopeReportsItsStructuralOmissions(t *testing.T) {
	s := NewSet(SetConfig{Cgroup: "/sys/fs/cgroup/nonexistent.scope"})
	defer s.Stop()
	m := statusMap(t, s.Probes())
	for name, why := range cgroupUnsupported {
		st, ok := m[name]
		if !ok {
			t.Errorf("%s absent from the probe set in cgroup mode", name)
			continue
		}
		if st.State != ProbeUnsupported {
			t.Errorf("%s state = %q, want %q", name, st.State, ProbeUnsupported)
		}
		if st.Detail != why {
			t.Errorf("%s detail = %q, want %q", name, st.Detail, why)
		}
	}
}

// Statuses come back sorted, so two captures of one configuration report a
// byte-identical probe set — a consumer compares these as a key.
func TestProbeStatusesAreSorted(t *testing.T) {
	s := NewSet(SetConfig{PID: os.Getpid(), NoEBPF: true})
	defer s.Stop()
	sts := s.Probes()
	if len(sts) < 2 {
		t.Fatalf("expected several statuses, got %+v", sts)
	}
	for i := 1; i < len(sts); i++ {
		if sts[i-1].Name >= sts[i].Name {
			t.Fatalf("statuses not sorted by name: %+v", sts)
		}
	}
}

// A subsystem with a /proc fallback is walked twice — eBPF first, then /proc.
// Whichever lane produced data wins: the failure of the one must not overwrite
// the success of the other, in either order.
func TestActiveWinsOverAFailureInEitherOrder(t *testing.T) {
	boom := errors.New("attach: no tracefs")

	var failFirst probeLog
	failFirst.failed(SubsystemCPU, boom, true)
	failFirst.active(SubsystemCPU, SourceProc)
	if st := failFirst.statuses()[0]; st.State != ProbeActive || st.Source != SourceProc {
		t.Errorf("fail→active: got %+v, want active on %s", st, SourceProc)
	}

	var activeFirst probeLog
	activeFirst.active(SubsystemCPU, "eBPF")
	activeFirst.failed(SubsystemCPU, boom, true)
	if st := activeFirst.statuses()[0]; st.State != ProbeActive || st.Source != "eBPF" {
		t.Errorf("active→fail: got %+v, want active on eBPF", st)
	}
}

// A build with no eBPF programs embedded never had the probe: reporting that as
// FAILED would call every bare build a broken deployment, and a consumer acting
// on "failed to attach" would chase an infrastructure problem that isn't there.
func TestNoEBPFBuildIsUnsupportedNotFailed(t *testing.T) {
	var l probeLog
	l.failed(SubsystemSyscalls, errors.New("no program embedded"), false)
	if st := l.statuses()[0]; st.State != ProbeUnsupported {
		t.Errorf("state = %q, want %q (detail %q)", st.State, ProbeUnsupported, st.Detail)
	}

	var withEBPF probeLog
	withEBPF.failed(SubsystemSyscalls, errors.New("permission denied"), true)
	st := withEBPF.statuses()[0]
	if st.State != ProbeFailed {
		t.Errorf("state = %q, want %q", st.State, ProbeFailed)
	}
	if st.Detail != "permission denied" {
		t.Errorf("detail = %q, want the attach error verbatim", st.Detail)
	}
}

// io keeps a /proc lane — iowait% and throughput — that publishes under the same
// category as the eBPF per-file view. Degraded mode therefore still produces io
// events, and reporting io "disabled" there would be the same lie the probe set
// exists to stop telling.
func TestNoEBPFLeavesIOActiveOnItsProcLane(t *testing.T) {
	s := NewSet(SetConfig{PID: os.Getpid(), NoEBPF: true})
	defer s.Stop()
	st, ok := statusMap(t, s.Probes())[SubsystemIO]
	if !ok {
		t.Fatalf("io absent from the probe set: %+v", s.Probes())
	}
	if st.State != ProbeActive || st.Source != SourceProc {
		t.Errorf("io = %+v, want active on %s", st, SourceProc)
	}
}

// caveatedFake is a collector that attached and still missed part of its subject.
type caveatedFake struct{ note string }

func (c caveatedFake) Caveat() string { return c.note }

func TestActiveProbeCarriesItsCollectorsCaveat(t *testing.T) {
	// #140: the network probe attached, its bootstrap seeded nothing, and the
	// status said only "active" — so fan_out 0 read as a measurement.
	s := &Set{}
	s.markActive(SubsystemNetwork, caveatedFake{note: "connections opened before the capture were not seeded"})
	st := statusMap(t, s.Probes())[SubsystemNetwork]
	if st.State != ProbeActive || st.Source != "eBPF" {
		t.Fatalf("status %+v, want active via eBPF — a caveat does not demote the probe", st)
	}
	if st.Detail == "" {
		t.Error("the collector's caveat did not reach the probe status")
	}
}

func TestActiveProbeWithoutCaveatHasNoDetail(t *testing.T) {
	s := &Set{}
	s.markActive(SubsystemNetwork, caveatedFake{})
	s.markActive(SubsystemSyscalls, struct{}{}) // a collector with no Caveat at all
	m := statusMap(t, s.Probes())
	for _, name := range []string{SubsystemNetwork, SubsystemSyscalls} {
		if m[name].Detail != "" {
			t.Errorf("%s: detail %q on a probe with nothing to qualify", name, m[name].Detail)
		}
	}
}

// uprobeFake is a uprobe collector that attached by the given path (#218).
type uprobeFake struct{ mode string }

func (c uprobeFake) UprobeAttach() string { return c.mode }

// The path a uprobe probe took reaches its status, and stays out of Source:
// the two paths are the same measurement, and Source is a comparison key.
func TestActiveUprobeProbeSaysWhichPathItTook(t *testing.T) {
	s := &Set{}
	s.markActive(SubsystemHeap, uprobeFake{mode: "uprobe_multi"})
	s.markActive(SubsystemSyscalls, struct{}{}) // no uprobe
	m := statusMap(t, s.Probes())
	if st := m[SubsystemHeap]; st.State != ProbeActive || st.Source != "eBPF" || st.Attach != "uprobe_multi" {
		t.Errorf("heap = %+v, want active via eBPF, attached uprobe_multi", st)
	}
	if st := m[SubsystemSyscalls]; st.Attach != "" {
		t.Errorf("syscalls attaches no uprobe, but its status says %q", st.Attach)
	}

	// A failed probe attached nothing, whatever path it tried.
	s.probes.set(ProbeStatus{Name: SubsystemTLS, State: ProbeFailed, Detail: "no libssl"})
	s.probes.attach(SubsystemTLS, "perf_uprobe")
	if st := statusMap(t, s.Probes())[SubsystemTLS]; st.Attach != "" {
		t.Errorf("a failed probe carries attach %q", st.Attach)
	}
}

func TestCaveatDoesNotOverwriteAFailure(t *testing.T) {
	// A failed probe's Detail is the attach error; a caveat is about what an
	// ACTIVE probe missed and has no business replacing it.
	var l probeLog
	l.failed(SubsystemNetwork, errors.New("permission denied"), true)
	l.caveat(SubsystemNetwork, "not seeded")
	if got := l.statuses()[0].Detail; got != "permission denied" {
		t.Errorf("detail %q, want the attach error to survive", got)
	}
}

// set keeps the first active status; transition is the one way out of it, for
// a probe that stops mid-capture (#154).
func TestProbeTransitionOverridesActive(t *testing.T) {
	var l probeLog
	l.active("heap", "eBPF")
	l.disabled("heap", "ignored: active wins at startup")
	if st := l.statuses()[0]; st.State != ProbeActive {
		t.Fatalf("set overrode an active probe: %+v", st)
	}
	l.transition(ProbeStatus{Name: "heap", State: ProbeDisabled, Detail: "budget"})
	if st := l.statuses()[0]; st.State != ProbeDisabled || st.Detail != "budget" {
		t.Errorf("after transition: %+v", st)
	}
}

// partialFake is a collector that attached and has evidence it does not see
// every call it counts (#210).
type partialFake struct {
	gaps []string
	note string
}

func (c partialFake) CoverageGaps() []string { return c.gaps }
func (c partialFake) Caveat() string         { return c.note }

// A probe with gaps is PARTIAL, never ACTIVE, with the gaps ahead of any
// caveat; one without gaps stays ACTIVE.
func TestProbeWithGapsIsPartial(t *testing.T) {
	s := &Set{}
	s.markActive(SubsystemNetwork, partialFake{
		gaps: []string{"tcp:tcp_receive_reset not attached", "bytes ride kprobes"},
		note: "connections opened before the capture were not seeded"})
	s.markActive(SubsystemSyscalls, partialFake{})
	m := statusMap(t, s.Probes())
	st := m[SubsystemNetwork]
	if st.State != ProbePartial || st.Source != "eBPF" {
		t.Fatalf("network = %+v, want partial via eBPF", st)
	}
	if want := "tcp:tcp_receive_reset not attached; bytes ride kprobes; connections opened before the capture were not seeded"; st.Detail != want {
		t.Errorf("detail %q\nwant   %q", st.Detail, want)
	}
	if st := m[SubsystemSyscalls]; st.State != ProbeActive || st.Detail != "" {
		t.Errorf("syscalls has no gap and must stay active: %+v", st)
	}
}

// Partial is running: a later lane does not overwrite it, a caveat and an
// attach path still apply, and the filter check and the budget still take it
// out (transition).
func TestPartialIsRunning(t *testing.T) {
	var l probeLog
	l.active(SubsystemNetwork, "eBPF")
	l.partial(SubsystemNetwork, []string{"gap"})
	l.failed(SubsystemNetwork, errors.New("a later lane failed"), true)
	l.caveat(SubsystemNetwork, "caveat")
	st, _ := l.get(SubsystemNetwork)
	if st.State != ProbePartial || st.Detail != "gap; caveat" {
		t.Fatalf("after a failure and a caveat: %+v", st)
	}
	if !st.State.Running() || !ProbeActive.Running() || ProbeFailed.Running() || ProbeDisabled.Running() {
		t.Error("Running is active or partial, nothing else")
	}
	l.transition(ProbeStatus{Name: SubsystemNetwork, State: ProbeFailed, Detail: "filter"})
	if st, _ := l.get(SubsystemNetwork); st.State != ProbeFailed {
		t.Errorf("transition is the way out of partial too: %+v", st)
	}

	// Only an active probe becomes partial: a failed one has no coverage.
	l.failed(SubsystemIO, errors.New("no"), true)
	l.partial(SubsystemIO, []string{"gap"})
	if st, _ := l.get(SubsystemIO); st.State != ProbeFailed {
		t.Errorf("a failed probe was made partial: %+v", st)
	}
}
