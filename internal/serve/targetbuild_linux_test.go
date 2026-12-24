//go:build linux

package serve

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"runtime/debug"
	"testing"
	"time"

	"github.com/trentas/ptop/pkg/collector"
	pb "github.com/trentas/ptop/pkg/streampb"
)

// The test binary is a Go binary built from this module, and the runtime's
// own view of its build is the planted answer. (A test binary records its main
// module and no dependencies; the rendering of a dependency list is
// TestTargetBuildModules.)
func TestHandshakeCarriesTheTargetsBuild(t *testing.T) {
	want, ok := debug.ReadBuildInfo()
	if !ok {
		t.Skip("this test binary carries no build info")
	}
	ti := handshakeFor(t, TargetPID(os.Getpid()))
	tb := ti.GetTargetBuild()
	if tb == nil {
		t.Fatal("no target_build in the handshake of a Go target")
	}
	if tb.GetGoVersion() != runtime.Version() {
		t.Errorf("go version = %q, want %q", tb.GetGoVersion(), runtime.Version())
	}
	if tb.GetMain().GetPath() != "github.com/trentas/ptop" || tb.GetMain().GetPath() != want.Main.Path {
		t.Errorf("main module = %q, want github.com/trentas/ptop", tb.GetMain().GetPath())
	}
	if tb.GetPath() != want.Path || len(tb.GetDeps()) != len(want.Deps) {
		t.Errorf("path %q with %d deps, the runtime says %q with %d", tb.GetPath(), len(tb.GetDeps()), want.Path, len(want.Deps))
	}
}

func TestHandshakeOmitsTheBuildInCgroupMode(t *testing.T) {
	ti := handshakeFor(t, TargetCgroup("/sys/fs/cgroup/x.scope", 4026532))
	if tb := ti.GetTargetBuild(); tb != nil {
		t.Errorf("cgroup mode carried a build: %v", tb)
	}
}

// A target with no Go build info (here a C binary) has no target_build, so
// absent stays "unknown" and never becomes an empty build.
func TestNonGoTargetHasNoBuild(t *testing.T) {
	sleep, err := exec.LookPath("sleep")
	if err != nil {
		t.Skip("no sleep(1) on PATH")
	}
	cmd := exec.Command(sleep, "30")
	if err := cmd.Start(); err != nil {
		t.Fatalf("start sleep: %v", err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	waitForExec(t, cmd.Process.Pid)
	if tb := readTargetBuild(TargetPID(cmd.Process.Pid)); tb != nil {
		t.Errorf("a C binary carried a Go build: %v", tb)
	}
}

// waitForExec returns once the child no longer runs this test binary. Start
// returns when the child's status pipe closes, and that can come before
// /proc/<pid>/exe names the new image: on kernel 7.3, 6 starts in 3,000 still
// read the parent there, for up to 1.5ms. Read then, the child carries the
// test binary's Go build, and the test failed about once in 250 runs.
func waitForExec(t *testing.T, pid int) {
	t.Helper()
	self, err := os.Stat("/proc/self/exe")
	if err != nil {
		t.Fatalf("stat own exe: %v", err)
	}
	exe := fmt.Sprintf("/proc/%d/exe", pid)
	deadline := time.Now().Add(5 * time.Second)
	for {
		fi, err := os.Stat(exe)
		if err == nil && !os.SameFile(fi, self) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("pid %d still runs the test binary 5s after Start (%v)", pid, err)
		}
		time.Sleep(time.Millisecond)
	}
}

// The handshake lists what the target has mapped, and nothing at all when the
// probe is off: an absent list and an empty one are different answers (#290).
func TestHandshakeCarriesTheLoadedModules(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	set := collector.NewSet(collector.SetConfig{PID: os.Getpid(), NoEBPF: true})
	defer set.Stop()
	m := NewHub(TargetPID(os.Getpid()), "", set).targetInfo().GetModules()
	if len(m.GetModules()) == 0 || m.GetModules()[0].GetPath() != exe || !m.GetModules()[0].GetAtAttach() {
		t.Errorf("modules %v, want this binary, %s", m, exe)
	}

	off := collector.NewSet(collector.SetConfig{PID: os.Getpid(), NoEBPF: true,
		Disable: map[string]bool{collector.SubsystemModules: true}})
	defer off.Stop()
	ti := NewHub(TargetPID(os.Getpid()), "", off).targetInfo()
	if ti.GetModules() != nil {
		t.Errorf("modules %v with the probe off", ti.GetModules())
	}
	for _, p := range ti.GetProbes() {
		if p.GetName() == collector.SubsystemModules && p.GetState() != pb.ProbeState_PROBE_STATE_DISABLED {
			t.Errorf("probe %v", p)
		}
	}
}

// A subscriber that names its pid gets the same handshake as a fixed target.
func TestOnDemandHubCarriesTheTargetsBuild(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	reg := newOnDemandRegistry(ctx, newTestFactory().make, 4, PtopBuild{})
	hub, _, release, err := reg.acquire(os.Getpid())
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}
	defer release()
	if got := hub.targetInfo().GetTargetBuild().GetMain().GetPath(); got != "github.com/trentas/ptop" {
		t.Errorf("on-demand handshake main module = %q, want github.com/trentas/ptop", got)
	}
}
