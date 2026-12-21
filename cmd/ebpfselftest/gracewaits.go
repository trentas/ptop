//go:build linux && ebpf

package main

import (
	"bufio"
	_ "embed"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/trentas/ptop/pkg/collector"
)

// ─── gracewaits: what a process waited on while it shut down (#241) ───────
//
// grace.c ignores SIGTERM and keeps one thread in each of four waits from
// after the attach, plus one asleep since before it. The selftest sends a
// SIGTERM, then a SIGKILL graceWindow later. Every thread waits through the
// whole window, so each reason's time is the window itself, and the thread
// asleep since before the attach is named apart, in no reason.
//
// The threads wait preTerm before the SIGTERM too: a window that kept the
// waits before it would read that much over.

//go:embed testdata/grace.c
var graceSource []byte

const (
	preTerm     = 300 * time.Millisecond
	graceWindow = 400 * time.Millisecond
)

func checkGraceWaits(g *grader, _ int) {
	dir, err := os.MkdirTemp("", "ptop-selftest-grace-")
	if err != nil {
		g.broken("gracewaits", "a scratch directory", err)
		return
	}
	defer os.RemoveAll(dir)
	bin, err := buildC(dir, "grace", graceSource, []string{"-O1", "-pthread"})
	if err != nil {
		g.broken("gracewaits", "building grace.c", err)
		return
	}

	e, err := graceRun(bin, true)
	if err != nil {
		g.broken("gracewaits", "the planted shutdown", err)
		return
	}
	x := e.Exit
	if x == nil || !x.TermSeen {
		g.broken("gracewaits", "the planted shutdown", fmt.Errorf("the exit has no grace window: %+v", x))
		return
	}
	w := x.GraceWaits
	g.check("gracewaits", "the target's exit after a SIGTERM carries what it waited on", w != nil, "present", fmt.Sprint(w != nil))
	if w == nil {
		return
	}
	g.check("gracewaits", "the window opens at the SIGTERM's record, not at a later reading",
		w.MarkLag < 100*time.Millisecond, "< 100ms", round(w.MarkLag).String())
	g.check("gracewaits", "the threads at the SIGTERM", w.Threads == 5, "5", fmt.Sprint(w.Threads))

	// Each wait ends when the SIGKILL wakes its thread, a little before the
	// last thread's exit ends the window.
	covered := x.TermToExit - w.MarkLag
	lo := covered - 10*time.Millisecond - covered*3/100
	got := map[collector.OffCPUReason]collector.GraceReason{}
	for _, r := range w.Reasons {
		got[r.Reason] = r
	}
	for _, p := range []struct {
		reason collector.OffCPUReason
		what   string
	}{
		{collector.OffCPUNet, "a socket read"},
		{collector.OffCPUSleep, "a nanosleep"},
		{collector.OffCPULock, "a mutex"},
		{collector.OffCPUOther, "a pipe read"},
	} {
		r := got[p.reason]
		d := time.Duration(r.SumNs)
		g.check("gracewaits", fmt.Sprintf("%s through the window: %s, from the SIGTERM on", p.what, p.reason),
			r.Count >= 1 && d >= lo && d <= covered+time.Millisecond,
			fmt.Sprintf("%v..%v, ≥ 1 wait", round(lo), round(covered)),
			fmt.Sprintf("%v, %d waits", round(d), r.Count))
		delete(got, p.reason)
	}
	var rest []string
	for _, r := range got {
		if r.SumNs > uint64(2*time.Millisecond) {
			rest = append(rest, fmt.Sprintf("%s %v", r.Reason, round(time.Duration(r.SumNs))))
		}
	}
	g.check("gracewaits", "no reason the program did not plant", len(rest) == 0, "none over 2ms", orNone(strings.Join(rest, ", ")))
	unseen := fmt.Sprint(w.Unseen)
	g.check("gracewaits", "the socket read begun before the attach is named apart, in no reason",
		len(w.Unseen) == 1 && w.Unseen[0].Reason == collector.OffCPUNet && w.Unseen[0].Threads == 1,
		"[{net 1}]", unseen)

	// Without the offcpu probe there is nothing to read: absent, never zero.
	e, err = graceRun(bin, false)
	if err != nil {
		g.broken("gracewaits", "the planted shutdown without offcpu", err)
		return
	}
	g.check("gracewaits", "control: offcpu off, the exit has its window and no waits",
		e.Exit != nil && e.Exit.TermSeen && e.Exit.GraceWaits == nil,
		"term seen, no waits", fmt.Sprintf("%+v", e.Exit))
}

// graceRun starts grace.c, attaches lifecycle (and offcpu) to it, plants the
// shutdown, and returns its process exit.
func graceRun(bin string, offcpu bool) (collector.ProcLifecycleEvent, error) {
	var none collector.ProcLifecycleEvent
	cmd := exec.Command(bin)
	cmd.Stderr = os.Stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return none, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return none, err
	}
	if err := cmd.Start(); err != nil {
		return none, err
	}
	reaped := make(chan struct{})
	go func() { _ = cmd.Wait(); close(reaped) }()
	defer func() { _ = cmd.Process.Kill(); <-reaped; _ = stdin.Close() }()
	pid := cmd.Process.Pid
	out := bufio.NewReader(stdout)
	if err := expectLine(out, "ready"); err != nil {
		return none, err
	}
	if err := allAsleep(pid, 2, 2*time.Second); err != nil {
		return none, err
	}

	keep := []string{collector.SubsystemLifecycle}
	if offcpu {
		keep = append(keep, collector.SubsystemOffCPU)
	}
	s := collector.NewSet(collector.SetConfig{PID: pid, Disable: onlySubsystems(keep...)})
	defer s.Stop()
	if s.ProcLifecycleEBPF == nil || (offcpu && s.OffCPUEBPF == nil) {
		return none, fmt.Errorf("the probes did not start: %+v", s.Probes())
	}
	exits := make(chan collector.ProcLifecycleEvent, 8)
	go func() {
		for v := range s.ProcLifecycleEBPF.Subscribe() {
			if e, ok := v.(collector.ProcLifecycleEvent); ok && e.ProcessExit && e.TGID == int32(pid) {
				exits <- e
			}
		}
	}()

	if _, err := stdin.Write([]byte("g\n")); err != nil {
		return none, err
	}
	if err := expectLine(out, "go"); err != nil {
		return none, err
	}
	if err := allAsleep(pid, 5, 2*time.Second); err != nil {
		return none, err
	}
	time.Sleep(preTerm)
	if err := syscall.Kill(pid, syscall.SIGTERM); err != nil {
		return none, err
	}
	time.Sleep(graceWindow)
	if err := syscall.Kill(pid, syscall.SIGKILL); err != nil {
		return none, err
	}
	select {
	case e := <-exits:
		return e, nil
	case <-time.After(5 * time.Second):
		return none, errors.New("no process exit within 5s of the SIGKILL")
	}
}

// expectLine reads lines until one is want.
func expectLine(r *bufio.Reader, want string) error {
	for {
		line, err := r.ReadString('\n')
		if strings.TrimSpace(line) == want {
			return nil
		}
		if err != nil {
			return fmt.Errorf("waiting for %q: %w", want, err)
		}
	}
}

// allAsleep waits until pid has n threads, every one asleep.
func allAsleep(pid, n int, within time.Duration) error {
	dir := fmt.Sprintf("/proc/%d/task", pid)
	deadline := time.Now().Add(within)
	for {
		ents, err := os.ReadDir(dir)
		if err != nil {
			return err
		}
		asleep := 0
		for _, e := range ents {
			b, err := os.ReadFile(filepath.Join(dir, e.Name(), "stat"))
			if err != nil {
				continue
			}
			if i := strings.LastIndexByte(string(b), ')'); i > 0 && i+2 < len(b) && b[i+2] == 'S' {
				asleep++
			}
		}
		if len(ents) == n && asleep == n {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%d of %d threads asleep after %v", asleep, len(ents), within)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
