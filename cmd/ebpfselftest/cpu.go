//go:build linux && ebpf

package main

import (
	"bufio"
	_ "embed"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/trentas/ptop/internal/bpf"
)

//go:embed testdata/cpuburn.c
var cpuBurnSource []byte

// checkCPUAccuracy is the regression test for #108: the axis has to report
// what the target actually used, not merely something greater than zero.
//
// The two points below are the pair from that report — a process at a few
// percent of a core and one at roughly ten times that. The quiet one matters
// most: it is where the old 100Hz sampler fell apart, drawing two or three
// samples a second, so that a one-second bucket was shot noise and three runs
// of one binary measured 0%, 1% and 19%. A full CPU burn is the one case that
// sampler got right, so a burn alone would not have caught any of this.
//
// The truth lies between two readings, each of which misses it on a known side:
//
//   - below, what the bursts took by the target's own thread clock. It leaves
//     out the way into and out of each sleep.
//   - above, sum_exec_runtime from /proc/<pid>/schedstat, the nanosecond form
//     of the utime+stime every `top` shows. The kernel starts a slice's clock
//     before the switch: by 14µs when the thread woke an idle CPU and 2µs
//     otherwise (arm64 VM, 7.3, ktime less se.exec_start at both ends of a
//     slice). The axis starts at the switch.
//
// The target is a C program of one thread. This process was its own target
// once, and its runtime's threads, which make most of its slices, put /proc a
// sixth above the axis at the quiet point.
func checkCPUAccuracy(g *grader, _ int) {
	const axis = "cpu"
	dir, err := os.MkdirTemp("", "ptop-selftest-cpu-")
	if err != nil {
		g.broken(axis, "a scratch directory", err)
		return
	}
	defer os.RemoveAll(dir)
	bin, err := buildC(dir, "cpuburn", cpuBurnSource, []string{"-O2"})
	if err != nil {
		g.broken(axis, "the target", err)
		return
	}
	cmd := exec.Command(bin)
	in, err := cmd.StdinPipe()
	if err != nil {
		g.broken(axis, "the target", err)
		return
	}
	out, err := cmd.StdoutPipe()
	if err == nil {
		err = cmd.Start()
	}
	if err != nil {
		g.broken(axis, "the target", err)
		return
	}
	defer func() { _ = in.Close(); _ = cmd.Wait() }()
	lines := bufio.NewReader(out)
	run := func(busy time.Duration, rounds int) (burned time.Duration, err error) {
		if _, err = fmt.Fprintln(in, busy.Microseconds(), rounds); err != nil {
			return 0, err
		}
		_, err = fmt.Fscan(lines, (*int64)(&burned))
		return burned, err
	}

	t, err := bpf.OpenCPUTracer(bpf.TargetPID(cmd.Process.Pid))
	if err != nil {
		g.broken(axis, "on-CPU time", fmt.Errorf("OpenCPUTracer: %w", err))
		return
	}
	defer t.Close()
	// The axis knows a thread from its first switch-out on.
	if _, err := run(0, 3); err != nil {
		g.broken(axis, "the target", err)
		return
	}
	// Both, with the target blocked: neither has a slice open.
	read := func() (seen, proc time.Duration, err error) {
		time.Sleep(20 * time.Millisecond)
		ns, err := t.OnCPUNanos()
		if err != nil {
			return 0, 0, err
		}
		b, err := os.ReadFile(fmt.Sprintf("/proc/%d/schedstat", cmd.Process.Pid))
		if err != nil {
			return 0, 0, err
		}
		_, err = fmt.Fscan(strings.NewReader(string(b)), (*int64)(&proc))
		return time.Duration(ns), proc, err
	}
	for _, p := range []struct {
		name string
		busy time.Duration // out of every 10ms
	}{
		{"quiet", 250 * time.Microsecond},   // ~2.5% of a core
		{"busier", 2500 * time.Microsecond}, // ~25% of a core
	} {
		claim := fmt.Sprintf("on-CPU, %s duty cycle (%v of every 10ms)", p.name, p.busy)
		seen0, proc0, err := read()
		if err != nil {
			g.broken(axis, claim, err)
			continue
		}
		burned, err := run(p.busy, 300)
		if err != nil {
			g.broken(axis, claim, err)
			return
		}
		seen, proc, err := read()
		if err != nil {
			g.broken(axis, claim, err)
			continue
		}
		seen, proc = seen-seen0, proc-proc0
		const us = time.Microsecond
		slack := proc / 100
		g.check(axis, claim, seen >= burned-slack && seen <= proc+slack,
			fmt.Sprintf("%v (its own clock) to %v (/proc schedstat), ±1%%", burned.Round(100*us), proc.Round(100*us)), seen.Round(100*us).String())
		// The bounds grade it only while they are close.
		g.check(axis, "the two bounds are close, "+p.name, burned <= proc && burned >= proc/100*70, "70% to 100%",
			fmt.Sprintf("%d%%", 100*burned/proc))
	}
}
