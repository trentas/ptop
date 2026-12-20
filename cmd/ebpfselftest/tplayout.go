//go:build linux && ebpf

package main

import (
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/trentas/ptop/internal/bpf"
	"github.com/trentas/ptop/pkg/collector"
)

// ─── tplayout: each tracepoint's record, where this kernel lays it out (#210) ──
//
// A tracepoint program reads the event's record at offsets fixed when it was
// compiled, and a record can move between kernels. sched_process_fork's did
// in 6.16: until 6.15 child_pid sat at offset 44, and the lifecycle program
// read it at 20 on every kernel, so before 6.16 a child's pid was four bytes
// of its parent's name. Each program is now checked against the event's
// format before it loads, and the fork program reads child_pid through
// CO-RE. This case grades:
//
//   - every tracepoint program's layout is this kernel's, and the format
//     reader agrees with the kernel's BTF, field by field, for each event the
//     BTF records under its own name: the check graded against a second
//     description of the same kernel;
//   - the fork program names each planted child by its pid;
//   - a field planted at another offset (bpf.MislayTracepointForSelftest)
//     fails a probe that needs the event, naming the field and both offsets;
//     moves the network probe's bytes to its kprobes, partial; and leaves the
//     lifecycle probe partial without the event it can do without. --caps
//     says each beforehand. Each control, the field where it is, passes.

// procKindFork is PROC_FORK in programs/proc.bpf.c.
const procKindFork = 0

const tpForks = 5 // children planted

func checkTracepointLayouts(g *grader, pid int) {
	caps := bpf.MeasureAttachPoints()
	switch {
	case caps.Err != "":
		g.broken("tplayout", "check the attach points", errors.New(caps.Err))
		return
	case caps.TracepointsErr != "":
		g.broken("tplayout", "check the tracepoint layouts", errors.New(caps.TracepointsErr))
		return
	}
	n, fork := 0, bpf.AttachVerdict{}
	var refused []string
	for _, v := range caps.Verdicts {
		if v.Kind != bpf.AttachKindTracepoint || v.Absent {
			continue
		}
		n++
		if v.Refused != "" {
			refused = append(refused, fmt.Sprintf("%s %s: %s", v.Collector, v.Point(), v.Refused))
		}
		if v.Point() == "sched:sched_process_fork" {
			fork = v
		}
	}
	g.check("tplayout", "every tracepoint program reads its record where this kernel lays it out",
		n >= 20 && len(refused) == 0, "0 refused, of at least 20", fmt.Sprintf("%d refused of %d %v", len(refused), n, refused))
	g.check("tplayout", "the fork program reads its record through CO-RE, relocated to this kernel",
		fork.Relocated && fork.Refused == "", "relocated, not refused", fmt.Sprintf("relocated %v, refused %q", fork.Relocated, fork.Refused))

	compared, mismatches, err := bpf.TracepointFormatsAgainstBTFForSelftest()
	if err != nil {
		g.broken("tplayout", "read the formats and the kernel's BTF", err)
	} else {
		g.check("tplayout", "each format file agrees with the kernel's BTF record of its event, field by field",
			len(compared) >= 8 && len(mismatches) == 0, "at least 8 events, 0 fields apart",
			fmt.Sprintf("%d events, %d apart %v", len(compared), len(mismatches), mismatches))
	}

	plantedForks(g, pid)
	mislaidRequired(g, pid)
	mislaidByteLane(g, pid)
	mislaidOptional(g, pid)
}

// plantedForks forks children and grades that the fork program named each by
// its pid. Before 6.16, the program as it was read 0 for most.
func plantedForks(g *grader, pid int) {
	t, err := bpf.OpenProcTracer(pid)
	if err != nil {
		g.broken("tplayout", "attach the lifecycle tracer", err)
		return
	}
	var mu sync.Mutex
	forked := map[int32]bool{}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			rec, err := t.Next()
			if err != nil {
				return
			}
			if rec.Kind == procKindFork {
				mu.Lock()
				forked[rec.PID] = true
				mu.Unlock()
			}
		}
	}()
	var planted []int
	for range tpForks {
		cmd := exec.Command("/bin/true")
		if err := cmd.Run(); err != nil {
			g.broken("tplayout", "plant a child", err)
			_ = t.Close()
			<-done
			return
		}
		planted = append(planted, cmd.Process.Pid)
	}
	time.Sleep(300 * time.Millisecond)
	_ = t.Close()
	<-done
	seen := 0
	mu.Lock()
	for _, p := range planted {
		if forked[int32(p)] {
			seen++
		}
	}
	mu.Unlock()
	g.check("tplayout", "each planted child is named by its pid at its fork",
		seen == tpForks, fmt.Sprintf("%d of %d", tpForks, tpForks), fmt.Sprintf("%d of %d %v", seen, tpForks, planted))
}

// soloProbe returns the probe of a Set that runs only that subsystem.
func soloProbe(pid int, subsystem string) collector.ProbeStatus {
	s := collector.NewSet(collector.SetConfig{PID: pid, Disable: onlySubsystems(subsystem)})
	defer s.Stop()
	return probeState(s.Probes(), subsystem)
}

// verdictFor is --caps's verdict on one collector's tracepoint.
func verdictFor(caps *bpf.AttachOutlook, collectorName, point string) bpf.AttachVerdict {
	for _, v := range caps.Verdicts {
		if v.Kind == bpf.AttachKindTracepoint && v.Collector == collectorName && v.Point() == point {
			return v
		}
	}
	return bpf.AttachVerdict{}
}

// mislaidRequired: sched_switch's prev_pid planted at 28. The cpu probe
// needs the event, so it fails, naming the field.
func mislaidRequired(g *grader, pid int) {
	const want = "tracepoint sched:sched_switch refused: the program reads prev_pid at offset 24 (4 bytes), and this kernel has it at offset 28 (4 bytes)"
	restore := bpf.MislayTracepointForSelftest("sched", "sched_switch", "prev_pid", 28)
	t, err := bpf.OpenCPUTracer(bpf.TargetPID(pid))
	if err == nil {
		_ = t.Close()
	}
	caps := verdictFor(bpf.MeasureAttachPoints(), "cpu", "sched:sched_switch")
	restore()
	g.check("tplayout", "a field that moved refuses a program its probe needs, naming the field and both offsets",
		err != nil && strings.Contains(err.Error(), want), want, fmt.Sprint(err))
	g.check("tplayout", "--caps says so before anything loads",
		caps.Required && strings.Contains(caps.Refused, "offset 28"), "required, refused at offset 28",
		fmt.Sprintf("required %v, refused %q", caps.Required, caps.Refused))

	t, err = bpf.OpenCPUTracer(bpf.TargetPID(pid))
	if err == nil {
		_ = t.Close()
	}
	g.check("tplayout", "control: the field where it is, the cpu probe loads", err == nil, "no error", fmt.Sprint(err))
}

// mislaidByteLane: sock_send_length's ret planted at 24. The kprobes stand in
// for the tracepoints, so the network probe runs on them, partial.
func mislaidByteLane(g *grader, pid int) {
	const want = "tracepoint sock:sock_send_length refused (the program reads ret at offset 20 (4 bytes), and this kernel has it at offset 24 (4 bytes))"
	if bpf.NetKprobeLaneForced() {
		g.skip("tplayout", "a byte tracepoint refused moves the network probe to its kprobes",
			"this build skips the byte tracepoints (forceNetKprobeLane)")
		return
	}
	restore := bpf.MislayTracepointForSelftest("sock", "sock_send_length", "ret", 24)
	t, err := bpf.OpenNetTracer(bpf.TargetPID(pid))
	var lane string
	var gaps []string
	if err == nil {
		lane, gaps = t.ByteLane, t.Gaps
		_ = t.Close()
	}
	st := soloProbe(pid, collector.SubsystemNetwork)
	caps := bpf.MeasureAttachPoints()
	restore()
	if err != nil {
		g.broken("tplayout", "attach the network tracer with a byte tracepoint refused", err)
		return
	}
	g.check("tplayout", "a byte tracepoint refused moves the network probe's bytes to its kprobes, saying why",
		lane == bpf.NetByteLaneKprobe && len(gaps) > 0 && strings.Contains(gaps[0], want),
		fmt.Sprintf("%s, %q", bpf.NetByteLaneKprobe, want), fmt.Sprintf("%s, %q", lane, gaps))
	g.check("tplayout", "the network probe is partial, with that gap",
		st.State == collector.ProbePartial && strings.Contains(st.Detail, want), "partial",
		fmt.Sprintf("%s %q", st.State, st.Detail))
	v := verdictFor(caps, "network", "sock:sock_send_length")
	g.check("tplayout", "--caps predicts the kprobe lane",
		caps.NetKprobeLane && strings.Contains(v.Refused, "offset 24"), "kprobe lane, sock_send_length refused",
		fmt.Sprintf("kprobe lane %v, refused %q", caps.NetKprobeLane, v.Refused))

	t, err = bpf.OpenNetTracer(bpf.TargetPID(pid))
	if err == nil {
		lane = t.ByteLane
		_ = t.Close()
	}
	g.check("tplayout", "control: the field where it is, bytes on the tracepoints",
		err == nil && lane == bpf.NetByteLaneTracepoint, bpf.NetByteLaneTracepoint, fmt.Sprintf("%s %v", lane, err))
}

// mislaidOptional: mark_victim's pid planted at 12. The lifecycle probe runs
// without the OOM victim, partial, saying what it does not see.
func mislaidOptional(g *grader, pid int) {
	const want = "oom:mark_victim not attached, so no OOM victim is named (refused: the program reads pid at offset 8 (4 bytes), and this kernel has it at offset 12 (4 bytes))"
	restore := bpf.MislayTracepointForSelftest("oom", "mark_victim", "pid", 12)
	st := soloProbe(pid, collector.SubsystemLifecycle)
	caps := verdictFor(bpf.MeasureAttachPoints(), "lifecycle", "oom:mark_victim")
	restore()
	g.check("tplayout", "an event the probe can do without, refused, leaves it partial, saying what it does not see",
		st.State == collector.ProbePartial && strings.Contains(st.Detail, want), fmt.Sprintf("partial, %q", want),
		fmt.Sprintf("%s %q", st.State, st.Detail))
	g.check("tplayout", "--caps says so, as a gap",
		!caps.Required && strings.Contains(caps.Refused, "offset 12"), "optional, refused at offset 12",
		fmt.Sprintf("required %v, refused %q", caps.Required, caps.Refused))

	st = soloProbe(pid, collector.SubsystemLifecycle)
	g.check("tplayout", "control: the field where it is, the lifecycle probe is active",
		st.State == collector.ProbeActive, "active", fmt.Sprintf("%s %q", st.State, st.Detail))
}
