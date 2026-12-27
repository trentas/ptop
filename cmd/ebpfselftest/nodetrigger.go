//go:build linux && ebpf

package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/trentas/ptop/internal/bpf"
	"github.com/trentas/ptop/internal/node"
	"github.com/trentas/ptop/internal/serve"
	"github.com/trentas/ptop/pkg/collector"
	pb "github.com/trentas/ptop/pkg/streampb"
)

// ─── nodetrigger: a condition, and the evidence kept when it happens (#235) ─
//
// Every condition is armed on one pod, which then plants each of them once,
// one at a time. Each has to fire the triggers that wait for it and no other.
// A second pod does the same with one trigger armed for what it never does.
// The ring is small and a flood goes through it after each round, so that a
// window is there only if it was kept.

const (
	nodeTrigPeer    = "nodetrigger:"
	trigCapturePeer = "nodetrigger-capture"
	trigCapture     = 3 // seconds
)

func checkNodeTrigger(g *grader, _ int) {
	const axis = "nodetrigger"
	broken := func(what string, err error) { g.broken(axis, what, err) }
	ctrl, err := os.ReadFile("/sys/fs/cgroup/cgroup.subtree_control")
	if err != nil || !hasField(string(ctrl), "memory") {
		g.skip(axis, "triggers armed on a pod by cgroup", "no cgroup v2 hierarchy whose children have the memory controller")
		return
	}
	base := fmt.Sprintf("/sys/fs/cgroup/ptop-selftest-nodetrigger-%d", os.Getpid())
	// The pods' uids are this run's own: another's events would match them.
	pod := nodePod{base: base, uid: fmt.Sprintf("%08x-6a0e-4d19-9b43-c8e2f05d71aa", os.Getpid()), cid: strings.Repeat("c0ffee12", 8), name: "api-1"}
	greedy := pod
	greedy.cid = strings.Repeat("5eed5eed", 8)
	other := nodePod{base: base, uid: fmt.Sprintf("%08x-7777-4666-8555-444433332222", os.Getpid()), cid: strings.Repeat("76543210", 8), name: "other"}
	defer removeCgroups(base)
	defer other.rmdir()
	defer removeCgroups(greedy.dir(), pod.dir(), pod.slice())
	if err := failCgroups(base, pod, greedy, other); err != nil {
		broken("the pods' cgroups", err)
		return
	}
	resets, err := net.Listen("tcp4", nodeFailAddr+":0")
	if err != nil {
		broken("the peer that resets", err)
		return
	}
	defer resets.Close()
	go func() {
		for {
			c, err := resets.Accept()
			if err != nil {
				return
			}
			_, _ = c.Read(make([]byte, 4))
			_ = c.(*net.TCPConn).SetLinger(0)
			_ = c.Close()
		}
	}()
	exe, err := os.Executable()
	if err != nil {
		broken("this program", err)
		return
	}
	rec, err := node.Start(node.Options{
		Budget: noBudget, Watch: bpf.NodeOptions{Core: true, Failures: true},
		RingBytes: node.MinRingBytes, FailureRingBytes: node.MinRingBytes,
		CaptureCommand: []string{"/usr/bin/env", peerEnv + "=" + trigCapturePeer, exe},
	})
	if err != nil {
		broken("start the recorder", err)
		return
	}
	defer rec.Close()
	start := func(p nodePod) (*runningPod, error) {
		cg, err := os.Open(p.dir())
		if err != nil {
			return nil, err
		}
		defer cg.Close()
		cmd := peerCmd(nodeTrigPeer + strconv.Itoa(resets.Addr().(*net.TCPAddr).Port))
		cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: int(cg.Fd())}
		in, err := cmd.StdinPipe()
		if err != nil {
			return nil, err
		}
		out, err := cmd.StdoutPipe()
		if err != nil {
			return nil, err
		}
		if err := cmd.Start(); err != nil {
			return nil, err
		}
		return &runningPod{cmd: cmd, in: in, out: bufio.NewReader(out)}, nil
	}
	run, err := start(pod)
	if err != nil {
		broken("the pod", err)
		return
	}
	defer run.stop()
	bystander, err := start(other)
	if err != nil {
		broken("the other pod", err)
		return
	}
	defer bystander.stop()

	// The triggers.
	names := map[uint64]string{}
	ok := true
	arm := func(name string, p nodePod, t *pb.NodeTrigger) {
		t.Scope, t.TtlSeconds = &pb.NodeTrigger_PodUid{PodUid: p.uid}, 600
		t.PreSeconds = proto.Uint32(120)
		if t.PostSeconds == nil {
			t.PostSeconds = proto.Uint32(1)
		}
		if t.CooldownSeconds == nil {
			t.CooldownSeconds = proto.Uint32(600)
		}
		id, err := rec.Arm(&pb.ArmRequest{Trigger: t})
		if err != nil {
			broken("arm "+name, err)
			ok = false
			return
		}
		names[id] = name
	}
	const (
		exit    = pb.NodeTriggerKind_NODE_TRIGGER_KIND_EXIT
		sig     = pb.NodeTriggerKind_NODE_TRIGGER_KIND_SIGNAL_RECEIVED
		oom     = pb.NodeTriggerKind_NODE_TRIGGER_KIND_OOM_KILL
		connect = pb.NodeTriggerKind_NODE_TRIGGER_KIND_CONNECT_FAILURE
		reset   = pb.NodeTriggerKind_NODE_TRIGGER_KIND_RESET_RECEIVED
	)
	capture := &pb.NodeTriggerCapture{Seconds: trigCapture, Probes: []string{"cpu", "network"}}
	arm("code", pod, &pb.NodeTrigger{Kind: exit, ExitCause: pb.NodeExitCause_NODE_EXIT_CAUSE_NONZERO, MaxFires: 2, CooldownSeconds: proto.Uint32(0), PostSeconds: proto.Uint32(3), Capture: capture})
	arm("killed", pod, &pb.NodeTrigger{Kind: exit, ExitCause: pb.NodeExitCause_NODE_EXIT_CAUSE_SIGNAL, Signal: "SIGTERM"})
	arm("oom-exit", pod, &pb.NodeTrigger{Kind: exit, ExitCause: pb.NodeExitCause_NODE_EXIT_CAUSE_OOM})
	arm("hup", pod, &pb.NodeTrigger{Kind: sig, Signal: "SIGHUP", Capture: capture})
	arm("oom", pod, &pb.NodeTrigger{Kind: oom})
	arm("refused", pod, &pb.NodeTrigger{Kind: connect, ConnectFailure: pb.NodeConnectFailureKind_NODE_CONNECT_FAILURE_KIND_REFUSED, Capture: capture})
	arm("reset", pod, &pb.NodeTrigger{Kind: reset, ResetPhase: pb.NodeResetPhase_NODE_RESET_PHASE_ESTABLISHED})
	arm("never", pod, &pb.NodeTrigger{Kind: connect, ConnectFailure: pb.NodeConnectFailureKind_NODE_CONNECT_FAILURE_KIND_TIMEOUT})
	arm("elsewhere", other, &pb.NodeTrigger{Kind: exit, ExitCause: pb.NodeExitCause_NODE_EXIT_CAUSE_ANY})
	if !ok {
		return
	}

	// Who watches gets each fire as it happens, and again once it is whole.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sent := make(chan *pb.NodeTriggerFire, 100)
	go func() {
		_ = rec.WatchFires(ctx, 0, func(f *pb.NodeTriggerFire) error { sent <- f; return nil })
	}()
	whole := map[string][]*pb.NodeTriggerFire{}
	early := 0
	collect := func(n int, within time.Duration) []string {
		var fired []string
		for end := time.After(within); ; {
			ready := 0
			for _, fs := range whole {
				ready += len(fs)
			}
			if ready >= n {
				slices.Sort(fired)
				return fired
			}
			select {
			case f := <-sent:
				if name := names[f.TriggerId]; f.Ready {
					whole[name] = append(whole[name], f)
					fired = append(fired, name)
				} else {
					early++
				}
			case <-end:
				slices.Sort(fired)
				return fired
			}
		}
	}
	tell := func(p *runningPod, what string) error {
		if _, err := fmt.Fprintln(p.in, what); err != nil {
			return err
		}
		_, err := p.line()
		return err
	}
	// Execs of the selftest's, no pod's: enough to turn the ring over.
	flood := func() error {
		for range 600 {
			if err := exec.Command("/bin/true").Run(); err != nil {
				return err
			}
		}
		return nil
	}
	expect := 0
	for _, step := range []struct {
		what  string
		do    func() error
		fires string
	}{
		{"an exit with code 0 and a death by SIGUSR1", func() error { return errors.Join(tell(run, "sh exit 0"), tell(run, "sh kill -USR1 $$")) }, "[]"},
		{"three exits with code 7", func() error {
			return errors.Join(tell(run, "sh exit 7"), tell(run, "sh exit 7"), tell(run, "sh exit 7"))
		}, "[code code]"},
		{"a death by SIGTERM", func() error { return tell(run, "sh kill -TERM $$") }, "[killed]"},
		{"a reset connection", func() error { return tell(run, "reset") }, "[reset]"},
		{"a refused connect", func() error { return tell(run, "refused") }, "[refused]"},
		{"a SIGHUP the pod's program handles", func() error { return run.cmd.Process.Signal(syscall.SIGHUP) }, "[hup]"},
		{"an OOM kill", func() error { _, err := failOOM(greedy); return err }, "[oom oom-exit]"},
		{"the other pod's refused connect and SIGHUP", func() error {
			return errors.Join(tell(bystander, "refused"), bystander.cmd.Process.Signal(syscall.SIGHUP))
		}, "[]"},
	} {
		n := len(strings.Fields(strings.Trim(step.fires, "[]")))
		want, within := expect+n, 20*time.Second
		if n == 0 { // wait for one that must not come: a counted failure is looked at once a second
			want, within = expect+1, 2500*time.Millisecond
		}
		expect += n
		if err := step.do(); err != nil {
			broken(step.what, err)
			return
		}
		if n > 0 {
			if err := flood(); err != nil {
				broken("a flood", err)
				return
			}
		}
		got := fmt.Sprint(collect(want, within))
		g.check(axis, step.what+" fires what waits for it alone", got == step.fires, step.fires, got)
	}
	g.check(axis, "each fire is sent as it happens too", early == expect, strconv.Itoa(expect), strconv.Itoa(early))

	// The evidence.
	one := func(name string) *pb.NodeTriggerFire {
		if len(whole[name]) == 0 {
			return &pb.NodeTriggerFire{}
		}
		return whole[name][0]
	}
	f := one("code")
	h, events, err := nodeDump(rec, &pb.DumpRequest{FireId: f.FireId})
	if err != nil {
		broken("the kept window", err)
		return
	}
	execs, sevens, strangers := 0, 0, 0
	for _, e := range events {
		if e.Owner.PodUid != pod.uid && e.Owner.Attribution != pb.NodeAttribution_NODE_ATTRIBUTION_UNRESOLVED {
			strangers++
		}
		switch x := e.GetExit(); {
		case e.GetExec() != nil && strings.HasSuffix(e.GetExec().Path, "/sh"):
			execs++
		case x != nil && x.Status.GetStatus() == 7:
			sevens++
		}
	}
	// Two programs came before the fire, and two of the three after it.
	const want = "5 sh, 3 code 7, 0 of others"
	got := fmt.Sprintf("%d sh, %d code 7, %d of others", execs, sevens, strangers)
	g.check(axis, "the window of the first code 7 holds what came before and after", got == want, want, got)
	// The flood was over before that window was: its own reach is the ring's at
	// the fire.
	reach := f.Event.GetTime().AsTime().Sub(h.CoveredFrom.AsTime())
	g.check(axis, "it reaches back as far as the ring did when it fired", reach > 0, "before the fire", fmt.Sprintf("%v before it", reach))
	g.check(axis, "its header counts them", h.Events == uint64(len(events)) && h.Events > 0, strconv.Itoa(len(events)), strconv.FormatUint(h.Events, 10))
	_, now, err := nodeDump(rec, &pb.DumpRequest{PodUids: []string{pod.uid}})
	left := 0
	for _, e := range now {
		if e.GetExec() != nil && strings.HasSuffix(e.GetExec().Path, "/sh") {
			left++
		}
	}
	g.check(axis, "the ring itself no longer has them", err == nil && left == 0, "0 sh", fmt.Sprintf("%d sh", left))
	// By the SIGTERM the ring had turned over, and its window says so.
	k := one("killed").Window
	g.check(axis, "a window the ring no longer reached back to says since when it is whole",
		k != nil && !k.Complete && k.CoveredFrom.AsTime().After(h.CoveredFrom.AsTime().Add(time.Millisecond)),
		"incomplete, covered since the flood", fmt.Sprintf("complete %v, covered %v later than the first", k.GetComplete(),
			k.GetCoveredFrom().AsTime().Sub(h.CoveredFrom.AsTime())))
	refused := one("refused")
	n := uint64(0)
	_, events, _ = nodeDump(rec, &pb.DumpRequest{FireId: refused.FireId, Kinds: []pb.NodeEventKind{pb.NodeEventKind_NODE_EVENT_KIND_CONNECT_FAILURE}})
	for _, e := range events {
		n += e.Counted.GetCount()
	}
	g.check(axis, "a counted failure is in its window once", n == trigRefusals, strconv.Itoa(trigRefusals), strconv.FormatUint(n, 10))

	// The captures.
	hup := one("hup")
	r := hup.Report
	pid := run.cmd.Process.Pid
	cpu := r.GetCpu().GetUsagePct().GetMean()
	g.check(axis, "the SIGHUP's capture is of the process, which burns a CPU",
		hup.Capture == pb.NodeCaptureOutcome_NODE_CAPTURE_OUTCOME_DONE && r.GetTarget().GetPid() == int32(pid) && cpu > 50,
		fmt.Sprintf("DONE, pid %d, over 50%%", pid), fmt.Sprintf("%s, pid %d, %.0f%% %s", captureSay(hup), r.GetTarget().GetPid(), cpu, hup.CaptureDetail))
	r = refused.Report
	g.check(axis, "the refused connect's, which names no process, is of its cgroup",
		refused.Capture == pb.NodeCaptureOutcome_NODE_CAPTURE_OUTCOME_DONE && strings.HasSuffix(r.GetTarget().GetCgroupPath(), pod.cid+".scope"),
		"DONE, …"+pod.cid[:8]+"….scope", fmt.Sprintf("%s, %s %s", captureSay(refused), r.GetTarget().GetCgroupPath(), refused.CaptureDetail))
	gone := one("code")
	g.check(axis, "an exit's is skipped: the process is gone", gone.Capture == pb.NodeCaptureOutcome_NODE_CAPTURE_OUTCOME_SKIPPED_PROCESS_GONE,
		"SKIPPED_PROCESS_GONE", captureSay(gone))
	l := rec.ListTriggers()
	exhausted := ""
	for _, s := range l.Triggers {
		if s.Exhausted {
			exhausted += names[s.TriggerId] + ":" + strconv.Itoa(int(s.Fires)) + " "
		}
	}
	// max_fires is 3 for the rest, and their cool-down outlasts the case.
	g.check(axis, "the list has all of them, and the one that is spent", len(l.Triggers) == 9 && exhausted == "code:2 ", "9, code:2", fmt.Sprintf("%d, %s", len(l.Triggers), exhausted))

	checkTriggerLimits(g, axis, pod, run, tell)
	checkTriggerThrottled(g, axis)
}

// checkTriggerThrottled: a pod held to a fifth of a CPU that wants a whole one
// is throttled in every period, and one that sleeps under the same quota in none.
func checkTriggerThrottled(g *grader, axis string) {
	broken := func(what string, err error) { g.broken(axis, what, err) }
	if ctrl, err := os.ReadFile("/sys/fs/cgroup/cgroup.subtree_control"); err != nil || !hasField(string(ctrl), "cpu") {
		g.skip(axis, "a pod throttled at its CPU limit", "the cpu controller is not handed to /sys/fs/cgroup's children")
		return
	}
	base := fmt.Sprintf("/sys/fs/cgroup/ptop-selftest-throttled-%d", os.Getpid())
	busy := nodePod{base: base, uid: fmt.Sprintf("%08x-0235-4d19-9b43-c8e2f05d71aa", os.Getpid()), cid: strings.Repeat("0235b001", 8)}
	idle := nodePod{base: base, uid: fmt.Sprintf("%08x-0235-4d19-9b43-c8e2f05d71bb", os.Getpid()), cid: strings.Repeat("0235b002", 8)}
	free := nodePod{base: base, uid: fmt.Sprintf("%08x-0235-4d19-9b43-c8e2f05d71cc", os.Getpid()), cid: strings.Repeat("0235b003", 8)}
	defer removeCgroups(busy.dir(), busy.slice(), idle.dir(), idle.slice(), free.dir(), free.slice(), base)
	for _, p := range []nodePod{busy, idle, free} {
		if err := p.mkdir(); err != nil {
			broken("the pods' cgroups", err)
			return
		}
	}
	for _, d := range []string{base, busy.slice(), idle.slice(), free.slice()} {
		if err := os.WriteFile(filepath.Join(d, "cgroup.subtree_control"), []byte("+cpu"), 0); err != nil {
			broken("the cpu controller of the pods", err)
			return
		}
	}
	for _, p := range []nodePod{busy, idle} {
		if err := os.WriteFile(filepath.Join(p.dir(), "cpu.max"), []byte(saturationQuota), 0); err != nil {
			broken("a CPU limit", err)
			return
		}
		what := "burn"
		if p == idle {
			what = "napper"
		}
		cg, err := os.Open(p.dir())
		if err != nil {
			broken("a pod", err)
			return
		}
		cmd := peerCmd(what)
		cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: int(cg.Fd())}
		err = cmd.Start()
		_ = cg.Close()
		if err != nil {
			broken("a pod's program", err)
			return
		}
		defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	}
	rec, err := node.Start(node.Options{Budget: noBudget, Watch: bpf.NodeOptions{Core: true}})
	if err != nil {
		broken("start a recorder", err)
		return
	}
	defer rec.Close()
	arm := func(p nodePod) (uint64, error) {
		return rec.Arm(&pb.ArmRequest{Trigger: &pb.NodeTrigger{
			Kind: pb.NodeTriggerKind_NODE_TRIGGER_KIND_THROTTLED, Scope: &pb.NodeTrigger_PodUid{PodUid: p.uid}, ThrottledPercent: 80,
			TtlSeconds: 600, MaxFires: 1, PostSeconds: proto.Uint32(0),
		}})
	}
	_, err = arm(free)
	var no *node.Refusal
	g.check(axis, "a throttled trigger on a pod with no CPU limit is refused", errors.As(err, &no) && no.Reason == "INVALID_PARAMETER", "INVALID_PARAMETER", fmt.Sprint(err))
	want, err := arm(busy)
	if err == nil {
		_, err = arm(idle)
	}
	if err != nil {
		broken("arm on a throttled pod", err)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	var fires []*pb.NodeTriggerFire
	_ = rec.WatchFires(ctx, 0, func(f *pb.NodeTriggerFire) error {
		if f.Ready {
			fires = append(fires, f)
		}
		return nil
	})
	if len(fires) == 0 {
		g.check(axis, "a pod that burns at its CPU limit is throttled", false, "1 fire", "none in 8s")
		return
	}
	f := fires[0]
	t := f.Event.GetThrottled()
	share := 100 * float64(t.GetThrottledPeriods()) / float64(max(t.GetPeriods(), 1))
	perPeriod := time.Duration(t.GetThrottledNs() / max(t.GetPeriods(), 1))
	g.check(axis, "a pod that burns at its CPU limit is throttled, in its container's cgroup",
		f.TriggerId == want && f.Event.Owner.GetContainerId() == busy.cid && t.GetPeriods() >= 20 && share >= 80 && within(float64(perPeriod), float64(80*time.Millisecond), 0.25),
		"20 periods or more, 80% of them or more, about 80ms of each", fmt.Sprintf("%d periods, %.0f%%, %v of each", t.GetPeriods(), share, perPeriod))
	g.check(axis, "one that sleeps under the same limit is not", len(fires) == 1, "1 fire", strconv.Itoa(len(fires)))
}

// checkTriggerLimits: a class lent to a trigger and taken back, a TTL, and a
// capture there is no room for.
func checkTriggerLimits(g *grader, axis string, pod nodePod, run *runningPod, tell func(*runningPod, string) error) {
	budget := noBudget
	budget.MaxMemoryBytes = 128 << 20 // the class fits; this process and a capture do not
	rec, err := node.Start(node.Options{Budget: budget, Watch: bpf.NodeOptions{Core: true}, FailureRingBytes: node.MinRingBytes, RingBytes: node.MinRingBytes})
	if err != nil {
		g.broken(axis, "start a recorder without the failures", err)
		return
	}
	defer rec.Close()
	time.Sleep(1500 * time.Millisecond) // the budget's first reading
	t := &pb.NodeTrigger{
		Kind: pb.NodeTriggerKind_NODE_TRIGGER_KIND_CONNECT_FAILURE, ConnectFailure: pb.NodeConnectFailureKind_NODE_CONNECT_FAILURE_KIND_ANY,
		Scope: &pb.NodeTrigger_PodUid{PodUid: pod.uid}, TtlSeconds: 6, CooldownSeconds: proto.Uint32(600), PostSeconds: proto.Uint32(0),
		Capture: &pb.NodeTriggerCapture{Seconds: 1},
	}
	_, err = rec.Arm(&pb.ArmRequest{Trigger: t})
	var no *node.Refusal
	g.check(axis, "a condition whose class is off is refused", errors.As(err, &no) && no.Reason == "COLLECTOR_OFF", "COLLECTOR_OFF", fmt.Sprint(err))
	t.EnableCollectors = true
	if _, err := rec.Arm(&pb.ArmRequest{Trigger: t}); err != nil {
		g.broken(axis, "arm with the class turned on", err)
		return
	}
	armed := time.Now()
	if err := tell(run, "refused"); err != nil {
		g.broken(axis, "a refused connect", err)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	var fire *pb.NodeTriggerFire
	_ = rec.WatchFires(ctx, 0, func(f *pb.NodeTriggerFire) error {
		if fire = f; f.Ready {
			cancel()
		}
		return nil
	})
	g.check(axis, "with the class turned on it fires, and says there was no room for the capture",
		fire.GetReady() && fire.Capture == pb.NodeCaptureOutcome_NODE_CAPTURE_OUTCOME_SKIPPED_BUDGET, "ready, SKIPPED_BUDGET",
		fmt.Sprintf("ready %v, %s %s", fire.GetReady(), captureSay(fire), fire.GetCaptureDetail()))
	on := failureClass(rec)
	time.Sleep(time.Until(armed.Add(7500 * time.Millisecond)))
	g.check(axis, "past its TTL the trigger is gone, and the class off again",
		on == "on" && len(rec.ListTriggers().Triggers) == 0 && failureClass(rec) == "DISABLED", "on, 0 armed, DISABLED",
		fmt.Sprintf("%s, %d armed, %s", on, len(rec.ListTriggers().Triggers), failureClass(rec)))
}

func failureClass(rec *node.Recorder) string {
	s, err := rec.Summarize(context.Background(), &pb.SummarizeRequest{CgroupIds: []uint64{1}})
	if err != nil || len(s.Workloads) == 0 {
		return fmt.Sprint(err)
	}
	c := failCount(s.Workloads[0], pb.NodeEventKind_NODE_EVENT_KIND_OOM_KILL)
	if c.Absence == pb.NodeCountAbsence_NODE_COUNT_ABSENCE_DISABLED {
		return "DISABLED"
	}
	return "on"
}

func captureSay(f *pb.NodeTriggerFire) string {
	return strings.TrimPrefix(f.GetCapture().String(), "NODE_CAPTURE_OUTCOME_")
}

const trigRefusals = 4

// runNodeTrigger is a pod's program: it burns a CPU, and plants what it is
// told to, a line at a time.
func runNodeTrigger(port string) {
	hups := make(chan os.Signal, 1)
	signal.Notify(hups, syscall.SIGHUP)
	go func() {
		for x := 1; ; x++ {
			_ = x * x
		}
	}()
	reset, _ := strconv.Atoi(port)
	in := bufio.NewReader(os.Stdin)
	for {
		line, err := in.ReadString('\n')
		if err != nil {
			os.Exit(0)
		}
		what, arg, _ := strings.Cut(strings.TrimSpace(line), " ")
		switch what {
		case "sh":
			_ = exec.Command("/bin/sh", "-c", arg).Run() // its code is the plant
		case "refused":
			for range trigRefusals {
				err = plantConnect(1, unix.ECONNREFUSED)
			}
		case "reset":
			err = plantConnect(reset, unix.ECONNRESET)
		}
		if err != nil {
			fmt.Println("error:", err)
			continue
		}
		fmt.Println("done")
	}
}

// plantConnect connects to the peer, and wants an error of it: at the connect,
// or at the read that follows.
func plantConnect(port int, want error) (err error) {
	quietThread(func() {
		fd, e := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
		if e != nil {
			err = e
			return
		}
		defer unix.Close(fd)
		if e = unix.Connect(fd, &unix.SockaddrInet4{Port: port, Addr: [4]byte{127, 0, 0, 32}}); e == nil {
			_, _ = unix.Write(fd, []byte("x"))
			_, e = unix.Read(fd, make([]byte, 1))
		}
		if e != want {
			err = fmt.Errorf("port %d: %v, want %v", port, e, want)
		}
	})
	return err
}

// runTriggerCapture is ptop --for, as a trigger runs it.
func runTriggerCapture() {
	fail := func(err error) {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
	pid := flag.Int("pid", 0, "")
	cgroup := flag.String("cgroup", "", "")
	window := flag.Duration("for", 0, "")
	probes := flag.String("probes", "", "")
	flag.Parse()
	off, err := collector.ParseOnly(*probes)
	if err != nil {
		fail(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM)
	defer stop()
	target := serve.TargetPID(*pid)
	if *cgroup != "" {
		p, id, err := bpf.ResolveCgroupSpec(*cgroup)
		if err != nil {
			fail(err)
		}
		target = serve.TargetCgroup(p, id)
	}
	feed := collector.StartFeed(ctx, collector.SetConfig{PID: target.PID, Cgroup: target.CgroupPath, Disable: off})
	r, err := serve.Capture(ctx, target, feed, nil, serve.CaptureOptions{For: *window, TopN: 8, ListCap: 64})
	feed.Stop()
	if err != nil {
		fail(err)
	}
	b, err := protojson.MarshalOptions{EmitDefaultValues: true}.Marshal(r)
	if err != nil {
		fail(err)
	}
	_, _ = os.Stdout.Write(b)
}
