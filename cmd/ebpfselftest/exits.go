//go:build linux && ebpf

package main

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/trentas/ptop/internal/bpf"
	"github.com/trentas/ptop/pkg/collector"
)

// ─── exits: why a process died (#241) ──────────────────────────────────────
//
// Each child dies a planted death, and the answer is what this process's own
// wait() reads for it: the kernel's verdict, not the plan. The lifecycle
// collector follows this process's subtree, so every child is tracked from
// its fork.
//
//   exit       a child with several threads calls exit(3): one process exit,
//              status 3. Again with the last thread derived, the path kernels
//              before 6.16 run: status 4, and marked derived.
//   abort      SIGABRT, core dumped or not as wait() says
//   grace      SIGTERM ignored, SIGKILL 300ms later: the window, and who sent
//              each signal (this process; the child's own SIGUSR1 is self)
//   oom        64 MiB memory.max on the child's own cgroup, then on its
//              parent's: the kill, whose limit, the victim's memory, and a
//              SIGKILL the kernel sent, naming nobody

const exitsPeer = "exits:"

const (
	oomLimit  = 64 << 20
	oomAlloc  = 512 // MiB the child tries to touch
	graceWait = 300 * time.Millisecond
)

// runExitsChild is the child's side. It waits for a line on stdin before it
// acts, so the parent can attach to it, or move it, first.
func runExitsChild(mode string) {
	in := bufio.NewReader(os.Stdin)
	go1 := func() { _, _ = in.ReadString('\n') }
	switch mode {
	case "exit3", "exit4":
		// Threads of its own, parked, so the exit has more than one to end.
		for range 4 {
			go func() {
				runtime.LockOSThread()
				select {}
			}()
		}
		go1()
		time.Sleep(50 * time.Millisecond)
		os.Exit(int(mode[4] - '0'))
	case "abort":
		go1()
		debug.SetTraceback("crash") // the runtime dies of the signal, not exit(2)
		_ = syscall.Kill(os.Getpid(), syscall.SIGABRT)
	case "grace":
		signal.Ignore(syscall.SIGTERM, syscall.SIGUSR1)
		go1()
		_ = syscall.Kill(os.Getpid(), syscall.SIGUSR1)
		fmt.Println("ready")
	case "oom":
		go1()
		var keep [][]byte
		for range oomAlloc {
			b := make([]byte, 1<<20)
			for i := 0; i < len(b); i += 4096 {
				b[i] = 1
			}
			keep = append(keep, b)
		}
		fmt.Println("survived", len(keep))
	}
	select {}
}

// exitsChild is one planted death in progress.
type exitsChild struct {
	cmd   *exec.Cmd
	stdin *os.File
	out   *bufio.Reader
}

// startExitsChild starts a child for mode, born in cgroupDir when one is
// given (CLONE_INTO_CGROUP): a child moved after its birth leaves the pages
// it touched before charged to the cgroup it left.
func startExitsChild(mode string, cgroupDir *os.File) (*exitsChild, error) {
	cmd := exec.Command("/proc/self/exe")
	cmd.Env = append(os.Environ(), peerEnv+"="+exitsPeer+mode)
	if cgroupDir != nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: int(cgroupDir.Fd())}
	}
	r, w, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	cmd.Stdin = r
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	_ = r.Close()
	return &exitsChild{cmd: cmd, stdin: w, out: bufio.NewReader(stdout)}, nil
}

func (c *exitsChild) release() { _, _ = c.stdin.Write([]byte("go\n")) }

// wait returns the status wait() read, within d.
func (c *exitsChild) wait(d time.Duration) (syscall.WaitStatus, error) {
	done := make(chan error, 1)
	go func() { done <- c.cmd.Wait() }()
	select {
	case <-done:
		return c.cmd.ProcessState.Sys().(syscall.WaitStatus), nil
	case <-time.After(d):
		_ = c.cmd.Process.Kill()
		<-done
		return 0, fmt.Errorf("the child did not die within %v", d)
	}
}

// gather runs a collector while fn runs, and a short settle after.
type gather struct {
	mu   sync.Mutex
	vals []any
	c    collector.Collector
	done chan struct{}
}

func startGather(c collector.Collector, pid int) (*gather, error) {
	if err := c.Start(pid); err != nil {
		return nil, err
	}
	g := &gather{c: c, done: make(chan struct{})}
	go func() {
		defer close(g.done)
		for v := range c.Subscribe() {
			g.mu.Lock()
			g.vals = append(g.vals, v)
			g.mu.Unlock()
		}
	}()
	return g, nil
}

// waitFor waits up to d for a value ok accepts.
func (g *gather) waitFor(d time.Duration, ok func(any) bool) bool {
	for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		g.mu.Lock()
		for _, v := range g.vals {
			if ok(v) {
				g.mu.Unlock()
				return true
			}
		}
		g.mu.Unlock()
	}
	return false
}

func (g *gather) stop() []any {
	time.Sleep(300 * time.Millisecond) // the ring is drained as it fills; let the last records land
	g.c.Stop()
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]any(nil), g.vals...)
}

func processExits(vals []any, tgid int) []collector.ProcLifecycleEvent {
	var out []collector.ProcLifecycleEvent
	for _, v := range vals {
		if e, ok := v.(collector.ProcLifecycleEvent); ok && e.ProcessExit && int(e.TGID) == tgid {
			out = append(out, e)
		}
	}
	return out
}

// statusString renders a wait status and an exit record the same way, so the
// grade compares like with like.
func statusString(ws syscall.WaitStatus) string {
	if ws.Exited() {
		return fmt.Sprintf("exited %d", ws.ExitStatus())
	}
	return fmt.Sprintf("killed by %d core=%v", ws.Signal(), ws.CoreDump())
}

func exitString(e *collector.ExitStatus) string {
	if e == nil {
		return "no status"
	}
	if e.Exited {
		return fmt.Sprintf("exited %d", e.Status)
	}
	return fmt.Sprintf("killed by %d core=%v", e.Signo, e.CoreDumped)
}

func checkExits(g *grader, pid int) {
	checkPlainExit(g, pid, "exit3", false)
	checkPlainExit(g, pid, "exit4", true)
	checkAbort(g, pid)
	checkGrace(g, pid)
	checkOOM(g, pid, false)
	checkOOM(g, pid, true)
}

// oneExit grades that a child's process exit was recorded once, with the
// status wait() read.
func oneExit(g *grader, claim string, vals []any, child int, ws syscall.WaitStatus) *collector.ExitStatus {
	exits := processExits(vals, child)
	if !g.check("exits", claim+": one process exit", len(exits) == 1, "1", strconv.Itoa(len(exits))) {
		return nil
	}
	e := exits[0].Exit
	g.check("exits", claim+": the status wait() read", exitString(e) == statusString(ws), statusString(ws), exitString(e))
	return e
}

func checkPlainExit(g *grader, pid int, mode string, derived bool) {
	claim := mode
	if derived {
		claim += " (last thread derived)"
		defer bpf.DeriveGroupDeadForSelftest()()
	}
	life, err := startGather(collector.NewProcLifecycleEBPFCollector(), pid)
	if err != nil {
		g.broken("exits", claim, err)
		return
	}
	c, err := startExitsChild(mode, nil)
	if err != nil {
		life.stop()
		g.broken("exits", claim, err)
		return
	}
	time.Sleep(200 * time.Millisecond) // its threads start
	c.release()
	ws, err := c.wait(10 * time.Second)
	vals := life.stop()
	if err != nil {
		g.broken("exits", claim, err)
		return
	}
	if e := oneExit(g, claim, vals, c.cmd.Process.Pid, ws); e != nil {
		g.check("exits", claim+": how the last thread was known", e.LastThreadDerived == derived,
			fmt.Sprintf("derived=%v", derived), fmt.Sprintf("derived=%v", e.LastThreadDerived))
	}
}

func checkAbort(g *grader, pid int) {
	life, err := startGather(collector.NewProcLifecycleEBPFCollector(), pid)
	if err != nil {
		g.broken("exits", "abort", err)
		return
	}
	c, err := startExitsChild("abort", nil)
	if err != nil {
		life.stop()
		g.broken("exits", "abort", err)
		return
	}
	c.release()
	ws, err := c.wait(30 * time.Second) // a core dump to a pipe handler takes a while
	vals := life.stop()
	if err != nil {
		g.broken("exits", "abort", err)
		return
	}
	if !ws.Signaled() || ws.Signal() != syscall.SIGABRT {
		g.broken("exits", "abort", fmt.Errorf("the child was not killed by SIGABRT: %s", statusString(ws)))
		return
	}
	oneExit(g, "abort", vals, c.cmd.Process.Pid, ws)
}

func checkGrace(g *grader, pid int) {
	life, err := startGather(collector.NewProcLifecycleEBPFCollector(), pid)
	if err != nil {
		g.broken("exits", "grace", err)
		return
	}
	c, err := startExitsChild("grace", nil)
	if err != nil {
		life.stop()
		g.broken("exits", "grace", err)
		return
	}
	child := c.cmd.Process.Pid
	sigs, err := startGather(collector.NewSignalEBPFCollector(), child)
	if err != nil {
		life.stop()
		_ = c.cmd.Process.Kill()
		_, _ = c.wait(time.Second)
		g.broken("exits", "grace: signals", err)
		return
	}
	c.release()
	if _, err := c.out.ReadString('\n'); err != nil {
		g.broken("exits", "grace", fmt.Errorf("the child never got ready: %v", err))
	}
	t0 := time.Now()
	_ = syscall.Kill(child, syscall.SIGTERM)
	time.Sleep(graceWait)
	t1 := time.Now()
	_ = syscall.Kill(child, syscall.SIGKILL)
	ws, err := c.wait(10 * time.Second)
	t2 := time.Now()
	svals := sigs.stop()
	vals := life.stop()
	if err != nil {
		g.broken("exits", "grace", err)
		return
	}
	if e := oneExit(g, "grace", vals, child, ws); e != nil {
		g.check("exits", "grace: a SIGTERM came first, and a SIGKILL after it", e.TermSeen && e.KilledAfterTerm,
			"term and kill", fmt.Sprintf("term=%v kill=%v", e.TermSeen, e.KilledAfterTerm))
		lo, hi := t1.Sub(t0), t2.Sub(t0)
		g.check("exits", "grace: SIGTERM to exit, within this process's clock",
			e.TermToExit >= lo-5*time.Millisecond && e.TermToExit <= hi+5*time.Millisecond,
			fmt.Sprintf("%v..%v", round(lo), round(hi)), round(e.TermToExit).String())
	}
	want := map[string]string{
		"SIGUSR1": fmt.Sprintf("%s pid %d", collector.SignalSenderSelf, child),
		"SIGTERM": fmt.Sprintf("%s pid %d", collector.SignalSenderProcess, os.Getpid()),
		"SIGKILL": fmt.Sprintf("%s pid %d", collector.SignalSenderProcess, os.Getpid()),
	}
	got := map[string]string{}
	for _, v := range svals {
		if s, ok := v.(collector.SignalEvent); ok {
			if _, planted := want[s.Signal]; planted && got[s.Signal] == "" {
				got[s.Signal] = fmt.Sprintf("%s pid %d", s.Sender, s.SenderPID)
			}
		}
	}
	for _, sig := range []string{"SIGUSR1", "SIGTERM", "SIGKILL"} {
		g.check("signals", "grace: who sent "+sig, got[sig] == want[sig], want[sig], orNone(got[sig]))
	}
}

func orNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}

// checkOOM plants an OOM kill at a 64 MiB limit: on the child's own cgroup, or
// on its parent's with the child's cgroup unlimited (a pod's limit, against a
// container's).
func checkOOM(g *grader, pid int, ancestor bool) {
	claim := "oom at its own cgroup's limit"
	if ancestor {
		claim = "oom at an ancestor's limit"
	}
	ctrl, err := os.ReadFile("/sys/fs/cgroup/cgroup.subtree_control")
	if err != nil || !hasField(string(ctrl), "memory") {
		g.skip("exits", claim, "the memory controller is not handed to /sys/fs/cgroup's children")
		return
	}
	top := fmt.Sprintf("/ptop-selftest-oom-%d", os.Getpid())
	leaf := top
	if ancestor {
		leaf = top + "/ctr"
	}
	var made []string
	defer func() {
		for i := len(made) - 1; i >= 0; i-- {
			_ = os.Remove(made[i])
		}
	}()
	write := func(cg, file, v string) error {
		return os.WriteFile(filepath.Join("/sys/fs/cgroup", cg, file), []byte(v), 0)
	}
	for _, cg := range []string{top, leaf} {
		if cg == top && len(made) > 0 {
			continue
		}
		dir := filepath.Join("/sys/fs/cgroup", cg)
		if err := os.Mkdir(dir, 0o755); err != nil {
			g.broken("exits", claim, err)
			return
		}
		made = append(made, dir)
	}
	if ancestor {
		if err := write(top, "cgroup.subtree_control", "+memory"); err != nil {
			g.broken("exits", claim, fmt.Errorf("hand memory to the child cgroup: %w", err))
			return
		}
	}
	if err := write(top, "memory.max", strconv.Itoa(oomLimit)); err != nil {
		g.broken("exits", claim, err)
		return
	}
	// No swap to fall back on: the limit is reached, not postponed.
	if err := write(top, "memory.swap.max", "0"); err != nil && !errors.Is(err, os.ErrNotExist) {
		g.broken("exits", claim, err)
		return
	}

	dir, err := os.Open(filepath.Join("/sys/fs/cgroup", leaf))
	if err != nil {
		g.broken("exits", claim, err)
		return
	}
	defer dir.Close()
	life, err := startGather(collector.NewProcLifecycleEBPFCollector(), pid)
	if err != nil {
		g.broken("exits", claim, err)
		return
	}
	c, err := startExitsChild("oom", dir)
	if err != nil {
		life.stop()
		g.broken("exits", claim, err)
		return
	}
	child := c.cmd.Process.Pid
	defer func() { _ = c.cmd.Process.Kill() }()
	// The collector reads a new cgroup's counters when it sees the child's
	// fork or exec, which it publishes after: wait for the exec.
	if !life.waitFor(5*time.Second, func(v any) bool {
		e, ok := v.(collector.ProcLifecycleEvent)
		return ok && e.Kind == "exec" && int(e.PID) == child
	}) {
		life.stop()
		_ = c.cmd.Process.Kill()
		_, _ = c.wait(time.Second)
		g.broken("exits", claim, errors.New("the child's exec was not seen"))
		return
	}
	comm, _ := os.ReadFile(fmt.Sprintf("/proc/%d/comm", child))
	sigs, err := startGather(collector.NewSignalEBPFCollector(), child)
	if err != nil {
		life.stop()
		_ = c.cmd.Process.Kill()
		_, _ = c.wait(time.Second)
		g.broken("exits", claim+": signals", err)
		return
	}
	c.release()
	ws, err := c.wait(30 * time.Second)
	svals := sigs.stop()
	vals := life.stop()
	if err != nil {
		g.broken("exits", claim, err)
		return
	}
	if !ws.Signaled() || ws.Signal() != syscall.SIGKILL {
		g.broken("exits", claim, fmt.Errorf("the child was not killed: %s", statusString(ws)))
		return
	}
	oneExit(g, claim, vals, child, ws)

	var kills []collector.OOMKill
	for _, v := range vals {
		if k, ok := v.(collector.OOMKill); ok && int(k.PID) == child {
			kills = append(kills, k)
		}
	}
	if !g.check("exits", claim+": one OOM kill of the child", len(kills) == 1, "1", strconv.Itoa(len(kills))) {
		for _, v := range vals {
			if k, ok := v.(collector.OOMKill); ok {
				g.note("exits", "an OOM kill of pid %d (%s)", k.PID, k.Comm)
			}
		}
		return
	}
	k := kills[0]
	wantScope, gotScope := collector.OOMScopeCgroup, k.Scope
	if ancestor {
		wantScope = collector.OOMScopeAncestor
	}
	g.check("exits", claim+": whose limit", gotScope == wantScope && k.LimitCgroup == top && k.LimitBytes == oomLimit,
		fmt.Sprintf("%s %s %d", wantScope, top, oomLimit), fmt.Sprintf("%s %s %d", gotScope, k.LimitCgroup, k.LimitBytes))
	if k.Victim == nil {
		g.note("exits", "%s: this kernel's mark_victim carries no composition (before 6.9)", claim)
	} else {
		anon := k.Victim.AnonRSSKB << 10
		g.check("exits", claim+": the victim's anonymous memory, near the limit",
			anon >= oomLimit/2 && anon <= oomLimit+(8<<20),
			fmt.Sprintf("%d..%d MiB", oomLimit>>21, (oomLimit>>20)+8), fmt.Sprintf("%d MiB", anon>>20))
		g.check("exits", claim+": the victim's name, from the kernel", k.Comm == strings.TrimSpace(string(comm)),
			strings.TrimSpace(string(comm)), k.Comm)
	}

	var kill *collector.SignalEvent
	for _, v := range svals {
		if s, ok := v.(collector.SignalEvent); ok && s.Signo == int32(syscall.SIGKILL) {
			kill = &s
			break
		}
	}
	if !g.check("signals", claim+": the SIGKILL was seen", kill != nil, "seen", map[bool]string{true: "seen", false: "none"}[kill != nil]) {
		return
	}
	g.check("signals", claim+": the kernel sent the SIGKILL, and no task is named",
		kill.Sender == collector.SignalSenderKernel && kill.SenderPID == 0 && kill.SenderComm == "",
		"kernel, pid 0, no comm", fmt.Sprintf("%s, pid %d, comm %q", kill.Sender, kill.SenderPID, kill.SenderComm))
}
