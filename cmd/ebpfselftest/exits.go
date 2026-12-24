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

	"golang.org/x/sys/unix"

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
//              SIGKILL the kernel sent, naming nobody. Then, with the
//              collector's records held, the victim reaped before its OOM
//              record is read, and its cgroup first read after the kill (#265)

const exitsPeer = "exits:"

const (
	oomLimit  = 64 << 20
	oomAlloc  = 512 // MiB the child tries to touch
	graceWait = 300 * time.Millisecond
)

// exitCrowd is enough threads that some of them end at the same time.
const exitCrowd = 64

// parkThreads gives this process threads of its own, asleep, so that its exit
// has more than one to end.
func parkThreads(n int) {
	for range n {
		go func() {
			runtime.LockOSThread()
			select {}
		}()
	}
}

// runExitsChild is the child's side. It waits for a line on stdin before it
// acts, so the parent can attach to it, or move it, first.
func runExitsChild(mode string) {
	in := bufio.NewReader(os.Stdin)
	go1 := func() { _, _ = in.ReadString('\n') }
	switch mode {
	case "exit3", "exit4", "exit3crowd":
		n := 4
		if strings.HasSuffix(mode, "crowd") {
			n = exitCrowd
		}
		parkThreads(n)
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
	// Not select{}: with no goroutine left that can run, the runtime calls it a
	// deadlock and exits 2, before the SIGKILL the grace window ends with.
	for {
		time.Sleep(time.Hour)
	}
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
	checkOOMOrder(g, pid, false)
	checkOOMOrder(g, pid, true)
	checkOOMPair(g, pid, false)
	checkOOMPair(g, pid, true)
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

// oomCgroups makes the cgroups an OOM case runs its child in: top with a 64 MiB
// limit and no swap, and with ancestor a child cgroup of it, unlimited. dir is
// the child's cgroup, open for CLONE_INTO_CGROUP; cleanup closes it and
// removes what was made. ok is false when the case was skipped or broken.
func oomCgroups(g *grader, claim string, ancestor bool) (top string, dir *os.File, cleanup func(), ok bool) {
	ctrl, err := os.ReadFile("/sys/fs/cgroup/cgroup.subtree_control")
	if err != nil || !hasField(string(ctrl), "memory") {
		g.skip("exits", claim, "the memory controller is not handed to /sys/fs/cgroup's children")
		return "", nil, nil, false
	}
	top = fmt.Sprintf("/ptop-selftest-oom-%d", os.Getpid())
	leaf := top
	if ancestor {
		leaf = top + "/ctr"
	}
	var made []string
	cleanup = func() {
		if dir != nil {
			_ = dir.Close()
		}
		for i := len(made) - 1; i >= 0; i-- {
			_ = os.Remove(made[i])
		}
	}
	fail := func(err error) (string, *os.File, func(), bool) {
		g.broken("exits", claim, err)
		cleanup()
		return "", nil, nil, false
	}
	write := func(cg, file, v string) error {
		return os.WriteFile(filepath.Join("/sys/fs/cgroup", cg, file), []byte(v), 0)
	}
	for _, cg := range []string{top, leaf} {
		if cg == top && len(made) > 0 {
			continue
		}
		d := filepath.Join("/sys/fs/cgroup", cg)
		if err := os.Mkdir(d, 0o755); err != nil {
			return fail(err)
		}
		made = append(made, d)
	}
	if ancestor {
		if err := write(top, "cgroup.subtree_control", "+memory"); err != nil {
			return fail(fmt.Errorf("hand memory to the child cgroup: %w", err))
		}
	}
	if err := write(top, "memory.max", strconv.Itoa(oomLimit)); err != nil {
		return fail(err)
	}
	// No swap to fall back on: the limit is reached, not postponed.
	if err := write(top, "memory.swap.max", "0"); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fail(err)
	}
	if dir, err = os.Open(filepath.Join("/sys/fs/cgroup", leaf)); err != nil {
		return fail(err)
	}
	return top, dir, cleanup, true
}

// checkOOM plants an OOM kill at a 64 MiB limit: on the child's own cgroup, or
// on its parent's with the child's cgroup unlimited (a pod's limit, against a
// container's).
func checkOOM(g *grader, pid int, ancestor bool) {
	claim := "oom at its own cgroup's limit"
	if ancestor {
		claim = "oom at an ancestor's limit"
	}
	top, dir, cleanup, ok := oomCgroups(g, claim, ancestor)
	if !ok {
		return
	}
	defer cleanup()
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

// checkOOMOrder plants an OOM kill at the child's own cgroup's limit, in one of
// the two orders a loaded host makes by chance, held with
// collector.HoldLifecycleForSelftest (#265):
//
//	reaped  the victim is reaped before the collector reads its OOM record:
//	        no /proc entry is left, and the cgroup its exec showed names it.
//	        The target's cgroup stood in before, and read "global".
//	late    the collector reads the child's fork after the kill: the fresh
//	        cgroup's first reading already holds the rise, and cannot clear
//	        it. Unknown, never global.
func checkOOMOrder(g *grader, pid int, late bool) {
	claim := "oom, the victim reaped before its record is read"
	if late {
		claim = "oom, its cgroup first read after the kill"
	}
	top, dir, cleanup, ok := oomCgroups(g, claim, false)
	if !ok {
		return
	}
	defer cleanup()
	life, err := startGather(collector.NewProcLifecycleEBPFCollector(), pid)
	if err != nil {
		g.broken("exits", claim, err)
		return
	}
	var hold func()
	defer func() {
		if hold != nil {
			hold()
		}
	}()
	if late {
		hold = collector.HoldLifecycleForSelftest() // the fork, the exec and the OOM
	}
	c, err := startExitsChild("oom", dir)
	if err != nil {
		life.stop()
		g.broken("exits", claim, err)
		return
	}
	child := c.cmd.Process.Pid
	defer func() { _ = c.cmd.Process.Kill() }()
	abort := func(err error) {
		if hold != nil {
			hold()
		}
		_ = c.cmd.Process.Kill()
		_, _ = c.wait(time.Second)
		life.stop()
		g.broken("exits", claim, err)
	}
	if !late {
		if !life.waitFor(5*time.Second, func(v any) bool {
			e, ok := v.(collector.ProcLifecycleEvent)
			return ok && e.Kind == "exec" && int(e.PID) == child
		}) {
			abort(errors.New("the child's exec was not seen"))
			return
		}
		hold = collector.HoldLifecycleForSelftest() // the OOM
	}
	c.release()
	var ws syscall.WaitStatus
	if late {
		// Dead and not reaped: its /proc entry still names its cgroup, so the
		// fork record reads the cgroup's counter after the kill.
		if err := waitDead(child, 30*time.Second); err != nil {
			abort(err)
			return
		}
	} else if ws, err = c.wait(30 * time.Second); err != nil {
		abort(err)
		return
	}
	hold()
	hold = nil
	if !life.waitFor(5*time.Second, func(v any) bool {
		k, ok := v.(collector.OOMKill)
		return ok && int(k.PID) == child
	}) {
		abort(errors.New("no OOM kill of the child was published"))
		return
	}
	if late {
		if ws, err = c.wait(5 * time.Second); err != nil {
			abort(err)
			return
		}
	}
	vals := life.stop()
	if !ws.Signaled() || ws.Signal() != syscall.SIGKILL {
		g.broken("exits", claim, fmt.Errorf("the child was not killed: %s", statusString(ws)))
		return
	}
	var kills []collector.OOMKill
	for _, v := range vals {
		if k, ok := v.(collector.OOMKill); ok && int(k.PID) == child {
			kills = append(kills, k)
		}
	}
	if !g.check("exits", claim+": one OOM kill of the child", len(kills) == 1, "1", strconv.Itoa(len(kills))) {
		return
	}
	k := kills[0]
	scope := string(k.Scope)
	if k.Scope == collector.OOMScopeUnknown {
		scope = "unknown"
	}
	got := fmt.Sprintf("%s %s %d", scope, k.LimitCgroup, k.LimitBytes)
	if late {
		g.check("exits", claim+": whose limit is unknown, never global",
			k.Scope == collector.OOMScopeUnknown && k.LimitCgroup == "", "unknown", got)
		return
	}
	g.check("exits", claim+": whose limit, from the cgroup its exec showed",
		k.Scope == collector.OOMScopeCgroup && k.LimitCgroup == top && k.LimitBytes == oomLimit,
		fmt.Sprintf("%s %s %d", collector.OOMScopeCgroup, top, oomLimit), got)
}

// waitDead waits up to d for pid to die, without reaping it.
func waitDead(pid int, d time.Duration) error {
	done := make(chan error, 1)
	go func() {
		var info unix.Siginfo
		done <- unix.Waitid(unix.P_PID, pid, &info, unix.WEXITED|unix.WNOWAIT, nil)
	}()
	select {
	case err := <-done:
		return err
	case <-time.After(d):
		return fmt.Errorf("pid %d did not die within %v", pid, d)
	}
}

// checkOOMPair plants two OOM kills at one cgroup's limit, both before the
// collector reads either's record: one process after the other, or both at
// once by memory.oom.group. The first judgement's reading holds both, and the
// second kill read "global".
func checkOOMPair(g *grader, pid int, group bool) {
	claim := "two OOM kills at one limit, read together"
	if group {
		claim = "one OOM that kills a whole cgroup (memory.oom.group)"
	}
	top, dir, cleanup, ok := oomCgroups(g, claim, false)
	if !ok {
		return
	}
	defer cleanup()
	broken := func(err error) { g.broken("exits", claim, err) }
	if group {
		if err := os.WriteFile(filepath.Join("/sys/fs/cgroup", top, "memory.oom.group"), []byte("1"), 0); err != nil {
			broken(err)
			return
		}
	}
	life, err := startGather(collector.NewProcLifecycleEBPFCollector(), pid)
	if err != nil {
		broken(err)
		return
	}
	stopped := false
	defer func() {
		if !stopped {
			life.stop()
		}
	}()
	var kids [2]*exitsChild
	pids := map[int]bool{}
	for i := range kids {
		c, err := startExitsChild("oom", dir)
		if err != nil {
			broken(err)
			return
		}
		defer func() { _ = c.cmd.Process.Kill(); _, _ = c.wait(time.Second) }()
		kids[i] = c
		child := c.cmd.Process.Pid
		pids[child] = true
		if !life.waitFor(5*time.Second, func(v any) bool {
			e, ok := v.(collector.ProcLifecycleEvent)
			return ok && e.Kind == "exec" && int(e.PID) == child
		}) {
			broken(errors.New("a child's exec was not seen"))
			return
		}
	}
	release := collector.HoldLifecycleForSelftest()
	// Dead and not reaped, so that /proc still names their cgroups: a chain
	// read first-hand is what a verdict of global rests on.
	kids[0].release()
	err = waitDead(kids[0].cmd.Process.Pid, 30*time.Second)
	if err == nil && !group {
		kids[1].release()
	}
	if err == nil {
		err = waitDead(kids[1].cmd.Process.Pid, 30*time.Second)
	}
	release()
	if err != nil {
		broken(fmt.Errorf("a child did not die: %w", err))
		return
	}
	judged := map[int32]bool{}
	life.waitFor(5*time.Second, func(v any) bool {
		if k, ok := v.(collector.OOMKill); ok && pids[int(k.PID)] {
			judged[k.PID] = true
		}
		return len(judged) == 2
	})
	vals := life.stop()
	stopped = true
	var got []string
	right := 0
	for _, v := range vals {
		if k, ok := v.(collector.OOMKill); ok && pids[int(k.PID)] {
			got = append(got, fmt.Sprintf("%q %s", k.Scope, k.LimitCgroup))
			if k.Scope == collector.OOMScopeCgroup && k.LimitCgroup == top && k.GroupKill == group {
				right++
			}
		}
	}
	g.check("exits", claim+": each names the limit", right == 2 && len(got) == 2, "2 of cgroup "+top, fmt.Sprint(got))
}
