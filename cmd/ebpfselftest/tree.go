//go:build linux && ebpf

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/trentas/ptop/internal/bpf"
	"github.com/trentas/ptop/internal/report"
	"github.com/trentas/ptop/internal/serve"
	"github.com/trentas/ptop/pkg/collector"
	pb "github.com/trentas/ptop/pkg/streampb"
)

// The tree case (#226): `ptop -- <command>` observes a command and every
// process it spawns, from before its first instruction to its exit, and exits
// as the command did.
//
// The command is a shell script that calls itself treeDepth levels deep. Each
// level runs a planted executable (true(1) under a name of its own:
// treePlantName) treePlants times and a leaf (this binary) that makes
// treeLeafCalls sysinfo(2) calls, prints a line to stdout and one to stderr,
// and exits with a code of its own. The top level leaves a sleep running
// behind it. Every one of those processes starts and ends within
// milliseconds, and the counts are graded exactly.
//
// sysinfo, because nothing else in the tree makes it: the shell calls getppid
// for $PPID, and the Go runtime yields and reads random bytes.
//
// Controls, at the same time and outside the tree: this process's own sysinfo
// calls, and the same leaf and plant run by this process directly.
//
// It runs twice, once for each way RunCommand tells the tree from the rest of
// the host: a cgroup made for the command, and the kernel following the tree
// from the command's exec. Both are graded the same. checkTreeLaunch grades
// the rule the second one starts from, on its own.
const (
	treeDepth     = 4
	treePlants    = 5
	treeLeafCalls = 500
	treeOutside   = 3 // the plant and the leaf, run outside the tree

	treeLeafPeer = "treeleaf:"
	// treeExecPeer is the launch's root: it execs the path after it from a
	// thread that is not its leader.
	treeExecPeer = "treeexec:"
	// treePlantName is the plant: a copy of true(1) under a name of its own.
	// Not this binary: it forks twice before main, collector's getconf at
	// init and the pidfd check Go makes before its first exec, and each is
	// one more process exit.
	treePlantName = "ptop-tree-plant"
)

// plantTrue copies true(1) into dir as treePlantName and checks it runs
// under that name: a multi-call true (busybox) would not.
func plantTrue(dir string) (string, error) {
	t, err := exec.LookPath("true")
	if err != nil {
		return "", err
	}
	if t, err = filepath.EvalSymlinks(t); err != nil {
		return "", err
	}
	b, err := os.ReadFile(t)
	if err != nil {
		return "", err
	}
	plant := filepath.Join(dir, treePlantName)
	if err := os.WriteFile(plant, b, 0o755); err != nil {
		return "", err
	}
	if err := exec.Command(plant).Run(); err != nil {
		return "", fmt.Errorf("%s copied as %s does not run: %w", t, treePlantName, err)
	}
	return plant, nil
}

// runTreeLeaf is the leaf: n sysinfo calls and an exit.
func runTreeLeaf(spec string) {
	n, _ := strconv.Atoi(spec)
	var si syscall.Sysinfo_t
	for i := 0; i < n; i++ {
		_ = syscall.Sysinfo(&si)
	}
	os.Exit(0)
}

// runTreeExec execs path from a thread other than the leader, which keeps
// the main goroutine. The kernel gives that thread the leader's pid, and
// releases its own with no exit of its own.
func runTreeExec(path string) {
	runtime.LockOSThread()
	done := make(chan error)
	go func() {
		runtime.LockOSThread()
		if unix.Gettid() == unix.Getpid() {
			done <- errors.New("the exec's thread is the leader")
			return
		}
		done <- syscall.Exec(path, []string{path}, nil)
	}()
	fmt.Fprintln(os.Stderr, "tree exec:", <-done)
	os.Exit(1)
}

const treeScript = `#!/bin/sh
lvl=$1
i=0
while [ "$i" -lt %d ]; do "$PTOP_TREE_PLANT"; i=$((i+1)); done
"$PTOP_TREE_LEAF"
echo "out-$lvl"
echo "err-$lvl" >&2
if [ "$lvl" -gt 1 ]; then "$0" $((lvl-1)); fi
if [ "$lvl" -eq %d ]; then ( sleep 30 >/dev/null 2>&1 & echo $! >"$PTOP_TREE_SLEEP" ); fi
exit $((10+lvl))
`

func checkTree(g *grader, pid int) {
	dir, err := os.MkdirTemp("", "ptop-selftest-tree-")
	if err != nil {
		g.broken("tree", "temp dir", err)
		return
	}
	defer os.RemoveAll(dir)
	if dir, err = filepath.EvalSymlinks(dir); err != nil {
		g.broken("tree", "temp dir", err)
		return
	}
	self, err := os.Executable()
	if err != nil {
		g.broken("tree", "this binary's path", err)
		return
	}
	plant, err := plantTrue(dir)
	if err != nil {
		g.broken("tree", "plant an executable", err)
		return
	}
	script := filepath.Join(dir, "chain.sh")
	if err := os.WriteFile(script, []byte(fmt.Sprintf(treeScript, treePlants, treeDepth)), 0o755); err != nil {
		g.broken("tree", "write the script", err)
		return
	}

	checkTreeLaunch(g, plant, self)
	for _, m := range treeMemberships {
		checkTreeChain(g, m, dir, script, plant, self)
		checkTreeSignals(g, m, dir)
		checkTreeKilled(g, m)
	}
}

// treeMembership is one way of telling the tree from the rest of the host,
// and the label its claims carry.
type treeMembership struct {
	label string
	how   serve.Membership
	wire  pb.TreeMembership
}

var treeMemberships = []treeMembership{
	{"cgroup", serve.MembershipCgroup, pb.TreeMembership_TREE_MEMBERSHIP_CGROUP},
	{"kernel", serve.MembershipTracking, pb.TreeMembership_TREE_MEMBERSHIP_TRACKING},
}

// checkTreeLaunch grades how the kernel picks the command out of ptop's forks
// when it follows the tree (#226). Armed, one thread forks a process that
// never execs, as Go's check of clone's pidfd support does, and then one that
// does, which is the root. Meanwhile another thread forks and execs, as a
// goroutine of ptop's own may: never the root. The root execs again, from a
// thread other than its leader, and exits: the tree must then be empty.
func checkTreeLaunch(g *grader, plant, self string) {
	m, err := bpf.NewTreeMembers()
	if err != nil {
		g.broken("tree", "the kernel's tree", err)
		return
	}
	defer m.Close()
	tr, err := bpf.OpenProcTracerTracking(m)
	if err != nil {
		g.broken("tree", "the lifecycle probe on the kernel's tree", err)
		return
	}
	defer tr.Close()

	var other, root int
	var got uint32
	err = func() error {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		if err := m.Arm(unix.Gettid()); err != nil {
			return err
		}
		// Another thread: this one is held for this goroutine.
		done := make(chan error, 1)
		go func() {
			c := exec.Command(plant)
			err := c.Run()
			if err == nil {
				other = c.Process.Pid
			}
			done <- err
		}()
		if err := <-done; err != nil {
			return err
		}
		// A fork that never execs: the path does not exist.
		if _, err := syscall.ForkExec("/nonexistent/ptop-tree-launch", nil, nil); err == nil {
			return errors.New("an exec of a path that does not exist succeeded")
		}
		c := exec.Command(self)
		c.Env = append(os.Environ(), peerEnv+"="+treeExecPeer+plant)
		c.Stderr = os.Stderr
		if err := c.Start(); err != nil {
			return err
		}
		root = c.Process.Pid
		got, err = m.Disarm(bpf.TreeLaunchWait)
		if werr := c.Wait(); werr != nil && err == nil {
			err = fmt.Errorf("the root: %w", werr)
		}
		return err
	}()
	if err != nil {
		g.broken("tree", "plant the launches", err)
		return
	}
	g.check("tree", "kernel: the root is the armed thread's fork that execs; not its fork that never does, nor another thread's",
		got == uint32(root), fmt.Sprintf("%d (another thread's: %d)", root, other), strconv.FormatUint(uint64(got), 10))
	n, err := m.Len()
	if err != nil {
		g.broken("tree", "read the kernel's tree", err)
		return
	}
	g.check("tree", "kernel: the root, its threads and its children all exited, one exec from a thread that is not its leader: the tree is empty",
		n == 0, "0 members", fmt.Sprintf("%d members", n))
}

// treeEnv sets what the script reads, and the leaf's mode for this binary,
// in this process's environment, which the command inherits as it is. The
// script writes the pid of the sleep it leaves behind to sleepFile.
func treeEnv(plant, leaf, sleepFile string) (restore func()) {
	vars := map[string]string{
		"PTOP_TREE_PLANT": plant,
		"PTOP_TREE_LEAF":  leaf,
		"PTOP_TREE_SLEEP": sleepFile,
		peerEnv:           treeLeafPeer + strconv.Itoa(treeLeafCalls),
	}
	for k, v := range vars {
		_ = os.Setenv(k, v)
	}
	return func() {
		for k := range vars {
			_ = os.Unsetenv(k)
		}
	}
}

// runTree runs serve.RunCommand as `ptop --report -- args` does, with the
// command's stdout and stderr on pipes.
func runTree(m treeMembership, args []string, keep []string, sigs <-chan os.Signal, started chan<- int) (*serve.CommandRun, string, string, error) {
	return runTreeWith(m, args, collector.SetConfig{Disable: onlySubsystems(keep...)}, sigs, started)
}

func runTreeWith(m treeMembership, args []string, set collector.SetConfig, sigs <-chan os.Signal, started chan<- int) (*serve.CommandRun, string, string, error) {
	outR, outW, err := os.Pipe()
	if err != nil {
		return nil, "", "", err
	}
	errR, errW, err := os.Pipe()
	if err != nil {
		return nil, "", "", err
	}
	var wg sync.WaitGroup
	var out, errb bytes.Buffer
	wg.Add(2)
	go func() { defer wg.Done(); _, _ = io.Copy(&out, outR) }()
	go func() { defer wg.Done(); _, _ = io.Copy(&errb, errR) }()

	run, rerr := serve.RunCommand(context.Background(), serve.CommandOptions{
		Membership: m.how,
		Args:       args,
		Set:        set,
		Capture:    serve.CaptureOptions{TopN: report.MaxTopN, ListCap: report.CollectorListCap},
		Stdout:     outW, Stderr: errW,
		Signals: sigs, Started: started,
	})
	if run != nil && run.CgroupLeft {
		cleanTree(run.Cgroup)
	}
	_ = outW.Close()
	_ = errW.Close()
	wg.Wait()
	_ = outR.Close()
	_ = errR.Close()
	return run, out.String(), errb.String(), rerr
}

// cleanTree kills what outlived the command and removes its cgroup.
func cleanTree(cg string) {
	_ = os.WriteFile(filepath.Join(cg, "cgroup.kill"), []byte("1"), 0)
	for i := 0; i < 100; i++ {
		if syscall.Rmdir(cg) == nil {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// killSleep ends the sleep the script left behind, named in file.
func killSleep(file string) {
	b, err := os.ReadFile(file)
	if err != nil {
		return
	}
	if pid, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && pid > 0 {
		_ = syscall.Kill(pid, syscall.SIGKILL)
	}
	_ = os.Remove(file)
}

func checkTreeChain(g *grader, m treeMembership, dir, script, plant, self string) {
	sleepFile := filepath.Join(dir, "sleep-"+m.label)
	defer killSleep(sleepFile)
	restore := treeEnv(plant, self, sleepFile)
	started := make(chan int, 1)
	controls := make(chan error, 1)
	go func() {
		// Once the command runs: the same leaf and plant, outside the tree,
		// and this process's own calls.
		<-started
		var err error
		for i := 0; i < treeOutside && err == nil; i++ {
			if err = exec.Command(plant).Run(); err == nil {
				err = exec.Command(self).Run() // the leaf: peerEnv is set
			}
			var si syscall.Sysinfo_t
			for j := 0; j < 100; j++ {
				_ = syscall.Sysinfo(&si)
			}
		}
		controls <- err
	}()
	run, stdout, stderr, err := runTree(m, []string{script, strconv.Itoa(treeDepth)},
		[]string{collector.SubsystemSyscalls, collector.SubsystemLifecycle}, nil, started)
	restore()
	if err != nil {
		g.broken("tree", "run the command", err)
		return
	}
	if cerr := <-controls; cerr != nil {
		g.broken("tree", "the controls outside the tree", cerr)
		return
	}
	r := run.Report
	g.note("tree", "%s: lifecycle: %d forks, %d execs, %d exits over %dms", m.label, r.GetLifecycle().GetForks(),
		r.GetLifecycle().GetExecs(), r.GetLifecycle().GetExits(), r.GetWindow().GetDurationMs())
	for _, sh := range r.GetShed() {
		g.note("tree", "%s: shed by a collector's queue: %s %s %d", m.label, sh.GetProbe(), sh.GetPayload(), sh.GetCount())
	}

	claim := func(s string) string { return m.label + ": " + s }
	tr := r.GetTarget().GetTree()
	wantCgroup := run.Cgroup
	if m.how == serve.MembershipTracking {
		wantCgroup = ""
	}
	g.check("tree", claim("scope: a tree, named by its command and by how it was followed"),
		r.GetTarget().GetMode() == pb.TargetMode_TARGET_MODE_TREE &&
			tr.GetMembership() == m.wire && tr.GetCommand() == script &&
			r.GetTarget().GetCgroupPath() == wantCgroup && run.Cgroup == wantCgroup,
		fmt.Sprintf("TREE, %v, %s, cgroup %q", m.wire, script, wantCgroup),
		fmt.Sprintf("%v, %v, %s, cgroup %q (ran in %q)", r.GetTarget().GetMode(), tr.GetMembership(), tr.GetCommand(),
			r.GetTarget().GetCgroupPath(), run.Cgroup))

	wantExit := 10 + treeDepth
	ce := r.GetCommand().GetExit()
	g.check("tree", claim("the command's exit: ptop's wait() and the report read the script's code"),
		run.State.ExitCode() == wantExit && ce.Status != nil && int(ce.GetStatus()) == wantExit && ce.GetSignal() == "",
		strconv.Itoa(wantExit), fmt.Sprintf("wait %d, report %v", run.State.ExitCode(), ce))

	var wantOut, wantErr strings.Builder
	for lvl := treeDepth; lvl >= 1; lvl-- {
		fmt.Fprintf(&wantOut, "out-%d\n", lvl)
		fmt.Fprintf(&wantErr, "err-%d\n", lvl)
	}
	g.check("tree", claim("stdout and stderr reach the caller as the tree wrote them"),
		stdout == wantOut.String() && stderr == wantErr.String(),
		fmt.Sprintf("%q / %q", wantOut.String(), wantErr.String()), fmt.Sprintf("%q / %q", stdout, stderr))

	execs := map[string]uint64{}
	for _, e := range r.GetLifecycle().GetExecFiles() {
		execs[e.GetFilename()] = e.GetCount()
	}
	g.check("tree", claim("every planted exec, made within milliseconds at every depth, by its path; none from outside the tree"),
		execs[plant] == treePlants*treeDepth, strconv.Itoa(treePlants*treeDepth), strconv.FormatUint(execs[plant], 10))
	g.check("tree", claim("the script at each level, its root first: nothing ran before the probes"),
		execs[script] == treeDepth, strconv.Itoa(treeDepth), strconv.FormatUint(execs[script], 10))
	g.check("tree", claim("each level's leaf"),
		execs[self] == treeDepth, strconv.Itoa(treeDepth), strconv.FormatUint(execs[self], 10))

	// The script's exits by code: each level's, and the subshell that left
	// the sleep behind, 0.
	codes := map[int32]int{}
	plantsExited := 0
	var exits []string
	for _, e := range r.GetLifecycle().GetProcessExitList() {
		exits = append(exits, fmt.Sprintf("%s:%d/%s", e.GetComm(), e.GetExit().GetStatus(), e.GetExit().GetSignal()))
		switch e.GetComm() {
		case "chain.sh":
			codes[e.GetExit().GetStatus()]++
		case treePlantName:
			if e.GetExit().Status != nil && e.GetExit().GetStatus() == 0 {
				plantsExited++
			}
		}
	}
	wantCodes := []string{"0 (the subshell)"}
	ok := codes[0] == 1
	for lvl := 1; lvl <= treeDepth; lvl++ {
		wantCodes = append(wantCodes, strconv.Itoa(10+lvl))
		ok = ok && codes[int32(10+lvl)] == 1
	}
	g.check("tree", claim("each level's exit, with its own code, once"),
		ok && len(codes) == treeDepth+1 && plantsExited == treePlants*treeDepth && r.GetLifecycle().GetOmittedProcessExits() == 0,
		fmt.Sprintf("%s, and %d plants exiting 0", strings.Join(wantCodes, " "), treePlants*treeDepth),
		fmt.Sprintf("%v, and %d plants, %d exits omitted (%s)", codes, plantsExited, r.GetLifecycle().GetOmittedProcessExits(), strings.Join(exits, " ")))

	var sysinfo uint64
	for _, s := range r.GetSyscalls().GetSyscalls() {
		if s.GetName() == "sysinfo" {
			sysinfo = s.GetCount()
		}
	}
	g.check("tree", claim("sysinfo: the leaves' calls, none of this process's or of the leaf run outside"),
		sysinfo == treeDepth*treeLeafCalls, strconv.Itoa(treeDepth*treeLeafCalls), strconv.FormatUint(sysinfo, 10))

	lc := r.GetLifecycle()
	g.check("tree", claim("the lifecycle probe recorded every task: nothing lost on its ring or its set"),
		lc.RingLost != nil && lc.GetRingLost() == 0 && lc.Untracked != nil && lc.GetUntracked() == 0,
		"0 and 0", fmt.Sprintf("%v and %v", fmtOpt(lc.RingLost), fmtOpt(lc.Untracked)))

	if m.how == serve.MembershipTracking {
		g.check("tree", claim("the sleep left running is said to have outlived the command"),
			r.GetCommand().Outlived != nil && r.GetCommand().GetOutlived() == 1 && !run.CgroupLeft,
			"1", fmt.Sprintf("%v, cgroup left %v", fmtOpt(r.GetCommand().Outlived), run.CgroupLeft))
		return
	}
	g.check("tree", claim("the sleep left running is said to have outlived the command, and holds its cgroup"),
		r.GetCommand().Outlived != nil && r.GetCommand().GetOutlived() == 1 && run.CgroupLeft,
		"1, left", fmt.Sprintf("%v, left %v", fmtOpt(r.GetCommand().Outlived), run.CgroupLeft))
}

// checkTreeSignals: ptop passes on what a supervisor sends it, and leaves to
// the terminal what the terminal sends the whole group (#226).
func checkTreeSignals(g *grader, m treeMembership, dir string) {
	script := filepath.Join(dir, "traps.sh")
	body := "#!/bin/sh\ntrap 'exit 43' INT\ntrap 'exit 42' TERM\necho ready\nwhile :; do sleep 0.05; done\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		g.broken("tree", "write the script", err)
		return
	}
	sigs := make(chan os.Signal, 2)
	started := make(chan int, 1)
	go func() {
		<-started
		time.Sleep(300 * time.Millisecond) // its traps are set by then
		sigs <- syscall.SIGINT
		time.Sleep(300 * time.Millisecond)
		sigs <- syscall.SIGTERM
	}()
	run, _, _, err := runTree(m, []string{script}, []string{collector.SubsystemLifecycle}, sigs, started)
	if err != nil {
		g.broken("tree", "run the command", err)
		return
	}
	g.check("tree", m.label+": a SIGTERM to ptop reaches the command; a SIGINT, the terminal's, does not",
		run.State.ExitCode() == 42, "exit 42 (TERM's trap)", fmt.Sprintf("exit %d", run.State.ExitCode()))
}

// checkTreeKilled: a command a signal killed is reported killed, not exited.
func checkTreeKilled(g *grader, m treeMembership) {
	run, _, _, err := runTree(m, []string{"sh", "-c", "kill -KILL $$"}, []string{collector.SubsystemLifecycle}, nil, nil)
	if err != nil {
		g.broken("tree", "run the command", err)
		return
	}
	ws, _ := run.State.Sys().(syscall.WaitStatus)
	e := run.Report.GetCommand().GetExit()
	g.check("tree", m.label+": a command SIGKILL ended: killed in ptop's wait() and in the report",
		ws.Signaled() && ws.Signal() == syscall.SIGKILL && e.GetSignal() == "SIGKILL" && e.Status == nil,
		"SIGKILL", fmt.Sprintf("wait %v, report %v", ws.Signal(), e))
}
