//go:build linux

package serve

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/trentas/ptop/internal/bpf"
	"github.com/trentas/ptop/pkg/collector"
	pb "github.com/trentas/ptop/pkg/streampb"
)

// RunCommand is `ptop -- <command>` (#226): it attaches every probe to a
// cgroup made for the command, starts the command in it, and reports on the
// command's tree once the command exits. Nothing the command spawns runs
// before the probes do: the cgroup is empty until the command is cloned into
// it (CLONE_INTO_CGROUP), and each descendant is in it from birth.
//
// The command gets the caller's stdio and environment as they are. It does not
// get ptop's signal handling: ptop forwards what a supervisor sends ptop, and
// leaves to the terminal what the terminal sends the whole process group, as
// a shell does while it waits for a foreground job (see forwardSignal).
//
// The error is for a command that never ran: not found, not executable, no
// cgroup to put it in, no probe attached. Once it ran, its status is in the
// result whatever became of the report.
func RunCommand(ctx context.Context, o CommandOptions) (*CommandRun, error) {
	if len(o.Args) == 0 {
		return nil, errors.New("serve: RunCommand needs a command")
	}
	path, err := lookCommand(o.Args[0])
	if err != nil {
		return nil, err
	}

	cg, err := newTreeCgroup()
	if err != nil {
		return nil, err
	}
	run := &CommandRun{Cgroup: cg}
	defer func() { run.CgroupLeft = !removeTreeCgroup(cg) }()
	cgPath, cgID, err := bpf.ResolveCgroupSpec(cg)
	if err != nil {
		return nil, fmt.Errorf("the command's cgroup %s: %w", cg, err)
	}
	target := TargetTree(cgPath, cgID, path)

	cfg := o.Set
	cfg.PID, cfg.Cgroup, cfg.Tree = 0, cgPath, true
	cfg.ListCap = o.Capture.ListCap
	feed := collector.StartFeed(ctx, cfg)
	// Before the cgroup goes: a map holding it keeps it from being freed.
	defer feed.Stop()
	if !anyProbeRunning(feed.Set) {
		return nil, fmt.Errorf("%w: no probe attached to the command's cgroup, so it was not run (the probe set says why: ptop --caps)", ErrNothingAttached)
	}

	// The fd the clone puts the child in. Opened by path, so it is checked
	// against the cgroup the probes filter on.
	cgFD, err := unix.Open(cgPath, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open the command's cgroup %s: %w", cgPath, err)
	}
	defer unix.Close(cgFD)
	var st unix.Stat_t
	if err := unix.Fstat(cgFD, &st); err != nil || st.Ino != cgID {
		return nil, fmt.Errorf("the command's cgroup %s was replaced after the probes attached", cgPath)
	}

	capOpts := o.Capture
	capOpts.For = 0
	w, err := openWindow(ctx, target, feed, nil, capOpts)
	if err != nil {
		return nil, err
	}

	// Each axis's first reading in the window is its baseline, and a report
	// subtracts it. Taken after the command started, it would hold what the
	// command did first, and a command shorter than a reading would read as
	// nothing at all. So the command waits for them, with its cgroup empty
	// (the selftest's rule: plant after every axis has taken its first
	// reading). A signal meanwhile stops ptop before anything has run.
	if sig, ok := w.readings.awaitBaselines(o.Signals); !ok {
		w.close(pb.WindowEnd_WINDOW_END_INTERRUPTED)
		return nil, fmt.Errorf("%w (%v)", ErrInterrupted, sig)
	}

	cmd := &exec.Cmd{
		Path:        path,
		Args:        o.Args,
		Stdin:       orFile(o.Stdin, os.Stdin),
		Stdout:      orFile(o.Stdout, os.Stdout),
		Stderr:      orFile(o.Stderr, os.Stderr),
		SysProcAttr: &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: cgFD},
	}
	if err := cmd.Start(); err != nil {
		w.close(pb.WindowEnd_WINDOW_END_INTERRUPTED)
		if errors.Is(err, fs.ErrPermission) || errors.Is(err, syscall.ENOEXEC) {
			return nil, fmt.Errorf("%w: %s: %v", ErrCommandNotExecutable, path, err)
		}
		return nil, fmt.Errorf("start %s: %w", path, err)
	}
	pid := cmd.Process.Pid
	fmt.Fprintf(os.Stderr, "[ptop] observing %s, pid %d, and everything it starts\n", path, pid)
	if o.Started != nil {
		o.Started <- pid
	}

	waited := make(chan struct{})
	go func() { _ = cmd.Wait(); close(waited) }()
	for done := false; !done; {
		select {
		case sig := <-o.Signals:
			forwardSignal(cmd.Process, sig)
		case <-waited:
			done = true
		}
	}
	// Everything that happened before the command's exit is in the readings
	// that follow it. A daemon it left running is not waited for: the window
	// is the command's.
	w.readings.mark()
	outlived := treeProcesses(cgPath)
	w.readings.settle(ctx, treeSettleMax)
	rep := w.close(pb.WindowEnd_WINDOW_END_TARGET_EXITED)

	ps := cmd.ProcessState
	run.Report, run.State = rep, ps
	rep.Command = &pb.CommandRun{Pid: int32(pid), Outlived: uint32(outlived)}
	if ws, ok := ps.Sys().(syscall.WaitStatus); ok {
		rep.Command.Exit = ExitStatusPB(collector.ExitStatusOfWait(uint32(ws)))
	}
	return run, nil
}

// treeSettleMax bounds the wait for the readings that follow the command's
// exit. They come every second or faster; a collector that publishes no more
// is not waited for past it.
const treeSettleMax = 5 * time.Second

// forwardSignal passes a signal ptop received to the command. SIGINT and
// SIGQUIT are the terminal's: it sends them to the foreground process group,
// which the command shares with ptop, so the command has them already, and a
// second copy would make one Ctrl-C two. ptop does not act on them either: it
// keeps observing until the command exits, as a shell waits for a foreground
// job. A supervisor signals ptop's pid alone, so the rest are passed on.
func forwardSignal(p *os.Process, sig os.Signal) {
	if sig == syscall.SIGINT || sig == syscall.SIGQUIT {
		return
	}
	_ = p.Signal(sig)
}

// lookCommand resolves the command as a shell would: on PATH unless it names
// a path. A directory of PATH that is relative (".") is honoured, as a shell
// honours it.
func lookCommand(name string) (string, error) {
	p, err := exec.LookPath(name)
	if err != nil && !errors.Is(err, exec.ErrDot) {
		switch {
		case errors.Is(err, exec.ErrNotFound), errors.Is(err, fs.ErrNotExist):
			return "", fmt.Errorf("%w: %s", ErrCommandNotFound, name)
		case errors.Is(err, fs.ErrPermission):
			return "", fmt.Errorf("%w: %s", ErrCommandNotExecutable, name)
		}
		return "", fmt.Errorf("%s: %w", name, err)
	}
	if abs, err := filepath.Abs(p); err == nil {
		p = abs
	}
	return p, nil
}

// newTreeCgroup makes the command's cgroup under ptop's own. A cgroup with
// processes of its own has no controller enabled for its children, so the
// new one is a plain leaf: it accounts nothing, and it needs nothing but a
// directory ptop may create there.
func newTreeCgroup() (string, error) {
	self, err := bpf.CgroupOfPID(os.Getpid())
	if err != nil {
		return "", fmt.Errorf("ptop's own cgroup: %w", err)
	}
	base := "ptop-tree-" + strconv.Itoa(os.Getpid())
	for i := 0; i < 100; i++ {
		name := base
		if i > 0 {
			name += "-" + strconv.Itoa(i)
		}
		dir := filepath.Join(self, name)
		err := os.Mkdir(dir, 0o755)
		if err == nil {
			return dir, nil
		}
		if !errors.Is(err, fs.ErrExist) {
			return "", fmt.Errorf("%w: create %s: %v", ErrNoTreeCgroup, dir, err)
		}
	}
	return "", fmt.Errorf("%w: every name under %s is taken", ErrNoTreeCgroup, self)
}

// removeTreeCgroup removes the command's cgroup, and reports whether it did.
// A process that outlived the command keeps it in place.
func removeTreeCgroup(dir string) bool {
	return unix.Rmdir(dir) == nil
}

// treeProcesses counts the processes in a cgroup and the cgroups below it.
func treeProcesses(dir string) int {
	n := 0
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() {
			return nil
		}
		b, err := os.ReadFile(filepath.Join(p, "cgroup.procs"))
		if err != nil {
			return nil
		}
		n += len(strings.Fields(string(b)))
		return nil
	})
	return n
}

// anyProbeRunning reports whether a probe of the set runs on eBPF: without
// one the command would run unobserved.
func anyProbeRunning(set *collector.Set) bool {
	for _, st := range set.Probes() {
		if st.State.Running() && st.Source == "eBPF" {
			return true
		}
	}
	return false
}

func orFile(f, def *os.File) *os.File {
	if f != nil {
		return f
	}
	return def
}
