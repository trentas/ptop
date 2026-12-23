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
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/proto"

	"github.com/trentas/ptop/internal/bpf"
	"github.com/trentas/ptop/pkg/collector"
	pb "github.com/trentas/ptop/pkg/streampb"
)

// RunCommand is `ptop -- <command>` (#226): it attaches every probe to the
// command's tree, starts the command in it, and reports on the tree once the
// command exits. Nothing the command spawns runs before the probes do.
//
// The tree is told from the rest of the host one of two ways (treeScope), in
// order of preference. A cgroup made for the command: it is empty until the
// command is cloned into it (CLONE_INTO_CGROUP), and each descendant is in it
// from birth. Where ptop may not make one, the kernel follows the tree: the
// lifecycle probe takes the command in at its exec and each fork of a member
// at birth, and every probe filters on what it took in.
//
// The command gets the caller's stdio and environment as they are. It does not
// get ptop's signal handling: ptop forwards what a supervisor sends ptop, and
// leaves to the terminal what the terminal sends the whole process group, as
// a shell does while it waits for a foreground job (see forwardSignal).
//
// The error is for a command that never ran: not found, not executable, no
// way to follow its tree, no probe attached. Once it ran, its status is in
// the result whatever became of the report.
func RunCommand(ctx context.Context, o CommandOptions) (*CommandRun, error) {
	if len(o.Args) == 0 {
		return nil, errors.New("serve: RunCommand needs a command")
	}
	path, err := lookCommand(o.Args[0])
	if err != nil {
		return nil, err
	}

	scope, err := newTreeScope(o.Membership)
	if err != nil {
		return nil, err
	}
	run := &CommandRun{Cgroup: scope.cgroup}
	// Last: after the probes, since a map holding the cgroup keeps it from
	// being freed.
	defer scope.close(run)

	cfg := o.Set
	cfg.PID, cfg.Cgroup, cfg.Tree, cfg.TreeMembers = 0, scope.cgroup, true, scope.members
	cfg.ListCap = o.Capture.ListCap
	feed := collector.StartFeed(ctx, cfg)
	defer feed.Stop()
	if !anyProbeRunning(feed.Set) {
		return nil, fmt.Errorf("%w: no probe attached to the command's tree, so it was not run (the probe set says why: ptop --caps)", ErrNothingAttached)
	}
	if err := scope.ready(feed.Set); err != nil {
		return nil, err
	}

	capOpts := o.Capture
	capOpts.For = 0
	w, err := openWindow(ctx, scope.target(path), feed, nil, capOpts)
	if err != nil {
		return nil, err
	}

	// Each axis's first reading in the window is its baseline, and a report
	// subtracts it. Taken after the command started, it would hold what the
	// command did first, and a command shorter than a reading would read as
	// nothing at all. So the command waits for them, with its tree empty
	// (the selftest's rule: plant after every axis has taken its first
	// reading). A signal meanwhile stops ptop before anything has run.
	if sig, ok := w.readings.awaitBaselines(o.Signals); !ok {
		w.close(pb.WindowEnd_WINDOW_END_INTERRUPTED)
		return nil, fmt.Errorf("%w (%v)", ErrInterrupted, sig)
	}

	cmd := &exec.Cmd{
		Path:   path,
		Args:   o.Args,
		Stdin:  orFile(o.Stdin, os.Stdin),
		Stdout: orFile(o.Stdout, os.Stdout),
		Stderr: orFile(o.Stderr, os.Stderr),
	}
	if err := scope.start(cmd); err != nil {
		w.close(pb.WindowEnd_WINDOW_END_INTERRUPTED)
		return nil, err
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
	outlived, counted := scope.outlived(feed.Set)
	w.readings.settle(ctx, treeSettleMax)
	rep := w.close(pb.WindowEnd_WINDOW_END_TARGET_EXITED)

	ps := cmd.ProcessState
	run.Report, run.State = rep, ps
	rep.Command = &pb.CommandRun{Pid: int32(pid)}
	if counted {
		rep.Command.Outlived = proto.Uint32(uint32(outlived))
	}
	if ws, ok := ps.Sys().(syscall.WaitStatus); ok {
		rep.Command.Exit = ExitStatusPB(collector.ExitStatusOfWait(uint32(ws)))
	}
	return run, nil
}

// treeScope is how a command's tree is told from the rest of the host (#226):
// a cgroup made for the command, or the kernel following it (members).
type treeScope struct {
	// cgroup is the command's cgroup and cgID its inode; "" when the kernel
	// follows the tree.
	cgroup string
	cgID   uint64
	// fd is the cgroup's directory, which the clone puts the command in.
	fd int
	// members is the tree the kernel follows; nil in a cgroup.
	members *bpf.TreeMembers
}

// newTreeScope makes the command's cgroup, or where ptop may not, the tree
// the kernel follows, unless m picks one.
func newTreeScope(m Membership) (*treeScope, error) {
	var cgErr error
	if m != MembershipTracking {
		cg, err := newTreeCgroup()
		if err == nil {
			path, id, err := bpf.ResolveCgroupSpec(cg)
			if err != nil {
				removeTreeCgroup(cg)
				return nil, fmt.Errorf("the command's cgroup %s: %w", cg, err)
			}
			return &treeScope{cgroup: path, cgID: id, fd: -1}, nil
		}
		if m == MembershipCgroup || !errors.Is(err, ErrNoTreeCgroup) {
			return nil, err
		}
		cgErr = err
	}
	members, err := bpf.NewTreeMembers()
	if err != nil {
		if cgErr != nil {
			return nil, fmt.Errorf("%w, and the kernel cannot follow the tree instead: %v", cgErr, err)
		}
		return nil, fmt.Errorf("%w: %v", ErrNoTreeMembers, err)
	}
	if cgErr != nil {
		fmt.Fprintf(os.Stderr, "[ptop] %v: the kernel follows the command's tree instead\n", cgErr)
	}
	return &treeScope{fd: -1, members: members}, nil
}

// ready checks, once the probes run, that the tree can be followed: the
// cgroup still the one they filter on, or the probe that keeps the kernel's
// tree running.
func (s *treeScope) ready(set *collector.Set) error {
	if s.members != nil {
		// Every probe filters on the members, and only the lifecycle probe
		// adds any: without it, each would read a tree that never grows.
		if set.ProcLifecycleEBPF == nil {
			why := "not running"
			for _, st := range set.Probes() {
				if st.Name == collector.SubsystemLifecycle && st.Detail != "" {
					why = st.Detail
				}
			}
			return fmt.Errorf("%w: the kernel follows the command's tree through the lifecycle probe (%s), so it was not run", ErrNothingAttached, why)
		}
		return nil
	}
	// The fd the clone puts the child in. Opened by path, so it is checked
	// against the cgroup the probes filter on.
	fd, err := unix.Open(s.cgroup, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open the command's cgroup %s: %w", s.cgroup, err)
	}
	s.fd = fd
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil || st.Ino != s.cgID {
		return fmt.Errorf("the command's cgroup %s was replaced after the probes attached", s.cgroup)
	}
	return nil
}

// target is the scope on the wire.
func (s *treeScope) target(command string) Target {
	if s.members != nil {
		return TargetTreeTracked(command)
	}
	return TargetTree(s.cgroup, s.cgID, command)
}

// start starts the command in the tree: born in its cgroup, or forked by a
// thread the kernel was told to watch, which takes its child in at the exec.
func (s *treeScope) start(cmd *exec.Cmd) error {
	if s.members == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: s.fd}
		return startError(cmd.Path, cmd.Start())
	}
	// The kernel knows the command by the thread that forks it: this one,
	// held for the goroutine, so that no other runs on it meanwhile. A fork
	// another thread makes, a control process of ptop's own, is not taken.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := s.members.Arm(unix.Gettid()); err != nil {
		return fmt.Errorf("%w: %v", ErrNoTreeMembers, err)
	}
	if err := cmd.Start(); err != nil {
		_, _ = s.members.Disarm(0)
		return startError(cmd.Path, err)
	}
	root, derr := s.members.Disarm(bpf.TreeLaunchWait)
	if derr != nil || root == 0 {
		// It runs outside the tree: stopped before it does more.
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
		why := "the kernel did not take its exec in"
		if derr != nil {
			why = derr.Error()
		}
		return fmt.Errorf("%w: %s, so it was stopped", ErrNoTreeMembers, why)
	}
	return nil
}

// startError is a failed start, as an error RunCommand returns: not
// executable, or ptop's own.
func startError(path string, err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, fs.ErrPermission) || errors.Is(err, syscall.ENOEXEC) {
		return fmt.Errorf("%w: %s: %v", ErrCommandNotExecutable, path, err)
	}
	return fmt.Errorf("start %s: %w", path, err)
}

// outlived counts the tree's processes still running, read once the command
// has exited. counted is false when they could not be.
func (s *treeScope) outlived(set *collector.Set) (n int, counted bool) {
	if s.members == nil {
		return treeProcesses(s.cgroup), true
	}
	n, err := set.ProcLifecycleEBPF.TreeCensus()
	if err != nil {
		fmt.Fprintf(os.Stderr, "[ptop] what outlived the command is not counted: %v\n", err)
		return 0, false
	}
	return n, true
}

// close releases the scope once the probes are gone. The cgroup is removed
// when empty: a process that outlived the command keeps it in place.
func (s *treeScope) close(run *CommandRun) {
	if s.fd >= 0 {
		_ = unix.Close(s.fd)
	}
	if s.members != nil {
		s.members.Close()
		return
	}
	run.CgroupLeft = !removeTreeCgroup(s.cgroup)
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
