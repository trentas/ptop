//go:build linux && ebpf

package main

import (
	"bufio"
	"context"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/proto"

	"github.com/trentas/ptop/internal/bpf"
	"github.com/trentas/ptop/internal/node"
	pb "github.com/trentas/ptop/pkg/streampb"
)

// ─── nodewaits: a trigger on what waits too long (#235) ─────────────────────
//
// Pods, each stuck in its own way or idle, and a trigger on each for any of
// the three kinds. Every stuck one fires once, for its own kind, and the idle one
// never does. Their waits are older than the triggers, so each is timed from the
// first look.

//go:embed testdata/nodewaits.c
var nodeWaitsSource []byte

const (
	nodeWaitLockers = 3
	nodeWaitSecs    = 3
	// A look a second, one to begin with, and the time each takes.
	nodeWaitLate = 2500 * time.Millisecond
	// The most the looks may be apart here.
	nodeWaitApart = 10 * time.Second
	// What the idle pod has that may be a hang: a futex with no libc function on
	// its stack, and a read of a datagram socket.
	nodeWaitUntold = 2
)

func checkNodeWaits(g *grader, _ int) {
	const axis = "nodewaits"
	broken := func(what string, err error) { g.broken(axis, what, err) }
	if _, err := os.Stat("/sys/fs/cgroup/cgroup.controllers"); err != nil {
		g.skip(axis, "waits by cgroup", "no cgroup v2 hierarchy at /sys/fs/cgroup")
		return
	}
	dir, err := os.MkdirTemp("", "ptop-selftest-nodewaits-")
	if err != nil {
		broken("a scratch directory", err)
		return
	}
	defer os.RemoveAll(dir)
	bin, err := buildC(dir, "nodewaits", nodeWaitsSource, []string{"-O1", "-pthread", "-fno-omit-frame-pointer", fmt.Sprintf("-DN_LOCKERS=%d", nodeWaitLockers)})
	if err != nil {
		broken("building the planted program", err)
		return
	}
	silent, err := net.Listen("tcp4", "127.0.0.1:0") // the kernel acknowledges, and nobody answers
	if err != nil {
		broken("the peer that never answers", err)
		return
	}
	defer silent.Close()
	half, err := newWaitSockPeer(func(_ *waitSockPeer, c net.Conn) error { // answers, and not to the end
		if _, err := io.ReadFull(c, make([]byte, 3)); err != nil {
			return err
		}
		time.Sleep(20 * time.Millisecond) // a tick apart: who spoke last is told by the clock
		_, err := io.WriteString(c, "half")
		return err
	})
	if err != nil {
		broken("the peer that answers half", err)
		return
	}
	defer half.close()
	port := strconv.Itoa(silent.Addr().(*net.TCPAddr).Port)
	diskPath, thaw, err := stuckDisk(dir)
	noDisk := errors.Is(err, unix.ENODEV)
	if err != nil && !noDisk {
		broken("a disk that does not answer", err)
		return
	}
	defer thaw()

	base := fmt.Sprintf("/sys/fs/cgroup/ptop-selftest-nodewaits-%d", os.Getpid())
	defer removeCgroups(base)
	type plant struct {
		name           string
		args           []string
		kind           pb.NodeBlockedWaitKind
		threads, conns uint32
		// Threads that a look finds too, past the one nodeWaitSecs after the arming.
		later  uint32
		thread string
		pod    nodePod
		run    *runningPod
		id     uint64
	}
	const (
		lock = pb.NodeBlockedWaitKind_NODE_BLOCKED_WAIT_KIND_LOCK
		sock = pb.NodeBlockedWaitKind_NODE_BLOCKED_WAIT_KIND_SOCKET
		disk = pb.NodeBlockedWaitKind_NODE_BLOCKED_WAIT_KIND_DISK
	)
	plants := []*plant{
		{name: "threads behind a mutex", args: []string{"lock"}, kind: lock, threads: nodeWaitLockers, thread: "locker"},
		{name: "a thread reading the rest of a reply", args: []string{"rest", strconv.Itoa(half.port())}, kind: sock, threads: 1, thread: "reader"},
		// Its connection fires, and its thread is seconds later to have waited as
		// long: they are one wait.
		{name: "a thread reading a reply that does not come", args: []string{"read", port}, kind: sock, conns: 1, later: 1},
		{name: "a request with no reply, and every thread in epoll", args: []string{"pending", port}, kind: sock, conns: 1},
		{name: "an idle program", args: []string{"idle"}},
	}
	idle := plants[4]
	if noDisk {
		g.skip(axis, "a write to a disk that does not answer", "this kernel has no ext4 to freeze under it")
	} else {
		plants = append(plants, &plant{name: "a write to a disk that does not answer", args: []string{"disk", diskPath}, kind: disk, threads: 1, thread: "nodewaits"})
	}
	for i, p := range plants {
		p.pod = nodePod{base: base, uid: fmt.Sprintf("%08x-0235-4b10-8c4e-d0000000000%d", os.Getpid(), i), cid: strings.Repeat(fmt.Sprintf("0235ca%02d", i), 8)}
		defer p.pod.rmdir()
		if err := p.pod.mkdir(); err != nil {
			broken("the pods' cgroups", err)
			return
		}
		if p.run, err = startIn(p.pod, bin, p.args...); err != nil {
			broken(p.name, err)
			return
		}
		defer p.run.stop()
	}
	defer thaw() // before the pods are waited for: one cannot be killed until then

	rec, err := node.Start(node.Options{Budget: noBudget, Watch: bpf.NodeOptions{Core: true}})
	if err != nil {
		broken("start the recorder", err)
		return
	}
	defer rec.Close()
	arm := func(p *plant, kind pb.NodeBlockedWaitKind) error {
		id, err := rec.Arm(&pb.ArmRequest{Trigger: &pb.NodeTrigger{
			Kind: pb.NodeTriggerKind_NODE_TRIGGER_KIND_BLOCKED_WAIT, Scope: &pb.NodeTrigger_PodUid{PodUid: p.pod.uid},
			BlockedWait: kind, BlockedSeconds: nodeWaitSecs, TtlSeconds: 600, CooldownSeconds: proto.Uint32(0), PostSeconds: proto.Uint32(0),
		}})
		p.id = id
		return err
	}
	armed := time.Now()
	for _, p := range plants {
		err := arm(p, pb.NodeBlockedWaitKind_NODE_BLOCKED_WAIT_KIND_ANY)
		var no *node.Refusal
		if errors.As(err, &no) && no.Reason == "UNSUPPORTED_KERNEL" && strings.Contains(no.Detail, "6.1") {
			g.skip(axis, "waits by cgroup", no.Detail)
			return
		}
		if err != nil {
			broken("arm on "+p.name, err)
			return
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sent := make(chan *pb.NodeTriggerFire, 100)
	seen := map[uint64]bool{} // the watcher's
	go func() {
		_ = rec.WatchFires(ctx, 0, func(f *pb.NodeTriggerFire) error {
			// Sent as it happens and again once ready, or once if that is at once.
			if !seen[f.FireId] {
				seen[f.FireId] = true
				sent <- f
			}
			return nil
		})
	}()
	fires := map[uint64][]*pb.NodeTriggerFire{}
	// The looks are a second apart, or a hundred times what the last one took: on a
	// slow machine a fire is that much later, and the trigger says so. Twice: one
	// look finds the wait, and one past its time tells it.
	apart := time.Second
	late := func() time.Duration { return nodeWaitLate + 2*(apart-time.Second) }
	collect := func(from time.Time, d time.Duration) {
		tick := time.NewTicker(100 * time.Millisecond)
		defer tick.Stop()
		for time.Since(from) < d+late() {
			select {
			case f := <-sent:
				fires[f.TriggerId] = append(fires[f.TriggerId], f)
			case <-tick.C:
				for _, t := range rec.ListTriggers().Triggers {
					apart = min(max(apart, time.Duration(t.GetWaitScan().GetIntervalNs())), nodeWaitApart)
				}
			}
		}
	}
	say := func(fs []*pb.NodeTriggerFire) string {
		out := []string{}
		for _, f := range fs {
			w := f.Event.GetBlockedWait()
			out = append(out, fmt.Sprintf("%s %dt %dc", strings.TrimPrefix(w.GetKind().String(), "NODE_BLOCKED_WAIT_KIND_"), w.GetThreads(), w.GetConnections()))
		}
		return strings.Join(out, ", ")
	}
	want := func(p *plant) string {
		n := p.threads
		if fs := fires[p.id]; len(fs) > 0 && fs[0].FiredAt.AsTime().Sub(armed) > nodeWaitSecs*time.Second+500*time.Millisecond {
			n += p.later
		}
		return fmt.Sprintf("%s %dt %dc", strings.TrimPrefix(p.kind.String(), "NODE_BLOCKED_WAIT_KIND_"), n, p.conns)
	}
	look := func(id uint64) *pb.NodeWaitScan {
		all := rec.ListTriggers().Triggers
		i := slices.IndexFunc(all, func(s *pb.NodeTriggerStatus) bool { return s.TriggerId == id })
		if i < 0 {
			return nil
		}
		return all[i].WaitScan
	}
	sayLook := func(l *pb.NodeWaitScan) string {
		return fmt.Sprintf("%d undetermined of %d threads of %d processes, %d unread", l.GetUndetermined(), l.GetThreads(), l.GetProcesses(), l.GetUnreadProcesses())
	}
	// Twice what a fire takes: a wait must not fire again.
	collect(armed, 2*nodeWaitSecs*time.Second)
	for _, p := range plants {
		if p == idle {
			continue
		}
		fs := fires[p.id]
		g.check(axis, p.name+" fires once, for its own kind", len(fs) > 0 && say(fs) == want(p), want(p), say(fs)+"; the last look: "+sayLook(look(p.id)))
		if len(fs) == 0 {
			continue
		}
		ev, w := fs[0].Event, fs[0].Event.GetBlockedWait()
		waited, after := time.Duration(w.GetLongestNs()), fs[0].FiredAt.AsTime().Sub(armed)
		const least = nodeWaitSecs * time.Second
		// The connections are older than the trigger, and the kernel has their time.
		most := after + 50*time.Millisecond
		if p.conns > 0 {
			most = time.Hour
		}
		g.check(axis, "  timed no longer than the trigger has been armed, and told within a look or two", waited >= least && waited <= most && after < least+late(),
			fmt.Sprintf("%v or more, within %v", least, least+late()), fmt.Sprintf("%v, after %v", waited, after))
		pr := ev.GetProcess()
		g.check(axis, "  with its process, thread and pod", pr.GetPid() == uint32(p.run.cmd.Process.Pid) && pr.GetComm() == "nodewaits" &&
			pr.GetParentPid() == uint32(os.Getpid()) && (p.thread == "" || w.GetThread() == p.thread) && ev.Owner.GetPodUid() == p.pod.uid && ev.Owner.GetContainerId() == p.pod.cid,
			fmt.Sprintf("%d %q", p.run.cmd.Process.Pid, p.thread), fmt.Sprintf("%d %q in %s", pr.GetPid(), w.GetThread(), ev.Owner.GetCgroupPath()))
	}
	g.check(axis, "a pool, a poll, a sleep, an accept, a server's next request and a lock tried each second fire nothing", len(fires[idle.id]) == 0, "none", say(fires[idle.id]))
	last := look(idle.id)
	g.check(axis, "what cannot be told there is said to be so", last.GetUndetermined() == nodeWaitUntold && last.GetProcesses() == 1 && last.GetUnreadProcesses() == 0,
		fmt.Sprintf("%d undetermined of 1 process", nodeWaitUntold), sayLook(last))

	// The lock goes round, and is waited for anew.
	p := plants[0]
	if _, err := io.WriteString(p.run.in, "a"); err != nil {
		broken("the lock's second round", err)
		return
	}
	if s, err := p.run.line(); err != nil || s != "ready" {
		broken("the lock's second round", fmt.Errorf("%q %v", s, err))
		return
	}
	collect(time.Now(), nodeWaitSecs*time.Second)
	g.check(axis, "a new wait fires again", len(fires[p.id]) == 2, "2 fires", fmt.Sprintf("%d: %s", len(fires[p.id]), say(fires[p.id])))

	restore := bpf.UnscopedWaitsForSelftest()
	defer restore()
	for _, s := range rec.ListTriggers().Triggers {
		rec.Disarm(s.TriggerId)
	}
	err = arm(p, lock)
	var no *node.Refusal
	g.check(axis, "a kernel before 6.1 refuses it", errors.As(err, &no) && no.Reason == "UNSUPPORTED_KERNEL", "UNSUPPORTED_KERNEL", fmt.Sprint(err))
}

// stuckDisk is a disk that answers no write until thaw, which is safe to call
// again: a loop device over a file of an ext4 that is frozen. A write to the
// frozen ext4 itself would not do, since it waits for a lock of the kernel's and
// not for a disk. ENODEV is a kernel with no ext4.
func stuckDisk(dir string) (path string, thaw func(), err error) {
	var undo []func()
	thaw = func() {
		for i := len(undo) - 1; i >= 0; i-- {
			undo[i]()
		}
		undo = nil
	}
	defer func() {
		if err != nil {
			thaw()
		}
	}()
	image, mnt := filepath.Join(dir, "ext4"), filepath.Join(dir, "mnt")
	if err := errors.Join(os.WriteFile(image, nil, 0o600), os.Truncate(image, 32<<20), os.Mkdir(mnt, 0o700)); err != nil {
		return "", thaw, err
	}
	if out, err := exec.Command("mkfs.ext4", "-q", "-F", "-b", "4096", image).CombinedOutput(); err != nil {
		return "", thaw, fmt.Errorf("mkfs.ext4: %w: %s", err, out)
	}
	under, err := loopOver(image)
	if err != nil {
		return "", thaw, err
	}
	err = unix.Mount(under.Name(), mnt, "ext4", 0, "")
	_ = under.Close() // the mount has it
	if err != nil {
		return "", thaw, fmt.Errorf("mount the ext4: %w", err)
	}
	undo = append(undo, func() { _ = unix.Unmount(mnt, unix.MNT_DETACH) })
	file := filepath.Join(mnt, "disk")
	if err := errors.Join(os.WriteFile(file, nil, 0o600), os.Truncate(file, 1<<20)); err != nil {
		return "", thaw, err
	}
	dev, err := loopOver(file)
	if err != nil {
		return "", thaw, err
	}
	undo = append(undo, func() { _ = dev.Close() })
	fs, err := os.Open(mnt)
	if err != nil {
		return "", thaw, err
	}
	undo = append(undo, func() { _ = fs.Close() })
	if err := unix.IoctlSetInt(int(fs.Fd()), freezeFS, 0); err != nil {
		return "", thaw, fmt.Errorf("freeze the ext4: %w", err)
	}
	undo = append(undo, func() { _ = unix.IoctlSetInt(int(fs.Fd()), thawFS, 0) })
	return dev.Name(), thaw, nil
}

// startIn runs a program in a pod's cgroup, and waits for its "ready".
func startIn(p nodePod, bin string, args ...string) (*runningPod, error) {
	return startAt(p.dir(), bin, args...)
}

// startAt is startIn for any cgroup, by its directory.
func startAt(cgroup, bin string, args ...string) (*runningPod, error) {
	cg, err := os.Open(cgroup)
	if err != nil {
		return nil, err
	}
	defer cg.Close()
	cmd := exec.Command(bin, args...)
	cmd.Stderr = os.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: int(cg.Fd())}
	in, err1 := cmd.StdinPipe()
	out, err2 := cmd.StdoutPipe()
	if err := errors.Join(err1, err2, cmd.Start()); err != nil {
		return nil, err
	}
	r := &runningPod{cmd: cmd, in: in, out: bufio.NewReader(out)}
	if s, err := r.line(); err != nil || s != "ready" {
		r.stop()
		return nil, fmt.Errorf("it said %q: %w", s, err)
	}
	return r, nil
}
