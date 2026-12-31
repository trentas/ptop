//go:build linux && ebpf

package main

import (
	"bufio"
	"bytes"
	"context"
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
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/trentas/ptop/internal/bpf"
	"github.com/trentas/ptop/internal/node"
	pb "github.com/trentas/ptop/pkg/streampb"
)

// ─── node: every process on the machine, by pod (#214) ─────────────────────
//
// Two pods are built the way a runtime builds one: a cgroup named as the
// kubelet and containerd name them, and a first process that is pid 1 of a
// pid namespace. The first pod's cgroup is older than the recorder, which has
// to find it by walking the hierarchy. The second's is made after, lives for
// one program and is gone before the dump, so only the kernel's record of its
// creation can name it.
//
// The first pod plants its events three times, and the window dumped is the
// second time's. Every event of the pod in it is graded, and no other may be
// there.

const (
	nodePodPeer  = "nodepod:"
	nodePeerAddr = "127.0.0.30" // what the pod connects to
	nodeLossAddr = "127.0.0.31"

	nodeOldExecs     = 3 // a program older than the pod
	nodeDroppedExecs = 2 // one the pod wrote after it started
	nodeTTYExecs     = 1 // one with a terminal
	nodeNobodyExecs  = 2 // one started as another user
	nodeConnects     = 5
	nodeAccepts      = 4
)

func checkNode(g *grader, _ int) {
	// As nodedns: the kernel can skip a run of a program, and ptop then says so (#236).
	g.again("node", nodeRound)
}

func nodeRound(g *grader) (inTheWay string) {
	const axis = "node"
	if _, err := os.Stat("/sys/fs/cgroup/cgroup.controllers"); err != nil {
		g.skip(axis, "events attributed to a pod by cgroup", "no cgroup v2 hierarchy mounted at /sys/fs/cgroup")
		return
	}
	dir, err := os.MkdirTemp("", "ptop-selftest-node-")
	if err != nil {
		g.broken(axis, "a scratch directory", err)
		return
	}
	defer os.RemoveAll(dir)
	_ = os.Chmod(dir, 0o755) // nobody runs a program in it
	truePath, err := exec.LookPath("true")
	if err != nil {
		g.broken(axis, "true(1)", err)
		return
	}
	bin, err := os.ReadFile(truePath)
	if err != nil {
		g.broken(axis, "true(1)", err)
		return
	}
	if err := os.WriteFile(filepath.Join(dir, "old"), bin, 0o755); err != nil {
		g.broken(axis, "the program older than the pod", err)
		return
	}

	base := fmt.Sprintf("/sys/fs/cgroup/ptop-selftest-node-%d", os.Getpid())
	first := nodePod{base: base, uid: "3b1f8a52-6f0e-4d0c-9a57-0d6f2c1b7e11", cid: strings.Repeat("a1b2c3d4", 8), name: "checkout-7d9f"}
	second := nodePod{base: base, uid: "c0a80101-1111-4222-8333-444455556666", cid: strings.Repeat("0f1e2d3c", 8), name: "job-x"}
	logs := filepath.Join(dir, "pods")
	for _, p := range []nodePod{first, second} {
		if err := os.MkdirAll(filepath.Join(logs, "shop_"+p.name+"_"+p.uid), 0o755); err != nil {
			g.broken(axis, "the pods' log directories", err)
			return
		}
	}
	defer node.PodLogsForSelftest(logs)()
	if err := os.Mkdir(base, 0o755); err != nil {
		g.broken(axis, "a cgroup", err)
		return
	}
	defer removeCgroups(base)
	if err := first.mkdir(); err != nil {
		g.broken(axis, "the first pod's cgroup", err)
		return
	}
	defer first.rmdir()

	rec, err := node.Start(node.Options{})
	if err != nil {
		g.broken(axis, "start the recorder", err)
		return
	}
	defer rec.Close()

	ln, err := net.Listen("tcp4", nodePeerAddr+":0")
	if err != nil {
		g.broken(axis, "the pod's peer", err)
		return
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	time.Sleep(50 * time.Millisecond) // the clock an inode is stamped with ticks
	pod, err := first.start(dir, ln.Addr().String())
	if err != nil {
		g.broken(axis, "start the first pod", err)
		return
	}
	defer pod.stop()
	port, err := pod.line()
	if err != nil {
		g.broken(axis, "the first pod", err)
		return
	}
	var from, to time.Time
	for round := range 3 {
		time.Sleep(20 * time.Millisecond)
		if round == 1 {
			from = time.Now()
		}
		err := pod.plant()
		for i := 0; i < nodeAccepts && err == nil; i++ {
			var c net.Conn
			if c, err = net.Dial("tcp4", "127.0.0.1:"+port); err == nil {
				_ = c.Close()
			}
		}
		if err != nil {
			g.broken(axis, "the pod's events", err)
			return
		}
		if round == 1 {
			to = time.Now()
		}
	}
	if err := second.runOnce(dir); err != nil {
		g.broken(axis, "the pod made after the recorder", err)
		return
	}
	// On the host, no pod's.
	if err := exec.Command(filepath.Join(dir, "old")).Run(); err != nil {
		g.broken(axis, "the host's exec", err)
		return
	}

	// No settling: a dump reads what the kernel holds first.
	h, events, err := nodeDump(rec, &pb.DumpRequest{
		From: timestamppb.New(from), To: timestamppb.New(to), PodUids: []string{first.uid},
	})
	if err != nil {
		g.broken(axis, "dump the window", err)
		return
	}
	gradeNodeWindow(g, first, dir, ln.Addr().String(), port, pod.cmd.Process.Pid, h, events)
	// A record that found no room is no such thing.
	if len(h.Losses) > 0 && !slices.ContainsFunc(h.Losses, func(l *pb.NodeLoss) bool { return !l.SkippedRuns }) {
		inTheWay = "the kernel skipped runs of the programs in the window"
	}

	_, all, err := nodeDump(rec, &pb.DumpRequest{})
	if err != nil {
		g.broken(axis, "dump the ring", err)
		return
	}
	var entrypoints, seconds, hosts []*pb.NodeEvent
	for _, e := range all {
		x := e.GetExec()
		switch {
		case x == nil:
		case e.Owner.PodUid == first.uid && x.PidInNamespace == 1:
			entrypoints = append(entrypoints, e)
		case e.Owner.PodUid == second.uid:
			seconds = append(seconds, e)
		case x.Path == filepath.Join(dir, "old") && e.Process.ParentPid == uint32(os.Getpid()):
			hosts = append(hosts, e)
		}
	}
	g.check(axis, "the pod's entrypoint is its pid 1", len(entrypoints) == 1, "1 exec", fmt.Sprintf("%d", len(entrypoints)))
	named := len(seconds) == 1 && seconds[0].Owner.PodName == second.name && seconds[0].Owner.PodNamespace == "shop" &&
		seconds[0].Owner.ContainerId == second.cid
	g.check(axis, "a pod made after the attach and gone before the dump is named", named,
		"1 exec by shop/"+second.name, describeOwners(seconds))
	plain := len(hosts) == 1 && hosts[0].Owner.PodUid == "" && hosts[0].Owner.CgroupPath != "" &&
		hosts[0].Owner.Attribution != pb.NodeAttribution_NODE_ATTRIBUTION_UNRESOLVED
	g.check(axis, "the same program run outside the pods is not a pod's", plain, "1 exec, its cgroup named", describeOwners(hosts))

	checkNodeLoss(g, axis)
	return inTheWay
}

func gradeNodeWindow(g *grader, p nodePod, dir, peer, port string, pid int, h *pb.DumpHeader, events []*pb.NodeEvent) {
	const axis = "node"
	counts := map[string]int{}
	owner, process, local := true, true, true
	for _, e := range events {
		o := e.Owner
		owner = owner && o.Attribution == pb.NodeAttribution_NODE_ATTRIBUTION_POD && o.PodName == p.name &&
			o.PodNamespace == "shop" && o.ContainerId == p.cid && o.Runtime == "containerd" &&
			"/sys/fs/cgroup"+o.CgroupPath == p.dir()
		if e.Kind == pb.NodeEventKind_NODE_EVENT_KIND_ACCEPT {
			process = process && e.Process == nil
		} else {
			process = process && e.Process != nil && (e.Process.Pid == uint32(pid) || e.Process.ParentPid == uint32(pid))
		}
		key := "other"
		switch {
		case e.GetExec() != nil:
			x := e.GetExec()
			key = "exec " + strings.TrimPrefix(x.Path, dir+"/")
			if x.Tty {
				key += " tty"
			}
			if x.FileChangedAfterStart == nil {
				key += " unknown"
			} else if *x.FileChangedAfterStart {
				key += " changed"
			}
			if e.Process.GetUid() != 0 {
				key += fmt.Sprintf(" uid %d", e.Process.Uid)
			}
		case e.Kind == pb.NodeEventKind_NODE_EVENT_KIND_CONNECT && e.GetConnection().Remote == peer:
			key = "connect"
		case e.Kind == pb.NodeEventKind_NODE_EVENT_KIND_ACCEPT:
			key = "accept"
			local = local && strings.HasSuffix(e.GetConnection().Local, ":"+port) &&
				strings.HasPrefix(e.GetConnection().Remote, "127.0.0.1:")
		case e.GetCredChange() != nil:
			b, a := e.GetCredChange().Before, e.GetCredChange().After
			key = fmt.Sprintf("cred %d/%d→%d/%d", b.Uid, b.Euid, a.Uid, a.Euid)
			if b.EffectiveCaps == 0 || a.EffectiveCaps != 0 {
				key += fmt.Sprintf(" caps %x→%x", b.EffectiveCaps, a.EffectiveCaps)
			}
		}
		counts[key]++
	}
	want := map[string]int{
		"exec old":             nodeOldExecs,
		"exec dropped changed": nodeDroppedExecs,
		"exec old tty":         nodeTTYExecs,
		"exec old uid 65534":   nodeNobodyExecs,
		"cred 0/0→65534/65534": nodeNobodyExecs,
		"connect":              nodeConnects,
		"accept":               nodeAccepts,
	}
	for _, k := range []string{"exec old", "exec dropped changed", "exec old tty", "exec old uid 65534", "cred 0/0→65534/65534", "connect", "accept"} {
		g.check(axis, "the pod's window: "+k, counts[k] == want[k], strconv.Itoa(want[k]), strconv.Itoa(counts[k]))
		delete(counts, k)
	}
	g.check(axis, "nothing else is in the pod's window", len(counts) == 0, "map[]", fmt.Sprint(counts))
	g.check(axis, "each is the pod's, by name, container and cgroup", owner && len(events) > 0, "shop/"+p.name, describeOwners(events))
	g.check(axis, "each names its process, and an accept none", process, "pids of the pod", fmt.Sprint(process))
	g.check(axis, "an accept has the listener's port and the caller", local, ":"+port, fmt.Sprint(local))
	g.check(axis, "the header counts them, and says the window is whole",
		h.Complete && h.Events == uint64(len(events)) && len(h.Losses) == 0,
		fmt.Sprintf("complete, %d events", len(events)), fmt.Sprintf("complete %v, %d events, losses %v", h.Complete, h.Events, h.Losses))
	partial := h.Probe.State == pb.ProbeState_PROBE_STATE_PARTIAL && strings.Contains(h.Probe.Detail, "credential changes")
	g.check(axis, "the probe says the one hook it cannot vouch for", partial, "partial: credential changes…", h.Probe.State.String()+": "+h.Probe.Detail)
}

// checkNodeLoss overflows a ring nobody reads. Every connect has to be in it
// or counted lost.
func checkNodeLoss(g *grader, axis string) {
	defer bpf.ShrinkNodeRingForSelftest()()
	tr, err := bpf.OpenNodeTracer(bpf.NodeOptions{Core: true, Failures: true})
	if err != nil {
		g.broken(axis, "open a tracer on a one-page ring", err)
		return
	}
	defer tr.Close()
	const planted = 300
	quietThread(func() {
		for range planted {
			fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM, 0)
			if err != nil {
				return
			}
			_ = unix.Connect(fd, &unix.SockaddrInet4{Port: 1, Addr: [4]byte{127, 0, 0, 31}})
			_ = unix.Close(fd)
		}
	})
	if err := tr.Flush(); err != nil {
		g.broken(axis, "flush the ring", err)
		return
	}
	read := 0
	for {
		r, err := tr.Next()
		if errors.Is(err, bpf.ErrNodeFlushed) {
			break
		}
		if err != nil {
			g.broken(axis, "read the ring", err)
			return
		}
		if r.Kind == bpf.NodeConnect && r.Remote.Addr().String() == nodeLossAddr {
			read++
		}
	}
	lost := tr.Lost()[bpf.NodeConnect]
	// The host's own connects are in the counter too, so it can be over.
	g.check(axis, "a connect the kernel's ring had no room for is counted", read < planted && uint64(read)+lost >= planted,
		fmt.Sprintf("%d, some of them lost", planted), fmt.Sprintf("%d read + %d lost", read, lost))
}

func nodeDump(rec *node.Recorder, req *pb.DumpRequest) (*pb.DumpHeader, []*pb.NodeEvent, error) {
	var h *pb.DumpHeader
	var events []*pb.NodeEvent
	err := rec.Dump(context.Background(), req, func(r *pb.DumpResponse) error {
		if r.GetHeader() != nil {
			h = r.GetHeader()
		} else {
			events = append(events, r.GetEvent())
		}
		return nil
	})
	return h, events, err
}

func describeOwners(events []*pb.NodeEvent) string {
	seen := map[string]int{}
	for _, e := range events {
		o := e.Owner
		name := o.PodNamespace + "/" + o.PodName
		if o.PodUid == "" {
			name = strings.TrimPrefix(o.Attribution.String(), "NODE_ATTRIBUTION_") + " " + o.CgroupPath
		}
		seen[name]++
	}
	return fmt.Sprintf("%d events: %v", len(events), seen)
}

// nodePod is a pod with one container, in the systemd driver's cgroups.
type nodePod struct{ base, uid, cid, name string }

func (p nodePod) slice() string {
	return filepath.Join(p.base, "kubepods-burstable-pod"+strings.ReplaceAll(p.uid, "-", "_")+".slice")
}
func (p nodePod) dir() string  { return filepath.Join(p.slice(), "cri-containerd-"+p.cid+".scope") }
func (p nodePod) mkdir() error { return os.MkdirAll(p.dir(), 0o755) }
func (p nodePod) rmdir()       { removeCgroups(p.dir(), p.slice()) }

type runningPod struct {
	cmd *exec.Cmd
	in  io.WriteCloser
	out *bufio.Reader
}

// attrs births a process in the pod: its cgroup, and pid 1 of a namespace. In a
// session of its own, as a runtime starts one: otherwise the pod has the
// terminal the selftest was run from, and every exec in it reads tty.
func (p nodePod) attrs(dir *os.File) *syscall.SysProcAttr {
	return &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: int(dir.Fd()), Cloneflags: syscall.CLONE_NEWPID, Setsid: true}
}

func (p nodePod) start(dir, peer string) (*runningPod, error) {
	cg, err := os.Open(p.dir())
	if err != nil {
		return nil, err
	}
	defer cg.Close()
	cmd := peerCmd(nodePodPeer + dir + "," + peer)
	cmd.SysProcAttr = p.attrs(cg)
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

func (r *runningPod) line() (string, error) {
	s, err := r.out.ReadString('\n')
	s = strings.TrimSpace(s)
	if msg, bad := strings.CutPrefix(s, "error: "); bad {
		return "", errors.New(msg)
	}
	return s, err
}

// plant has the pod plant its events, once.
func (r *runningPod) plant() error {
	if _, err := io.WriteString(r.in, "plant\n"); err != nil {
		return err
	}
	_, err := r.line()
	return err
}

func (r *runningPod) stop() {
	_ = r.in.Close()
	_ = r.cmd.Process.Kill()
	_ = r.cmd.Wait()
}

// runOnce is a pod that lives for one program.
func (p nodePod) runOnce(dir string) error {
	if err := p.mkdir(); err != nil {
		return err
	}
	defer p.rmdir()
	cg, err := os.Open(p.dir())
	if err != nil {
		return err
	}
	defer cg.Close()
	cmd := exec.Command(filepath.Join(dir, "old"))
	cmd.SysProcAttr = p.attrs(cg)
	return cmd.Run()
}

// runNodePod is the first pod's entrypoint.
func runNodePod(spec string) {
	dir, peer, _ := strings.Cut(spec, ",")
	fail := func(err error) {
		fmt.Println("error:", err)
		os.Exit(1)
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		fail(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	// The image's layers are older than its pid 1. This one is not.
	bin, err := os.ReadFile(filepath.Join(dir, "old"))
	if err != nil {
		fail(err)
	}
	time.Sleep(20 * time.Millisecond)
	if err := os.WriteFile(filepath.Join(dir, "dropped"), bin, 0o755); err != nil {
		fail(err)
	}
	fmt.Println(ln.Addr().(*net.TCPAddr).Port)
	in := bufio.NewReader(os.Stdin)
	for {
		if _, err := in.ReadString('\n'); err != nil {
			os.Exit(0)
		}
		if err := plantNodeEvents(dir, peer); err != nil {
			fail(err)
		}
		fmt.Println("planted")
	}
}

func plantNodeEvents(dir, peer string) error {
	run := func(n int, name string, attr func() (*syscall.SysProcAttr, *os.File, error)) error {
		for range n {
			cmd := exec.Command(filepath.Join(dir, name))
			if attr != nil {
				a, stdin, err := attr()
				if err != nil {
					return err
				}
				cmd.SysProcAttr = a
				if stdin != nil {
					defer stdin.Close()
					cmd.Stdin = stdin
				}
			}
			var out bytes.Buffer
			cmd.Stderr = &out
			if err := cmd.Run(); err != nil {
				return fmt.Errorf("%s: %w %s", name, err, out.String())
			}
		}
		return nil
	}
	if err := run(nodeOldExecs, "old", nil); err != nil {
		return err
	}
	if err := run(nodeDroppedExecs, "dropped", nil); err != nil {
		return err
	}
	if err := run(nodeNobodyExecs, "old", func() (*syscall.SysProcAttr, *os.File, error) {
		return &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}}, nil, nil
	}); err != nil {
		return err
	}
	ptmx, err := os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		return err
	}
	defer ptmx.Close()
	if err := run(nodeTTYExecs, "old", func() (*syscall.SysProcAttr, *os.File, error) {
		if err := unix.IoctlSetPointerInt(int(ptmx.Fd()), unix.TIOCSPTLCK, 0); err != nil {
			return nil, nil, err
		}
		n, err := unix.IoctlGetInt(int(ptmx.Fd()), unix.TIOCGPTN)
		if err != nil {
			return nil, nil, err
		}
		tty, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|unix.O_NOCTTY, 0)
		return &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}, tty, err
	}); err != nil {
		return err
	}
	for range nodeConnects {
		c, err := net.Dial("tcp4", peer)
		if err != nil {
			return err
		}
		_ = c.Close()
	}
	return nil
}
