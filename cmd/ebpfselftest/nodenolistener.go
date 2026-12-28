//go:build linux && ebpf

package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/trentas/ptop/internal/bpf"
	"github.com/trentas/ptop/internal/node"
	pb "github.com/trentas/ptop/pkg/streampb"
)

// ─── nodenolistener: a connect to a port nobody listens on (#236) ───────────
//
// Two pods, each with a network namespace of its own that no socket names. The
// machine has a veth pair to the first, and the first has one to the second, of
// addresses the machine does not have.

const (
	nlNode   = 3 // the machine to itself
	nlSelf   = 5 // the pod to itself
	nlVeth   = 4 // the machine to the pod
	nlVeth6  = 2 // the same, by IPv6
	nlOther  = 6 // the second pod to the first
	nlStray  = 7 // segments of no connection, which are refused too and are no connect
	nlScan   = 5000
	nlPort   = 81 // that nobody listens on, in any of them
	nlPodDev = "ptopnl0"
)

func checkNodeNoListener(g *grader, _ int) {
	const axis = "nodenolistener"
	broken := func(what string, err error) { g.broken(axis, what, err) }
	if _, err := os.Stat("/sys/fs/cgroup/cgroup.controllers"); err != nil {
		g.skip(axis, "refused connects by pod", "no cgroup v2 hierarchy at /sys/fs/cgroup")
		return
	}
	base := fmt.Sprintf("/sys/fs/cgroup/ptop-selftest-nolistener-%d", os.Getpid())
	defer removeCgroups(base)
	var pods [2]nodePod
	var runs [2]*runningPod
	for i := range pods {
		pods[i] = nodePod{base: base, uid: fmt.Sprintf("%08x-0236-4b11-8c4e-d0000000000%d", os.Getpid(), i), cid: strings.Repeat(fmt.Sprintf("0236cb0%d", i), 8)}
		defer pods[i].rmdir()
		if err := pods[i].mkdir(); err != nil {
			broken("the pods' cgroups", err)
			return
		}
		run, err := startIn(pods[i], "unshare", "-n", "sh", "-c", "ip link set lo up && echo ready && exec cat")
		if err != nil {
			broken("a pod", err)
			return
		}
		defer run.stop()
		runs[i] = run
	}
	first, second := runs[0].cmd.Process.Pid, runs[1].cmd.Process.Pid

	_ = exec.Command("modprobe", "veth").Run()
	defer exec.Command("ip", "link", "del", nlPodDev).Run()
	wired := true
	if out, err := exec.Command("ip", "link", "add", nlPodDev, "type", "veth", "peer", "name", "eth0", "netns", fmt.Sprint(first)).CombinedOutput(); err != nil {
		if !strings.Contains(string(out), "Unknown device type") {
			broken("a veth pair", fmt.Errorf("%w: %s", err, out))
			return
		}
		wired = false
		g.skip(axis, "a client elsewhere, and one at an address of the machine's", "this kernel has no veth")
	}
	if wired {
		in := func(pid int, args ...string) []string {
			return append([]string{"nsenter", "-t", fmt.Sprint(pid), "-n", "ip"}, args...)
		}
		for _, c := range [][]string{
			{"ip", "addr", "add", "198.18.236.1/30", "dev", nlPodDev},
			{"ip", "addr", "add", "fd00:236::1/64", "dev", nlPodDev, "nodad"},
			{"ip", "link", "set", nlPodDev, "up"},
			in(first, "addr", "add", "198.18.236.2/30", "dev", "eth0"),
			in(first, "addr", "add", "fd00:236::2/64", "dev", "eth0", "nodad"),
			in(first, "link", "set", "eth0", "up"),
			in(first, "link", "add", "eth1", "type", "veth", "peer", "name", "eth0", "netns", fmt.Sprint(second)),
			in(first, "addr", "add", "198.18.236.5/30", "dev", "eth1"),
			in(first, "link", "set", "eth1", "up"),
			in(second, "addr", "add", "198.18.236.6/30", "dev", "eth0"),
			in(second, "link", "set", "eth0", "up"),
		} {
			if out, err := exec.Command(c[0], c[1:]...).CombinedOutput(); err != nil {
				broken(strings.Join(c, " "), fmt.Errorf("%w: %s", err, out))
				return
			}
		}
	}

	rec, err := node.Start(node.Options{Budget: noBudget, Watch: bpf.NodeOptions{Failures: true, AggInterval: failEvery}})
	if err != nil {
		broken("start the recorder", err)
		return
	}
	defer rec.Close()

	var failed error
	refusedAt := func(pid, n int, to func(int) unix.Sockaddr) {
		failed = errors.Join(failed, inNetnsOf(pid, func() error {
			for i := range n {
				if err := connectRefused(to(i)); err != nil {
					return err
				}
			}
			return nil
		}))
	}
	v4 := func(a, b, c, d byte, port int) func(int) unix.Sockaddr {
		return func(int) unix.Sockaddr { return &unix.SockaddrInet4{Port: port, Addr: [4]byte{a, b, c, d}} }
	}
	nextInterval()
	from := time.Now()
	refusedAt(0, nlNode, v4(127, 0, 0, 1, nlPort))
	refusedAt(first, nlSelf, v4(127, 0, 0, 1, nlPort))
	failed = errors.Join(failed, inNetnsOf(first, func() error { return straySegments(nlStray, nlPort) }))
	pod := uint64(nlSelf)
	rows := []string{fmt.Sprintf("81 ITSELF ×%d", nlSelf)}
	if wired {
		refusedAt(0, nlVeth, v4(198, 18, 236, 2, nlPort))
		refusedAt(0, nlVeth6, func(int) unix.Sockaddr {
			return &unix.SockaddrInet6{Port: nlPort + 1, Addr: [16]byte{0: 0xfd, 2: 0x02, 3: 0x36, 15: 2}}
		})
		refusedAt(second, nlOther, v4(198, 18, 236, 5, nlPort))
		pod += nlVeth + nlVeth6 + nlOther
		rows = append(rows, fmt.Sprintf("81 NODE ×%d", nlVeth), fmt.Sprintf("81 OTHER ×%d", nlOther), fmt.Sprintf("82 NODE ×%d", nlVeth6))
	}
	if failed != nil {
		broken("the refused connects", failed)
		return
	}
	time.Sleep(10 * time.Millisecond)
	req := &pb.SummarizeRequest{From: timestamppb.New(from), To: timestamppb.New(time.Now()), PodUids: []string{pods[0].uid, pods[1].uid}}
	container, err := inodeAt(pods[0].dir())
	if err != nil {
		broken("the container's cgroup", err)
		return
	}
	root, err := inodeAt("/sys/fs/cgroup")
	if err != nil {
		broken("the root cgroup", err)
		return
	}
	req.CgroupIds = []uint64{container}
	s, err := rec.Summarize(context.Background(), req)
	if err != nil || len(s.Workloads) != 3 {
		broken("a summary", fmt.Errorf("%d workloads, %v", len(s.GetWorkloads()), err))
		return
	}
	const kind = pb.NodeEventKind_NODE_EVENT_KIND_NO_LISTENER
	say := func(c *pb.NodeKindCount, port func(uint32) bool) string {
		var out []string
		for _, r := range c.Rows {
			if in := r.GetInbound(); port(in.GetLocalPort()) {
				out = append(out, fmt.Sprintf("%d %s ×%d", in.GetLocalPort(), strings.TrimPrefix(in.GetClient().String(), "NODE_CLIENT_"), r.Count))
			}
		}
		slices.Sort(out)
		return strings.Join(out, ", ")
	}
	all := func(uint32) bool { return true }
	mine, theirs, its := failCount(s.Workloads[1], kind), failCount(s.Workloads[2], kind), failCount(s.Workloads[0], kind)
	g.check(axis, "each connect to a pod's closed port, of the pod, by port and by where the client is", failIs(s, mine, pod) && (say(mine, all) == strings.Join(rows, ", ") || mine.Count == nil),
		fmt.Sprintf("%d: %s", pod, strings.Join(rows, ", ")), failSay(mine)+": "+say(mine, all))
	g.check(axis, "  and none of the pod that nobody connects to", failIs(s, theirs, 0), "0", failSay(theirs))
	g.check(axis, "  which container's port it was is not known, and is not said to be none",
		its.Count == nil && its.Absence == pb.NodeCountAbsence_NODE_COUNT_ABSENCE_UNRESOLVED, "UNRESOLVED", failSay(its))

	// The machine's own, among whatever else connects to it.
	if s, err = rec.Summarize(context.Background(), &pb.SummarizeRequest{From: req.From, To: req.To}); err != nil {
		broken("a summary", err)
		return
	}
	got := "no row of the root cgroup"
	for _, w := range s.Workloads {
		if w.Owner.CgroupId == root {
			got = say(failCount(w, kind), func(p uint32) bool { return p == nlPort })
		}
	}
	want := fmt.Sprintf("81 NODE ×%d", nlNode)
	g.check(axis, "a connect to the machine's own closed port, of the machine", got == want, want, got)

	// A scan of more ports than there is room for.
	nextInterval()
	from = time.Now()
	refusedAt(second, nlScan, func(i int) unix.Sockaddr {
		return &unix.SockaddrInet4{Port: 1000 + i, Addr: [4]byte{127, 0, 0, 1}}
	})
	if failed != nil {
		broken("the scan", failed)
		return
	}
	time.Sleep(10 * time.Millisecond)
	s, err = rec.Summarize(context.Background(), &pb.SummarizeRequest{From: timestamppb.New(from), To: timestamppb.New(time.Now()), PodUids: []string{pods[1].uid}})
	if err != nil {
		broken("a summary", err)
		return
	}
	c := failCount(s.Workloads[0], kind)
	var unkept uint64
	for _, r := range c.Rows {
		if r.GetInbound().GetLocalPort() == 0 {
			unkept += r.Count
		}
	}
	// 4,096 ports an interval, and the scan can lie over two.
	g.check(axis, "a scan of 5,000 ports is counted whole, those past the table's room without their port", failIs(s, c, nlScan) && unkept > 0 && unkept <= nlScan-4096+100,
		fmt.Sprintf("%d, up to %d of them", nlScan, nlScan-4096+100), fmt.Sprintf("%s, %d of them", failSay(c), unkept))
}

func inodeAt(path string) (uint64, error) {
	var st unix.Stat_t
	err := unix.Stat(path, &st)
	return st.Ino, err
}

// inNetnsOf runs f in a process's network namespace; 0 is this one.
func inNetnsOf(pid int, f func() error) error {
	if pid == 0 {
		return f()
	}
	done := make(chan error)
	go func() {
		runtime.LockOSThread() // and never unlocked: the thread ends here
		ns, err := os.Open(fmt.Sprintf("/proc/%d/ns/net", pid))
		if err == nil {
			err = unix.Setns(int(ns.Fd()), unix.CLONE_NEWNET)
			_ = ns.Close()
		}
		if err == nil {
			err = f()
		}
		done <- err
	}()
	return <-done
}

func connectRefused(to unix.Sockaddr) error {
	family := unix.AF_INET
	if _, ok := to.(*unix.SockaddrInet6); ok {
		family = unix.AF_INET6
	}
	fd, err := unix.Socket(family, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	if err := unix.Connect(fd, to); !errors.Is(err, unix.ECONNREFUSED) {
		return fmt.Errorf("a connect to %v was not refused: %v", to, err)
	}
	return nil
}

// straySegments sends n ACKs of no connection to a port of 127.0.0.1, and reads a
// reset for each.
func straySegments(n, port int) error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.IPPROTO_TCP)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 2})
	for i := range n {
		tcp := make([]byte, 20)
		binary.BigEndian.PutUint16(tcp, uint16(40000+i))
		binary.BigEndian.PutUint16(tcp[2:], uint16(port))
		tcp[12], tcp[13] = 5<<4, 0x10 // ACK
		sum := uint32(2*0x7f00 + 2*1 + unix.IPPROTO_TCP + len(tcp))
		for j := 0; j < len(tcp); j += 2 {
			sum += uint32(binary.BigEndian.Uint16(tcp[j:]))
		}
		for sum > 0xffff {
			sum = sum>>16 + sum&0xffff
		}
		binary.BigEndian.PutUint16(tcp[16:], ^uint16(sum))
		if err := unix.Sendto(fd, tcp, 0, &unix.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}); err != nil {
			return err
		}
	}
	b := make([]byte, 128)
	for resets := 0; resets < n; {
		m, err := unix.Read(fd, b)
		if err != nil {
			return fmt.Errorf("%d resets of %d: %w", resets, n, err)
		}
		if m >= 40 && int(binary.BigEndian.Uint16(b[20:])) == port && b[33]&0x04 != 0 {
			resets++
		}
	}
	return nil
}
