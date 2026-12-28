//go:build linux && ebpf

package main

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/trentas/ptop/internal/bpf"
	"github.com/trentas/ptop/internal/node"
	pb "github.com/trentas/ptop/pkg/streampb"
)

// ─── nodeinbound: what a listener never got to accept (#236) ────────────────
//
// A pod's listeners that accept nothing, and clients outside it. A client that is
// to be slow has a filter on its socket that drops the SYN-ACK, so its request
// waits at the listener; once the filter is off, the repeated SYN-ACK is answered,
// into a queue that has filled meanwhile.

//go:embed testdata/nodeinbound.c
var nodeInboundSource []byte

const (
	inBacklog = 16 // the kernel holds one more
	inSYNs    = 7  // to the full IPv4 queue
	inSYNs6   = 3  // to the other, by IPv6
	inLate    = 5  // answer into the full IPv4 queue
	inLate6   = 2  // into the other, by IPv6
	inLate46  = 3  // into the other, by IPv4
	inSilent  = 4  // connect to TCP_DEFER_ACCEPT, and say nothing
	inFine    = 6  // connect to a listener with room
)

func checkNodeInbound(g *grader, _ int) {
	const axis = "nodeinbound"
	broken := func(what string, err error) { g.broken(axis, what, err) }
	if _, err := os.Stat("/sys/fs/cgroup/cgroup.controllers"); err != nil {
		g.skip(axis, "listeners by cgroup", "no cgroup v2 hierarchy at /sys/fs/cgroup")
		return
	}
	dir, err := os.MkdirTemp("", "ptop-selftest-nodeinbound-")
	if err != nil {
		broken("a scratch directory", err)
		return
	}
	defer os.RemoveAll(dir)
	bin, err := buildC(dir, "nodeinbound", nodeInboundSource, []string{"-O1", fmt.Sprintf("-DBACKLOG=%d", inBacklog)})
	if err != nil {
		broken("building the listeners", err)
		return
	}
	base := fmt.Sprintf("/sys/fs/cgroup/ptop-selftest-nodeinbound-%d", os.Getpid())
	defer removeCgroups(base)
	pod := nodePod{base: base, uid: fmt.Sprintf("%08x-0236-4b10-8c4e-d00000000001", os.Getpid()), cid: strings.Repeat("0236ca01", 8)}
	quiet := nodePod{base: base, uid: fmt.Sprintf("%08x-0236-4b10-8c4e-d00000000002", os.Getpid()), cid: strings.Repeat("0236ca02", 8)}
	defer quiet.rmdir()
	defer pod.rmdir()
	if err := errors.Join(pod.mkdir(), quiet.mkdir()); err != nil {
		broken("the pods' cgroups", err)
		return
	}
	rec, err := node.Start(node.Options{Budget: noBudget, Watch: bpf.NodeOptions{Failures: true, AggInterval: failEvery}})
	if err != nil {
		broken("start the recorder", err)
		return
	}
	defer rec.Close()
	run, err := startIn(pod, bin)
	if err != nil {
		broken("the pod", err)
		return
	}
	defer run.stop()
	line, err := run.line()
	var v4, v6, deferred, wide int
	if _, err1 := fmt.Sscan(line, &v4, &v6, &deferred, &wide); err != nil || err1 != nil {
		broken("the pod's ports", fmt.Errorf("%q: %v", line, errors.Join(err, err1)))
		return
	}

	var clients []int
	defer func() {
		for _, fd := range clients {
			// A reset, which ends the listener's side too.
			_ = unix.SetsockoptLinger(fd, unix.SOL_SOCKET, unix.SO_LINGER, &unix.Linger{Onoff: 1})
			_ = unix.Close(fd)
		}
	}()
	var failed error
	connect := func(n int, family, port int, deaf bool) (fds []int) {
		for range n {
			fd, err := inboundConnect(family, port, deaf)
			if err != nil {
				failed = errors.Join(failed, err)
				return fds
			}
			fds = append(fds, fd)
		}
		clients = append(clients, fds...)
		return fds
	}
	arm := func(port int) (uint64, error) {
		return rec.Arm(&pb.ArmRequest{Trigger: &pb.NodeTrigger{
			Kind: pb.NodeTriggerKind_NODE_TRIGGER_KIND_ACCEPT_OVERFLOW, Scope: &pb.NodeTrigger_PodUid{PodUid: pod.uid}, ListenPort: uint32(port),
			TtlSeconds: 600, CooldownSeconds: proto.Uint32(0), PostSeconds: proto.Uint32(0), MaxFires: 100,
		}})
	}
	full, err1 := arm(v4)
	fine, err2 := arm(wide)
	if err := errors.Join(err1, err2); err != nil {
		broken("arm the triggers", err)
		return
	}

	nextInterval()
	from, kernel := time.Now(), listenOverflows()
	late := connect(inLate, unix.AF_INET, v4, true)
	late = append(late, connect(inLate6, unix.AF_INET6, v6, true)...)
	late = append(late, connect(inLate46, unix.AF_INET, v6, true)...)
	connect(inBacklog+1, unix.AF_INET, v4, false)
	connect(inBacklog+1, unix.AF_INET6, v6, false)
	connect(inSilent, unix.AF_INET, deferred, false)
	connect(inFine, unix.AF_INET, wide, false)
	time.Sleep(100 * time.Millisecond)
	syns := append(connect(inSYNs, unix.AF_INET, v4, false), connect(inSYNs6, unix.AF_INET6, v6, false)...)
	time.Sleep(200 * time.Millisecond)
	for _, fd := range syns { // before the kernel sends the SYN again
		_ = unix.Close(fd)
		clients = slices.DeleteFunc(clients, func(c int) bool { return c == fd })
	}
	for _, fd := range late {
		failed = errors.Join(failed, unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_DETACH_FILTER, 0))
	}
	if failed != nil {
		broken("the clients", failed)
		return
	}
	// The SYN-ACKs are repeated 1s after the first, and then 2s after that.
	time.Sleep(time.Until(from.Add(2 * time.Second)))
	to, dropped := time.Now(), listenOverflows()-kernel
	s, err := rec.Summarize(context.Background(), &pb.SummarizeRequest{From: timestamppb.New(from), To: timestamppb.New(to), PodUids: []string{pod.uid, quiet.uid}})
	if err != nil || len(s.Workloads) != 2 {
		broken("a summary", fmt.Errorf("%d workloads, %v", len(s.GetWorkloads()), err))
		return
	}

	names := map[uint32]string{uint32(v4): "ipv4", uint32(v6): "both", uint32(deferred): "deferred", uint32(wide): "wide"}
	say := func(c *pb.NodeKindCount) string {
		var out []string
		for _, r := range c.Rows {
			in := r.GetInbound()
			how := "not answered"
			if in.GetClientAnswered() {
				how = "answered"
			}
			out = append(out, fmt.Sprintf("%s %s ×%d", names[in.GetLocalPort()], how, r.Count))
		}
		slices.Sort(out)
		return strings.Join(out, ", ")
	}
	const overflow, handshake = pb.NodeEventKind_NODE_EVENT_KIND_ACCEPT_OVERFLOW, pb.NodeEventKind_NODE_EVENT_KIND_HANDSHAKE_LATE
	c := failCount(s.Workloads[0], overflow)
	rows := map[string]uint64{}
	for _, r := range c.Rows {
		rows[fmt.Sprint(names[r.GetInbound().GetLocalPort()], r.GetInbound().GetClientAnswered())] = r.Count
	}
	// Both ends' timers have the SYN-ACK sent again a second later, and a client
	// answers each one it gets: once or twice, as they fall. The kernel's own
	// counter knows how often.
	twice := func(got, n uint64) bool { return got >= n && got <= 2*n }
	g.check(axis, "each SYN that found the queue full, by its listener's port", len(rows) == 4 && rows["ipv4false"] == inSYNs && rows["bothfalse"] == inSYNs6 || c.Count == nil,
		fmt.Sprintf("ipv4 ×%d, both ×%d", inSYNs, inSYNs6), failSay(c)+": "+say(c))
	g.check(axis, "each last ACK that did, IPv4 and IPv6", twice(rows["ipv4true"], inLate) && twice(rows["bothtrue"], inLate6+inLate46) || c.Count == nil,
		fmt.Sprintf("ipv4 ×%d, both ×%d, or up to twice that", inLate, inLate6+inLate46), say(c))
	g.check(axis, "  in all, as many as the kernel counts", failIs(s, c, dropped), strconv.FormatUint(dropped, 10), failSay(c))
	h := failCount(s.Workloads[0], handshake)
	const lates = inLate + inLate6 + inLate46 + inSilent
	want := fmt.Sprintf("both not answered ×%d, deferred answered ×%d, ipv4 not answered ×%d", inLate6+inLate46, inSilent, inLate)
	g.check(axis, "each handshake not over in a second, once, and whether the client had answered", failIs(s, h, lates) && (say(h) == want || h.Count == nil),
		fmt.Sprintf("%d: %s", lates, want), failSay(h)+": "+say(h))
	q, q1 := failCount(s.Workloads[1], overflow), failCount(s.Workloads[1], handshake)
	g.check(axis, "a pod that listens to nothing has none of either", failIs(s, q, 0) && failIs(s, q1, 0), "0, 0", failSay(q)+", "+failSay(q1))
	fires := map[uint64]uint32{}
	for _, t := range rec.ListTriggers().Triggers {
		fires[t.TriggerId] = t.Fires
	}
	g.check(axis, "a trigger on the full listener's port fires, and one on another port does not", fires[full] > 0 && fires[fine] == 0,
		"1 or more, 0", fmt.Sprintf("%d, %d", fires[full], fires[fine]))
}

// inboundConnect starts a connect to a port on loopback. A deaf one drops all that
// the socket receives.
func inboundConnect(family, port int, deaf bool) (int, error) {
	fd, err := unix.Socket(family, unix.SOCK_STREAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return 0, err
	}
	if deaf {
		none := unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K}
		err = unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &unix.SockFprog{Len: 1, Filter: &none})
	}
	if err == nil {
		var to unix.Sockaddr = &unix.SockaddrInet4{Port: port, Addr: [4]byte{127, 0, 0, 1}}
		if family == unix.AF_INET6 {
			to = &unix.SockaddrInet6{Port: port, Addr: [16]byte{15: 1}}
		}
		if err = unix.Connect(fd, to); errors.Is(err, unix.EINPROGRESS) {
			err = nil
		}
	}
	if err != nil {
		_ = unix.Close(fd)
		return 0, err
	}
	return fd, nil
}

// listenOverflows is TcpExt's ListenOverflows, of this network namespace.
func listenOverflows() uint64 {
	b, _ := os.ReadFile("/proc/net/netstat")
	var names []string
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Fields(l)
		if len(f) == 0 || f[0] != "TcpExt:" {
			continue
		}
		if names == nil {
			names = f
			continue
		}
		if i := slices.Index(names, "ListenOverflows"); i > 0 && i < len(f) {
			n, _ := strconv.ParseUint(f[i], 10, 64)
			return n
		}
	}
	return 0
}
