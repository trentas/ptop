//go:build linux && ebpf

package main

import (
	"context"
	_ "embed"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/trentas/ptop/internal/bpf"
	"github.com/trentas/ptop/internal/node"
	pb "github.com/trentas/ptop/pkg/streampb"
)

// ─── nodeflows: who talks to whom, and how much (#222) ───
//
// Three network namespaces: a client's, a server's, and between them one that stands for
// the machine, which forwards and translates as kube-proxy's rules have it. The machine's
// real one is not touched. Every request says how many bytes go each way, so what each
// side is to read is known to the byte.

//go:embed testdata/nodeflows.c
var nodeFlowsSource []byte

const (
	flClient, flServer   = "198.18.232.2", "198.18.232.6"
	flServer6            = "fd00:222:2::2"
	flService            = "198.18.232.100"
	flService6           = "fd00:222:ffff::100"
	flIngress            = "198.18.232.101" // another, that nobody here connects to
	flBySocket           = "198.18.232.102" // a Service's that the socket itself is given the backend of
	flPort, flServedPort = 80, 8080         // a Service's, and its backend's
	flSocketPort         = 8081             // the backend's of flBySocket
	flHeader             = 8                // of a request
)

// flowNets makes the namespaces. The last is the machine's.
func flowNets() (ns [3]*os.File, err error) {
	for i := range ns {
		if ns[i], err = emptyNetns(); err != nil {
			return ns, err
		}
	}
	run := func(in *os.File, stdin, line string) error {
		args := append([]string{"--net=/proc/self/fd/3"}, strings.Fields(line)...)
		cmd := exec.Command("nsenter", args...)
		cmd.ExtraFiles = []*os.File{in, ns[0], ns[1]}
		cmd.Stdin = strings.NewReader(stdin)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("%s: %w: %s", line, err, out)
		}
		return nil
	}
	_ = exec.Command("modprobe", "veth").Run()
	machine := ns[2]
	lines := []string{"ip link set lo up", "sysctl -qw net.ipv4.ip_forward=1", "sysctl -qw net.ipv6.conf.all.forwarding=1"}
	for i := range 2 {
		dev := fmt.Sprintf("pod%d", i)
		lines = append(lines,
			fmt.Sprintf("ip link add %s type veth peer name eth0 netns /proc/self/fd/%d", dev, 4+i),
			fmt.Sprintf("ip addr add 198.18.232.%d/30 dev %s", 4*i+1, dev),
			fmt.Sprintf("ip addr add fd00:222:%d::1/64 dev %s nodad", i+1, dev),
			"ip link set "+dev+" up")
	}
	// A node has one, and a connect to an address with no route is not translated.
	lines = append(lines, "ip route add default via "+flServer)
	for _, line := range lines {
		if err := run(machine, "", line); err != nil {
			return ns, err
		}
	}
	for i := range 2 {
		for _, line := range []string{
			"ip link set lo up",
			fmt.Sprintf("ip addr add 198.18.232.%d/30 dev eth0", 4*i+2),
			fmt.Sprintf("ip addr add fd00:222:%d::2/64 dev eth0 nodad", i+1),
			"ip link set eth0 up",
			fmt.Sprintf("ip route add default via 198.18.232.%d", 4*i+1),
			fmt.Sprintf("ip -6 route add default via fd00:222:%d::1", i+1),
		} {
			if err := run(ns[i], "", line); err != nil {
				return ns, err
			}
		}
	}
	// A Service's address is nobody's. What comes from a pod is translated before it is
	// routed, and what the machine sends as it goes out. Both are masqueraded.
	return ns, run(machine, fmt.Sprintf(`table inet kube {
	chain pre { type nat hook prerouting priority -100;
		ip daddr %[1]s tcp dport %[3]d dnat ip to %[4]s:%[6]d
		ip6 daddr %[2]s tcp dport %[3]d dnat ip6 to [%[5]s]:%[6]d
		ip daddr %[7]s tcp dport %[3]d dnat ip to %[4]s:9
	}
	chain out { type nat hook output priority -100;
		ip daddr %[1]s tcp dport %[3]d dnat ip to %[4]s:%[6]d
	}
	chain post { type nat hook postrouting priority 100;
		ct status dnat masquerade
	}
}
`, flService, flService6, flPort, flServer, flServer6, flServedPort, flIngress), "nft -f -")
}

func checkNodeFlows(g *grader, _ int) {
	const axis, what = "nodeflows", "who talks to whom, and how much"
	broken := func(what string, err error) { g.broken(axis, what, err) }
	if _, err := os.Stat("/sys/fs/cgroup/cgroup.controllers"); err != nil {
		g.skip(axis, what, "no cgroup v2 hierarchy at /sys/fs/cgroup")
		return
	}
	dir, err := os.MkdirTemp("", "ptop-selftest-nodeflows-")
	if err != nil {
		broken("a scratch directory", err)
		return
	}
	defer os.RemoveAll(dir)
	bin, err := buildC(dir, "nodeflows", nodeFlowsSource, []string{"-O1", "-pthread"})
	if err != nil {
		broken("building the pods' program", err)
		return
	}
	ns, err := flowNets()
	defer func() {
		for _, f := range ns {
			if f != nil {
				_ = f.Close()
			}
		}
	}()
	if err != nil {
		if strings.Contains(err.Error(), "nft") {
			g.skip(axis, what, "no rule here translates an address: "+err.Error())
			return
		}
		broken("the network namespaces", err)
		return
	}

	base := fmt.Sprintf("/sys/fs/cgroup/ptop-selftest-nodeflows-%d", os.Getpid())
	defer removeCgroups(base)
	const client, server, host, idle = 0, 1, 2, 3
	var pods [4]nodePod
	var run [4]*runningPod
	for i := range pods {
		pods[i] = nodePod{base: base, uid: fmt.Sprintf("%08x-0222-4b10-8c4e-f0000000000%d", os.Getpid(), i), cid: strings.Repeat(fmt.Sprintf("0222cf%02d", i), 8)}
		if err := pods[i].mkdir(); err != nil {
			broken("the pods' cgroups", err)
			return
		}
		defer pods[i].rmdir()
		in := ns[min(i, 2)]
		if run[i], err = startIn(pods[i], "nsenter", fmt.Sprintf("--net=/proc/%d/fd/%d", os.Getpid(), in.Fd()), bin); err != nil {
			broken("a pod", err)
			return
		}
		defer run[i].stop()
	}
	do := func(pod int, format string, args ...any) bool {
		line := fmt.Sprintf(format, args...)
		_, err := fmt.Fprintln(run[pod].in, line)
		said, err1 := run[pod].line()
		if err = errors.Join(err, err1); err == nil && said != "done" {
			err = errors.New(said)
		}
		if err != nil {
			broken(line, err)
		}
		return err == nil
	}
	// The first is older than the recorder, and has carried something already.
	if !do(server, "listen %d", flServedPort) || !do(client, "open 0 %s %d", flService, flPort) || !do(client, "use 0 %d %d", 5000, 70000) {
		return
	}

	start := func(b node.Budget) *node.Recorder {
		rec, err := node.Start(node.Options{Budget: b, Watch: bpf.NodeOptions{Flows: true, AggInterval: failEvery}})
		if err != nil {
			broken("start the recorder", err)
		}
		return rec
	}
	rec := start(noBudget)
	if rec == nil {
		return
	}
	defer func() {
		if rec != nil {
			_ = rec.Close()
		}
	}()
	read := func(from *timestamppb.Timestamp, pod int) (*pb.ReadFlowsResponse, *pb.NodeFlowWorkload) {
		r, err := rec.ReadFlows(context.Background(), &pb.ReadFlowsRequest{From: from, PodUids: []string{pods[pod].uid}, Top: 1000})
		if err != nil || len(r.Workloads) != 1 {
			broken("read the flows", fmt.Errorf("%d workloads: %w", len(r.GetWorkloads()), err))
			return nil, nil
		}
		return r, r.Workloads[0]
	}
	began := timestamppb.Now()
	rx := func() uint64 { // the client's interface's own count
		var n uint64
		_ = inNetns(ns[client], func() error {
			b, err := os.ReadFile("/proc/thread-self/net/dev")
			for line := range strings.Lines(string(b)) {
				if name, rest, ok := strings.Cut(line, ":"); ok && strings.TrimSpace(name) == "eth0" {
					n, err = strconv.ParseUint(strings.Fields(rest)[0], 10, 64)
				}
			}
			return err
		})
		return n
	}

	say := func(f *pb.NodeFlow) string {
		if f == nil {
			return "none"
		}
		short := func(s, prefix string) string { return strings.TrimPrefix(s, prefix) }
		return strings.TrimSpace(fmt.Sprintf("%s %s for %q port %d %s sent %d received %d opened %d accepted %d",
			short(f.Direction.String(), "NODE_FLOW_DIRECTION_"), f.Peer, f.Service, f.LocalPort, short(f.Destination.String(), "NODE_FLOW_DESTINATION_"),
			f.BytesSent, f.BytesReceived, f.Opened, f.Accepted))
	}
	expect := func(claim string, w *pb.NodeFlowWorkload, want *pb.NodeFlow) {
		var got *pb.NodeFlow
		var all []string
		for _, f := range w.GetFlows() {
			if f.Direction == want.Direction && f.Peer == want.Peer && f.Service == want.Service && f.LocalPort == want.LocalPort && f.Destination == want.Destination {
				got = f
			}
			all = append(all, say(f))
		}
		g.check(axis, claim, say(got) == say(want) && w.GetAbsence() == 0, say(want), fmt.Sprintf("%s (%v, all: %q)", say(got), w.GetAbsence(), all))
	}
	const (
		out, in, noDir = pb.NodeFlowDirection_NODE_FLOW_DIRECTION_OUT, pb.NodeFlowDirection_NODE_FLOW_DIRECTION_IN, pb.NodeFlowDirection_NODE_FLOW_DIRECTION_UNSPECIFIED
		bySocket       = pb.NodeFlowDestination_NODE_FLOW_DESTINATION_SOCKET
		postNAT        = pb.NodeFlowDestination_NODE_FLOW_DESTINATION_POST_NAT
	)
	flow := func(d pb.NodeFlowDirection, dst pb.NodeFlowDestination, peer, service string, port, n, up, down int) *pb.NodeFlow {
		f := &pb.NodeFlow{Direction: d, Destination: dst, Peer: peer, Service: service, LocalPort: uint32(port),
			BytesSent: uint64(n * (up + flHeader)), BytesReceived: uint64(n * down), Opened: uint64(n)}
		if d == in {
			f.BytesSent, f.BytesReceived, f.Accepted, f.Opened = f.BytesReceived, f.BytesSent, uint64(n), 0
		}
		return f
	}
	served, served6 := fmt.Sprintf("%s:%d", flServer, flServedPort), fmt.Sprintf("[%s]:%d", flServer6, flServedPort)
	service, service6 := fmt.Sprintf("%s:%d", flService, flPort), fmt.Sprintf("[%s]:%d", flService6, flPort)

	// ── what each asked for, and where it went ──
	// What a machine translates for others comes first: more than it keeps translations of.
	if err := inNetns(ns[client], func() error { return forgeSYNs(flClient, flIngress, flPort, 17000) }); err != nil {
		broken("connections of somebody else's", err)
		return
	}
	lb, err := socketLB(pods[client].dir(), flBySocket, flServer, flSocketPort)
	if err != nil {
		broken("a load balancer at the socket", err)
		return
	}
	defer lb.Close()
	if !do(server, "listen %d", flSocketPort) || !do(client, "ask %s %d 3 20 40", flBySocket, flPort) {
		return
	}
	// Two of the six by a socket of IPv6, as Go and Java have them for either.
	if !do(client, "ask %s %d 4 1000 20000", flService, flPort) || !do(client, "ask ::ffff:%s %d 2 1000 20000", flService, flPort) || !do(client, "ask %s %d 5 10 300", flServer, flServedPort) ||
		!do(client, "ask %s %d 4 700 9000", flService6, flPort) || !do(host, "ask %s %d 3 50 60", flService, flPort) {
		return
	}
	time.Sleep(50 * time.Millisecond) // the server's ends
	_, w := read(began, client)
	expect("a Service's address, with the backend it went to", w, flow(out, postNAT, served, service, 0, 6, 1000, 20000))
	expect("  over IPv6", w, flow(out, postNAT, served6, service6, 0, 4, 700, 9000))
	expect("  and the backend's own, as the socket has it", w, flow(out, bySocket, served, "", 0, 5, 10, 300))
	expect("  and a load balancer's at the socket, as Cilium has it: the backend", w, flow(out, bySocket, fmt.Sprintf("%s:%d", flServer, flSocketPort), "", 0, 3, 20, 40))
	_, w = read(began, host)
	expect("a Service's address, from the machine's own namespace", w, flow(out, postNAT, served, service, 0, 3, 50, 60))
	_, w = read(began, server)
	expect("the accepted, by the port and who came", w, flow(in, 0, flClient, "", flServedPort, 5, 10, 300))
	both := flow(in, 0, "198.18.232.5", "", flServedPort, 6, 1000, 20000) // masqueraded: the client's, and the machine's
	also := flow(in, 0, "", "", 0, 3, 50, 60)
	both.BytesSent, both.BytesReceived, both.Accepted = both.BytesSent+also.BytesSent, both.BytesReceived+also.BytesReceived, both.Accepted+also.Accepted
	expect("  and what came masqueraded, as the machine", w, both)

	r, w := read(began, idle)
	g.check(axis, "a pod that talks to nobody: zeros, and a window that was recorded whole",
		w.GetAbsence() == 0 && r.GetAbsence() == 0 && w.GetBytesSent()+w.GetBytesReceived()+w.GetOpened()+w.GetAccepted() == 0 && len(r.Gaps) == 0 && !r.Coverage.CoveredFrom.AsTime().After(began.AsTime()),
		"0, with nothing missing", fmt.Sprintf("%v, %v %q, gaps %q", w, r.GetAbsence(), r.GetDetail(), r.GetGaps()))

	// ── a connection older than the recorder, and one that goes on ──
	if !do(client, "use 0 %d %d", 100, 2000) || !do(client, "open 1 %s %d", flServer, flServedPort) || !do(client, "use 1 %d %d", 400, 3000) {
		return
	}
	_, w = read(began, client)
	old := flow(noDir, 0, service, "", 0, 1, 100, 2000)
	old.Opened = 0
	expect("a connection older than ptop: what it carried since", w, old)
	both.BytesSent, both.BytesReceived = both.BytesSent+2000, both.BytesReceived+100+flHeader
	expect("  and its other end, as accepted: somebody listens on its port", second(read(began, server)), both)
	held := flow(out, bySocket, served, "", 0, 5, 10, 300)
	held.BytesSent, held.BytesReceived, held.Opened = held.BytesSent+400+flHeader, held.BytesReceived+3000, 6
	expect("one that is open still, in the interval that goes on", w, held)
	expect("  asked again, the same", second(read(began, client)), held)
	nextInterval()
	nextInterval() // and the first is read
	time.Sleep(1200 * time.Millisecond)
	later := timestamppb.Now()
	if !do(client, "use 1 %d %d", 30, 40) {
		return
	}
	expect("  later, what it carried later", second(read(later, client)), &pb.NodeFlow{Direction: out, Destination: bySocket, Peer: served, BytesSent: 30 + flHeader, BytesReceived: 40})
	if !do(client, "use 1 %d %d", 5, 6) || !do(client, "close 1") {
		return
	}
	time.Sleep(50 * time.Millisecond)
	held.BytesSent, held.BytesReceived = held.BytesSent+30+5+2*flHeader, held.BytesReceived+40+6
	expect("  and once it has ended, all of it, once", second(read(began, client)), held)
	nextInterval()
	time.Sleep(1200 * time.Millisecond)
	expect("  and once its interval has", second(read(began, client)), held)

	// ── against the interface's own ──
	from, before := timestamppb.Now(), rx()
	const bulk, small = 64 * oneMiB, 1500
	if !do(client, "use 0 0 %d", bulk) || !do(client, "ask %s %d %d 100 4000", flService, flPort, small) {
		return
	}
	_, w = read(from, client)
	wire := rx() - before
	const want = bulk + small*4000
	g.check(axis, "a load, to the byte, and within 5% of what the interface counted with its headers", w.GetBytesReceived() == want && wire >= want && float64(wire) < want*1.05,
		fmt.Sprintf("%d, and an interface with up to 5%% more", want), fmt.Sprintf("%d, and the interface %d", w.GetBytesReceived(), wire))

	// ── sent twice ──
	if err := inNetns(ns[2], func() error {
		out, err := exec.Command("tc", "qdisc", "add", "dev", "pod0", "root", "netem", "loss", "3%").CombinedOutput()
		if err != nil {
			return fmt.Errorf("%w: %s", err, out)
		}
		return nil
	}); err != nil {
		g.skip(axis, "what is sent again is counted once", "no packet can be lost here: "+err.Error())
	} else {
		from = timestamppb.Now()
		const lossy = 8 * oneMiB
		if !do(client, "ask %s %d 1 0 %d", flServer, flServedPort, lossy) {
			return
		}
		time.Sleep(700 * time.Millisecond) // a FIN can be lost too
		expect("what is sent again is counted once", second(read(from, server)), flow(in, 0, flClient, "", flServedPort, 1, 0, lossy))
		_ = inNetns(ns[2], func() error { return exec.Command("tc", "qdisc", "del", "dev", "pod0", "root").Run() })
	}

	// ── off, and on again ──
	_ = rec.Close()
	if err := flowsOffAndOn(g, axis, func(down int) bool { return do(client, "use 0 0 %d", down) }); err != nil {
		broken("the programs off and on again", err)
		return
	}

	// ── more than there is room for ──
	again := func(b node.Budget, restore func()) bool {
		if rec != nil {
			_ = rec.Close()
		}
		if restore != nil {
			defer restore()
		}
		rec = start(b)
		return rec != nil
	}
	if !again(noBudget, bpf.NodeFlowRowsForSelftest(1, 4096)) {
		return
	}
	from = timestamppb.Now()
	if !do(client, "ask %s %d 2 10 300", flServer, flServedPort) || !do(client, "ask %s %d 2 10 300", flService, flPort) || !do(client, "ask %s %d 2 10 300", flServer6, flServedPort) {
		return
	}
	_, w = read(from, client)
	others := false
	for _, f := range w.GetFlows() {
		others = others || f.Others && f.Peer == "" && f.Direction == out
	}
	g.check(axis, "more flows than there is room for: a row of the others, and the totals whole",
		others && w.GetOpened() == 6 && w.GetBytesSent() == 6*18 && w.GetBytesReceived() == 6*300 && w.GetAbsence() == 0,
		"others, 6 opened, 108 sent, 1800 received", w.String())
	if !again(noBudget, bpf.NodeFlowRowsForSelftest(1, 1)) {
		return
	}
	from = timestamppb.Now()
	if !do(client, "ask %s %d 2 10 300", flServer, flServedPort) || !do(client, "ask %s %d 2 10 300", flService, flPort) {
		return
	}
	r, w = read(from, idle)
	g.check(axis, "  and past that, no zero is a measurement", r.GetAbsence() == pb.NodeCountAbsence_NODE_COUNT_ABSENCE_LOST && w.GetAbsence() == r.GetAbsence(), "LOST", fmt.Sprint(r.GetAbsence(), w.GetAbsence()))

	// ── off for a while, for the budget ──
	if !again(node.Budget{MaxCPUPct: 0.01, MaxMemoryBytes: 4 << 30, Every: nodeBudgetEvery, Cooldown: time.Hour}, nil) {
		return
	}
	from = timestamppb.Now()
	shed := waitUntil(5*time.Second, func() bool {
		if !do(client, "ask %s %d 200 10 300", flServer, flServedPort) {
			return true
		}
		r, _ := read(from, idle)
		return len(r.GetCoverage().GetSheds()) > 0
	})
	r, w = read(from, idle)
	g.check(axis, "shed for the budget, a pod's zeros say so", shed && w.GetAbsence() == pb.NodeCountAbsence_NODE_COUNT_ABSENCE_SHED && len(r.Coverage.Sheds) > 0,
		"SHED", fmt.Sprintf("%v, %v", w.GetAbsence(), r.GetCoverage().GetSheds()))
}

// socketLB gives the sockets of a cgroup that connect to a Service's address its backend's
// in its place, before anything of TCP has run: a load balancer that needs no netfilter.
func socketLB(cgroup, service, backend string, port uint16) (link.Link, error) {
	addr := func(s string) int32 { a := inet4(s, 0).Addr; return int32(binary.NativeEndian.Uint32(a[:])) }
	var p [2]byte
	binary.BigEndian.PutUint16(p[:], port)
	const ip4, dport = 4, 24 // of struct bpf_sock_addr
	prog, err := ebpf.NewProgram(&ebpf.ProgramSpec{Name: "selftest_lb", Type: ebpf.CGroupSockAddr, AttachType: ebpf.AttachCGroupInet4Connect, License: "GPL",
		Instructions: asm.Instructions{
			asm.LoadMem(asm.R2, asm.R1, ip4, asm.Word),
			asm.JNE.Imm32(asm.R2, addr(service), "out"),
			asm.Mov.Imm32(asm.R2, addr(backend)),
			asm.StoreMem(asm.R1, ip4, asm.R2, asm.Word),
			asm.Mov.Imm32(asm.R2, int32(binary.NativeEndian.Uint16(p[:]))),
			asm.StoreMem(asm.R1, dport, asm.R2, asm.Word),
			asm.Mov.Imm(asm.R0, 1).WithSymbol("out"),
			asm.Return(),
		}})
	if err != nil {
		return nil, err
	}
	defer prog.Close()
	return link.AttachCgroup(link.CgroupOptions{Path: cgroup, Attach: ebpf.AttachCGroupInet4Connect, Program: prog})
}

// forgeSYNs sends n SYNs that no socket of this machine makes, from a port each: what a
// machine sees of the clients it forwards for.
func forgeSYNs(from, to string, port, n int) error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.IPPROTO_RAW)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	src, dst := inet4(from, 0), inet4(to, 0)
	sum := func(b []byte) uint16 {
		var n uint32
		for i := 0; i < len(b); i += 2 {
			n += uint32(binary.BigEndian.Uint16(b[i:]))
		}
		for n > 0xffff {
			n = n>>16 + n&0xffff
		}
		return ^uint16(n)
	}
	for i := range n {
		// The pseudo-header the checksum is over ends where the segment begins.
		b := make([]byte, 12+20)
		copy(b, src.Addr[:])
		copy(b[4:], dst.Addr[:])
		b[9], b[11] = unix.IPPROTO_TCP, 20
		tcp := b[12:]
		binary.BigEndian.PutUint16(tcp, uint16(10000+i))
		binary.BigEndian.PutUint16(tcp[2:], uint16(port))
		tcp[12], tcp[13], tcp[14] = 5<<4, 2, 0xff // no options, SYN, a window
		binary.BigEndian.PutUint16(tcp[16:], sum(b))
		ip := append([]byte{0x45, 0, 0, 40, 0, 0, 0, 0, 64, unix.IPPROTO_TCP, 0, 0}, b[:8]...)
		if err := unix.Sendto(fd, append(ip, tcp...), 0, dst); err != nil {
			return err
		}
	}
	return nil
}

// flowsOffAndOn takes the programs off a connection that goes on, and puts them back:
// what it carried in between is not counted, and all the rest is.
func flowsOffAndOn(g *grader, axis string, use func(down int) bool) error {
	t, err := bpf.OpenNodeTracer(bpf.NodeOptions{Flows: true, AggInterval: failEvery})
	if err != nil {
		return err
	}
	defer t.Close()
	if !use(1000) {
		return errors.New("the first request")
	}
	t.Detach(bpf.NodeHookFlows)
	if !use(20000) {
		return errors.New("the second")
	}
	if err := t.Attach(bpf.NodeHookFlows); err != nil {
		return err
	}
	if !use(300) {
		return errors.New("the third")
	}
	ended, open, err := t.Flows(0, true)
	if err != nil {
		return err
	}
	var got uint64
	for _, f := range append(ended, open...) {
		if f.Peer.String() == fmt.Sprintf("%s:%d", flService, flPort) {
			got += f.Received
		}
	}
	g.check(axis, "the programs off and on again: what a connection carried before and after, and not in between", got == 1300, "1300", fmt.Sprint(got))
	return nil
}

func second[A, B any](_ A, b B) B { return b }
