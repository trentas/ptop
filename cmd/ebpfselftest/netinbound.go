//go:build linux && ebpf

package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/trentas/ptop/pkg/collector"
)

// ─── netinbound: what never reached the target's accept (#236) ──────────────
//
// The target is this process: it has listeners that accept nothing, one from before
// the attach and the rest from after. The clients are another process's, so that
// `current` is never the target when the kernel answers them. A client that is to be
// late has a filter on its socket that drops the SYN-ACK; the filter off, it answers
// the repeated one, into a queue that has filled meanwhile. One listener is then
// emptied, and its late clients complete at the next SYN-ACK.
//
// Then the connects to ports nobody listens on: here, where some are ports the target
// had, and in a network namespace of its own, where they are scanned.

const (
	inboundPeer = "inbound:" // inbound:<v4>,<both>,<deferred>,<wide>
	closedPeer  = "closed:"  // closed:<port>x<n>[x6],...: n refused connects to each

	inForeign = 3 // SYNs to a full queue of the clients' own process
	inNever   = 3 // refused connects to a port the target never had, IPv4
	inNever6  = 2 // and IPv6
	inPre     = 2 // to one it listened on before the attach, and closed in it
	inPost    = 4 // to one it opened and closed in it
	inScan    = 1500
	inRoom    = 1024 // rows no_listener has
	inDev     = "ptopin0"
)

// runInboundPeer is the child side: the clients.
func runInboundPeer(spec string) {
	fail := func(err error) {
		fmt.Fprintln(os.Stderr, "inbound peer:", err)
		os.Exit(1)
	}
	if list, ok := strings.CutPrefix(spec, closedPeer); ok {
		for _, item := range strings.Split(list, ",") {
			f := strings.Split(item, "x")
			port, _ := strconv.Atoi(f[0])
			n, _ := strconv.Atoi(f[1])
			var to unix.Sockaddr = &unix.SockaddrInet4{Port: port, Addr: [4]byte{127, 0, 0, 1}}
			if len(f) > 2 {
				to = &unix.SockaddrInet6{Port: port, Addr: [16]byte{15: 1}}
			}
			for range n {
				if err := connectRefused(to); err != nil {
					fail(err)
				}
			}
		}
		if err := straySegments(nlStray, mustAtoi(strings.Split(list, "x")[0])); err != nil {
			fail(err)
		}
		fmt.Println(1)
		os.Exit(0)
	}
	list, ok := strings.CutPrefix(spec, inboundPeer)
	if !ok {
		return
	}
	var ports [4]int
	for i, f := range strings.Split(list, ",") {
		ports[i] = mustAtoi(f)
	}
	v4, both, deferred, wide := ports[0], ports[1], ports[2], ports[3]
	_, foreign, err := rawListener(unix.AF_INET, 0, 0)
	if err != nil {
		fail(err)
	}
	connect := func(n, family, port int, deaf bool) (fds []int) {
		for range n {
			fd, err := inboundConnect(family, port, deaf)
			if err != nil {
				fail(err)
			}
			fds = append(fds, fd)
		}
		return fds
	}
	late := connect(inLate, unix.AF_INET, v4, true)
	late = append(late, connect(inLate6, unix.AF_INET6, both, true)...)
	late = append(late, connect(inLate46, unix.AF_INET, both, true)...)
	connect(inBacklog+1, unix.AF_INET, v4, false)
	connect(inBacklog+1, unix.AF_INET6, both, false)
	connect(inSilent, unix.AF_INET, deferred, false)
	connect(inFine, unix.AF_INET, wide, false)
	connect(1, unix.AF_INET, foreign, false) // which fills it
	time.Sleep(100 * time.Millisecond)
	syns := connect(inSYNs, unix.AF_INET, v4, false)
	syns = append(syns, connect(inSYNs6, unix.AF_INET6, both, false)...)
	syns = append(syns, connect(inForeign, unix.AF_INET, foreign, false)...)
	time.Sleep(200 * time.Millisecond)
	for _, fd := range syns { // before the kernel sends the SYN again
		_ = unix.Close(fd)
	}
	for _, fd := range late {
		if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_DETACH_FILTER, 0); err != nil {
			fail(err)
		}
	}
	fmt.Println(foreign)
	select {} // holds them until killed
}

func mustAtoi(s string) int {
	n, err := strconv.Atoi(s)
	if err != nil {
		fmt.Fprintln(os.Stderr, "peer:", err)
		os.Exit(1)
	}
	return n
}

// rawListener listens on loopback (AF_INET) or on every address of both families
// (AF_INET6), with a queue of backlog.
func rawListener(family, backlog, deferS int) (fd, port int, err error) {
	fd, err = unix.Socket(family, unix.SOCK_STREAM|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		return -1, 0, err
	}
	var at unix.Sockaddr = &unix.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}
	if family == unix.AF_INET6 {
		at = &unix.SockaddrInet6{}
		err = unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_V6ONLY, 0)
	}
	if err == nil && deferS > 0 {
		err = unix.SetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_DEFER_ACCEPT, deferS)
	}
	err = errors.Join(err, unix.Bind(fd, at))
	if err == nil && backlog >= 0 {
		err = unix.Listen(fd, backlog)
	}
	if err == nil {
		at, err = unix.Getsockname(fd)
	}
	if err != nil {
		_ = unix.Close(fd)
		return -1, 0, err
	}
	switch a := at.(type) {
	case *unix.SockaddrInet4:
		port = a.Port
	case *unix.SockaddrInet6:
		port = a.Port
	}
	return fd, port, nil
}

// acceptAll takes what a listener has, and closes it.
func acceptAll(ln int) (n int) {
	for {
		fd, _, err := unix.Accept4(ln, unix.SOCK_CLOEXEC)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return n
		}
		_ = unix.Close(fd)
		n++
	}
}

func isThroughput(v any) bool { _, ok := v.(collector.NetThroughputSample); return ok }

func lastThroughput(vals []any) (last collector.NetThroughputSample) {
	for _, v := range vals {
		if x, ok := v.(collector.NetThroughputSample); ok {
			last = x
		}
	}
	return last
}

func checkNetInbound(g *grader, pid int) {
	const axis = "netinbound"
	broken := func(what string, err error) { g.broken(axis, what, err) }
	var fds []int
	defer func() {
		for _, fd := range fds {
			_ = unix.Close(fd)
		}
	}()
	var failed error
	listen := func(family, backlog, deferS int) (int, int) {
		fd, port, err := rawListener(family, backlog, deferS)
		if err != nil {
			failed = errors.Join(failed, err)
			return -1, 0
		}
		fds = append(fds, fd)
		return fd, port
	}
	drop := func(fd int) {
		_ = unix.Close(fd)
		for i := range fds {
			if fds[i] == fd {
				fds = append(fds[:i], fds[i+1:]...)
				return
			}
		}
	}
	// From before the attach: only the collector's reading of /proc has them.
	v4, v4Port := listen(unix.AF_INET, inBacklog, 0)
	pre, prePort := listen(unix.AF_INET, 8, 0)
	_, neverPort := listen(unix.AF_INET6, -1, 0) // bound, so nobody else takes it, and never listening
	if failed != nil {
		broken("the listeners", failed)
		return
	}

	var bothPort, deferPort, widePort, postPort, foreign, accepted, drained int
	var dropped uint64
	c := collector.NewNetworkEBPFCollector()
	vals, err := collectReadings(c, pid, 2, 10*time.Second, isThroughput, func() {
		var wide, post int
		_, bothPort = listen(unix.AF_INET6, inBacklog, 0)
		_, deferPort = listen(unix.AF_INET, 128, 1)
		wide, widePort = listen(unix.AF_INET, 128, 0)
		post, postPort = listen(unix.AF_INET, 8, 0)
		if failed != nil {
			return
		}
		drop(post)
		drop(pre)
		kernel, from := listenOverflows(), time.Now()
		port, stop, err := startServingPeer(fmt.Sprintf("%s%d,%d,%d,%d", inboundPeer, v4Port, bothPort, deferPort, widePort))
		if err != nil {
			failed = err
			return
		}
		defer stop()
		foreign = port
		_, stopRefused, err := startServingPeer(fmt.Sprintf("%s%dx%d,%dx%dx6,%dx%d,%dx%d", closedPeer,
			neverPort, inNever, neverPort, inNever6, prePort, inPre, postPort, inPost))
		if err != nil {
			failed = err
			return
		}
		defer stopRefused()
		accepted = acceptAll(wide)
		// The SYN-ACKs are repeated 1s after the first, 2s after that, and then 4s.
		time.Sleep(time.Until(from.Add(2 * time.Second)))
		drained = acceptAll(v4)
		time.Sleep(time.Until(from.Add(4 * time.Second)))
		stop() // and their last segments find the queue full too
		time.Sleep(100 * time.Millisecond)
		dropped = listenOverflows() - kernel
	})
	if err = errors.Join(failed, err); err != nil {
		broken("the planted clients", err)
		return
	}
	last := lastThroughput(vals)
	rows := map[int]collector.AcceptPort{}
	for _, p := range last.AcceptPorts {
		rows[int(p.Port)] = p
	}
	val := func(v *uint64) string {
		if v == nil {
			return "-"
		}
		return strconv.FormatUint(*v, 10)
	}
	say := func(p collector.AcceptPort) string {
		return fmt.Sprintf("accepted %d, full: SYN %s ACK %s, late %s (answered %s, completed %s)", p.Accepted,
			val(p.QueueFullSYN), val(p.QueueFullACK), val(p.Late), val(p.LateAnswered), val(p.LateCompleted))
	}
	is := func(v *uint64, lo, hi uint64) bool { return v != nil && *v >= lo && *v <= hi }
	a, b, d, w := rows[v4Port], rows[bothPort], rows[deferPort], rows[widePort]
	g.check(axis, "the plant: the target accepted what its listeners had", accepted == inFine && drained == inBacklog+1,
		fmt.Sprintf("%d, %d", inFine, inBacklog+1), fmt.Sprintf("%d, %d", accepted, drained))
	g.check(axis, "a listener from before the capture: each SYN and last ACK its full queue dropped, and its late handshakes, all completed once it was emptied",
		is(a.QueueFullSYN, inSYNs, inSYNs) && is(a.QueueFullACK, inLate, 2*inLate) && is(a.Late, inLate, inLate) && is(a.LateAnswered, 0, 0) && is(a.LateCompleted, inLate, inLate),
		fmt.Sprintf("full: SYN %d ACK %d to %d, late %d (answered 0, completed %d)", inSYNs, inLate, 2*inLate, inLate, inLate), say(a))
	const late6 = inLate6 + inLate46
	g.check(axis, "one of both families, that nobody empties: the same, each client counted in one family, and none completed",
		is(b.QueueFullSYN, inSYNs6, inSYNs6) && is(b.QueueFullACK, late6, 4*late6) && is(b.Late, late6, late6) && is(b.LateAnswered, 0, 0) && is(b.LateCompleted, 0, 0),
		fmt.Sprintf("full: SYN %d ACK %d to %d, late %d (answered 0, completed 0)", inSYNs6, late6, 4*late6, late6), say(b))
	g.check(axis, "one that waits for the first bytes: late, though the client had answered, and completed",
		is(d.QueueFullSYN, 0, 0) && is(d.QueueFullACK, 0, 0) && is(d.Late, inSilent, inSilent) && is(d.LateAnswered, inSilent, inSilent) && is(d.LateCompleted, inSilent, inSilent),
		fmt.Sprintf("full: SYN 0 ACK 0, late %d (answered %d, completed %d)", inSilent, inSilent, inSilent), say(d))
	g.check(axis, "one with room: what it accepted, and 0 of each of the rest", w.Accepted == inFine && is(w.QueueFullSYN, 0, 0) && is(w.QueueFullACK, 0, 0) && is(w.Late, 0, 0),
		fmt.Sprintf("accepted %d, full: SYN 0 ACK 0, late 0 (answered 0, completed 0)", inFine), say(w))
	var full uint64
	for _, p := range last.AcceptPorts {
		if p.QueueFullSYN != nil && p.QueueFullACK != nil {
			full += *p.QueueFullSYN + *p.QueueFullACK
		}
	}
	_, theirs := rows[foreign]
	g.check(axis, "in all, what the kernel counts less the other process's, which has no row", full == dropped-inForeign && !theirs && last.InboundLost == 0,
		fmt.Sprintf("%d - %d, no row", dropped, inForeign), fmt.Sprintf("%d, row %t, %d lost", full, theirs, last.InboundLost))

	want := fmt.Sprintf("never host ×%d, post host listened ×%d, pre host listened ×%d", inNever+inNever6, inPost, inPre)
	if last.NoListener == nil {
		g.check(axis, "the connects to ports nobody listens on", false, want, "not measured")
		return
	}
	got, sum := noListenerSay(last.NoListener, map[int]string{neverPort: "never", prePort: "pre", postPort: "post"})
	g.check(axis, "each connect to a port nobody listens on, not the stray segments; and which ports the target had, before the capture or in it", got == want, want, got)
	g.check(axis, "  the total has every row", last.NoListener.Total == sum+last.NoListener.Unkept, strconv.FormatUint(sum, 10), strconv.FormatUint(last.NoListener.Total, 10))

	checkRefusedInNetns(g, axis)
	checkRefusedUnknown(g, axis)
}

// noListenerSay is the rows of the named ports, in the names' order, and the sum of
// every row.
func noListenerSay(n *collector.NoListener, names map[int]string) (string, uint64) {
	var sum uint64
	by := map[string]string{}
	for _, p := range n.Ports {
		sum += p.Count
		name, ok := names[int(p.Port)]
		if !ok {
			continue
		}
		s := name + " " + p.Client
		if p.TargetListened {
			s += " listened"
		}
		by[name+p.Client+strconv.FormatBool(p.TargetListened)] = fmt.Sprintf("%s ×%d", s, p.Count)
	}
	return strings.Join(sortedValues(by), ", "), sum
}

func sortedValues(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for _, v := range m {
		out = append(out, v)
	}
	slices.Sort(out)
	return out
}

// checkRefusedInNetns is a target in a network namespace of its own: only what comes
// to it counts, by where the client is, and a scan of more ports than there are rows
// is counted whole.
func checkRefusedInNetns(g *grader, axis string) {
	cmd := exec.Command("unshare", "-n", "sh", "-c", "ip link set lo up && echo ready && exec cat")
	in, err1 := cmd.StdinPipe()
	out, err2 := cmd.StdoutPipe()
	if err := errors.Join(err1, err2, cmd.Start()); err != nil {
		g.broken(axis, "a target in a network namespace of its own", err)
		return
	}
	defer func() { _ = in.Close(); _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	if _, err := out.Read(make([]byte, 16)); err != nil {
		g.broken(axis, "a target in a network namespace of its own", err)
		return
	}
	target := cmd.Process.Pid
	wired := true
	_ = exec.Command("modprobe", "veth").Run()
	defer exec.Command("ip", "link", "del", inDev).Run()
	if msg, err := exec.Command("ip", "link", "add", inDev, "type", "veth", "peer", "name", "eth0", "netns", fmt.Sprint(target)).CombinedOutput(); err != nil {
		if !strings.Contains(string(msg), "Unknown device type") {
			g.broken(axis, "a veth pair", fmt.Errorf("%w: %s", err, msg))
			return
		}
		wired = false
		g.skip(axis, "a client at an address of the machine's", "this kernel has no veth")
	}
	if wired {
		for _, c := range [][]string{
			{"ip", "addr", "add", "198.18.237.1/30", "dev", inDev},
			{"ip", "link", "set", inDev, "up"},
			{"nsenter", "-t", fmt.Sprint(target), "-n", "ip", "addr", "add", "198.18.237.2/30", "dev", "eth0"},
			{"nsenter", "-t", fmt.Sprint(target), "-n", "ip", "link", "set", "eth0", "up"},
		} {
			if msg, err := exec.Command(c[0], c[1:]...).CombinedOutput(); err != nil {
				g.broken(axis, strings.Join(c, " "), fmt.Errorf("%w: %s", err, msg))
				return
			}
		}
	}
	local := func(port int) unix.Sockaddr { return &unix.SockaddrInet4{Port: port, Addr: [4]byte{127, 0, 0, 1}} }
	var failed error
	run := func(plant func() error) (collector.NetThroughputSample, error) {
		vals, err := collectReadings(collector.NewNetworkEBPFCollector(), target, 2, 5*time.Second, isThroughput, func() { failed = plant() })
		return lastThroughput(vals), errors.Join(failed, err)
	}
	before, err := run(func() error {
		// The machine's own closed port is not the target's to be refused at.
		err := connectRefused(local(nlPort))
		if wired {
			for range nlVeth {
				err = errors.Join(err, connectRefused(&unix.SockaddrInet4{Port: nlPort, Addr: [4]byte{198, 18, 237, 2}}))
			}
		}
		return errors.Join(err, inNetnsOf(target, func() (err error) {
			for range nlSelf {
				err = errors.Join(err, connectRefused(local(nlPort)))
			}
			return err
		}))
	})
	if err != nil {
		g.broken(axis, "refused connects in a namespace", err)
		return
	}
	want, total := fmt.Sprintf("81 itself ×%d", nlSelf), uint64(nlSelf)
	if wired {
		want, total = fmt.Sprintf("81 host ×%d, %s", nlVeth, want), total+nlVeth
	}
	got, n := "not measured", uint64(0)
	if before.NoListener != nil {
		got, _ = noListenerSay(before.NoListener, map[int]string{nlPort: "81"})
		n = before.NoListener.Total
	}
	g.check(axis, "a target in a namespace of its own: what came to it, by where the client is, and nothing of the machine's",
		got == want && n == total, fmt.Sprintf("%s: %d", want, total), fmt.Sprintf("%s: %d", got, n))

	scan, err := run(func() error {
		return inNetnsOf(target, func() error {
			for i := range inScan {
				if err := connectRefused(local(1000 + i)); err != nil {
					return err
				}
			}
			return nil
		})
	})
	if err != nil || scan.NoListener == nil {
		g.broken(axis, "a scan in a namespace", errors.Join(err, errors.New("no reading of it")))
		return
	}
	g.check(axis, "  a scan of more ports than there is room for is counted whole", scan.NoListener.Total == inScan && scan.NoListener.Unkept == inScan-inRoom,
		fmt.Sprintf("%d, %d without a row", inScan, inScan-inRoom), fmt.Sprintf("%d, %d without a row", scan.NoListener.Total, scan.NoListener.Unkept))
}

// checkRefusedUnknown: a cgroup with nobody in it has no network namespace that is
// known, and says nothing, not 0.
func checkRefusedUnknown(g *grader, axis string) {
	if _, err := os.Stat("/sys/fs/cgroup/cgroup.controllers"); err != nil {
		g.skip(axis, "a cgroup whose namespace is not known", "no cgroup v2 hierarchy at /sys/fs/cgroup")
		return
	}
	dir := fmt.Sprintf("/sys/fs/cgroup/ptop-selftest-netinbound-%d", os.Getpid())
	if err := os.Mkdir(dir, 0o755); err != nil {
		g.broken(axis, "an empty cgroup", err)
		return
	}
	defer os.Remove(dir)
	c := collector.NewNetworkEBPFCollector()
	if err := c.StartCgroup(dir); err != nil {
		g.broken(axis, "a capture of an empty cgroup", err)
		return
	}
	defer c.Stop()
	for end := time.After(5 * time.Second); ; {
		select {
		case v := <-c.Subscribe():
			if s, ok := v.(collector.NetThroughputSample); ok {
				g.check(axis, "a cgroup whose network namespace is not known yet has no count of them, and not 0", s.NoListener == nil, "absent", fmt.Sprintf("%+v", s.NoListener))
				return
			}
		case <-end:
			g.broken(axis, "a capture of an empty cgroup", errors.New("no reading in 5s"))
			return
		}
	}
}
