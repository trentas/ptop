//go:build linux && ebpf

package main

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/trentas/ptop/internal/bpf"
	"github.com/trentas/ptop/pkg/collector"
)

// ─── neterrors: refused connects, resets and SYN retransmits (#56, #210) ──
//
// The error events were kprobes on tcp_reset and tcp_retransmit_skb. A kprobe
// attaches and still misses every call site the compiler inlined, and every
// call into a .isra/.constprop clone: DepSurf found tcp_retransmit_skb
// compiled to a clone on some builds, where the probe counted nothing and
// said active. A retransmit is a BTF tracepoint now, and a refusal or a reset
// is read where the connection reaches CLOSE, from the errno the kernel left
// on the socket (#236). This case grades them against what the target's own
// sockets saw:
//
//   - connects to a port nobody listens on, each refused (ECONNREFUSED);
//   - connections a peer in another process resets (SO_LINGER 0), each read
//     ending in ECONNRESET;
//   - connects to a peer whose accept queue is full: its kernel drops each
//     SYN, and the target's retransmits it. The count is the kernel's own,
//     tcpi_total_retrans, read from each socket by the target. The target
//     then closes each one still connecting: one abandoned connect each.
//
// Two controls: another process's refused connects to the same port, and the
// peer's own SYN retransmits, must not be counted. Last, the probe the
// collector builds must be active (not partial) wherever every point it
// hooks is a tracepoint that attached, and --caps must have predicted what
// the tracer attached.
//
// Graded at the tracer: a count of per-occurrence events is a question of the
// kernel, and the collector's queue may shed them (#121).

// Peer specs this case adds to runPeer.
const (
	rstPeer      = "rst"         // accept, read a byte, reset
	backlogPeer  = "fullbacklog" // listen(0), fill the queue, never accept
	refusePeer   = "refuse:"     // refuse:<addr>:<n>: connect n times, each refused
	netErrRefuse = 6             // refused connects planted
	netErrReset  = 5             // resets planted
	netErrSYN    = 4             // sockets left retransmitting their SYN
)

// runNetErrorPeer is the child side of the three peers. It returns only for a
// spec that is not one of them.
func runNetErrorPeer(spec string) {
	switch {
	case spec == rstPeer:
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			os.Exit(1)
		}
		fmt.Println(ln.Addr().(*net.TCPAddr).Port)
		for {
			c, err := ln.Accept()
			if err != nil {
				os.Exit(0)
			}
			go func(c *net.TCPConn) {
				_, _ = io.ReadFull(c, make([]byte, 1))
				_ = c.SetLinger(0) // close sends RST, not FIN
				_ = c.Close()
			}(c.(*net.TCPConn))
		}
	case spec == backlogPeer:
		// A backlog of 0 holds one connection: the kernel's queue is full
		// once it holds more than the backlog. The filler completes into it
		// and is never accepted, so every later SYN is dropped and its
		// sender retransmits it. A second filler, this process's own, is
		// left retransmitting too: the control that must not be counted.
		fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			os.Exit(1)
		}
		if unix.Bind(fd, &unix.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}) != nil || unix.Listen(fd, 0) != nil {
			os.Exit(1)
		}
		sa, err := unix.Getsockname(fd)
		if err != nil {
			os.Exit(1)
		}
		addr := fmt.Sprintf("127.0.0.1:%d", sa.(*unix.SockaddrInet4).Port)
		filler, err := net.Dial("tcp4", addr)
		if err != nil {
			os.Exit(1)
		}
		defer filler.Close()
		go func() { _, _ = net.DialTimeout("tcp4", addr, time.Minute) }()
		fmt.Println(sa.(*unix.SockaddrInet4).Port)
		select {} // holds the listener and the filler until killed
	case strings.HasPrefix(spec, refusePeer):
		rest := strings.TrimPrefix(spec, refusePeer)
		i := strings.LastIndexByte(rest, ':')
		n, _ := strconv.Atoi(rest[i+1:])
		for range n {
			if _, err := net.Dial("tcp4", rest[:i]); !errors.Is(err, syscall.ECONNREFUSED) {
				os.Exit(1)
			}
		}
		os.Exit(0)
	}
}

// closedPort holds a loopback port bound and never listened on, so a connect
// to it is refused and no other process can take it meanwhile.
func closedPort() (int, func(), error) {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return 0, nil, err
	}
	if err := unix.Bind(fd, &unix.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}); err != nil {
		_ = unix.Close(fd)
		return 0, nil, err
	}
	sa, err := unix.Getsockname(fd)
	if err != nil {
		_ = unix.Close(fd)
		return 0, nil, err
	}
	return sa.(*unix.SockaddrInet4).Port, func() { _ = unix.Close(fd) }, nil
}

func loopbackKey(sport, dport int) bpf.NetConnKey {
	k := bpf.NetConnKey{SPort: uint16(sport), DPort: uint16(dport), Family: 2}
	copy(k.SAddr[:], net.IPv4(127, 0, 0, 1).To4())
	copy(k.DAddr[:], net.IPv4(127, 0, 0, 1).To4())
	return k
}

// netErrorLog reads the tracer's error ring until the tracer is closed.
type netErrorLog struct {
	mu   sync.Mutex
	recs []bpf.NetErrorRecord
	done chan struct{}
}

func readNetErrors(t *bpf.NetTracer) *netErrorLog {
	l := &netErrorLog{done: make(chan struct{})}
	go func() {
		defer close(l.done)
		for {
			r, err := t.NextError()
			if errors.Is(err, io.EOF) {
				return
			}
			if err != nil {
				continue
			}
			l.mu.Lock()
			l.recs = append(l.recs, r)
			l.mu.Unlock()
		}
	}()
	return l
}

// settle waits until no record has arrived for quiet, at most max.
func (l *netErrorLog) settle(quiet, max time.Duration) []bpf.NetErrorRecord {
	n, since := -1, time.Now()
	for deadline := time.Now().Add(max); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		l.mu.Lock()
		cur := len(l.recs)
		l.mu.Unlock()
		if cur != n {
			n, since = cur, time.Now()
		} else if time.Since(since) >= quiet {
			break
		}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]bpf.NetErrorRecord(nil), l.recs...)
}

func kindName(k uint32) string {
	switch k {
	case bpf.NetErrRefused:
		return "refused"
	case bpf.NetErrReset:
		return "reset"
	case bpf.NetErrRetransmit:
		return "retransmit"
	case bpf.NetErrTimeout:
		return "timeout"
	case bpf.NetErrUnreachable:
		return "unreachable"
	case bpf.NetErrAbandoned:
		return "abandoned"
	case bpf.NetErrError:
		return "error"
	case bpf.NetErrResetSent:
		return "reset_sent"
	case bpf.NetErrSynackRetransmit:
		return "synack_retransmit"
	}
	return fmt.Sprintf("kind %d", k)
}

func checkNetErrors(g *grader, pid int) {
	refusedPort, release, err := closedPort()
	if err != nil {
		g.broken("neterrors", "hold a closed loopback port", err)
		return
	}
	defer release()
	rstPort, stopRst, err := startServingPeer(rstPeer)
	if err != nil {
		g.broken("neterrors", "reset peer", err)
		return
	}
	defer stopRst()
	synPort, stopSyn, err := startServingPeer(backlogPeer)
	if err != nil {
		g.broken("neterrors", "full-backlog peer", err)
		return
	}
	defer stopSyn()

	pre := bpf.MeasureAttachPoints()
	t, err := bpf.OpenNetTracer(bpf.TargetPID(pid))
	if err != nil {
		g.broken("neterrors", "attach", fmt.Errorf("OpenNetTracer: %w", err))
		return
	}
	log := readNetErrors(t)
	closed := false
	closeTracer := func() {
		if !closed {
			closed = true
			_ = t.Close()
			<-log.done
		}
	}
	defer closeTracer()
	g.note("neterrors", "bytes via %s; gaps: %q", t.ByteLane, t.Gaps)

	// The tracer and --caps agree on what this kernel lets it attach.
	attached := func(event string) bool {
		for _, gap := range t.Gaps {
			if strings.HasPrefix(gap, "tcp:"+event+" not attached") {
				return false
			}
		}
		return true
	}
	if pre.Err != "" {
		g.broken("neterrors", "--caps checks the attach points", errors.New(pre.Err))
	} else {
		for _, v := range pre.Verdicts {
			if v.Kind != bpf.AttachKindRawTP || v.Collector != "network" { // whose gaps attached reads
				continue
			}
			g.check("neterrors", "--caps predicted whether "+v.Point()+" attaches (#210)",
				(v.Refused == "") == attached(v.Name),
				fmt.Sprintf("attached %v", v.Refused == ""), fmt.Sprintf("attached %v", attached(v.Name)))
		}
		if !bpf.NetKprobeLaneForced() {
			kprobes := t.ByteLane == bpf.NetByteLaneKprobe
			g.check("neterrors", "--caps predicted the byte lane (#210)", pre.NetKprobeLane == kprobes,
				fmt.Sprintf("kprobe lane %v", pre.NetKprobeLane), fmt.Sprintf("kprobe lane %v", kprobes))
		}
	}

	// 1. Refused: the target's connects, and another process's beside them.
	refusedAddr := fmt.Sprintf("127.0.0.1:%d", refusedPort)
	other := peerCmd(fmt.Sprintf("%s%s:%d", refusePeer, refusedAddr, netErrRefuse))
	if err := other.Start(); err != nil {
		g.broken("neterrors", "start the other process's refused connects", err)
		return
	}
	refused := 0
	for range netErrRefuse {
		if _, err := net.Dial("tcp4", refusedAddr); errors.Is(err, syscall.ECONNREFUSED) {
			refused++
		}
	}
	otherErr := other.Wait()

	// 2. Resets: each connection writes a byte, which the peer reads and
	// answers with an RST.
	resetKeys := map[bpf.NetConnKey]bool{}
	resets := 0
	for range netErrReset {
		c, err := net.Dial("tcp4", fmt.Sprintf("127.0.0.1:%d", rstPort))
		if err != nil {
			g.broken("neterrors", "dial the reset peer", err)
			return
		}
		resetKeys[connKey(c.LocalAddr(), c.RemoteAddr())] = true
		_, _ = c.Write([]byte{1})
		_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
		if _, err := c.Read(make([]byte, 1)); errors.Is(err, syscall.ECONNRESET) {
			resets++
		}
		_ = c.Close()
	}

	// 3. SYN retransmits: non-blocking connects the full queue never answers.
	// The first retransmit is due 1s after the SYN (TCP_TIMEOUT_INIT), the
	// next 2s after that, so the count is read between the two.
	type synSock struct {
		fd  int
		key bpf.NetConnKey
	}
	var syns []synSock
	for range netErrSYN {
		fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			g.broken("neterrors", "socket", err)
			return
		}
		err = unix.Connect(fd, &unix.SockaddrInet4{Port: synPort, Addr: [4]byte{127, 0, 0, 1}})
		if !errors.Is(err, unix.EINPROGRESS) {
			_ = unix.Close(fd)
			g.broken("neterrors", "connect to the full queue", fmt.Errorf("want EINPROGRESS, got %v", err))
			return
		}
		sa, err := unix.Getsockname(fd)
		if err != nil {
			_ = unix.Close(fd)
			g.broken("neterrors", "getsockname", err)
			return
		}
		syns = append(syns, synSock{fd, loopbackKey(sa.(*unix.SockaddrInet4).Port, synPort)})
	}
	time.Sleep(2200 * time.Millisecond)
	wantRetrans := map[bpf.NetConnKey]uint32{}
	var total uint32
	stillSent := 0
	for _, s := range syns {
		info, err := unix.GetsockoptTCPInfo(s.fd, unix.IPPROTO_TCP, unix.TCP_INFO)
		if err == nil {
			wantRetrans[s.key] = info.Total_retrans
			total += info.Total_retrans
			if info.State == 2 && info.Total_retrans > 0 { // TCP_SYN_SENT
				stillSent++
			}
		}
		_ = unix.Close(s.fd) // a SYN_SENT socket closes without a packet
	}

	recs := log.settle(300*time.Millisecond, 3*time.Second)
	closeTracer()

	var gotRefused, foreign int
	gotResets := map[bpf.NetConnKey]int{}
	gotRetrans := map[bpf.NetConnKey]int{}
	gotAbandoned := map[bpf.NetConnKey]int{}
	lastRunning := map[bpf.NetConnKey]uint32{}
	var foreignSeen []string
	for _, r := range recs {
		switch {
		case r.Kind == bpf.NetErrRefused && r.Key.DPort == uint16(refusedPort) &&
			r.Err == int32(unix.ECONNREFUSED) && r.Flags&bpf.NetEvHandshake != 0:
			gotRefused++
		case r.Kind == bpf.NetErrReset && resetKeys[r.Key] && r.Err == int32(unix.ECONNRESET):
			gotResets[r.Key]++
		case r.Kind == bpf.NetErrRetransmit && hasKey(wantRetrans, r.Key) && r.Flags&bpf.NetEvHandshake != 0:
			gotRetrans[r.Key]++
			lastRunning[r.Key] = r.Retransmits
		case r.Kind == bpf.NetErrAbandoned && hasKey(wantRetrans, r.Key) && r.Flags&bpf.NetEvHandshake != 0:
			gotAbandoned[r.Key]++
		default:
			foreign++
			if len(foreignSeen) < 4 {
				foreignSeen = append(foreignSeen, fmt.Sprintf("%s %d→%d", kindName(r.Kind), r.Key.SPort, r.Key.DPort))
			}
		}
	}

	// Refusals and resets are read at CLOSE, which the probe always hooks.
	if refused != netErrRefuse || otherErr != nil {
		g.broken("neterrors", "plant refused connects", fmt.Errorf("%d of %d refused here; the other process: %v", refused, netErrRefuse, otherErr))
	} else {
		g.check("neterrors", "each refused connect is one refusal, ECONNREFUSED in the handshake, and another process's are not counted",
			gotRefused == netErrRefuse, fmt.Sprintf("%d (not %d)", netErrRefuse, 2*netErrRefuse), strconv.Itoa(gotRefused))
	}
	if resets != netErrReset {
		g.broken("neterrors", "plant resets", fmt.Errorf("%d of %d reads ended in ECONNRESET", resets, netErrReset))
	} else {
		one := 0
		for k := range resetKeys {
			if gotResets[k] == 1 {
				one++
			}
		}
		g.check("neterrors", "each reset connection has one reset, ECONNRESET, on its own 4-tuple",
			one == netErrReset, fmt.Sprintf("%d of %d", netErrReset, netErrReset), fmt.Sprintf("%d of %d", one, netErrReset))
	}
	abandoned := 0
	for k := range wantRetrans {
		if gotAbandoned[k] == 1 {
			abandoned++
		}
	}
	g.check("neterrors", "each socket closed while still connecting is one abandoned connect (#236)",
		abandoned == netErrSYN, fmt.Sprintf("%d of %d", netErrSYN, netErrSYN), fmt.Sprintf("%d of %d", abandoned, netErrSYN))

	if !attached("tcp_retransmit_skb") {
		g.skip("neterrors", "SYN retransmits", "this kernel does not attach tcp:tcp_retransmit_skb")
	} else if stillSent != netErrSYN {
		g.broken("neterrors", "plant SYN retransmits",
			fmt.Errorf("%d of %d sockets still in SYN_SENT with a retransmit after 2.2s (tcpi_total_retrans %d in all)", stillSent, netErrSYN, total))
	} else {
		var got int
		match := 0
		for k, want := range wantRetrans {
			got += gotRetrans[k]
			if gotRetrans[k] == int(want) && lastRunning[k] == want {
				match++
			}
		}
		g.check("neterrors", "SYN retransmits, against the kernel's tcpi_total_retrans",
			got == int(total), strconv.Itoa(int(total)), strconv.Itoa(got))
		g.check("neterrors", "each socket's retransmits, and the running count on its last event",
			match == netErrSYN, fmt.Sprintf("%d of %d", netErrSYN, netErrSYN), fmt.Sprintf("%d of %d", match, netErrSYN))
	}
	g.check("neterrors", "nothing else is counted: the peer's own SYN retransmits, its resets, its refusals",
		foreign == 0, "0", fmt.Sprintf("%d %v", foreign, foreignSeen))

	// The probe the collector builds says what the tracer said: active where
	// every point it hooks is a tracepoint that attached, partial otherwise.
	s := collector.NewSet(collector.SetConfig{PID: pid, Disable: onlySubsystems(collector.SubsystemNetwork)})
	var st collector.ProbeStatus
	for _, p := range s.Probes() {
		if p.Name == collector.SubsystemNetwork {
			st = p
		}
	}
	s.Stop()
	if len(t.Gaps) == 0 {
		g.check("neterrors", "the probe is active, not partial, when every point is a tracepoint that attached (#210)",
			st.State == collector.ProbeActive, "active", fmt.Sprintf("%s %q", st.State, st.Detail))
	} else {
		g.check("neterrors", "the probe is partial, naming its gaps, when a point is a kprobe or did not attach (#210)",
			st.State == collector.ProbePartial && strings.Contains(st.Detail, t.Gaps[0]),
			"partial, with the tracer's gaps", fmt.Sprintf("%s %q", st.State, st.Detail))
	}
}

func hasKey(m map[bpf.NetConnKey]uint32, k bpf.NetConnKey) bool {
	_, ok := m[k]
	return ok
}
