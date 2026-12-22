//go:build linux && ebpf

package main

import (
	"context"
	"encoding/binary"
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

// ─── connfail: why each of the target's connections failed (#236) ─────────
//
// A connection's failure is read where it reached CLOSE, from the errno the
// kernel recorded on the socket, so a connect that timed out, one an ICMP
// ended and one the target gave up on are told apart, and a reset is placed in
// its connection's life. Each is planted against a peer in another process and
// graded against what the target's own sockets and clock saw:
//
//   - timeout: non-blocking connects to a full accept queue with TCP_SYNCNT 1,
//     ending ETIMEDOUT, the retransmits against tcpi_total_retrans;
//   - unreachable: the SYN read off a raw socket and answered with a crafted
//     ICMP host unreachable quoting it, ending EHOSTUNREACH;
//   - abandoned: connects to the full queue, closed 300ms later;
//   - after an idle send: a peer that forgets a connection quiet for 1.8s
//     answers the next send with a reset. Each connection sends after 1.1s of
//     silence (answered) and after 3s (reset), so the peer's histograms read
//     one answered send at [1,2)s and one reset at [2,4)s per connection;
//   - a reset while a send is in flight: a blocking write into a peer on
//     127.0.0.3 that reads nothing, with small buffers, sleeps in the kernel
//     when the peer resets. The send's record comes when it returns, after
//     the reset, so only the socket's own tail says it was sent: each reads
//     after_send, at the peer's bucket under a second;
//   - reset_sent: the target closes sockets with unread data, which the
//     kernel names tcp_abort_on_close, 40 at once from as many threads. A
//     BTF tracepoint's program can be preempted (7.3), and another thread's
//     reset on that CPU meanwhile skips it, so the count may be short, by no
//     more than the runs the probe says the kernel skipped;
//   - synack_retransmit: TCP_DEFER_ACCEPT listeners, one listening before the
//     attach and one after, each repeat their SYN-ACK once to a client in
//     another process that sends nothing.
//
// Controls: the peers' own resets and their listener's repeated SYN-ACKs must
// not be counted, nor anything else; a tracer told the kernel has no reason
// must say so. One of those listeners is on the port of a listener the target
// closed under the probe, an ephemeral one: the kernel has released its port
// by the CLOSE, and its endpoint must leave the target's listeners all the
// same (#229).

const (
	idleRstPeer  = "idlerst"    // 127.0.0.2: echo a byte, or reset a send after 1.8s of silence
	talkerPeer   = "talker"     // write a byte on accept, then read until the end
	sinkRstPeer  = "sinkrst"    // 127.0.0.3: read nothing, reset after sinkReset
	deferPeer    = "deferpeer:" // deferpeer:<addr>,<addr>:<n>: a TCP_DEFER_ACCEPT listener, and n silent connects to each addr
	deferOnPeer  = "deferon:"   // deferon:<port>: a TCP_DEFER_ACCEPT listener on 127.0.0.1:<port>
	idleForget   = 1800 * time.Millisecond
	idleAnswered = 1100 * time.Millisecond
	idleReset    = 3 * time.Second
	failTimeouts = 2
	failUnreach  = 2
	failAbandon  = 2
	failIdle     = 3
	failRstSent  = 40
	failBlocked  = 2
	sinkReset    = 500 * time.Millisecond
	smallBuf     = 16 << 10
	failSynack   = 2 // per listener
	abandonAfter = 300 * time.Millisecond
)

// runConnFailPeer is the child side of the connfail peers. It returns only for
// a spec that is not one of them.
func runConnFailPeer(spec string) {
	switch {
	case spec == idleRstPeer:
		ln, err := net.Listen("tcp4", "127.0.0.2:0")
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
				last := time.Now()
				b := make([]byte, 1)
				for {
					if _, err := c.Read(b); err != nil {
						_ = c.Close()
						return
					}
					if time.Since(last) > idleForget {
						_ = c.SetLinger(0) // a device that forgot the flow
						_ = c.Close()
						return
					}
					if _, err := c.Write(b); err != nil {
						return
					}
					last = time.Now()
				}
			}(c.(*net.TCPConn))
		}
	case spec == talkerPeer:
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
			go func(c net.Conn) {
				_, _ = c.Write([]byte{1})
				_, _ = io.Copy(io.Discard, c)
				_ = c.Close()
			}(c)
		}
	case spec == sinkRstPeer:
		lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
			return c.Control(func(fd uintptr) {
				_ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF, smallBuf)
			})
		}}
		ln, err := lc.Listen(context.Background(), "tcp4", "127.0.0.3:0")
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
				time.Sleep(sinkReset)
				_ = c.SetLinger(0)
				_ = c.Close()
			}(c.(*net.TCPConn))
		}
	case strings.HasPrefix(spec, deferPeer):
		rest := strings.TrimPrefix(spec, deferPeer)
		i := strings.LastIndexByte(rest, ':')
		n, _ := strconv.Atoi(rest[i+1:])
		ln, err := deferListen("127.0.0.1:0")
		if err != nil {
			os.Exit(1)
		}
		defer ln.Close()
		fmt.Println(ln.Addr().(*net.TCPAddr).Port)
		var held []net.Conn
		for _, addr := range strings.Split(rest[:i], ",") {
			for range n {
				c, err := net.Dial("tcp4", addr)
				if err != nil {
					os.Exit(1)
				}
				held = append(held, c)
			}
		}
		select {} // holds them until killed
	case strings.HasPrefix(spec, deferOnPeer):
		ln, err := deferListen("127.0.0.1:" + strings.TrimPrefix(spec, deferOnPeer))
		if err != nil {
			os.Exit(1)
		}
		defer ln.Close()
		fmt.Println(ln.Addr().(*net.TCPAddr).Port)
		select {}
	}
}

// deferListen listens with TCP_DEFER_ACCEPT at one second: the listener drops
// a client's bare ACK and, once a second has passed, repeats its SYN-ACK. The
// client's ACK to that one completes the connection.
func deferListen(addr string) (*net.TCPListener, error) {
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) {
			serr = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_DEFER_ACCEPT, 1)
		}); err != nil {
			return err
		}
		return serr
	}}
	ln, err := lc.Listen(context.Background(), "tcp4", addr)
	if err != nil {
		return nil, err
	}
	return ln.(*net.TCPListener), nil
}

// synSentSocket connects to addr without blocking and returns the socket, its
// 4-tuple, and when the connect began. The SYN is on its way when it returns.
func synSentSocket(port int, syncnt int) (int, bpf.NetConnKey, time.Time, error) {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return -1, bpf.NetConnKey{}, time.Time{}, err
	}
	if syncnt > 0 {
		if err := unix.SetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_SYNCNT, syncnt); err != nil {
			_ = unix.Close(fd)
			return -1, bpf.NetConnKey{}, time.Time{}, err
		}
	}
	start := time.Now()
	if err := unix.Connect(fd, &unix.SockaddrInet4{Port: port, Addr: [4]byte{127, 0, 0, 1}}); !errors.Is(err, unix.EINPROGRESS) {
		_ = unix.Close(fd)
		return -1, bpf.NetConnKey{}, time.Time{}, fmt.Errorf("connect: want EINPROGRESS, got %v", err)
	}
	sa, err := unix.Getsockname(fd)
	if err != nil {
		_ = unix.Close(fd)
		return -1, bpf.NetConnKey{}, time.Time{}, err
	}
	return fd, loopbackKey(sa.(*unix.SockaddrInet4).Port, port), start, nil
}

// connectResult waits for a non-blocking connect to end, at most limit, and
// returns the error it ended with.
func connectResult(fd int, limit time.Duration) error {
	pfd := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLOUT}}
	for end := time.Now().Add(limit); time.Now().Before(end); {
		n, err := unix.Poll(pfd, int(time.Until(end).Milliseconds())+1)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return err
		}
		if n > 0 {
			soerr, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_ERROR)
			if err != nil {
				return err
			}
			return syscall.Errno(soerr)
		}
	}
	return fmt.Errorf("still connecting after %v", limit)
}

// icmpChecksum is the internet checksum (RFC 1071). A raw ICMP socket on IPv4
// sends the message as given: the kernel fills the IP header, not this.
func icmpChecksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}

// unreachableConnect plants one connect an ICMP host unreachable ends. The
// kernel takes an ICMP error for a connection only when the TCP header it
// quotes names the 4-tuple and a sequence number in flight, so the SYN is read
// off a raw socket first. It is sent before the first retransmit is due, where
// the kernel has no backoff to revert (RFC 6069) and ends the connect at once.
func unreachableConnect(raw, icmp, port int) (bpf.NetConnKey, time.Duration, error) {
	fd, key, start, err := synSentSocket(port, 0)
	if err != nil {
		return key, 0, err
	}
	defer unix.Close(fd)
	buf := make([]byte, 1500)
	var syn []byte
	for end := time.Now().Add(time.Second); syn == nil && time.Now().Before(end); {
		n, _, err := unix.Recvfrom(raw, buf, 0)
		if err != nil {
			if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
				continue
			}
			return key, 0, err
		}
		if n < 20 {
			continue
		}
		ihl := int(buf[0]&0x0f) * 4
		if n < ihl+14 {
			continue
		}
		th := buf[ihl:n]
		sport, dport, flags := binary.BigEndian.Uint16(th[0:]), binary.BigEndian.Uint16(th[2:]), th[13]
		if sport == key.SPort && dport == key.DPort && flags&0x12 == 0x02 { // SYN, no ACK
			syn = append([]byte(nil), buf[:ihl+8]...)
		}
	}
	if syn == nil {
		return key, 0, errors.New("the SYN never reached the raw socket")
	}
	msg := make([]byte, 8+len(syn))
	msg[0], msg[1] = 3, 1 // destination unreachable, host unreachable
	copy(msg[8:], syn)
	binary.BigEndian.PutUint16(msg[2:], icmpChecksum(msg))
	if err := unix.Sendto(icmp, msg, 0, &unix.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}); err != nil {
		return key, 0, fmt.Errorf("send the ICMP: %w", err)
	}
	if err := connectResult(fd, 2*time.Second); !errors.Is(err, unix.EHOSTUNREACH) {
		return key, 0, fmt.Errorf("the connect ended with %v, want EHOSTUNREACH", err)
	}
	return key, time.Since(start), nil
}

// synOnly filters what a raw IPv4 TCP socket receives to the SYNs, without
// an ACK, sent to port. A classic BPF program, run on each segment from its
// IP header.
func synOnly(fd, port int) error {
	prog := []unix.SockFilter{
		{Code: unix.BPF_LDX | unix.BPF_B | unix.BPF_MSH, K: 0}, // X = the IP header's length
		{Code: unix.BPF_LD | unix.BPF_H | unix.BPF_IND, K: 2},  // the destination port
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jf: 4, K: uint32(port)},
		{Code: unix.BPF_LD | unix.BPF_B | unix.BPF_IND, K: 13},           // the flags
		{Code: unix.BPF_ALU | unix.BPF_AND | unix.BPF_K, K: 0x12},        // SYN and ACK
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jf: 1, K: 0x02}, // SYN alone
		{Code: unix.BPF_RET | unix.BPF_K, K: 0xffff},
		{Code: unix.BPF_RET | unix.BPF_K, K: 0},
	}
	f := unix.SockFprog{Len: uint16(len(prog)), Filter: &prog[0]}
	if err := unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &f); err != nil {
		return err
	}
	// What arrived before the filter is still queued: drop it.
	buf := make([]byte, 1500)
	for {
		if _, _, err := unix.Recvfrom(fd, buf, unix.MSG_DONTWAIT); err != nil {
			return nil
		}
	}
}

// connFailPlant is what the workload planted, by 4-tuple.
type connFailPlant struct {
	mu        sync.Mutex
	timeouts  map[bpf.NetConnKey]timeoutPlant
	unreach   map[bpf.NetConnKey]time.Duration // since the connect
	abandoned map[bpf.NetConnKey]time.Duration // the connect to the close
	idle      map[bpf.NetConnKey]time.Duration // the silence before the reset send
	rstSent   map[bpf.NetConnKey]bool
	blocked   map[bpf.NetConnKey]bool
	synack    map[bpf.NetConnKey]bool // listener → client, as the program keys a request
	peerLn    int                     // the peer's own TCP_DEFER_ACCEPT listener
	errs      []error
}

type timeoutPlant struct {
	elapsed time.Duration
	retrans uint32
}

func (p *connFailPlant) fail(err error) {
	p.mu.Lock()
	p.errs = append(p.errs, err)
	p.mu.Unlock()
}

func checkConnFail(g *grader, pid int) {
	synPort, stopSyn, err := startServingPeer(backlogPeer)
	if err != nil {
		g.broken("connfail", "full-backlog peer", err)
		return
	}
	defer stopSyn()
	idlePort, stopIdle, err := startServingPeer(idleRstPeer)
	if err != nil {
		g.broken("connfail", "idle-reset peer on 127.0.0.2", err)
		return
	}
	defer stopIdle()
	talkPort, stopTalk, err := startServingPeer(talkerPeer)
	if err != nil {
		g.broken("connfail", "talker peer", err)
		return
	}
	defer stopTalk()
	sinkPort, stopSink, err := startServingPeer(sinkRstPeer)
	if err != nil {
		g.broken("connfail", "sink peer on 127.0.0.3", err)
		return
	}
	defer stopSink()
	raw, err := unix.Socket(unix.AF_INET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.IPPROTO_TCP)
	if err != nil {
		g.broken("connfail", "a raw TCP socket, to read the SYN an ICMP must quote", err)
		return
	}
	defer unix.Close(raw)
	_ = unix.SetsockoptTimeval(raw, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Usec: 100_000})
	// A raw socket gets a copy of every TCP segment on the host, and the
	// case's own blocked writes and resets fill its buffer: the SYN would be
	// dropped there, or reach the reader after the connect had repeated it.
	if err := synOnly(raw, synPort); err != nil {
		g.broken("connfail", "a filter for the raw socket", err)
		return
	}
	icmp, err := unix.Socket(unix.AF_INET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.IPPROTO_ICMP)
	if err != nil {
		g.broken("connfail", "a raw ICMP socket", err)
		return
	}
	defer unix.Close(icmp)

	// A listener the target held before the attach: only the collector's seed
	// from /proc can name it as the target's.
	lnA, err := deferListen("127.0.0.1:0")
	if err != nil {
		g.broken("connfail", "a TCP_DEFER_ACCEPT listener", err)
		return
	}
	defer lnA.Close()

	p := &connFailPlant{
		timeouts: map[bpf.NetConnKey]timeoutPlant{}, unreach: map[bpf.NetConnKey]time.Duration{},
		abandoned: map[bpf.NetConnKey]time.Duration{}, idle: map[bpf.NetConnKey]time.Duration{},
		rstSent: map[bpf.NetConnKey]bool{}, synack: map[bpf.NetConnKey]bool{},
		blocked: map[bpf.NetConnKey]bool{},
	}
	var held []net.Conn
	var stopDefer, stopDeferOn func()
	defer func() {
		for _, c := range held {
			_ = c.Close()
		}
		if stopDefer != nil {
			stopDefer()
		}
		if stopDeferOn != nil {
			stopDeferOn()
		}
	}()

	since := lastProgramID()
	var kernelSkips uint64
	c := collector.NewNetworkEBPFCollector()
	isTput := func(v any) bool { _, ok := v.(collector.NetThroughputSample); return ok }
	vals, err := collectReadings(c, pid, 3, 10*time.Second, isTput, func() {
		var wg sync.WaitGroup
		run := func(f func()) { wg.Add(1); go func() { defer wg.Done(); f() }() }

		// The second listener, after the attach: the program sees its listen().
		lnB, err := deferListen("127.0.0.1:0")
		if err != nil {
			p.fail(err)
			return
		}
		defer lnB.Close()
		spec := fmt.Sprintf("%s%s,%s:%d", deferPeer, lnA.Addr(), lnB.Addr(), failSynack)
		peerLn, stop, err := startServingPeer(spec)
		if err != nil {
			p.fail(fmt.Errorf("deferpeer: %w", err))
			return
		}
		stopDefer = stop
		p.peerLn = peerLn
		// The control: the target's silent connect to the peer's listener,
		// which repeats its SYN-ACK to the target. Not the target's listener.
		ctl, err := net.Dial("tcp4", fmt.Sprintf("127.0.0.1:%d", peerLn))
		if err != nil {
			p.fail(err)
			return
		}
		held = append(held, ctl)
		// Another control: a listener of the target's on an ephemeral port,
		// closed under the probe, then another process's on that port, which
		// repeats its SYN-ACK to the target's silent connect.
		lnC, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			p.fail(err)
			return
		}
		portC := lnC.Addr().(*net.TCPAddr).Port
		_ = lnC.Close()
		_, stopOn, err := startServingPeer(fmt.Sprintf("%s%d", deferOnPeer, portC))
		if err != nil {
			p.fail(fmt.Errorf("deferon: %w", err))
			return
		}
		stopDeferOn = stopOn
		reused, err := net.Dial("tcp4", fmt.Sprintf("127.0.0.1:%d", portC))
		if err != nil {
			p.fail(err)
			return
		}
		held = append(held, reused)
		for _, ln := range []*net.TCPListener{lnA, lnB} {
			run(func() {
				_ = ln.SetDeadline(time.Now().Add(8 * time.Second))
				for range failSynack {
					a, err := ln.Accept()
					if err != nil {
						p.fail(fmt.Errorf("accept on %s: %w", ln.Addr(), err))
						return
					}
					p.mu.Lock()
					p.synack[connKey(a.LocalAddr(), a.RemoteAddr())] = true
					p.mu.Unlock()
					_ = a.Close()
				}
			})
		}

		for range failTimeouts {
			run(func() {
				fd, key, start, err := synSentSocket(synPort, 1)
				if err != nil {
					p.fail(err)
					return
				}
				defer unix.Close(fd)
				if err := connectResult(fd, 20*time.Second); !errors.Is(err, unix.ETIMEDOUT) {
					p.fail(fmt.Errorf("a connect to the full queue ended with %v, want ETIMEDOUT", err))
					return
				}
				elapsed := time.Since(start)
				info, err := unix.GetsockoptTCPInfo(fd, unix.IPPROTO_TCP, unix.TCP_INFO)
				if err != nil {
					p.fail(err)
					return
				}
				p.mu.Lock()
				p.timeouts[key] = timeoutPlant{elapsed, info.Total_retrans}
				p.mu.Unlock()
			})
		}
		run(func() {
			for range failUnreach {
				key, elapsed, err := unreachableConnect(raw, icmp, synPort)
				if err != nil {
					p.fail(err)
					return
				}
				p.mu.Lock()
				p.unreach[key] = elapsed
				p.mu.Unlock()
			}
		})
		for range failAbandon {
			run(func() {
				fd, key, start, err := synSentSocket(synPort, 0)
				if err != nil {
					p.fail(err)
					return
				}
				time.Sleep(abandonAfter)
				_ = unix.Close(fd)
				p.mu.Lock()
				p.abandoned[key] = time.Since(start)
				p.mu.Unlock()
			})
		}
		for range failIdle {
			run(func() {
				cn, err := net.Dial("tcp4", fmt.Sprintf("127.0.0.2:%d", idlePort))
				if err != nil {
					p.fail(err)
					return
				}
				defer cn.Close()
				key := connKey(cn.LocalAddr(), cn.RemoteAddr())
				b := []byte{1}
				exchange := func() error {
					if _, err := cn.Write(b); err != nil {
						return err
					}
					_, err := cn.Read(b)
					return err
				}
				if err := exchange(); err != nil {
					p.fail(fmt.Errorf("first exchange: %w", err))
					return
				}
				time.Sleep(idleAnswered)
				if err := exchange(); err != nil {
					p.fail(fmt.Errorf("the send after %v was not answered: %w", idleAnswered, err))
					return
				}
				quiet := time.Now()
				time.Sleep(idleReset)
				gap := time.Since(quiet)
				_ = cn.SetReadDeadline(time.Now().Add(3 * time.Second))
				if err := exchange(); !errors.Is(err, syscall.ECONNRESET) {
					p.fail(fmt.Errorf("the send after %v ended with %v, want ECONNRESET", idleReset, err))
					return
				}
				p.mu.Lock()
				p.idle[key] = gap
				p.mu.Unlock()
			})
		}
		for range failBlocked {
			run(func() {
				key, err := blockedWrite(sinkPort)
				if err != nil {
					p.fail(err)
					return
				}
				p.mu.Lock()
				p.blocked[key] = true
				p.mu.Unlock()
			})
		}
		for range failRstSent {
			run(func() {
				key, err := resetOnClose(talkPort)
				if err != nil {
					p.fail(err)
					return
				}
				p.mu.Lock()
				p.rstSent[key] = true
				p.mu.Unlock()
			})
		}
		wg.Wait()
		// The kernel's own count, read from the program before the collector
		// unloads it, for the one the probe publishes.
		time.Sleep(200 * time.Millisecond)
		if m, err := recursionMisses(since, "handle_send_reset"); err == nil {
			kernelSkips = m["handle_send_reset"]
		}
	})
	if err != nil {
		g.broken("connfail", "collect", err)
		return
	}
	if len(p.errs) > 0 {
		g.broken("connfail", "plant", errors.Join(p.errs...))
		return
	}

	var errs []collector.NetError
	var last collector.NetThroughputSample
	for _, v := range vals {
		switch x := v.(type) {
		case collector.NetError:
			errs = append(errs, x)
		case collector.NetThroughputSample:
			last = x
		}
	}
	key := func(e collector.NetError) bpf.NetConnKey {
		k, _ := keyOf(e.Local, e.Remote)
		return k
	}
	ms := func(d time.Duration) float64 { return float64(d) / float64(time.Millisecond) }
	within := func(got float64, want time.Duration, below, above time.Duration) bool {
		return got >= ms(want-below) && got <= ms(want+above)
	}

	reason := wantResetReason()
	skipped := last.SkippedRuns["tcp:tcp_send_reset"]
	var foreign []string
	got := map[string]int{}
	retrans := map[bpf.NetConnKey]int{}
	bad := map[string][]string{}
	note := func(kind string, ok bool, e collector.NetError) {
		got[kind]++
		if !ok {
			bad[kind] = append(bad[kind], fmt.Sprintf("%+v", e))
		}
	}
	for _, e := range errs {
		k := key(e)
		switch {
		case e.Kind == "timeout" && hasTimeout(p.timeouts, k):
			t := p.timeouts[k]
			note("timeout", e.Phase == "handshake" && e.Errno == "ETIMEDOUT" && e.Retransmits == t.retrans &&
				within(e.DetailMs, t.elapsed, 150*time.Millisecond, 0), e)
		case e.Kind == "retransmit" && hasTimeout(p.timeouts, k):
			retrans[k]++
		case e.Kind == "unreachable" && p.unreach[k] > 0:
			note("unreachable", e.Phase == "handshake" && e.Errno == "EHOSTUNREACH" && e.Retransmits == 0 &&
				within(e.DetailMs, p.unreach[k], p.unreach[k], 0), e)
		case e.Kind == "abandoned" && p.abandoned[k] > 0:
			note("abandoned", e.Phase == "handshake" && e.Errno == "" &&
				within(e.DetailMs, p.abandoned[k], p.abandoned[k]-abandonAfter, 0), e)
		case e.Kind == "reset" && p.idle[k] > 0:
			note("reset", e.Phase == "after_idle" && e.AfterSend && e.Errno == "ECONNRESET" &&
				e.SendGapMs != nil && within(*e.SendGapMs, p.idle[k], 50*time.Millisecond, 50*time.Millisecond), e)
		case e.Kind == "retransmit" && p.blocked[k]:
			// A full receive buffer drops a segment on loopback, and the
			// writer retransmits it: the target's own, and not graded.
		case e.Kind == "reset" && p.blocked[k]:
			note("blocked", e.AfterSend && e.Errno == "ECONNRESET" && e.SendGapMs != nil, e)
		case e.Kind == "reset_sent" && p.rstSent[k]:
			note("reset_sent", e.Reason == reason && e.Errno == "", e)
		case e.Kind == "synack_retransmit" && p.synack[k]:
			note("synack_retransmit", e.Retransmits >= 1, e)
		default:
			foreign = append(foreign, fmt.Sprintf("%s %s→%s", e.Kind, e.Local, e.Remote))
		}
	}

	g.check("connfail", "each connect that timed out is one timeout, in the handshake, ETIMEDOUT, timed from the SYN by the target's clock, its retransmits tcpi_total_retrans's",
		got["timeout"] == failTimeouts && len(bad["timeout"]) == 0,
		fmt.Sprintf("%d, all right", failTimeouts), fmt.Sprintf("%d, wrong: %v", got["timeout"], bad["timeout"]))
	matched := 0
	for k, t := range p.timeouts {
		if retrans[k] == int(t.retrans) {
			matched++
		}
	}
	g.check("connfail", "each timed-out connect's SYN retransmits, against its tcpi_total_retrans",
		matched == failTimeouts, fmt.Sprintf("%d of %d", failTimeouts, failTimeouts), fmt.Sprintf("%d of %d", matched, failTimeouts))
	g.check("connfail", "each connect an ICMP host unreachable ended is one unreachable, EHOSTUNREACH, in the handshake",
		got["unreachable"] == failUnreach && len(bad["unreachable"]) == 0,
		fmt.Sprintf("%d, all right", failUnreach), fmt.Sprintf("%d, wrong: %v", got["unreachable"], bad["unreachable"]))
	g.check("connfail", "each connect the target closed while it was connecting is one abandoned, with no errno, after the time it waited",
		got["abandoned"] == failAbandon && len(bad["abandoned"]) == 0,
		fmt.Sprintf("%d, all right", failAbandon), fmt.Sprintf("%d, wrong: %v", got["abandoned"], bad["abandoned"]))
	g.check("connfail", "a reset that answered a send after 3s of silence is after_idle and after_send, its send_gap the target's own",
		got["reset"] == failIdle && len(bad["reset"]) == 0,
		fmt.Sprintf("%d, all right", failIdle), fmt.Sprintf("%d, wrong: %v", got["reset"], bad["reset"]))
	g.check("connfail", "a reset that came while a write slept in the kernel answered that write, which had not returned",
		got["blocked"] == failBlocked && len(bad["blocked"]) == 0,
		fmt.Sprintf("%d, all after_send", failBlocked), fmt.Sprintf("%d, wrong: %v", got["blocked"], bad["blocked"]))
	g.check("connfail", "a socket closed with unread data sent a reset, named by the kernel's reason",
		got["reset_sent"] <= failRstSent && failRstSent <= got["reset_sent"]+int(skipped) && len(bad["reset_sent"]) == 0,
		fmt.Sprintf("%d, %s, short by no more than the skipped runs", failRstSent, reason),
		fmt.Sprintf("%d, %d skipped, wrong: %v", got["reset_sent"], skipped, bad["reset_sent"]))
	g.check("connfail", "the probe says how many runs of tcp_send_reset the kernel skipped: every one the program's own count has",
		skipped >= kernelSkips, fmt.Sprintf(">= %d", kernelSkips), strconv.FormatUint(skipped, 10))
	g.check("connfail", "each client of the target's listeners, the one before the attach and the one after, saw its SYN-ACK repeated",
		got["synack_retransmit"] >= 2*failSynack && len(bad["synack_retransmit"]) == 0 && synackClients(errs, p.synack) == 2*failSynack,
		fmt.Sprintf("%d clients", 2*failSynack), fmt.Sprintf("%d clients, %d events, wrong: %v", synackClients(errs, p.synack), got["synack_retransmit"], bad["synack_retransmit"]))
	g.check("connfail", "nothing else is counted: the peers' resets, the peer listeners' SYN-ACKs, one on the port of a listener the target closed, the control connects",
		len(foreign) == 0, "none", fmt.Sprintf("%d %v", len(foreign), firstN(foreign, 6)))

	// The idle peer's histograms: one answered send at [1,2)s and one reset at
	// [2,4)s per connection, and nothing else.
	var h collector.PeerIdle
	for _, x := range last.PeerIdle {
		if x.Peer == "127.0.0.2" {
			h = x
		}
	}
	var wantReset, wantAnswered [collector.PeerIdleBuckets]uint64
	wantReset[2], wantAnswered[1] = failIdle, failIdle
	g.check("connfail", "127.0.0.2's histograms: each reset at the silence before its send, each answered send at its own",
		h.Reset == wantReset && h.Answered == wantAnswered,
		fmt.Sprintf("reset %v answered %v", wantReset, wantAnswered), fmt.Sprintf("reset %v answered %v", h.Reset, h.Answered))
	var hs collector.PeerIdle
	for _, x := range last.PeerIdle {
		if x.Peer == "127.0.0.3" {
			hs = x
		}
	}
	var wantSink [collector.PeerIdleBuckets]uint64
	wantSink[0] = failBlocked
	g.check("connfail", "127.0.0.3's histogram: each reset of a write in flight, under a second",
		hs.Reset == wantSink && hs.Answered == [collector.PeerIdleBuckets]uint64{},
		fmt.Sprintf("reset %v", wantSink), fmt.Sprintf("reset %v answered %v", hs.Reset, hs.Answered))
	g.check("connfail", "no idle sample lost", last.PeerIdleLost == 0, "0", strconv.FormatUint(last.PeerIdleLost, 10))

	checkResetReasonIgnored(g, pid, talkPort)
}

// wantResetReason is what a reset the target sends on a close with unread
// data reads: the kernel's name, where its event carries the reason.
func wantResetReason() string {
	for _, v := range bpf.MeasureAttachPoints().Verdicts {
		if v.Name == "tcp_send_reset" && v.Has["reason"] {
			return "tcp_abort_on_close"
		}
	}
	return "unsupported_kernel"
}

// blockedWrite writes more than the buffers hold into the sink, on a blocking
// socket, so the write sleeps in the kernel until the sink's reset ends it. A
// Go connection would not do: its writes are non-blocking, and each partial
// one returns, which records the send before the reset.
func blockedWrite(port int) (bpf.NetConnKey, error) {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return bpf.NetConnKey{}, err
	}
	defer unix.Close(fd)
	if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_SNDBUF, smallBuf); err != nil {
		return bpf.NetConnKey{}, err
	}
	sink := [4]byte{127, 0, 0, 3}
	if err := unix.Connect(fd, &unix.SockaddrInet4{Port: port, Addr: sink}); err != nil {
		return bpf.NetConnKey{}, err
	}
	sa, err := unix.Getsockname(fd)
	if err != nil {
		return bpf.NetConnKey{}, err
	}
	local := sa.(*unix.SockaddrInet4)
	key := bpf.NetConnKey{SPort: uint16(local.Port), DPort: uint16(port), Family: 2}
	copy(key.SAddr[:], local.Addr[:])
	copy(key.DAddr[:], sink[:])
	buf := make([]byte, 4<<20)
	for sent := 0; sent < len(buf); {
		n, err := unix.Write(fd, buf[sent:])
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			if errors.Is(err, unix.ECONNRESET) || errors.Is(err, unix.EPIPE) {
				return key, nil
			}
			return key, err
		}
		sent += n
	}
	return key, errors.New("4 MiB went into a sink that reads nothing")
}

// resetOnClose connects to the talker, waits for its byte, and closes without
// reading it: the kernel tosses the unread data and resets the connection.
func resetOnClose(port int) (bpf.NetConnKey, error) {
	cn, err := net.Dial("tcp4", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return bpf.NetConnKey{}, err
	}
	key := connKey(cn.LocalAddr(), cn.RemoteAddr())
	rc, err := cn.(*net.TCPConn).SyscallConn()
	if err != nil {
		_ = cn.Close()
		return key, err
	}
	var perr error
	_ = rc.Control(func(fd uintptr) {
		pfd := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		for {
			n, err := unix.Poll(pfd, 3000)
			if errors.Is(err, unix.EINTR) {
				continue
			}
			if err == nil && n == 0 {
				err = errors.New("the talker's byte did not arrive")
			}
			perr = err
			return
		}
	})
	_ = cn.Close()
	return key, perr
}

// checkResetReasonIgnored loads a tracer told the kernel's event carries no
// reason, the shape of every kernel before 6.10: a reset it sees must say so,
// never read a reason it did not get.
func checkResetReasonIgnored(g *grader, pid, talkPort int) {
	restore := bpf.IgnoreResetReasonForSelftest()
	t, err := bpf.OpenNetTracer(bpf.TargetPID(pid))
	restore()
	if err != nil {
		g.broken("connfail", "a tracer without the reason", err)
		return
	}
	log := readNetErrors(t)
	k, err := resetOnClose(talkPort)
	recs := log.settle(300*time.Millisecond, 3*time.Second)
	_ = t.Close()
	<-log.done
	if err != nil {
		g.broken("connfail", "plant a reset without the reason", err)
		return
	}
	var reasons []uint32
	for _, r := range recs {
		if r.Kind == bpf.NetErrResetSent && r.Key == k {
			reasons = append(reasons, r.Reason)
		}
	}
	g.check("connfail", "a tracer whose kernel gives no reason reads unsupported, never a reason",
		len(reasons) == 1 && reasons[0] == bpf.NetResetReasonUnsupported && t.ResetReasons == nil,
		"one reset, unsupported", fmt.Sprintf("%v, names %v", reasons, t.ResetReasons != nil))
}

// keyOf is a NetConnKey from the collector's "host:port" pair.
func keyOf(local, remote string) (bpf.NetConnKey, error) {
	l, err := net.ResolveTCPAddr("tcp4", local)
	if err != nil {
		return bpf.NetConnKey{}, err
	}
	r, err := net.ResolveTCPAddr("tcp4", remote)
	if err != nil {
		return bpf.NetConnKey{}, err
	}
	return connKey(l, r), nil
}

func hasTimeout(m map[bpf.NetConnKey]timeoutPlant, k bpf.NetConnKey) bool {
	_, ok := m[k]
	return ok
}

// synackClients counts the planted clients that saw at least one repeated
// SYN-ACK.
func synackClients(errs []collector.NetError, planted map[bpf.NetConnKey]bool) int {
	seen := map[bpf.NetConnKey]bool{}
	for _, e := range errs {
		if k, err := keyOf(e.Local, e.Remote); err == nil && e.Kind == "synack_retransmit" && planted[k] {
			seen[k] = true
		}
	}
	return len(seen)
}
