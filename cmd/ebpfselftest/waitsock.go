//go:build linux && ebpf

package main

import (
	_ "embed"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	ptopbpf "github.com/trentas/ptop/internal/bpf"
	"github.com/trentas/ptop/pkg/collector"
)

// ─── waits: the target's TCP connections waiting on an answer (#244) ────────

//go:embed testdata/waitsock.c
var waitSockSource []byte

// What waitsock.c sends, passed to it as -D defines.
const (
	waitSockReq  = 100 // a request's bytes
	waitSockResp = 50  // an answer's bytes
)

// waitSockPeer is one server the planted program dials, in the selftest: a
// peer in another process.
type waitSockPeer struct {
	ln       net.Listener
	mu       sync.Mutex
	conn     net.Conn
	accepted time.Time // when accept returned: the handshake's end, to the client's clock within a loopback hop
	request  time.Time // when the whole request was read
	ready    chan struct{}
	err      error
}

// serve accepts one connection and runs handle on it, then holds it open.
func newWaitSockPeer(handle func(p *waitSockPeer, c net.Conn) error) (*waitSockPeer, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	p := &waitSockPeer{ln: ln, ready: make(chan struct{})}
	go func() {
		defer close(p.ready)
		c, err := ln.Accept()
		if err != nil {
			p.err = err
			return
		}
		p.mu.Lock()
		p.conn, p.accepted = c, time.Now()
		p.mu.Unlock()
		p.err = handle(p, c)
	}()
	return p, nil
}

func (p *waitSockPeer) port() int { return p.ln.Addr().(*net.TCPAddr).Port }

func (p *waitSockPeer) close() {
	p.ln.Close()
	p.mu.Lock()
	if p.conn != nil {
		p.conn.Close()
	}
	p.mu.Unlock()
}

// clientAddr is the planted program's end of the connection, as the peer
// sees it.
func (p *waitSockPeer) clientAddr() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.conn == nil {
		return ""
	}
	return p.conn.RemoteAddr().String()
}

// dropAll makes the kernel discard every segment that reaches the socket,
// before TCP sees it: nothing sent to it is acknowledged.
func dropAll(c net.Conn) error {
	raw, err := c.(*net.TCPConn).SyscallConn()
	if err != nil {
		return err
	}
	prog := []unix.SockFilter{{Code: unix.BPF_RET | unix.BPF_K, K: 0}}
	var serr error
	if err := raw.Control(func(fd uintptr) {
		f := unix.SockFprog{Len: uint16(len(prog)), Filter: &prog[0]}
		serr = unix.SetsockoptSockFprog(int(fd), unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &f)
	}); err != nil {
		return err
	}
	return serr
}

// pendingBy finds the pending connection whose socket's remote end is addr.
func pendingBy(w collector.Waits, local, remote string) (collector.PendingConnection, bool) {
	for _, p := range w.Pending {
		if (local == "" || p.Socket.Local == local) && (remote == "" || p.Socket.Remote == remote) {
			return p, true
		}
	}
	return collector.PendingConnection{}, false
}

// tickOrder says whether a socket's last send and last receive fell in one
// tick, where only the sequence space orders them.
func tickOrder(s *collector.WaitSocket) string {
	if s == nil || !s.AgesKnown {
		return "unknown"
	}
	if s.SentAgoNs == s.ReceivedAgoNs {
		return "in one tick"
	}
	return "in separate ticks"
}

// near says an age the kernel's stamps gave is the one the selftest's own
// clock measured, within the slack a snapshot's timing leaves.
func near(got uint64, want time.Duration) bool {
	d := time.Duration(got) - want
	return d > -waitsSlack && d < waitsSlack
}

func checkWaitsSockets(g *grader, dir string) {
	bin, err := buildC(dir, "waitsock", waitSockSource, []string{
		"-O1", "-pthread", fmt.Sprintf("-DREQ_LEN=%d", waitSockReq), fmt.Sprintf("-DRESP_LEN=%d", waitSockResp),
	})
	if err != nil {
		g.broken("waits", "building the planted socket program", err)
		return
	}
	ack, err := newWaitSockPeer(func(p *waitSockPeer, c net.Conn) error {
		if _, err := c.Write([]byte("g")); err != nil {
			return err
		}
		if _, err := io.ReadFull(c, make([]byte, waitSockReq)); err != nil {
			return err
		}
		p.mu.Lock()
		p.request = time.Now()
		p.mu.Unlock()
		return nil
	})
	if err != nil {
		g.broken("waits", "the acknowledging peer", err)
		return
	}
	defer ack.close()
	drop, err := newWaitSockPeer(func(_ *waitSockPeer, c net.Conn) error { return dropAll(c) })
	if err != nil {
		g.broken("waits", "the dropping peer", err)
		return
	}
	defer drop.close()
	answer, err := newWaitSockPeer(func(_ *waitSockPeer, c net.Conn) error {
		if _, err := io.ReadFull(c, make([]byte, waitSockReq)); err != nil {
			return err
		}
		_, err := c.Write(make([]byte, waitSockResp))
		return err
	})
	if err != nil {
		g.broken("waits", "the answering peer", err)
		return
	}
	defer answer.close()

	t, err := startWaitsTarget(bin, strconv.Itoa(ack.port()), strconv.Itoa(drop.port()), strconv.Itoa(answer.port()))
	if err != nil {
		g.broken("waits", "the planted socket program", err)
		return
	}
	defer t.stop()
	pid := t.cmd.Process.Pid

	c := collector.NewWaitsEBPFCollector(nil)
	c.SetThreshold(waitsThreshold)
	c.SetListCap(64)
	gat, err := startGather(c, pid)
	if err != nil {
		g.broken("waits", "starting the waits collector on the socket program", err)
		return
	}
	defer gat.stop()

	// The drop client sends once its peer drops everything.
	select {
	case <-drop.ready:
	case <-time.After(5 * time.Second):
	}
	if drop.err != nil || drop.clientAddr() == "" {
		g.broken("waits", "the dropping peer's filter", fmt.Errorf("%v", drop.err))
		return
	}
	if _, err := t.stdin.Write([]byte("d")); err != nil {
		g.broken("waits", "starting the drop client's request", err)
		return
	}
	if err := t.until("awaitdrop"); err != nil {
		g.broken("waits", "the drop client's request", err)
		return
	}
	// A request the program holds unread, and one it answers.
	hold, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(t.roles["lhold"][0]))
	if err != nil {
		g.broken("waits", "dialing the holding listener", err)
		return
	}
	defer hold.Close()
	if _, err := hold.Write(make([]byte, waitSockReq)); err != nil {
		g.broken("waits", "sending the held request", err)
		return
	}
	heldAt := time.Now()
	if err := t.until("holding"); err != nil {
		g.broken("waits", "the held request", err)
		return
	}
	// A server that greets first: the request follows the greeting at once.
	greet, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(t.roles["lgreet"][0]))
	if err != nil {
		g.broken("waits", "dialing the greeting listener", err)
		return
	}
	defer greet.Close()
	if _, err := io.ReadFull(greet, make([]byte, 1)); err != nil {
		g.broken("waits", "reading the greeting", err)
		return
	}
	if _, err := greet.Write(make([]byte, waitSockReq)); err != nil {
		g.broken("waits", "sending the request after the greeting", err)
		return
	}
	greetAt := time.Now()
	if err := t.until("greeted"); err != nil {
		g.broken("waits", "the request after the greeting", err)
		return
	}
	serve, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(t.roles["lserve"][0]))
	if err != nil {
		g.broken("waits", "dialing the serving listener", err)
		return
	}
	defer serve.Close()
	if _, err := serve.Write(make([]byte, waitSockReq)); err != nil {
		g.broken("waits", "sending the served request", err)
		return
	}
	if _, err := io.ReadFull(serve, make([]byte, waitSockResp)); err != nil {
		g.broken("waits", "reading the served answer", err)
		return
	}
	if err := t.until("served"); err != nil {
		g.broken("waits", "the served request", err)
		return
	}
	planted := time.Now()

	ackClient, dropClient := ack.clientAddr(), drop.clientAddr()
	holdRemote, serveRemote, greetRemote := hold.LocalAddr().String(), serve.LocalAddr().String(), greet.LocalAddr().String()
	answerClient := answer.clientAddr()
	w, ok := waitsReading(gat, planted.Add(waitsThreshold+waitsSlack), 10*time.Second, func(w collector.Waits) bool {
		a, okA := pendingBy(w, ackClient, "")
		d, okD := pendingBy(w, dropClient, "")
		_, okH := pendingBy(w, "", holdRemote)
		_, okG := pendingBy(w, "", greetRemote)
		return okA && okD && okH && okG && a.Acknowledged && d.Socket.Retransmits > 0
	})
	ack.mu.Lock()
	ackReq := ack.request
	ack.mu.Unlock()
	at := w.Timestamp
	g.check("waits", "the target's TCP sockets were read", w.Coverage.SocketsRead,
		"read", fmt.Sprintf("%v %s", w.Coverage.SocketsRead, w.Coverage.SocketsError))
	g.check("waits", "each planted request waiting on an answer is listed", ok,
		"acknowledged, dropped, held and greeted", fmt.Sprintf("%d pending", w.PendingTotal))

	// The acknowledged request: the client's thread waits on it, and the
	// pending list says so, timed from the send.
	x := indexWaits(w)
	awaitTID := t.one("awaitack")
	bt := x.blocked[awaitTID]
	s := bt.Socket
	sockOK := s != nil && s.Remote == ack.ln.Addr().String() && s.Local == ackClient && s.State == "ESTABLISHED" &&
		s.Origin == collector.ConnOriginConnected && s.UnackedBytes == 0 && s.AgesKnown && near(s.SentAgoNs, at.Sub(ackReq))
	got := "no socket"
	if s != nil {
		got = fmt.Sprintf("%s → %s %s %s, unacked %d, sent %v ago", s.Local, s.Remote, s.State, s.Origin, s.UnackedBytes, time.Duration(s.SentAgoNs))
	}
	g.check("waits", "a thread blocked reading a TCP socket names the socket, its peer, and how long ago it sent",
		bt.Kind == collector.WaitKindSocket && sockOK,
		fmt.Sprintf("%s → %s ESTABLISHED connected, unacked 0, sent %v ago", ackClient, ack.ln.Addr(), at.Sub(ackReq).Round(time.Millisecond)), got)
	a, _ := pendingBy(w, ackClient, "")
	g.check("waits", "a request the peer acknowledged and never answered is sent_without_reply, acknowledged, since the send, with its thread",
		a.Kind == collector.PendingSentWithoutReply && a.Acknowledged && near(a.WaitedNs, at.Sub(ackReq)) &&
			len(a.Threads) == 1 && a.Threads[0] == awaitTID,
		fmt.Sprintf("acknowledged, %v, thread %d", at.Sub(ackReq).Round(time.Millisecond), awaitTID),
		fmt.Sprintf("%s acknowledged=%v, %v, threads %v; greeting and request %s", a.Kind, a.Acknowledged,
			time.Duration(a.WaitedNs).Round(time.Millisecond), a.Threads, tickOrder(s)))

	// The dropped request: never acknowledged, retransmitted, waiting as
	// long as the peer has been silent, which is since the handshake.
	drop.mu.Lock()
	dropAcc := drop.accepted
	drop.mu.Unlock()
	d, _ := pendingBy(w, dropClient, "")
	g.check("waits", "a request nothing acknowledged is sent_without_reply, not acknowledged, retransmitted, since the peer's last word",
		d.Kind == collector.PendingSentWithoutReply && !d.Acknowledged && d.Socket.UnackedBytes == waitSockReq &&
			d.Socket.Retransmits > 0 && near(d.WaitedNs, at.Sub(dropAcc)),
		fmt.Sprintf("not acknowledged, %d unacked, retransmitted, %v", waitSockReq, at.Sub(dropAcc).Round(time.Millisecond)),
		fmt.Sprintf("%s acknowledged=%v, %d unacked, %d retransmits, %v", d.Kind, d.Acknowledged, d.Socket.UnackedBytes,
			d.Socket.Retransmits, time.Duration(d.WaitedNs).Round(time.Millisecond)))

	// The held request: the program accepted it and never read it.
	h, _ := pendingBy(w, "", holdRemote)
	g.check("waits", "a request the target accepted and holds unread is received_without_reply, since it arrived",
		h.Kind == collector.PendingReceivedWithoutReply && h.Socket.Origin == collector.ConnOriginAccepted &&
			h.Socket.UnreadBytes == waitSockReq && near(h.WaitedNs, at.Sub(heldAt)) && len(h.Threads) == 0,
		fmt.Sprintf("accepted, %d unread, %v, no thread on it", waitSockReq, at.Sub(heldAt).Round(time.Millisecond)),
		fmt.Sprintf("%s %s, %d unread, %v, threads %v", h.Kind, h.Socket.Origin, h.Socket.UnreadBytes,
			time.Duration(h.WaitedNs).Round(time.Millisecond), h.Threads))

	// The request after a greeting: data went both ways, usually in one tick,
	// and the request came with the acknowledgement of the greeting.
	gr, _ := pendingBy(w, "", greetRemote)
	g.check("waits", "a request that followed the server's greeting is received_without_reply, since it arrived",
		gr.Kind == collector.PendingReceivedWithoutReply && gr.Socket.Origin == collector.ConnOriginAccepted &&
			gr.Socket.UnreadBytes == waitSockReq && near(gr.WaitedNs, at.Sub(greetAt)),
		fmt.Sprintf("accepted, %d unread, %v", waitSockReq, at.Sub(greetAt).Round(time.Millisecond)),
		fmt.Sprintf("%s %s, %d unread, %v; greeting and request %s", gr.Kind, gr.Socket.Origin, gr.Socket.UnreadBytes,
			time.Duration(gr.WaitedNs).Round(time.Millisecond), tickOrder(&gr.Socket)))

	// The controls: a client that got its answer and a server that gave
	// one. Both threads wait on their sockets; neither connection waits.
	var answered []string
	for _, p := range w.Pending {
		if p.Socket.Local == answerClient || p.Socket.Remote == serveRemote {
			answered = append(answered, p.Socket.Local+"→"+p.Socket.Remote)
		}
	}
	ab, sb := x.blocked[t.one("answered")].Socket, x.blocked[t.one("served")].Socket
	g.check("waits", "a client that got its answer and a server that gave one wait on their sockets and are not pending",
		len(answered) == 0 && ab != nil && ab.Local == answerClient && sb != nil && sb.Remote == serveRemote &&
			sb.Origin == collector.ConnOriginAccepted,
		"both sockets named, none pending", fmt.Sprintf("client %v, server %v, pending %v", ab != nil, sb != nil, answered))

	// On a kernel that cannot link an iterator to one process, the threads
	// are still read and the sockets are not, saying why.
	restore := ptopbpf.UnscopedWaitsForSelftest()
	c2 := collector.NewWaitsEBPFCollector(nil)
	c2.SetThreshold(waitsThreshold)
	c2.SetListCap(64)
	gat2, err := startGather(c2, pid)
	restore()
	if err != nil {
		g.broken("waits", "starting the unscoped waits collector", err)
		return
	}
	defer gat2.stop()
	w2, _ := waitsReading(gat2, time.Now(), 5*time.Second, func(w collector.Waits) bool {
		_, in := indexWaits(w).blocked[awaitTID]
		return in
	})
	b2, in := indexWaits(w2).blocked[awaitTID]
	g.check("waits", "without a process to link the iterator to, the socket list is unsupported and the threads are still read",
		!w2.Coverage.SocketsRead && strings.Contains(w2.Coverage.SocketsError, "6.1") && len(w2.Pending) == 0 &&
			in && b2.Kind == collector.WaitKindSocket && b2.Socket == nil,
		"no sockets (6.1+), the socket wait listed", fmt.Sprintf("read %v %q, %d pending, thread listed %v %s",
			w2.Coverage.SocketsRead, w2.Coverage.SocketsError, len(w2.Pending), in, b2.Kind))
}
