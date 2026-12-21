package collector

import (
	"testing"
	"time"

	"github.com/trentas/ptop/internal/bpf"
)

// A millisecond tick: HZ 1000.
const msTick = 1e6

// sock plants one established TCP socket at 127.0.0.1:sport → 127.0.0.2:dport,
// read at tick now.
func sock(fd uint32, sport, dport uint16, now uint64) bpf.WaitsSock {
	s := bpf.WaitsSock{FD: fd, Family: 2, State: bpf.TCPEstablished, Sport: sport, Dport: dport, Jiffies: now, Ino: uint64(1000 + fd)}
	copy(s.Saddr[:], []byte{127, 0, 0, 1})
	copy(s.Daddr[:], []byte{127, 0, 0, 2})
	return s
}

func listener(fd uint32, port uint16, addr ...byte) bpf.WaitsSock {
	s := bpf.WaitsSock{FD: fd, Family: 2, State: bpf.TCPListen, Sport: port, Ino: uint64(1000 + fd)}
	copy(s.Saddr[:], addr)
	return s
}

func TestTickAgeAcrossTheWrap(t *testing.T) {
	now := uint64(1)<<32 + 5 // 5 ticks past the 32-bit wrap
	if got := tickAge(now, ^uint32(0)-4, msTick); got != 10*msTick {
		t.Errorf("age across the wrap: %d, want %d", got, uint64(10*msTick))
	}
	if !tickAfter(3, ^uint32(0)) || tickAfter(^uint32(0), 3) || tickAfter(7, 7) {
		t.Error("tickAfter does not order across the wrap")
	}
}

// Each shape of a connection, against the rule that says what it is.
func TestPendingOf(t *testing.T) {
	const now = 100000
	ws := indexWaitSockets([]bpf.WaitsSock{listener(3, 8080)})
	client := func() bpf.WaitsSock { // connected: 127.0.0.1:40000 → :8080
		s := sock(5, 40000, 8080, now)
		s.SndUna, s.SndNxt, s.WriteSeq = 1000, 1000, 1000
		s.RcvNxt, s.SndWl1 = 7000, 7000 // the peer's last word acknowledged the target
		return s
	}
	server := func() bpf.WaitsSock { // accepted: on the listener's port
		s := sock(6, 8080, 40001, now)
		s.SndUna, s.SndNxt, s.WriteSeq = 500, 500, 500
		s.RcvNxt, s.SndWl1 = 3000, 3000
		return s
	}
	cases := []struct {
		name   string
		s      bpf.WaitsSock
		kind   PendingKind
		waited uint64
		acked  bool
	}{
		{"a client that sent last, all acknowledged, waits since the send", func() bpf.WaitsSock {
			s := client()
			s.LrcvTime, s.LsndTime, s.RcvTstamp, s.DataSegsIn, s.DataSegsOut = now-9000, now-3000, now-2990, 4, 5
			return s
		}(), PendingSentWithoutReply, 3000 * msTick, true},
		{"a client that received last was answered", func() bpf.WaitsSock {
			s := client()
			s.LrcvTime, s.LsndTime, s.DataSegsIn, s.DataSegsOut = now-3000, now-3010, 5, 5
			return s
		}(), PendingUnknown, 0, false},
		{"a tie on a connection that has received nothing is a send", func() bpf.WaitsSock {
			s := client()
			s.LrcvTime, s.LsndTime, s.DataSegsIn, s.DataSegsOut = now-3000, now-3000, 0, 1
			return s
		}(), PendingSentWithoutReply, 3000 * msTick, true},
		{"a tie, the peer's last segment an acknowledgement with no data after it: the client sent last", func() bpf.WaitsSock {
			s := client()
			s.LrcvTime, s.LsndTime, s.DataSegsIn, s.DataSegsOut = now-3000, now-3000, 3, 3
			return s
		}(), PendingSentWithoutReply, 3000 * msTick, true},
		{"a tie, the peer's data at or after its last acknowledgement: the client was answered", func() bpf.WaitsSock {
			s := client()
			s.LrcvTime, s.LsndTime, s.DataSegsIn, s.DataSegsOut = now-3000, now-3000, 3, 3
			s.SndWl1 = 6950
			return s
		}(), PendingUnknown, 0, false},
		{"a tie across the sequence wrap is ordered by equality, not by size", func() bpf.WaitsSock {
			s := client()
			s.LrcvTime, s.LsndTime, s.DataSegsIn, s.DataSegsOut = now-3000, now-3000, 3, 3
			s.RcvNxt, s.SndWl1 = 20, ^uint32(0)-10
			return s
		}(), PendingUnknown, 0, false},
		{"a tie, the server greeted and the request came with its acknowledgement: received last", func() bpf.WaitsSock {
			s := server()
			s.LrcvTime, s.LsndTime, s.DataSegsIn, s.DataSegsOut = now-2500, now-2500, 1, 1
			s.SndWl1 = 2900
			return s
		}(), PendingReceivedWithoutReply, 2500 * msTick, false},
		{"a tie, the server's answer acknowledged by a bare ACK: answered", func() bpf.WaitsSock {
			s := server()
			s.LrcvTime, s.LsndTime, s.DataSegsIn, s.DataSegsOut = now-2500, now-2500, 1, 1
			return s
		}(), PendingUnknown, 0, false},
		{"a tie, the server's answer not yet acknowledged: the server sent last", func() bpf.WaitsSock {
			s := server()
			s.LrcvTime, s.LsndTime, s.DataSegsIn, s.DataSegsOut = now-2500, now-2500, 1, 1
			s.SndWl1, s.SndNxt = 2900, 550
			return s
		}(), PendingUnknown, 0, false},
		{"a connection nothing was sent on is not waiting", func() bpf.WaitsSock {
			s := client()
			s.LrcvTime, s.LsndTime = now-3000, now-3000
			return s
		}(), PendingUnknown, 0, false},
		{"an unacknowledged send before its first timeout is in flight", func() bpf.WaitsSock {
			s := client()
			s.LrcvTime, s.LsndTime, s.RcvTstamp, s.DataSegsIn, s.DataSegsOut = now-9000, now-3000, now-9000, 4, 5
			s.SndNxt = 1100
			return s
		}(), PendingUnknown, 0, false},
		{"an unacknowledged send past a timeout waits as long as the peer is silent", func() bpf.WaitsSock {
			s := client()
			s.LrcvTime, s.LsndTime, s.RcvTstamp, s.DataSegsIn, s.DataSegsOut = now-9000, now-200, now-8000, 4, 9
			s.SndNxt, s.Retransmits = 1100, 3
			return s
		}(), PendingSentWithoutReply, 8000 * msTick, false},
		{"a server that received last holds a request", func() bpf.WaitsSock {
			s := server()
			s.LrcvTime, s.LsndTime, s.DataSegsIn, s.DataSegsOut = now-2500, now-6000, 2, 1
			return s
		}(), PendingReceivedWithoutReply, 2500 * msTick, false},
		{"a server that sent last answered", func() bpf.WaitsSock {
			s := server()
			s.LrcvTime, s.LsndTime, s.DataSegsIn, s.DataSegsOut = now-6000, now-2500, 2, 2
			return s
		}(), PendingUnknown, 0, false},
		{"a server whose answer is unacknowledged past a timeout sent without reply", func() bpf.WaitsSock {
			s := server()
			s.LrcvTime, s.LsndTime, s.RcvTstamp, s.DataSegsIn, s.DataSegsOut = now-6000, now-100, now-5000, 2, 4
			s.SndNxt, s.Retransmits = 900, 2
			return s
		}(), PendingSentWithoutReply, 5000 * msTick, false},
		{"a socket that is not established is not a connection waiting", func() bpf.WaitsSock {
			s := client()
			s.State = 8 // CLOSE_WAIT
			s.LrcvTime, s.LsndTime, s.DataSegsOut = now-9000, now-3000, 5
			return s
		}(), PendingUnknown, 0, false},
	}
	for _, c := range cases {
		kind, waited, acked := ws.pendingOf(c.s, msTick)
		if kind != c.kind || waited != c.waited || acked != c.acked {
			t.Errorf("%s: %s %d %v, want %s %d %v", c.name, kind, waited, acked, c.kind, c.waited, c.acked)
		}
	}
	// With no tick length, nothing can be measured against the threshold.
	s := client()
	s.LrcvTime, s.LsndTime, s.DataSegsOut = now-9000, now-3000, 5
	if kind, _, _ := ws.pendingOf(s, 0); kind != PendingUnknown {
		t.Errorf("no tick length: %s", kind)
	}
}

// A connection is accepted when its endpoint is one the target listens on:
// a wildcard listener covers every address, a bound one its own.
func TestWaitSocketOrigin(t *testing.T) {
	now := uint64(5000)
	wild := indexWaitSockets([]bpf.WaitsSock{listener(3, 8080)})
	bound := indexWaitSockets([]bpf.WaitsSock{listener(3, 8080, 10, 0, 0, 1)})
	on := sock(5, 8080, 50000, now)
	off := sock(6, 40000, 8080, now)
	if got := wild.waitSocketOf(on, msTick).Origin; got != ConnOriginAccepted {
		t.Errorf("on a wildcard listener's port: %q", got)
	}
	if got := bound.waitSocketOf(on, msTick).Origin; got != ConnOriginConnected {
		t.Errorf("on a port a listener holds on another address: %q", got)
	}
	if got := wild.waitSocketOf(off, msTick).Origin; got != ConnOriginConnected {
		t.Errorf("a connect to the listener's port: %q", got)
	}
	got := wild.waitSocketOf(off, msTick)
	if got.Local != "127.0.0.1:40000" || got.Remote != "127.0.0.2:8080" || got.State != "ESTABLISHED" || !got.AgesKnown {
		t.Errorf("published: %+v", got)
	}
	if got := wild.waitSocketOf(off, 0); got.AgesKnown || got.SentAgoNs != 0 {
		t.Errorf("ages with no tick length: %+v", got)
	}
}

// A socket reached through two fds is one connection, at its lowest fd; both
// fds find it.
func TestWaitSocketsDedupByInode(t *testing.T) {
	a := sock(9, 40000, 8080, 100)
	b := a
	b.FD = 4
	ws := indexWaitSockets([]bpf.WaitsSock{a, b})
	if len(ws.list) != 1 || ws.socks[ws.list[0]].FD != 4 {
		t.Errorf("list: %+v", ws.list)
	}
	if _, ok := ws.fd(9); !ok {
		t.Error("the higher fd does not find the socket")
	}
}

// The list is the waits at least the threshold long, longest first, cut at
// the cap with the total kept.
func TestPendingThresholdOrderAndCap(t *testing.T) {
	const now = 100000
	var socks []bpf.WaitsSock
	for i, ago := range []uint32{1000, 7000, 3000, 9000} {
		s := sock(uint32(10+i), uint16(40000+i), 8080, now)
		s.LrcvTime, s.LsndTime, s.DataSegsOut = now-20000, now-ago, 1
		socks = append(socks, s)
	}
	ws := indexWaitSockets(socks)
	got, total := ws.pending(2*nsSec, 2, msTick, map[uint64][]int{1013: {77}})
	if total != 3 || len(got) != 2 || got[0].WaitedNs != 9000*msTick || got[1].WaitedNs != 7000*msTick {
		t.Fatalf("pending: %+v, total %d", got, total)
	}
	if len(got[0].Threads) != 1 || got[0].Threads[0] != 77 {
		t.Errorf("the threads on the longest: %v", got[0].Threads)
	}
}

// A tick's length is measured from the first reading, over half a second at
// least, and taken to be a kernel's HZ when within 5% of one.
func TestJiffyClock(t *testing.T) {
	var c jiffyClock
	t0 := time.Unix(1000, 0)
	if ns := c.observe(5000, t0); ns != 0 {
		t.Errorf("one reading: %v", ns)
	}
	if ns := c.observe(5050, t0.Add(200*time.Millisecond)); ns != 0 {
		t.Errorf("under the span: %v", ns)
	}
	if ns := c.observe(5252, t0.Add(time.Second)); ns != 1e9/250 {
		t.Errorf("252 ticks a second: %v, want HZ 250", ns)
	}
	var odd jiffyClock
	odd.observe(0, t0)
	if ns := odd.observe(500, t0.Add(time.Second)); ns != 1e9/500 {
		t.Errorf("500 ticks a second, no kernel's HZ: %v", ns)
	}
}

// A socket wait carries its socket, the pending connection names the thread
// on it, and the coverage says the sockets were read.
func TestWaitsSocketWaitAndPending(t *testing.T) {
	e := env(nil, nil, nil)
	now := uint64(1 << 20)
	s := sock(7, 40000, 8080, now)
	s.LrcvTime, s.LsndTime, s.DataSegsOut = uint32(now-20000), uint32(now-9000), 1
	e.sockets, e.jiffyNs = indexWaitSockets([]bpf.WaitsSock{s}), msTick
	w := buildWaits([]bpf.WaitsTask{task(t, 600, "read", 7), task(t, 601, "read", 8)}, e)
	got := map[int]BlockedThread{}
	for _, b := range w.Blocked {
		got[b.TID] = b
	}
	if b := got[600]; b.Socket == nil || b.Socket.Remote != "127.0.0.2:8080" || b.Socket.SentAgoNs != 9000*msTick {
		t.Errorf("the read on fd 7: %+v", b.Socket)
	}
	if b := got[601]; b.Socket != nil {
		t.Errorf("a read on an fd that is no TCP socket: %+v", b.Socket)
	}
	if w.PendingTotal != 1 || len(w.Pending) != 1 || len(w.Pending[0].Threads) != 1 || w.Pending[0].Threads[0] != 600 ||
		!w.Coverage.SocketsRead {
		t.Errorf("pending %+v total %d coverage %+v", w.Pending, w.PendingTotal, w.Coverage)
	}

	e.sockets, e.socketsErr = nil, "unsupported"
	w = buildWaits([]bpf.WaitsTask{task(t, 600, "read", 7)}, e)
	if w.Coverage.SocketsRead || w.Coverage.SocketsError != "unsupported" || w.Pending != nil || w.Blocked[0].Socket != nil {
		t.Errorf("no sockets read: %+v", w)
	}
}

// What the rules cost ptop over a target's sockets: indexing a pass and
// building the pending list.
func BenchmarkWaitSocketsPending(b *testing.B) {
	const now = 1 << 20
	socks := []bpf.WaitsSock{listener(3, 8080)}
	for i := 0; i < 10000; i++ {
		s := sock(uint32(10+i), uint16(10000+i%50000), 8080, now)
		s.Ino = uint64(i)
		s.LrcvTime, s.LsndTime, s.DataSegsOut = now-20000, now-uint32(i%9000), 1
		socks = append(socks, s)
	}
	b.ReportAllocs()
	for b.Loop() {
		ws := indexWaitSockets(socks)
		ws.pending(5*nsSec, 64, msTick, nil)
	}
}
