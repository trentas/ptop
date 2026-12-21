package collector

import (
	"math"
	"sort"
	"time"

	"github.com/trentas/ptop/internal/bpf"
)

// The target's TCP sockets in a waits snapshot (#244): the socket a blocked
// thread waits on, and the connections waiting on an answer. Build-tag-free,
// so every rule here is unit-tested on any OS.
//
// The kernel keeps three stamps on every TCP socket, the ones tcp_info
// reports: the last data segment sent (lsndtime), the last data segment
// received (icsk_ack.lrcvtime) and the last ACK received (rcv_tstamp). They
// are ticks of its clock, jiffies, truncated to 32 bits. Nothing is added to
// the packet path to read them.

// waitSockets is one pass of the socket iterator, indexed. The indexes are
// positions in socks: a target can hold tens of thousands, and a record is
// 104 bytes.
type waitSockets struct {
	socks []bpf.WaitsSock
	byFD  map[int]int // built on the first lookup: most snapshots make none
	// list holds each connection once, at its lowest fd: a dup'd fd is the
	// same socket.
	list      []int
	listeners []netEndpoint
}

func indexWaitSockets(socks []bpf.WaitsSock) *waitSockets {
	ws := &waitSockets{socks: socks, list: make([]int, 0, len(socks))}
	first := make(map[uint64]int, len(socks))
	for i := range socks {
		s := &socks[i]
		if s.State == bpf.TCPListen {
			ws.listeners = append(ws.listeners, sockEndpoint(*s))
			continue
		}
		if at, ok := first[s.Ino]; ok {
			if s.FD < socks[ws.list[at]].FD {
				ws.list[at] = i
			}
			continue
		}
		first[s.Ino] = len(ws.list)
		ws.list = append(ws.list, i)
	}
	return ws
}

// fd is the socket at one of the target's fds.
func (ws *waitSockets) fd(fd int) (bpf.WaitsSock, bool) {
	if ws.byFD == nil {
		ws.byFD = make(map[int]int, len(ws.socks))
		for i := range ws.socks {
			ws.byFD[int(ws.socks[i].FD)] = i
		}
	}
	i, ok := ws.byFD[fd]
	if !ok {
		return bpf.WaitsSock{}, false
	}
	return ws.socks[i], true
}

func sockEndpoint(s bpf.WaitsSock) netEndpoint {
	e := netEndpoint{family: s.Family, port: s.Sport}
	if s.Family == 2 {
		copy(e.addr[:4], s.Saddr[:4])
	} else {
		e.addr = s.Saddr
	}
	return e
}

// accepted is #195's rule: a connection on an endpoint the target listens on
// is one it accepted.
func (ws *waitSockets) accepted(s bpf.WaitsSock) bool {
	return listensOn(ws.listeners, sockEndpoint(s))
}

// tickAge is how long ago a 32-bit jiffies stamp was, at the record's own
// tick count, in nanoseconds.
func tickAge(now uint64, stamp uint32, jiffyNs float64) uint64 {
	return uint64(float64(uint32(now)-stamp) * jiffyNs)
}

// tickAfter says a is a later tick than b, across the 32-bit wrap.
func tickAfter(a, b uint32) bool { return int32(a-b) > 0 }

// waitSocketOf is the published form of one socket.
func (ws *waitSockets) waitSocketOf(s bpf.WaitsSock, jiffyNs float64) WaitSocket {
	out := WaitSocket{
		FD:           int(s.FD),
		Local:        formatRemote(s.Saddr, s.Sport, s.Family),
		Remote:       formatRemote(s.Daddr, s.Dport, s.Family),
		State:        mapTCPState(uint32(s.State)),
		Origin:       ConnOriginConnected,
		UnackedBytes: s.SndNxt - s.SndUna,
		UnsentBytes:  s.WriteSeq - s.SndNxt,
		UnreadBytes:  s.RcvNxt - s.CopiedSeq,
		Retransmits:  int(s.Retransmits),
	}
	if ws.accepted(s) {
		out.Origin = ConnOriginAccepted
	}
	if jiffyNs > 0 {
		out.AgesKnown = true
		out.SentAgoNs = tickAge(s.Jiffies, s.LsndTime, jiffyNs)
		out.ReceivedAgoNs = tickAge(s.Jiffies, s.LrcvTime, jiffyNs)
		out.AckedAgoNs = tickAge(s.Jiffies, s.RcvTstamp, jiffyNs)
	}
	return out
}

// targetSpokeLast says which side sent a connection's last data, and whether
// it can be told. A stamp is a tick, so a send and a receive in one tick are
// ordered by the sequence space instead: snd_wl1 is the sequence of the
// peer's segment that last moved the target's ack or window. At rcv_nxt, the
// peer has sent no data since it last acknowledged the target, so the target
// spoke last. Behind it, data came with or after that acknowledgement.
//
// A window update the peer sends after its own last data moves snd_wl1 to
// rcv_nxt too, and reads as the target speaking last. A peer sends one when
// its application frees much of its receive buffer at once, and only a tie
// consults it.
func targetSpokeLast(s bpf.WaitsSock) (target, known bool) {
	switch {
	case s.DataSegsOut == 0 && s.DataSegsIn == 0:
		return false, false
	case s.DataSegsIn == 0:
		return true, true
	case s.DataSegsOut == 0:
		return false, true
	case tickAfter(s.LsndTime, s.LrcvTime):
		return true, true
	case tickAfter(s.LrcvTime, s.LsndTime):
		return false, true
	case s.SndNxt != s.SndUna:
		// The peer has not acknowledged the target's last data, so its own
		// last data did not answer it.
		return true, true
	}
	return s.SndWl1 == s.RcvNxt, true
}

// pendingOf says whether an established connection waits on an answer, which
// side sent last, and for how long.
//
//   - Data sent and not acknowledged after a retransmission timeout: sent
//     without reply, not acknowledged, whichever side opened it. It has
//     waited as long as the peer has been silent: since its last ACK. An
//     unacknowledged send before its first timeout is a send in flight.
//   - A connection the target opened, whose last data was the target's, all
//     of it acknowledged: sent without reply, since the send.
//   - A connection the target accepted, whose last data was the peer's:
//     received without reply, since the receive.
//
// The other two shapes are answered: a client that received last, a server
// that sent last. targetSpokeLast says which side was last.
func (ws *waitSockets) pendingOf(s bpf.WaitsSock, jiffyNs float64) (PendingKind, uint64, bool) {
	if s.State != bpf.TCPEstablished || jiffyNs <= 0 {
		return PendingUnknown, 0, false
	}
	if s.SndNxt != s.SndUna && s.Retransmits > 0 {
		return PendingSentWithoutReply, tickAge(s.Jiffies, s.RcvTstamp, jiffyNs), false
	}
	target, known := targetSpokeLast(s)
	if !known {
		return PendingUnknown, 0, false
	}
	if ws.accepted(s) {
		if !target {
			return PendingReceivedWithoutReply, tickAge(s.Jiffies, s.LrcvTime, jiffyNs), false
		}
		return PendingUnknown, 0, false
	}
	if target && s.SndNxt == s.SndUna {
		return PendingSentWithoutReply, tickAge(s.Jiffies, s.LsndTime, jiffyNs), true
	}
	return PendingUnknown, 0, false
}

// pending is every connection waiting at least threshold, longest first, cut
// at listCap, and how many there were. threads maps a socket's inode to the
// blocked threads waiting on it. Only the connections listed are formatted:
// a target can hold tens of thousands.
func (ws *waitSockets) pending(threshold uint64, listCap int, jiffyNs float64, threads map[uint64][]int) ([]PendingConnection, int) {
	type cand struct {
		i      int
		kind   PendingKind
		waited uint64
		acked  bool
	}
	var cands []cand
	for _, i := range ws.list {
		kind, waited, acked := ws.pendingOf(ws.socks[i], jiffyNs)
		if kind == PendingUnknown || waited < threshold {
			continue
		}
		cands = append(cands, cand{i, kind, waited, acked})
	}
	sort.Slice(cands, func(a, b int) bool {
		if cands[a].waited != cands[b].waited {
			return cands[a].waited > cands[b].waited
		}
		return ws.socks[cands[a].i].FD < ws.socks[cands[b].i].FD
	})
	total := len(cands)
	if listCap > 0 && len(cands) > listCap {
		cands = cands[:listCap]
	}
	out := make([]PendingConnection, 0, len(cands))
	for _, c := range cands {
		s := ws.socks[c.i]
		out = append(out, PendingConnection{Kind: c.kind, WaitedNs: c.waited, Acknowledged: c.acked,
			Socket: ws.waitSocketOf(s, jiffyNs), Threads: threads[s.Ino]})
	}
	if len(out) == 0 {
		out = nil
	}
	return out, total
}

// The kernel's tick rates (CONFIG_HZ) a measured one is taken to be, within
// 5%.
var kernelHZ = []float64{100, 250, 300, 1000}

// jiffyClock measures how long a tick of the kernel's clock is: the tick
// count the iterator records carry against ptop's monotonic clock, from the
// first reading on. Nothing else gives it to a process: CONFIG_HZ is in no
// file every kernel has, and sysconf's clock tick is USER_HZ, not HZ.
type jiffyClock struct {
	j0 uint64
	t0 time.Time
	ns float64
}

// jiffyClockMinSpan is the shortest span a measurement is taken over. A tick
// is up to 10ms long, so over half a second the count is off by 2% at most.
const jiffyClockMinSpan = 500 * time.Millisecond

// observe takes a tick count read at t and returns a tick's length in
// nanoseconds, 0 until it is known.
func (c *jiffyClock) observe(j uint64, t time.Time) float64 {
	if c.t0.IsZero() {
		c.j0, c.t0 = j, t
		return c.ns
	}
	dt := t.Sub(c.t0)
	if dt < jiffyClockMinSpan || j <= c.j0 {
		return c.ns
	}
	hz := float64(j-c.j0) / dt.Seconds()
	for _, h := range kernelHZ {
		if math.Abs(hz-h) <= 0.05*h {
			hz = h
			break
		}
	}
	c.ns = 1e9 / hz
	return c.ns
}
