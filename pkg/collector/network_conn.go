package collector

import (
	"fmt"

	"github.com/trentas/ptop/internal/bpf"
)

// The eBPF network lane's rows, turned into NetConn. Build-tag-free so that
// the rules below are unit-tested on any OS, like network_error.go.

// Kernel TCP states (linux/tcp.h) — also used in sockets.go for the
// /proc/net/tcp parser, but there the values come in as hex strings.
const (
	tcpStateESTABLISHED uint32 = 1
	tcpStateSYN_SENT    uint32 = 2
	tcpStateSYN_RECV    uint32 = 3
	tcpStateFIN_WAIT1   uint32 = 4
	tcpStateFIN_WAIT2   uint32 = 5
	tcpStateTIME_WAIT   uint32 = 6
	tcpStateCLOSE       uint32 = 7
	tcpStateCLOSE_WAIT  uint32 = 8
	tcpStateLAST_ACK    uint32 = 9
	tcpStateLISTEN      uint32 = 10
	tcpStateCLOSING     uint32 = 11
)

// netConnFromRow is the published form of one row of the kernel's connection
// map, or false for a row that is not a connection.
//
//   - CLOSE: the connection is gone. Its bytes are in the throughput totals
//     already, and the caller prunes the row (#128, #133).
//   - LISTEN: a listener has no peer. Its row's remote is 0.0.0.0:0, which a
//     consumer counted as one more peer (#195).
//
// Origin is the kernel's when the program saw the open. Otherwise it is
// "accepted" when the bootstrap found the connection on one of the target's
// listening endpoints (seenOnListener, see listensOn), and unknown when not.
//
// sock is the socket iterator's record for the connection, nil where there is
// none, and tickNs the kernel's tick, 0 until measured (netWindowsOf). nowNs is
// CLOCK_MONOTONIC after the rows were read, which the backlog's age is to.
func netConnFromRow(s bpf.NetSnapshot, preexisting, seenOnListener bool, sock *bpf.NetSock, tickNs float64, nowNs uint64) (NetConn, bool) {
	if s.State == tcpStateCLOSE || s.State == tcpStateLISTEN {
		return NetConn{}, false
	}
	nc := NetConn{
		Type:        "TCP",
		Local:       formatNetAddr(s.SAddr.String(), s.SPort, s.Family),
		Remote:      formatNetAddr(s.DAddr.String(), s.DPort, s.Family),
		State:       mapTCPState(s.State),
		Dir:         directionFromBytes(s.TxBytes, s.RxBytes),
		TxBytes:     s.TxBytes,
		RxBytes:     s.RxBytes,
		Preexisting: preexisting,
	}
	switch {
	case s.Origin == bpf.NetOriginConnected:
		nc.Origin = ConnOriginConnected
	case s.Origin == bpf.NetOriginAccepted, seenOnListener:
		nc.Origin = ConnOriginAccepted
	}
	if s.RTTMeasured {
		nc.LatencyMs, nc.RTTMeasured = float64(s.RTTNs)/1e6, true
	}
	if s.SRTTMeasured {
		nc.SRTTMs, nc.SRTTMeasured = float64(s.SRTTUs)/1e3, true
	}
	nc.NetWindows = netWindowsOf(s, sock, tickNs)
	if s.BacklogNs != 0 {
		nc.SendBacklog = SendBacklog{BacklogRead: true, NotSentBytes: uint64(s.NotSent), WmemQueuedBytes: uint64(s.WmemQueued)}
		if nowNs > s.BacklogNs {
			nc.BacklogAgeMs = float64(nowNs-s.BacklogNs) / 1e6
		}
	}
	return nc, true
}

// backlogCaveat says which side of a send the backlog is of, by byte lane (#249).
func backlogCaveat(lane string) string {
	if lane == bpf.NetByteLaneKprobe {
		return "a connection's notsent_bytes is what a send found before it, not what it left"
	}
	return "a connection's notsent_bytes is what a send left behind it, its own bytes included"
}

// netWindowsOf is a connection's windows and queues (#229), from the socket
// iterator's record, and its wait on the peer's window from the row.
//
//   - The windows and queues are the socket's at the reading. The target's
//     receive window is what it still lets the peer send: rcv_wup + rcv_wnd
//     is the edge it last offered, rcv_nxt how far the peer has sent.
//   - Full since the last data received: with the window full no more data
//     comes, so the last that came is what filled it.
//   - Waiting since the rwnd chronograph's open interval began.
//   - The time waited since the capture is the row's, up to its last sample,
//     plus what the chronograph gained since. A row the program has not
//     sampled has waited from 0 if the program saw it open, and has no
//     baseline otherwise: the program's own rule, so a row reads the same
//     before its first sample and after.
//
// Sequence numbers and jiffies wrap: they are subtracted as uint32.
func netWindowsOf(s bpf.NetSnapshot, k *bpf.NetSock, tickNs float64) NetWindows {
	var w NetWindows
	if k != nil {
		w.WindowsRead = true
		w.UnreadBytes = uint64(k.RcvNxt - k.CopiedSeq)
		w.UnsentBytes = uint64(k.WriteSeq - k.SndNxt)
		if left := int32(k.RcvWup + k.RcvWnd - k.RcvNxt); left > 0 {
			w.RecvWindow = uint32(left)
		}
		w.SendWindow = k.SndWnd
	}
	if tickNs <= 0 {
		return w
	}
	ms := func(ticks uint32) float64 { return float64(ticks) * tickNs / 1e6 }
	rwnd, known := s.RwndJ, s.Sampled
	if k != nil {
		now := uint32(k.Jiffies)
		if w.RecvWindow == 0 {
			w.RecvFullMs, w.RecvFull = ms(now-k.LrcvTime), true
		}
		if k.ChronoType == bpf.NetChronoRwndLimited {
			w.SendWaitMs, w.SendWaiting = ms(now-k.ChronoStart), true
		}
		raw := k.RwndRaw()
		switch {
		case s.Sampled:
			if d := int32(raw - s.RwndSeen); d > 0 {
				rwnd += uint32(d)
			}
		case s.Origin != bpf.NetOriginUnknown:
			rwnd, known = raw, true
		}
	}
	if known {
		w.RwndLimitedMs, w.RwndMeasured = ms(rwnd), true
	}
	return w
}

// netEndpoint is one end of a socket as the kernel's tables give it: the
// address family, the address in network order (4 bytes for IPv4) and the port
// in host order.
type netEndpoint struct {
	family uint16
	addr   [16]byte
	port   uint16
}

// listensOn says whether local, a connection's own endpoint, is one the target
// is listening on. That is the origin of a connection the program did not see
// opened, because it is older than the capture (#195).
//
// An accepted connection is a child of its listener: same family, same local
// port, and the address the SYN arrived at, which a wildcard listener covers.
// A connect()ed socket gets an endpoint of its own, and the kernel refuses to
// bind one to an address and port a listener holds, unless both sockets set
// SO_REUSEPORT. That is the rule's one blind spot. A listener closed since the
// accept leaves the connection unknown, which is a gap, not a wrong answer.
func listensOn(listeners []netEndpoint, local netEndpoint) bool {
	for _, l := range listeners {
		if l.family != local.family || l.port != local.port {
			continue
		}
		if l.addr == ([16]byte{}) || l.addr == local.addr {
			return true
		}
	}
	return false
}

func mapTCPState(s uint32) string {
	switch s {
	case tcpStateESTABLISHED:
		return "ESTABLISHED"
	case tcpStateSYN_SENT:
		return "SYN_SENT"
	case tcpStateSYN_RECV:
		return "SYN_RECV"
	case tcpStateFIN_WAIT1:
		return "FIN_WAIT1"
	case tcpStateFIN_WAIT2:
		return "FIN_WAIT2"
	case tcpStateTIME_WAIT:
		return "TIME_WAIT"
	case tcpStateCLOSE_WAIT:
		return "CLOSE_WAIT"
	case tcpStateLAST_ACK:
		return "LAST_ACK"
	case tcpStateLISTEN:
		return "LISTEN"
	case tcpStateCLOSING:
		return "CLOSING"
	default:
		return "?"
	}
}

// directionFromBytes is the TUI's arrow: which way most of the bytes went.
// "→" when more than four times as many were sent as received, "←" the
// reverse, "↔" otherwise and before any byte. It says nothing about who opened
// the connection (a client downloading reads "←"), and it changes as the ratio
// does; NetConn.Origin is that (#195).
func directionFromBytes(tx, rx uint64) string {
	switch {
	case tx == 0 && rx == 0:
		return "↔"
	case tx > 0 && rx == 0:
		return "→"
	case rx > 0 && tx == 0:
		return "←"
	case tx > rx*4:
		return "→"
	case rx > tx*4:
		return "←"
	default:
		return "↔"
	}
}

func formatNetAddr(ip string, port uint16, family uint16) string {
	if family == 10 { // AF_INET6
		return fmt.Sprintf("[%s]:%d", ip, port)
	}
	return fmt.Sprintf("%s:%d", ip, port)
}
