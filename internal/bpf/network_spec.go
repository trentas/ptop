package bpf

import (
	"strings"

	"github.com/cilium/ebpf/btf"
)

// The two ways the tracer can count bytes.
const (
	// NetByteLaneTracepoint is sock:sock_{send,recv}_length (6.4+): the exact
	// count sock_{send,recv}msg returned, at a point the compiler cannot remove.
	NetByteLaneTracepoint = "sock_send_length/sock_recv_length tracepoints"
	// NetByteLaneKprobe is the lane for older kernels: kprobes on tcp_sendmsg
	// (the requested size) and tcp_cleanup_rbuf. The second one is an inlining
	// candidate — on a 7.2 kernel its call inside tcp_recvmsg was inlined and
	// the kprobe never saw a received byte.
	NetByteLaneKprobe = "tcp_sendmsg/tcp_cleanup_rbuf kprobes"
)

// Who opened a connection, as the network program records it (#195).
// Build-tag-free: the collector converts the tracer's rows in both builds.

// NetOrigin is who opened a connection, as far as the tracer saw.
type NetOrigin uint8

const (
	// NetOriginUnknown: the tracer did not see the open. The connection is
	// older than the capture, another process connected it and handed it
	// over, or its passive open's note aged out before the target touched it.
	// Never read it as either of the others.
	NetOriginUnknown NetOrigin = iota
	// NetOriginConnected: an active open; the target called connect() on it.
	NetOriginConnected
	// NetOriginAccepted: a passive open; a listener's child the target owns,
	// which it got by accept().
	NetOriginAccepted
)

// Net error kinds, as network.bpf.c's NET_ERR_* (#56, #236). Build-tag-free:
// the collector names them in both builds.
const (
	NetErrRefused          uint32 = 0 // ECONNREFUSED: an RST or ICMP port unreachable to the SYN
	NetErrReset            uint32 = 1 // ECONNRESET or EPIPE: an RST received after the handshake
	NetErrRetransmit       uint32 = 2 // an skb was retransmitted
	NetErrTimeout          uint32 = 3 // ETIMEDOUT: the kernel gave up retransmitting
	NetErrUnreachable      uint32 = 4 // an ICMP net or host unreachable ended it
	NetErrAbandoned        uint32 = 5 // the target closed it while it was connecting
	NetErrError            uint32 = 6 // another errno ended it
	NetErrResetSent        uint32 = 7 // the target's socket sent an RST
	NetErrSynackRetransmit uint32 = 8 // the target's listener repeated a SYN-ACK
)

// Flags on a net error record, as NET_EV_*.
const (
	// NetEvHandshake: the connection never established.
	NetEvHandshake uint32 = 1
	// NetEvAfterSend: the failure came within a second of a send no received
	// byte had answered.
	NetEvAfterSend uint32 = 2
)

// NetNsUnknown is a duration the program has no start for: a silence that
// began before anything it saw.
const NetNsUnknown = ^uint64(0)

// NetResetReasonUnsupported is the reason of a reset sent on a kernel whose
// tcp_send_reset carries none (before 6.10).
const NetResetReasonUnsupported = ^uint32(0)

// NetIdleBuckets is how many buckets a peer's idle histograms have: 0 is under
// one second, b >= 1 is [2^(b-1), 2^b) seconds, and the last is open-ended.
const NetIdleBuckets = 16

// NetPeerIdle is one peer's idle histograms, cumulative since the attach
// (#236). Reset counts, by the silence before it, each send no received byte
// answered before a reset arrived within a second of it. Answered counts each
// send a received byte answered, by the silence before it, from one second up.
type NetPeerIdle struct {
	Family   uint16
	Addr     [16]byte // network order; the first 4 bytes for IPv4
	Reset    [NetIdleBuckets]uint64
	Answered [NetIdleBuckets]uint64
}

// NetHistBuckets is how many buckets each of a peer's health histograms has
// (#229). A time's bucket i counts [2^i, 2^(i+1)) µs, bucket 0 also under
// 1 µs, the last everything longer: RunqLatency's layout. A count's bucket 0
// counts 0, bucket b >= 1 [2^(b-1), 2^b), the last open-ended.
const NetHistBuckets = 32

// NetPeerHealth is one peer's connections, cumulative since the attach
// (#229): the ones the target connect()ed (NetOriginConnected), or the ones
// older than the capture whose open nobody saw and that are on none of the
// target's listeners (NetOriginUnknown), which carry round trips alone. A
// connection the target accepted is in no record: AcceptPorts counts it.
type NetPeerHealth struct {
	Family uint16
	Addr   [16]byte // network order; the first 4 bytes for IPv4
	Origin NetOrigin
	// Opened: handshakes completed; Connect their lengths (times).
	Opened       uint64
	ConnectSumNs uint64
	Connect      [NetHistBuckets]uint64
	// Closed: connections the target was seen to open, closed; Lifetime,
	// Bytes (sent + received) and Requests (bursts of sends) one each.
	Closed   uint64
	Lifetime [NetHistBuckets]uint64
	Bytes    [NetHistBuckets]uint64
	Requests [NetHistBuckets]uint64
	// The kernel's smoothed round trip, sampled at sends and receives (at
	// most every 100ms per connection) and at the close.
	RTTSamples uint64
	RTTSumUs   uint64
	RTT        [NetHistBuckets]uint64
	// The time the target's data waited on the peer's window, in jiffies:
	// at the samples, so a wait still open counts when the connection next
	// sends, receives or closes. RwndConns: connections the target opened
	// that waited at all, counted at their close.
	RwndTicks uint64
	RwndConns uint64
}

// NetSock is one of the target's TCP connections as the socket iterator reads
// it (#229). Mirrors struct net_sock, 112 bytes. Sequence numbers and jiffies
// are the kernel's 32-bit counters: subtract them as uint32.
type NetSock struct {
	Key         NetConnKey
	Ino         uint64
	Jiffies     uint64 // when read, with KtimeNs: a pair a tick is measured by
	KtimeNs     uint64
	RcvNxt      uint32
	CopiedSeq   uint32
	RcvWup      uint32
	RcvWnd      uint32
	SndWnd      uint32
	SndNxt      uint32
	WriteSeq    uint32
	LrcvTime    uint32
	ChronoStart uint32
	ChronoRwnd  uint32
	State       uint8
	ChronoType  uint8
	_           uint16
	_           uint32
}

// NetChronoRwndLimited is tcp_sock.chrono_type while the peer's receive window
// holds the target's sends back (TCP_CHRONO_RWND_LIMITED).
const NetChronoRwndLimited = 2

// RwndRaw is the socket's rwnd chronograph when read, in jiffies: its closed
// intervals, and the open one.
func (s NetSock) RwndRaw() uint32 {
	r := s.ChronoRwnd
	if s.ChronoType == NetChronoRwndLimited {
		r += uint32(s.Jiffies) - s.ChronoStart
	}
	return r
}

// NetAcceptPort is what came to one of the target's local ports, cumulative
// since the attach: the connections it accepted (#229), and what never reached
// accept (#236): the packets a full accept queue dropped, SYNs and last ACKs,
// and the handshakes whose SYN-ACK was repeated, those whose client's ACK had
// come by then, and those that completed after. NetTracer.SeesFullQueue and
// SeesLate say which of them are measured.
type NetAcceptPort struct {
	Port     uint16
	Accepted uint64

	FullSYN, FullACK                  uint64
	Late, LateAnswered, LateCompleted uint64
}

// NetNoListener is the connects to one port nobody listened on, in the network
// namespaces the target is in, cumulative since the attach (#236). Listened: the
// target had listened on it since then.
type NetNoListener struct {
	Port     uint16
	Client   NodeClient
	Listened bool
	Count    uint64
}

// NetListenEndpoint is a listening endpoint as /proc/<pid>/net/tcp{,6} shows
// it: the address it is bound to (zero for a wildcard), network order, and its
// port.
type NetListenEndpoint struct {
	Family uint16
	Addr   [16]byte
	Port   uint16
}

// resetReasonNames reads enum sk_rst_reason from the kernel's BTF:
// SK_RST_REASON_TCP_ABORT_ON_CLOSE is "tcp_abort_on_close". The enum grew
// between 6.10 and 6.12, so the names are the running kernel's, never a list
// in this file. SK_RST_REASON_MAX is not a reason.
func resetReasonNames(spec *btf.Spec) map[uint32]string {
	out := map[uint32]string{}
	var e *btf.Enum
	if spec == nil || spec.TypeByName("sk_rst_reason", &e) != nil {
		return out
	}
	for _, v := range e.Values {
		name := strings.TrimPrefix(v.Name, "SK_RST_REASON_")
		if name == "MAX" {
			continue
		}
		out[uint32(v.Value)] = strings.ToLower(name)
	}
	return out
}

// NetErrorRecord is the 1:1 layout of struct net_error_event in
// programs/network.bpf.c. Fixed size 96 bytes; binary.LittleEndian parses it
// directly from the ring buffer. Key is the connection 5-tuple (network-order
// addrs, host-order ports), decoded the same way as net_conn_map keys. Kind is
// one of NetErr*, Flags of NetEv*.
type NetErrorRecord struct {
	TsNs        uint64
	Key         NetConnKey // 40 bytes
	Kind        uint32
	Retransmits uint32
	DetailNs    uint64
	IdleNs      uint64 // NetNsUnknown when the silence has no start
	SendGapNs   uint64 // NetNsUnknown unless a send was unanswered
	Err         int32  // sk_err at the close, a positive errno
	Reason      uint32 // a sent reset's reason; NetResetReasonUnsupported
	Flags       uint32
	TGID        uint32 // who called connect(), and when; 0: not seen (#217)
	SynSentNs   uint64
}

// netErrorRecordSize is sizeof(struct net_error_event).
const netErrorRecordSize = 104

// hookOf names the event a program's section hooks: "group:event" for a
// tracepoint, the event alone for a BTF tracepoint, a kprobe's function.
// tcp_send_reset is in the tcp group, but a tp_btf section does not say so.
func hookOf(section string) string {
	parts := strings.Split(section, "/")
	switch {
	case len(parts) == 3 && parts[0] == "tracepoint":
		return parts[1] + ":" + parts[2]
	case len(parts) == 2 && parts[0] == "tp_btf" && strings.HasPrefix(parts[1], "tcp_"):
		return "tcp:" + parts[1]
	}
	return parts[len(parts)-1]
}
