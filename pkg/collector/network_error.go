package collector

import (
	"fmt"
	"net"
	"sort"
	"strconv"
	"time"

	"github.com/trentas/ptop/internal/bpf"
)

// netErrKind maps the kernel kind code to the public NetError.Kind string.
func netErrKind(kind uint32) string {
	switch kind {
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
	default:
		return "?"
	}
}

// formatRemote renders "host:port" (IPv4) or "[host]:port" (IPv6) from raw
// network-order address bytes, a host-order port, and the address family
// (2=AF_INET, 10=AF_INET6). Mirrors ipFromKey+formatNetAddr in the ebpf-tagged
// loader/collector, kept here so it stays testable off-Linux.
func formatRemote(addr [16]byte, port uint16, family uint16) string {
	if family == 2 { // AF_INET
		ip := net.IPv4(addr[0], addr[1], addr[2], addr[3]).To4()
		return fmt.Sprintf("%s:%d", ip.String(), port)
	}
	ip := make(net.IP, 16)
	copy(ip, addr[:])
	return fmt.Sprintf("[%s]:%d", ip.String(), port)
}

// formatAddr renders an address alone, as a peer of PeerIdle is named.
func formatAddr(addr [16]byte, family uint16) string {
	if family == 2 {
		return net.IPv4(addr[0], addr[1], addr[2], addr[3]).To4().String()
	}
	ip := make(net.IP, 16)
	copy(ip, addr[:])
	return ip.String()
}

// idleFloor is the silence from which a connection is "after_idle", and from
// which an answered send counts in its peer's histogram (NET_IDLE_FLOOR_NS).
const idleFloor = uint64(time.Second)

// netErrPhase says where in a connection's life an event fell. The handshake
// is the kernel's flag. After it, the silence decides: before the unanswered
// send when there was one, since the last byte otherwise.
func netErrPhase(rec bpf.NetErrorRecord) string {
	switch {
	case rec.Flags&bpf.NetEvHandshake != 0:
		return "handshake"
	case rec.SendGapNs != bpf.NetNsUnknown:
		if rec.SendGapNs >= idleFloor {
			return "after_idle"
		}
	case rec.IdleNs != bpf.NetNsUnknown && rec.IdleNs >= idleFloor:
		return "after_idle"
	}
	return "established"
}

// resetReasonName names a sent reset's reason by the running kernel's enum
// (names, nil where the event carries no reason). A value the kernel does not
// name is its number: the enum grows, and a guess would be a wrong name.
func resetReasonName(code uint32, names map[uint32]string) string {
	if code == bpf.NetResetReasonUnsupported || names == nil {
		return "unsupported_kernel"
	}
	if n, ok := names[code]; ok {
		return n
	}
	return strconv.FormatUint(uint64(code), 10)
}

func optMs(ns uint64) *float64 {
	if ns == bpf.NetNsUnknown {
		return nil
	}
	ms := float64(ns) / 1e6
	return &ms
}

// decodeNetError builds a NetError from a net_error_event record. ts is the
// wall-clock capture time (stamped by the collector when the event is drained
// — the kernel ts_ns is monotonic, not wall-clock). reasons is the tracer's
// ResetReasons.
func decodeNetError(ts time.Time, rec bpf.NetErrorRecord, reasons map[uint32]string) NetError {
	k := rec.Key
	e := NetError{
		Timestamp:   ts,
		Kind:        netErrKind(rec.Kind),
		Phase:       netErrPhase(rec),
		Remote:      formatRemote(k.DAddr, k.DPort, k.Family),
		Local:       formatRemote(k.SAddr, k.SPort, k.Family),
		Retransmits: rec.Retransmits,
		DetailMs:    float64(rec.DetailNs) / 1e6,
		IdleMs:      optMs(rec.IdleNs),
		SendGapMs:   optMs(rec.SendGapNs),
		AfterSend:   rec.Flags&bpf.NetEvAfterSend != 0,
	}
	if rec.Err > 0 {
		e.Errno = errnoName(int(rec.Err))
	}
	if rec.Kind == bpf.NetErrResetSent {
		e.Reason = resetReasonName(rec.Reason, reasons)
	}
	return e
}

// peerIdle names the tracer's histograms.
// peerHealth converts the tracer's peer records (#229).
func peerHealth(raw []bpf.NetPeerHealth) []PeerHealth {
	if len(raw) == 0 {
		return nil
	}
	out := make([]PeerHealth, 0, len(raw))
	for _, r := range raw {
		h := PeerHealth{Peer: formatAddr(r.Addr, r.Family),
			Opened: r.Opened, ConnectSumNs: r.ConnectSumNs, Connect: r.Connect,
			Closed: r.Closed, Lifetime: r.Lifetime, Bytes: r.Bytes, Requests: r.Requests,
			RTTSamples: r.RTTSamples, RTTSumUs: r.RTTSumUs, RTT: r.RTT,
			RwndTicks: r.RwndTicks, RwndConns: r.RwndConns}
		if r.Origin == bpf.NetOriginConnected {
			h.Origin = ConnOriginConnected
		}
		out = append(out, h)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Peer != out[j].Peer {
			return out[i].Peer < out[j].Peer
		}
		return out[i].Origin < out[j].Origin
	})
	return out
}

// acceptPorts converts the tracer's counts by local port (#229, #236). full and
// late say which of what never reached accept is measured.
func acceptPorts(raw []bpf.NetAcceptPort, full, late bool) []AcceptPort {
	if len(raw) == 0 {
		return nil
	}
	out := make([]AcceptPort, 0, len(raw))
	for _, r := range raw {
		p := AcceptPort{Port: r.Port, Accepted: r.Accepted}
		if full {
			p.QueueFullSYN, p.QueueFullACK = &r.FullSYN, &r.FullACK
		}
		if late {
			p.Late, p.LateAnswered = &r.Late, &r.LateAnswered
			if full { // seen where a full queue is
				p.LateCompleted = &r.LateCompleted
			}
		}
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Port < out[j].Port })
	return out
}

// noListener converts the tracer's refused connects (#236), the most first.
func noListener(raw []bpf.NetNoListener, unkept uint64) *NoListener {
	out := &NoListener{Total: unkept, Unkept: unkept}
	for _, r := range raw {
		p := NoListenerPort{Port: r.Port, TargetListened: r.Listened, Count: r.Count}
		switch r.Client {
		case bpf.NodeClientNode:
			p.Client = ClientHost
		case bpf.NodeClientItself:
			p.Client = ClientItself
		case bpf.NodeClientOther:
			p.Client = ClientOther
		}
		out.Total += r.Count
		out.Ports = append(out.Ports, p)
	}
	sort.Slice(out.Ports, func(i, j int) bool {
		a, b := out.Ports[i], out.Ports[j]
		if a.Count != b.Count {
			return a.Count > b.Count
		}
		if a.Port != b.Port {
			return a.Port < b.Port
		}
		return a.Client < b.Client
	})
	return out
}

func peerIdle(raw []bpf.NetPeerIdle) []PeerIdle {
	if len(raw) == 0 {
		return nil
	}
	out := make([]PeerIdle, 0, len(raw))
	for _, r := range raw {
		out = append(out, PeerIdle{Peer: formatAddr(r.Addr, r.Family), Reset: r.Reset, Answered: r.Answered})
	}
	return out
}
