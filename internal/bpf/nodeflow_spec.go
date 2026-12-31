package bpf

import (
	"net/netip"
	"time"
)

// Who talks to whom, and how much (#222), as programs/nodeflow.bpf.c counts it.
// Build-tag-free: internal/node reads it in both builds.

// NodeFlow is what the connections of one cgroup with one peer carried in an interval.
type NodeFlow struct {
	Interval  time.Duration // when it began, on CLOCK_BOOTTIME
	CgroupID  uint64
	Direction NodeFlowDirection
	// Peer is where the connections really go, or who came. Its port is the peer's, and
	// 0 of NodeFlowIn, whose clients have one each.
	Peer netip.AddrPort
	// Port is the listener's, of NodeFlowIn.
	Port uint16
	// Service is what the socket asked for, when it was translated to Peer.
	Service netip.AddrPort
	Dst     NodeFlowDst
	// Rest is what the flows that had no row of their own came to: it has no peer.
	Rest           bool
	Sent, Received uint64 // payload
	Begun          uint64 // connections established
	First, Last    time.Duration
}

// NodeFlowDirection is who opened the connections.
type NodeFlowDirection uint8

const (
	// NodeFlowUnknown is of a connection older than the attach, on whose port nobody
	// listens now.
	NodeFlowUnknown NodeFlowDirection = iota
	NodeFlowOut
	NodeFlowIn
)

// NodeFlowDst is how Peer is known, of NodeFlowOut.
type NodeFlowDst uint8

const (
	// NodeFlowUnresolved: Peer is what the socket asked for, and a translation of it may
	// have been missed.
	NodeFlowUnresolved NodeFlowDst = iota
	NodeFlowSocket                 // nothing in this kernel's conntrack translated it
	NodeFlowPostNAT
)

// These mirror nodeflow.bpf.c's structs.
type flowKey struct {
	CgroupID          uint64
	Peer, Service     [16]byte
	Port, ServicePort uint16
	Direction         NodeFlowDirection
	Dst               NodeFlowDst
	Rest              uint8
	_                 uint8
}
type flowRowKey struct {
	Slot uint64
	Flow flowKey
}
type flowRow struct{ Sent, Received, Begun, First, Last uint64 }

// flowConnID is a connection: its socket, and when it was first seen.
type flowConnID struct{ Sock, ID uint64 }

type flowEnded struct {
	Slot, Last                             uint64
	BaseSent, BaseReceived, Sent, Received uint64
	Flow                                   flowKey
}
type flowOpen struct {
	Conn                                   flowConnID
	BaseSent, BaseReceived, Sent, Received uint64
	Flow                                   flowKey
}
type flowNATKey struct {
	Src, Dst     [16]byte
	SPort, DPort uint16
	_            uint32
}
type flowNATTo struct {
	Dst   [16]byte
	At    uint64
	DPort uint16
	_     [3]uint16
}

// flow is a row on NodeFlow's terms.
func (k flowRowKey) flow(v flowRow, every time.Duration) NodeFlow {
	f := NodeFlow{
		Interval: time.Duration(k.Slot) * every, CgroupID: k.Flow.CgroupID, Direction: k.Flow.Direction, Dst: k.Flow.Dst, Rest: k.Flow.Rest != 0,
		Sent: v.Sent, Received: v.Received, Begun: v.Begun, First: time.Duration(v.First), Last: time.Duration(v.Last),
	}
	if f.Rest {
		return f
	}
	peer := netip.AddrFrom16(k.Flow.Peer).Unmap()
	if f.Direction == NodeFlowIn {
		f.Peer, f.Port = netip.AddrPortFrom(peer, 0), k.Flow.Port
		return f
	}
	f.Peer = netip.AddrPortFrom(peer, k.Flow.Port)
	if f.Dst == NodeFlowPostNAT {
		f.Service = netip.AddrPortFrom(netip.AddrFrom16(k.Flow.Service).Unmap(), k.Flow.ServicePort)
	}
	return f
}

// flowConn is an open connection as the last reading had it.
type flowConn struct {
	flow                     flowKey
	sent, received           uint64 // as it is now
	filedSent, filedReceived uint64 // what of that is in a row already
}

// flowBook keeps what of each open connection was counted. The kernel gives the
// connection's totals, and only this subtracts.
type flowBook struct {
	conns map[flowConnID]*flowConn
	read  uint64 // when the last reading that filed was, CLOCK_BOOTTIME
	was   uint64 // and the one before
}

type flowRows map[flowRowKey]flowRow

func (r flowRows) add(k flowRowKey, v flowRow) {
	had, ok := r[k]
	if !ok {
		r[k] = v
		return
	}
	r[k] = flowRow{had.Sent + v.Sent, had.Received + v.Received, had.Begun + v.Begun, min(had.First, v.First), max(had.Last, v.Last)}
}

// seen takes what a reading found of the open connections.
func (b *flowBook) seen(open []flowOpen) {
	for _, o := range open {
		c := b.conns[o.Conn]
		if c == nil {
			c = &flowConn{flow: o.Flow, filedSent: o.BaseSent, filedReceived: o.BaseReceived, sent: o.BaseSent, received: o.BaseReceived}
			b.conns[o.Conn] = c
		}
		c.sent, c.received = max(c.sent, o.Sent), max(c.received, o.Received)
	}
}

// gained is what the open connections carried since the last reading that filed, on rows
// of slot. With file, it is then counted.
func (b *flowBook) gained(slot, now uint64, rows flowRows, file bool) {
	for _, c := range b.conns {
		if c.sent == c.filedSent && c.received == c.filedReceived {
			continue
		}
		rows.add(flowRowKey{slot, c.flow}, flowRow{Sent: c.sent - c.filedSent, Received: c.received - c.filedReceived, First: b.read, Last: now})
		if file {
			c.filedSent, c.filedReceived = c.sent, c.received
		}
	}
	if file {
		b.was, b.read = b.read, now
	}
}

// ended is what of a connection that ended was not counted yet. With file, it is then
// counted, and gone. held: gained has told what it had of it in this same answer.
func (b *flowBook) ended(id flowConnID, e flowEnded, rows flowRows, file, held bool) {
	sent, received, first := e.BaseSent, e.BaseReceived, b.read
	if first > e.Last { // it ended before that reading, which has been over it
		first = b.was
	}
	if c := b.conns[id]; c != nil {
		if sent, received = c.filedSent, c.filedReceived; held {
			sent, received = c.sent, c.received
		}
	}
	if v := (flowRow{Sent: e.Sent - min(sent, e.Sent), Received: e.Received - min(received, e.Received), First: min(first, e.Last), Last: e.Last}); v.Sent+v.Received > 0 {
		rows.add(flowRowKey{e.Slot, e.Flow}, v)
	}
	if file {
		delete(b.conns, id)
	}
}
