package bpf

import (
	"errors"
	"net/netip"
)

// The target's packets that the kernel threw away (#232), as programs/drops.bpf.c counts
// them. Build-tag-free: the collector reads it in every build.

// ErrNoDropReason is a kernel whose skb:kfree_skb gives no reason.
var ErrNoDropReason = errors.New("needs a kernel that gives a reason for each packet it drops: Linux 5.17 or later")

// DropRole is what a dropped packet had to do with the target.
type DropRole uint8

const (
	DropFor    DropRole = 1 // it was for the target
	DropFrom   DropRole = 2 // the target sent it
	DropNobody DropRole = 3 // in the target's network namespace, and of no socket that is known
)

// TargetDrop is the packets of one reason, place and other end, since the attach.
type TargetDrop struct {
	Freed     bool // the kernel let go of them without a cause
	Role      DropRole
	Reason    string // the kernel's name for it, or its number
	Function  string // the kernel's, that dropped them. "": not known
	Protocol  uint16 // an ETH_P_
	Transport uint8  // an IPPROTO_, of an IP packet
	// Peer is the other end, and Port the one asked for: the peer's, or with OwnPort the
	// target's. Neither is told of a freed packet or of nobody's. PeerLeft: they had no room.
	Peer             netip.Addr
	Port             uint16
	OwnPort          bool
	PeerLeft         bool
	Count, Estimated uint64 // Estimated: for how many the count stands
}

// DropsCounts is what the program could not tell, since the attach.
type DropsCounts struct {
	Lost    [2]uint64 // packets that had no row, by whether they were freed
	LeftOut [2]uint64 // of the whole machine's, those not looked at in a flood
	Claims  uint64    // ports and addresses of the target's there was no room for
	Skipped uint64    // runs of the program that the kernel skipped
}

// DropsConn is a TCP connection of the target's, from before the capture or not seen as it
// was made. Accepted: by a listener.
type DropsConn struct {
	Peer           netip.Addr
	Port, PeerPort uint16
	Accepted       bool
}

// DropsPort is a port the target listens on, or a UDP port it has. Chosen by the kernel:
// the target only sends from it.
type DropsPort struct {
	Port      uint16
	UDP       bool
	Ephemeral bool
}

const (
	dropsNoPeer  = 1
	dropsOwnPort = 2

	dropsPortOwn  uint32 = 1
	dropsPortPeer uint32 = 2
)

// These mirror struct drops_key, drops_val, drops_conn and drops_port.
type dropsKey struct {
	Location              uint64
	Reason                uint32
	Protocol, Port        uint16
	Peer                  [16]byte
	Kind, Role, Transport uint8
	Flags                 uint8
	_                     uint32
}
type dropsVal struct{ Count, Stands uint64 }
type dropsConnKey struct {
	Peer           [16]byte
	Netns          uint32
	Port, PeerPort uint16
}
type dropsPortKey struct {
	Netns     uint32
	Port      uint16
	Transport uint8
	_         uint8
}

func (k dropsKey) drop(v dropsVal, reason func(uint32) string, function func(uint64) string) TargetDrop {
	d := TargetDrop{
		Freed: k.Kind != 0, Role: DropRole(k.Role), Reason: reason(k.Reason), Function: function(k.Location),
		Protocol: k.Protocol, Transport: k.Transport, Port: k.Port,
		OwnPort: k.Flags&dropsOwnPort != 0, PeerLeft: k.Flags&dropsNoPeer != 0,
		Count: v.Count, Estimated: v.Stands,
	}
	if k.Peer != ([16]byte{}) {
		d.Peer = netip.AddrFrom16(k.Peer).Unmap()
	}
	return d
}
