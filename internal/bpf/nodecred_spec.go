package bpf

import (
	"bytes"
	"time"
)

// Who fetched a cloud identity's credentials (#225), as programs/nodecred.bpf.c counts it.
// Build-tag-free: internal/node reads it in both builds.

// NodeCredSeen mirrors struct seen. The times are since the boot.
type NodeCredSeen struct {
	Count       uint64
	First, Last uint64
}

func (s *NodeCredSeen) FirstAt() time.Duration { return time.Duration(s.First) }
func (s *NodeCredSeen) LastAt() time.Duration  { return time.Duration(s.Last) }

// NodeCredMethod is a request's.
type NodeCredMethod uint8

const (
	NodeCredGet NodeCredMethod = iota + 1
	NodeCredPut
	NodeCredPost
	NodeCredHead
)

// How the reading of a path ended.
const (
	nodeCredPathWhole = iota
	nodeCredPathCut
	nodeCredPathUnread
)

// NodeCredBy is who did it.
type NodeCredBy struct {
	CgroupID uint64
	NetNS    uint32
	Comm     string
}

// NodeCredRequest is requests of one path. Path has no query, and is empty when it was not read
// whole.
type NodeCredRequest struct {
	NodeCredBy
	To     NodeCredEndpoint
	Method NodeCredMethod
	Path   string
	NodeCredSeen
}

// NodeCredOpen is opens of one file.
type NodeCredOpen struct {
	NodeCredBy
	File NodeCredFile
	NodeCredSeen
}

// NodeCredAccess is an interval.
type NodeCredAccess struct {
	Requests []NodeCredRequest
	Opens    []NodeCredOpen
}

// NodeCredLost mirrors struct lost, since the programs were loaded: those with no room, and the
// runs that the kernel skipped.
type NodeCredLost struct {
	Requests, Opens uint64
}

// NodeCredUntold is why one of the two is not seen. "": it is.
type NodeCredUntold struct{ Requests, Opens string }

// These mirror struct cred_addr, request_key and open_key.
type nodeCredAddr struct {
	Addr [16]byte
	Port [2]byte
	_    uint16
}
type nodeCredRequestKey struct {
	Slot, Cgroup uint64
	NetNS, To    uint32
	Comm         [16]byte
	Method, End  uint8
	_            [6]uint8
	Path         [nodeCredPathBytes]byte
}
type nodeCredOpenKey struct {
	Slot, Cgroup uint64
	NetNS, File  uint32
	Comm         [16]byte
}

func untilZero(b []byte) string {
	b, _, _ = bytes.Cut(b, []byte{0})
	return string(b)
}

func (k *nodeCredRequestKey) request(s NodeCredSeen) (r NodeCredRequest, ok bool) {
	if k.To == 0 || int(k.To) > len(NodeCredEndpoints) {
		return r, false
	}
	r = NodeCredRequest{NodeCredBy: NodeCredBy{k.Cgroup, k.NetNS, untilZero(k.Comm[:])}, To: NodeCredEndpoints[k.To-1],
		Method: NodeCredMethod(k.Method), NodeCredSeen: s}
	if k.End == nodeCredPathWhole {
		r.Path = untilZero(k.Path[:])
	}
	return r, true
}

func (k *nodeCredOpenKey) open(s NodeCredSeen) (o NodeCredOpen, ok bool) {
	if k.File == 0 || int(k.File) > len(NodeCredFiles) {
		return o, false
	}
	return NodeCredOpen{NodeCredBy{k.Cgroup, k.NetNS, untilZero(k.Comm[:])}, NodeCredFiles[k.File-1], s}, true
}
