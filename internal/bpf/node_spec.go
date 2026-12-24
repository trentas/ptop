package bpf

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"strings"
	"time"
)

// Node mode's records (#214), as programs/node.bpf.c writes them.
// Build-tag-free: internal/node reads them in both builds.

// NodeKind is what a record is. Mirrors NODE_* in node.bpf.c.
type NodeKind uint32

const (
	NodeExec    NodeKind = 1
	NodeConnect NodeKind = 2
	NodeAccept  NodeKind = 3
	NodeCred    NodeKind = 4
	NodeMkdir   NodeKind = 5 // a cgroup was made: never an event, it names one

	nodeKinds = 6
)

func (k NodeKind) String() string {
	switch k {
	case NodeExec:
		return "exec"
	case NodeConnect:
		return "connect"
	case NodeAccept:
		return "accept"
	case NodeCred:
		return "cred_change"
	case NodeMkdir:
		return "cgroup_mkdir"
	}
	return fmt.Sprintf("kind_%d", uint32(k))
}

const (
	nodeFlagTTY      = 1 << 0
	nodeFlagUnlinked = 1 << 1
	nodeFlagPathCut  = 1 << 2
	nodeFlagChildNS  = 1 << 3

	nodeFixedSize = 152 // up to the path
	nodeFixedPath = nodeFixedSize
	nodePathLen   = 512
)

// NodeRecord is one record, decoded.
type NodeRecord struct {
	// Boot is when it happened, on CLOCK_BOOTTIME.
	Boot     time.Duration
	Kind     NodeKind
	CgroupID uint64

	// The acting process, numbered in the initial pid namespace. An accept has
	// none: the kernel completes the handshake in whatever task was running.
	PID, PPID, UID   uint32
	Comm, ParentComm string

	// Path is an exec's file, or a mkdir's cgroup.
	Path    string
	PathCut bool

	// Exec.
	TTY      bool
	Unlinked bool
	// NamespacePID is the process's pid in its own pid namespace; 0 in the
	// host's. NamespaceBoot is when that namespace's init started.
	NamespacePID  uint32
	NamespaceBoot time.Duration
	// FileChanged is the executed file's ctime.
	FileChanged time.Time

	// Connect, accept.
	Local, Remote netip.AddrPort

	// Credentials, before and after.
	Old, New    NodeCreds
	ChildUserNS bool
}

// NodeCreds is the part of a task's credentials a change is reported by.
type NodeCreds struct {
	UID, EUID uint32
	Caps      uint64 // effective
}

func parseNodeRecord(b []byte) (NodeRecord, error) {
	var r NodeRecord
	if len(b) < nodeFixedSize {
		return r, fmt.Errorf("node record of %d bytes, want at least %d", len(b), nodeFixedSize)
	}
	le := binary.LittleEndian
	u32 := func(o int) uint32 { return le.Uint32(b[o:]) }
	u64 := func(o int) uint64 { return le.Uint64(b[o:]) }
	r.Boot = time.Duration(u64(0))
	r.CgroupID = u64(8)
	r.Kind = NodeKind(u32(16))
	r.PID, r.PPID, r.UID = u32(20), u32(24), u32(28)
	r.Comm, r.ParentComm = cstr(b[32:48]), cstr(b[48:64])
	flags, n := u32(144), int(u32(148))
	if n > 0 {
		if n > nodePathLen || nodeFixedPath+n > len(b) {
			return r, fmt.Errorf("node record's path of %d bytes in %d", n, len(b))
		}
		r.Path = cstr(b[nodeFixedPath : nodeFixedPath+n])
		r.PathCut = flags&nodeFlagPathCut != 0
	}
	switch r.Kind {
	case NodeExec:
		r.TTY = flags&nodeFlagTTY != 0
		r.Unlinked = flags&nodeFlagUnlinked != 0
		if c := u64(64); c != 0 {
			r.FileChanged = time.Unix(0, int64(c))
		}
		if u32(100) > 0 {
			r.NamespacePID = u32(96)
			r.NamespaceBoot = time.Duration(u64(72))
		}
	case NodeConnect, NodeAccept:
		addr := func(o int) netip.Addr {
			if u32(96) == 2 { // AF_INET
				return netip.AddrFrom4([4]byte(b[o : o+4]))
			}
			return netip.AddrFrom16([16]byte(b[o : o+16])).Unmap()
		}
		r.Local = netip.AddrPortFrom(addr(112), uint16(u32(100)))
		r.Remote = netip.AddrPortFrom(addr(128), uint16(u32(104)))
	case NodeCred:
		r.Old = NodeCreds{UID: u32(96), EUID: u32(100), Caps: u64(64)}
		r.New = NodeCreds{UID: u32(104), EUID: u32(108), Caps: u64(72)}
		r.ChildUserNS = flags&nodeFlagChildNS != 0
	}
	return r, nil
}

func cstr(b []byte) string {
	s, _, _ := strings.Cut(string(b), "\x00")
	return s
}

// NodeHook is one of node mode's programs, as the budget sheds them (#220).
type NodeHook int

const (
	NodeHookExec NodeHook = iota
	NodeHookTCP
	NodeHookCred
	NodeHookMkdir
)

// NodeCost is what the programs have cost since the attach: every run
// counted, and the time estimated from the runs that were timed. The
// tracepoint's own machinery around a program is not in it.
type NodeCost struct {
	Runs uint64
	Ns   float64
}

// nodeProgCost mirrors struct node_cost.
type nodeProgCost struct{ Runs, Timed, TimedNs, Left uint64 }

// sumNodeCost adds each program's estimate: its runs at the mean of its timed
// ones. The programs differ tenfold, so their times are never pooled.
func sumNodeCost(progs [][]nodeProgCost) NodeCost {
	var out NodeCost
	for _, cpus := range progs {
		var p nodeProgCost
		for _, c := range cpus {
			p.Runs += c.Runs
			p.Timed += c.Timed
			p.TimedNs += c.TimedNs
		}
		out.Runs += p.Runs
		if p.Timed > 0 {
			out.Ns += float64(p.TimedNs) / float64(p.Timed) * float64(p.Runs)
		}
	}
	return out
}
