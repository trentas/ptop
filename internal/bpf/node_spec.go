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

	// The failure class (#234).
	NodeExit   NodeKind = 6
	NodeSignal NodeKind = 7
	NodeOOM    NodeKind = 8
	// Only ever counted, never a record.
	NodeConnectFailure NodeKind = 9
	NodeReset          NodeKind = 10
	NodeSockError      NodeKind = 11

	// The machine's own (#239). A hung task is a record, and the others are
	// counted.
	NodeBlockError   NodeKind = 12
	NodeFSError      NodeKind = 13
	NodeHungTask     NodeKind = 14
	NodeMachineCheck NodeKind = 15

	// NodeClockSet is a process about to set the clock.
	NodeClockSet NodeKind = 16

	// NodeConfigReplaced is a new payload in a volume of the kubelet's (#245).
	NodeConfigReplaced NodeKind = 17

	// NodeDNSFailure is made in ptop, from the DNS lane's messages (#237).
	NodeDNSFailure NodeKind = 18
	// NodeLogLine too, from the kernel's log (#239).
	NodeLogLine NodeKind = 19
	// NodeSyscallError is nodesyscall.bpf.c's (#242), and only ever counted.
	NodeSyscallError NodeKind = 20

	// What a listener never got to accept (#236), only ever counted.
	NodeAcceptOverflow NodeKind = 21
	NodeHandshakeLate  NodeKind = 22
	NodeNoListener     NodeKind = 23

	// What the kernel refused at a ceiling (#231), only ever counted.
	NodePortsExhausted NodeKind = 24
	NodeConntrackFull  NodeKind = 25
	NodeForkRefused    NodeKind = 26
	NodeFDRefused      NodeKind = 27

	// NodeWriteRefused is a write, a sync, an allocation or an open that failed for a
	// full device or quota (#240), only ever counted.
	NodeWriteRefused NodeKind = 28

	nodeKinds = 29 // node.bpf.c's

	// NodeDiskWritten is nodedisk.bpf.c's (#240), whose rows are NodeDiskWrites.
	NodeDiskWritten NodeKind = 29

	// NodePacketDrop and NodePacketFreed are nodedrop.bpf.c's (#232), only ever counted.
	NodePacketDrop  NodeKind = 30
	NodePacketFreed NodeKind = 31

	// NodeFlowCounted is nodeflow.bpf.c's (#222), whose rows are NodeFlows.
	NodeFlowCounted NodeKind = 32
)

// NodeAggInterval is how long failures are counted together.
const NodeAggInterval = 10 * time.Second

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
	case NodeExit:
		return "exit"
	case NodeSignal:
		return "signal"
	case NodeOOM:
		return "oom_kill"
	case NodeConnectFailure:
		return "connect_failure"
	case NodeReset:
		return "reset"
	case NodeSockError:
		return "sock_error"
	case NodeBlockError:
		return "block_error"
	case NodeFSError:
		return "fs_error"
	case NodeHungTask:
		return "hung_task"
	case NodeMachineCheck:
		return "machine_check"
	case NodeClockSet:
		return "clock_set"
	case NodeConfigReplaced:
		return "config_replaced"
	case NodeDNSFailure:
		return "dns_failure"
	case NodeLogLine:
		return "log_line"
	case NodeSyscallError:
		return "syscall_error"
	case NodeAcceptOverflow:
		return "accept_overflow"
	case NodeHandshakeLate:
		return "handshake_late"
	case NodeNoListener:
		return "no_listener"
	case NodePortsExhausted:
		return "ports_exhausted"
	case NodeConntrackFull:
		return "conntrack_full"
	case NodeForkRefused:
		return "fork_refused"
	case NodeFDRefused:
		return "fd_refused"
	case NodeWriteRefused:
		return "write_refused"
	case NodeDiskWritten:
		return "disk_write"
	case NodePacketDrop:
		return "packet_drop"
	case NodePacketFreed:
		return "packet_freed"
	case NodeFlowCounted:
		return "flow"
	}
	return fmt.Sprintf("kind_%d", uint32(k))
}

const (
	nodeFlagTTY      = 1 << 0
	nodeFlagUnlinked = 1 << 1
	nodeFlagPathCut  = 1 << 2
	nodeFlagChildNS  = 1 << 3
	nodeFlagOOM      = 1 << 4
	nodeFlagVictim   = 1 << 5
	nodeFlagMemory   = 1 << 6

	nodeFixedSize = 152 // up to the path
	nodeFixedPath = nodeFixedSize
	nodePathLen   = 512

	nodeConfigName = 64 // a directory's slot in the path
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

	// Path is an exec's file, a mkdir's cgroup, or the directory of a replaced
	// volume within its filesystem: "/" for one that is its filesystem's root,
	// and the last five names of a longer one.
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

	// Exit. Status is what wait() reads; NamespacePID is set too. OOMKilled:
	// the OOM killer had chosen the process.
	Status    int32
	Started   time.Duration
	OOMKilled bool

	// Signal: PID is the receiver, and Comm its name.
	Signal NodeSignalInfo

	// OOM: PID is the victim, and VictimKnown says CgroupID is its.
	VictimKnown bool
	Memory      *NodeMemory // nil before 6.9

	// Hung task: PID is its process, and these the thread that is blocked.
	TID        uint32
	ThreadComm string

	// Config replaced: PID is who replaced it.
	Device NodeDevice
}

// NodeSignalInfo is a signal, and the task that was running when it was
// generated: its sender, when the code says a process sent it.
type NodeSignalInfo struct {
	Number, Code, Result int32
	SenderPID            uint32
	SenderComm           string
	SenderCgroupID       uint64
}

// NodeMemory is an OOM victim's memory.
type NodeMemory struct {
	AnonKB, FileKB, ShmemKB, VirtualKB, PageTablesKB uint64
	ScoreAdj                                         int32
}

// NodeAggregate is failures of one kind and one set of fields, counted
// together over an interval.
type NodeAggregate struct {
	Interval    time.Duration // when it began, on CLOCK_BOOTTIME
	Kind        NodeKind
	CgroupID    uint64
	Count       uint64
	First, Last time.Duration

	Signal    NodeSignalInfo // number, code and result
	Errno     int32          // connections: 0 for a connect given up; syscalls
	Handshake bool           // the connection never established
	Peer      netip.AddrPort // the port only in the handshake

	DNS NodeDNSCount

	Listener NodeListenerCount

	Limit NodeLimitCount

	Refused NodeRefusedWrite // the errno is Errno

	Drop NodeDropCount

	Syscall NodeSyscallCount
	// SyscallOmitted, above 0, makes this row the calls of so many kinds
	// together: ptop's, not the kernel's, and Syscall.Number is their verdict.
	SyscallOmitted uint64

	Host NodeHostCount
	Log  NodeLogCount
}

// NodeLogCount is what a line of the kernel's log says, of what a pattern
// takes from it.
type NodeLogCount struct {
	Class              int32 // pb.NodeHostEventClass
	Device, Filesystem string
	Operation, Errno   string
	Thread             string
	CPU                int32 // -1: it names none
}

// NodeHostCount is what an aggregate of the machine's own events shares.
type NodeHostCount struct {
	Device NodeDevice // block and filesystem errors
	Op     byte       // block errors: blktrace's letter; Errno is set too

	CPU, Bank   uint32 // machine checks
	Uncorrected bool
}

// NodeDevice is a block device's number, as the kernel holds it.
type NodeDevice uint32

func (d NodeDevice) String() string { return fmt.Sprintf("%d:%d", uint32(d)>>20, uint32(d)&(1<<20-1)) }

// NodeListenerCount is of a NodeAcceptOverflow, a NodeHandshakeLate or a
// NodeNoListener.
type NodeListenerCount struct {
	Port     uint16
	Answered bool // the client had answered the SYN-ACK: it takes itself for connected
	// Of a NodeNoListener alone, which has no cgroup: the inode of the network
	// namespace, and where the client is. Its Port is 0 where the ports had no room.
	Netns  uint32
	Client NodeClient
}

// NodeLimitCount is of what was refused at a ceiling. Of a NodePortsExhausted, the
// aggregate's Peer is where to.
type NodeLimitCount struct {
	Netns uint32 // of a NodeConntrackFull, which has no cgroup
	// Of a NodeForkRefused: the cgroup at its limit, the one that forked or one
	// above. 0: not told.
	CgroupID uint64
	Comm     string // the process that was refused a fork or a descriptor
}

// NodeRefusedWrite is of a NodeWriteRefused.
type NodeRefusedWrite struct {
	Device NodeDevice // the filesystem's; an overlay has one of its own, of no disk
	Call   NodeRefusedCall
	Layer  bool   // an overlay handed the call down to Device
	Comm   string // the process's
}

const nodeRefusedInLayer = 0x100 // REFUSED_IN_LAYER

// NodeRefusedCall mirrors REFUSED_* in node.bpf.c.
type NodeRefusedCall uint32

const (
	NodeRefusedAWrite NodeRefusedCall = iota + 1
	NodeRefusedASync
	NodeRefusedAnAllocation
	NodeRefusedAnOpen
)

// NodeClient is where a client is. Mirrors FROM_* in node.bpf.c.
type NodeClient uint32

const (
	NodeClientUnknown NodeClient = iota
	NodeClientNode               // one of the machine's own addresses
	NodeClientItself             // the same network namespace
	NodeClientOther
)

// nodeAggKey and nodeAggVal mirror struct agg_key and struct agg_val.
type nodeAggKey struct {
	Slot, CgroupID uint64
	Kind, A, B, C  uint32
	Family, Port   uint32
	Peer           [16]byte
}
type nodeAggVal struct{ Count, First, Last uint64 }

func (k nodeAggKey) aggregate(v nodeAggVal, every time.Duration) NodeAggregate {
	a := NodeAggregate{
		Interval: time.Duration(k.Slot) * every, Kind: NodeKind(k.Kind), CgroupID: k.CgroupID,
		Count: v.Count, First: time.Duration(v.First), Last: time.Duration(v.Last),
	}
	switch a.Kind {
	case NodeSignal:
		a.Signal = NodeSignalInfo{Number: int32(k.A), Code: int32(k.B), Result: int32(k.C)}
	case NodeConnectFailure, NodeReset, NodeSockError:
		a.Errno, a.Handshake = int32(k.A), k.B == 1
		a.Peer = netip.AddrPortFrom(nodeAddr(k.Family, k.Peer[:]), uint16(k.Port))
	case NodeAcceptOverflow, NodeHandshakeLate:
		a.Listener = NodeListenerCount{Port: uint16(k.Port), Answered: k.B == 1}
	case NodeNoListener:
		a.Listener = NodeListenerCount{Port: uint16(k.Port), Netns: k.A, Client: NodeClient(k.B)}
	case NodePortsExhausted:
		a.Peer = netip.AddrPortFrom(nodeAddr(k.Family, k.Peer[:]), uint16(k.Port))
	case NodeConntrackFull:
		a.Limit.Netns = k.A
	case NodeForkRefused, NodeFDRefused:
		a.Limit = NodeLimitCount{CgroupID: uint64(k.B)<<32 | uint64(k.A), Comm: cstr(k.Peer[:])}
	case NodeWriteRefused:
		a.Errno = int32(k.B)
		a.Refused = NodeRefusedWrite{Device: NodeDevice(k.A), Call: NodeRefusedCall(k.C &^ nodeRefusedInLayer), Layer: k.C&nodeRefusedInLayer != 0, Comm: cstr(k.Peer[:])}
	case NodeBlockError:
		a.Host.Device, a.Errno, a.Host.Op = NodeDevice(k.A), int32(k.B), byte(k.C)
	case NodeFSError:
		a.Host.Device = NodeDevice(k.A)
	case NodeMachineCheck:
		a.Host.CPU, a.Host.Bank, a.Host.Uncorrected = k.A, k.B, k.C == 1
	}
	return a
}

func nodeAddr(family uint32, b []byte) netip.Addr {
	if family == 2 { // AF_INET
		return netip.AddrFrom4([4]byte(b[:4]))
	}
	return netip.AddrFrom16([16]byte(b[:16])).Unmap()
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
		r.Local = netip.AddrPortFrom(nodeAddr(u32(96), b[112:128]), uint16(u32(100)))
		r.Remote = netip.AddrPortFrom(nodeAddr(u32(96), b[128:144]), uint16(u32(104)))
	case NodeCred:
		r.Old = NodeCreds{UID: u32(96), EUID: u32(100), Caps: u64(64)}
		r.New = NodeCreds{UID: u32(104), EUID: u32(108), Caps: u64(72)}
		r.ChildUserNS = flags&nodeFlagChildNS != 0
	case NodeExit:
		r.Status, r.Started = int32(u32(96)), time.Duration(u64(64))
		if u32(104) > 0 {
			r.NamespacePID = u32(100)
		}
		r.OOMKilled = flags&nodeFlagOOM != 0
	case NodeSignal:
		r.Signal = NodeSignalInfo{
			Number: int32(u32(96)), Code: int32(u32(100)), Result: int32(u32(104)),
			SenderPID: u32(108), SenderComm: r.ParentComm, SenderCgroupID: u64(64),
		}
		r.ParentComm = ""
	case NodeOOM:
		r.VictimKnown = flags&nodeFlagVictim != 0
		if flags&nodeFlagMemory != 0 {
			r.Memory = &NodeMemory{
				AnonKB: u64(64), FileKB: u64(72), ShmemKB: u64(80), VirtualKB: u64(88),
				PageTablesKB: uint64(u32(96)), ScoreAdj: int32(u32(100)),
			}
		}
	case NodeHungTask:
		r.TID, r.ThreadComm, r.ParentComm = u32(96), r.ParentComm, ""
	case NodeConfigReplaced:
		r.Device, r.Path = NodeDevice(u64(64)), ""
		for i := 0; i+nodeConfigName <= n; i += nodeConfigName { // the nearest first
			r.Path = "/" + cstr(b[nodeFixedPath+i:nodeFixedPath+i+nodeConfigName]) + r.Path
		}
		if r.Path == "" {
			r.Path = "/"
		}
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
	NodeHookExit
	NodeHookSignal
	NodeHookOOM
	// NodeHookTCPFailures is NodeHookTCP's program, for the other class.
	NodeHookTCPFailures
	// NodeHookDNS is four programs in an object of their own (#237).
	NodeHookDNS
	// The machine's own events (#239).
	NodeHookBlockError
	NodeHookFSError
	NodeHookHungTask
	NodeHookMachineCheck
	NodeHookClockSet
	NodeHookClockAdjust
	// NodeHookConfig is on every rename of the machine (#245).
	NodeHookConfig
	// NodeHookSyscalls is on every syscall of the machine (#242): a class of its
	// own, and an object of its own.
	NodeHookSyscalls
	// NodeHookDisk is on every page of a file that turns dirty (#240): the same.
	NodeHookDisk
	// NodeHookOverflow is three programs: every SYN, and every handshake's end.
	NodeHookOverflow
	NodeHookSynack
	// NodeHookNoListener is two programs, for IPv4 and IPv6.
	NodeHookNoListener
	// What is refused at a ceiling (#231). The ports have no hook of their own: they
	// are NodeHookTCPFailures'.
	NodeHookConntrackFull // in a module, which can be loaded later
	NodeHookForkRefused   // on every fork
	NodeHookFDRefused     // on every descriptor the machine gives
	// NodeHookWriteRefused is six programs (#240): every write, sync and open.
	NodeHookWriteRefused
	// NodeHookDrops is on every packet the kernel drops or lets go of (#232), and has an
	// object of its own.
	NodeHookDrops
	// NodeHookFlows is on every TCP transition (#222), with a kprobe on every tracked
	// connection's translation: a class of its own, and an object of its own.
	NodeHookFlows
)

// NodeCost is what the programs have cost since the attach: every run
// counted, and the time estimated from the runs that were timed. The
// tracepoint's own machinery around a program is not in it, but for the one on
// every syscall, where it is most of the cost.
type NodeCost struct {
	Runs uint64
	Ns   float64
	// Own is the part of Ns of each hook that any program can have run millions of times
	// a second. It is what says that one of them is the cost.
	Own map[NodeHook]float64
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
