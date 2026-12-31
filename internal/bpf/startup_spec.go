package bpf

import "time"

// The startup probe's records (#243), build-tag-free so that what is made of
// them tests on every platform. The layouts mirror programs/startup.bpf.c.

// StartupMarks is SU_MARKS: the milestones, and so the phases, of a window.
const StartupMarks = 16

// The milestones that begin a phase.
const (
	StartupMarkExec    = 1
	StartupMarkDNS     = 2
	StartupMarkConnect = 3
	StartupMarkListen  = 4
)

// Why the kernel ended the window. 0 is a window it did not: the time ran out.
const (
	StartupEndAccept = 1
	StartupEndExit   = 2
)

// What a thread does in its open interval.
const (
	startupOnCPU    = 0
	startupRunnable = 1
	startupAsleep   = 2
)

// Two flags more of a wait's class, from the startup probe alone.
const (
	StartupWaitInet      OffCPUClass = 1 << 23 // the one fd waited on is an IPv4 or IPv6 socket
	StartupWaitListening OffCPUClass = 1 << 24 // ...and a listener
)

// StartupPhases is a time, in ns, by phase: phase i begins at milestone i.
type StartupPhases [StartupMarks]uint64

// Sum is the whole window's.
func (p StartupPhases) Sum() uint64 {
	var n uint64
	for _, v := range p {
		n += v
	}
	return n
}

func (p *StartupPhases) add(q StartupPhases) {
	for i, v := range q {
		p[i] += v
	}
}

// StartupMark mirrors `struct su_mark`.
type StartupMark struct {
	TsNs uint64
	Kind uint32
	TGID uint32
	Port uint16
	_    uint16
	Comm [16]byte
	_    uint32
}

// StartupWindow mirrors `struct su_window`.
type StartupWindow struct {
	MarkNs      [StartupMarks]uint64
	EndNs       uint64 // 0: the kernel has not ended it
	Marks       uint32
	Root        uint32
	EndWhy      uint32
	ExitCode    int32
	EndPort     uint32
	_           uint32
	Threads     uint64
	Execs       uint64
	Listens     uint64
	SelfAccepts uint64
	LostThreads uint64
	LostPeers   uint64
	LostMarks   uint64
	LostListens uint64
	LostFiles   uint64
	CgroupID    uint64 // under --node: the container's
	ID          uint32
	_           uint32
}

// StartupSlots is SU_SLOTS: the windows node mode has open at once.
const StartupSlots = 32

// startupFirst is SU_FIRST: the id of slot 0's first window, and a command's only one. The
// next window of a slot has an id StartupSlots over the last one's.
const startupFirst = StartupSlots

// startupWaitKey mirrors `struct su_wait_key`.
type startupWaitKey struct {
	Win   uint32
	Class OffCPUClass
}

// startupWinPeer mirrors `struct su_win_peer`.
type startupWinPeer struct {
	Win  uint32
	Peer StartupPeerKey
}

// startupOnce mirrors `struct su_once_key`.
type startupOnce struct{ Win, What uint32 }

// startupEndpoint mirrors `struct su_endpoint`.
type startupEndpoint struct {
	Addr  [16]byte
	NetNS uint32
	Port  uint16
	_     uint16
}

// NodeStartupCounts mirrors `struct su_counts`: the containers' starts that no window
// followed, since the programs were loaded.
type NodeStartupCounts struct {
	NoSlot    uint64 // every window was taken
	Late      uint64 // it was made and started before ptop had attached what follows it
	NoRoom    uint64 // containers with no exec yet that the map had no room for
	Sandboxes uint64 // a pod's pause: not a start
}

// NodeStart is one container's start, over.
type NodeStart struct {
	CgroupID uint64
	Ago      time.Duration // since its exec
	Reading  StartupReading
}

// StartupPeerKey mirrors `struct su_peer_key`: an address, IPv4 mapped, and a
// port. Port 0 is none.
type StartupPeerKey struct {
	Addr  [16]byte
	Port  uint16
	Proto uint16
}

// StartupPeer mirrors `struct su_peer`.
type StartupPeer struct {
	Blocked     StartupPhases // threads asleep on it
	ConnectNs   uint64
	FirstNs     uint64
	Attempts    uint64
	Established uint64
	Refused     uint64
	TimedOut    uint64
	Unreachable uint64
	Abandoned   uint64
	Failed      uint64
	Reset       uint64
	Retries     uint64
	LastFailed  uint64
}

// startupThread mirrors `struct su_thread`.
type startupThread struct {
	Since uint64
	State uint32
	Class OffCPUClass
	Peer  StartupPeerKey
	Win   uint32
	Arg   uint64
	Call  uint32
	_     uint32
}

// startupFileKey mirrors `struct su_file_key`.
type startupFileKey struct {
	Win   uint32
	Err   uint16
	Class uint8
	_     uint8
}

// StartupFile is a class of path (PathClass*), and what an open of it came to: an errno, or
// 0. Bytes read are with the 0.
type StartupFile struct {
	Class uint8
	Err   uint16
}

// StartupFileCount mirrors `struct su_file_row`.
type StartupFileCount struct{ Opens, Bytes uint64 }

// startupOpen mirrors `struct su_open`.
type startupOpen struct {
	Ino   uint64
	Win   uint32
	Class uint32
}

// startupPathLen is SU_PATH_LEN.
const startupPathLen = 252

// startupPathKey mirrors `struct su_path_key`.
type startupPathKey struct {
	PrefixLen uint32
	Slot      uint32
	Path      [startupPathLen]byte
}

// startupPath is the trie's key of a prefix.
func startupPath(slot uint32, prefix string) startupPathKey {
	k := startupPathKey{PrefixLen: 32 + 8*uint32(len(prefix)), Slot: slot}
	copy(k.Path[:], prefix)
	return k
}

// startupSock mirrors `struct su_sock`.
type startupSock struct {
	StartNs     uint64
	Peer        StartupPeerKey
	Established uint32
	Win         uint32
	_           uint32
}

// addConnecting adds the time of a connect() with no result at the end.
func (r *StartupReading) addConnecting(s startupSock) {
	p, ok := r.Peers[s.Peer]
	if s.Established != 0 || !ok || s.StartNs >= r.EndNs {
		return
	}
	p.ConnectNs += r.EndNs - s.StartNs
	r.Peers[s.Peer] = p
}

// startupTime mirrors `struct su_time`, one CPU's.
type startupTime struct {
	OnCPU        StartupPhases
	Runnable     StartupPhases
	Unclassified StartupPhases
}

// StartupReading is a window that has ended, whole: every interval its threads
// were in, the ones open at the end included.
type StartupReading struct {
	Window StartupWindow
	// EndNs is when it ended: Window.EndNs, or when its time ran out.
	EndNs uint64
	Marks []StartupMark

	OnCPU        StartupPhases
	Runnable     StartupPhases
	Unclassified StartupPhases
	Waits        map[OffCPUClass]StartupPhases
	Peers        map[StartupPeerKey]StartupPeer
	Files        map[StartupFile]StartupFileCount
}

// addOpen adds the interval a thread was in when the window ended.
func (r *StartupReading) addOpen(t startupThread) {
	var ns StartupPhases
	r.spread(&ns, t.Since, r.EndNs)
	switch t.State {
	case startupOnCPU:
		r.OnCPU.add(ns)
	case startupRunnable:
		r.Runnable.add(ns)
	default:
		w := r.Waits[t.Class]
		w.add(ns)
		r.Waits[t.Class] = w
		if t.Peer.Port == 0 {
			return
		}
		// An address the program had no room for is in no row, and its wait
		// stays in the class's.
		p, ok := r.Peers[t.Peer]
		if !ok && r.Window.LostPeers > 0 {
			return
		}
		if !ok {
			p.FirstNs = t.Since
		}
		p.Blocked.add(ns)
		r.Peers[t.Peer] = p
	}
}

// spread is the program's: [from, to) divided at the milestones, from the last
// one back.
func (r *StartupReading) spread(ns *StartupPhases, from, to uint64) {
	for i := StartupMarks - 1; i >= 0 && to > from; i-- {
		at := r.Window.MarkNs[i]
		if at == 0 || at >= to {
			continue
		}
		start := max(from, at)
		ns[i] += to - start
		to = start
	}
}

// end is when a window ended, at now: when the kernel ended it, or its time ran out. 0
// while it is open.
func (w StartupWindow) end(now, limit uint64) uint64 {
	if w.EndNs != 0 || w.Marks == 0 {
		return w.EndNs
	}
	if at := w.MarkNs[0] + limit; now >= at {
		return at
	}
	return 0
}
