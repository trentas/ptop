package collector

import (
	"runtime"
	"time"

	"github.com/trentas/ptop/internal/bpf"
)

// The long waits of a workload, for node mode's blocked_wait trigger (#235). A
// target's Waits lists every blocked thread and leaves it to the reader to tell
// a hang from an idle worker. A trigger has no reader, so what has the shape of
// an idle worker is none of these: a condition, a poll, a sleep, an accept, and
// a server's read of its client's next request.
//
// Build-tag-free: what the kernel is asked is in waits_long_ebpf.go.

// LongWaitKind is what a workload is stuck on. The kinds are bits, and a tracker
// looks for the ones it is given.
type LongWaitKind uint8

const (
	LongWaitLock   LongWaitKind = 1 << iota // a mutex, an rwlock, a PI futex
	LongWaitSocket                          // a blocked socket call, or a request with no reply
	LongWaitDisk                            // the kernel's I/O wait, or an fsync
	LongWaitAny    = LongWaitLock | LongWaitSocket | LongWaitDisk
)

// ErrLongWaitKernel is a kernel whose iterators take no process (before 6.1).
var ErrLongWaitKernel = bpf.ErrNoScopedIterator

// LongWaitSum is the waits of one kind in one cgroup that have lasted the
// tracker's minimum.
type LongWaitSum struct {
	Longest time.Duration // at least
	Threads int
	// Connections are LongWaitSocket's requests with no reply, whether a thread
	// is blocked on them or not.
	Connections int
	PID         int    // the longest one's process
	Thread      string // and thread; "" for a connection
	// New is set when one of them has not been Told.
	New bool
}

// LongWaitScan is one cgroup in one pass.
type LongWaitScan struct {
	Kinds map[LongWaitKind]LongWaitSum
	// Undetermined is the threads that waited as long, and whose wait could be of
	// a kind looked for and could not be told.
	Undetermined int
	Threads      int // read
	Unread       int // processes that could not be read
}

// longProc is one process as a pass read it.
type longProc struct {
	pid int
	// before the iterators ran, and after: a wait is timed from the first
	// reading's end to the last one's start, so it is never read too long.
	before, after time.Time
	tasks         []bpf.WaitsTask
	socks         []bpf.WaitsSock
	jiffyNs       float64
	env           waitsEnv
	failed        bool
}

// LongWaitTracker follows the waits of a set of cgroups from pass to pass. The
// kernel keeps no time of a sleep's start, and node mode has no hook on the
// scheduler: a thread asleep in two passes with the same count of switches slept
// from one to the other. So a wait older than the tracker is timed from its first
// pass.
type LongWaitTracker struct {
	want    LongWaitKind
	min     time.Duration
	threads map[longThread]*longState
	conns   map[uint64]*longConn // by the socket's inode
}

type longThread struct {
	pid int
	tid uint32
}

type longState struct {
	switches uint64
	since    time.Time
	told     bool
	judged   bool
	is       LongWaitKind
	maybe    LongWaitKind
	sock     uint64 // the inode of the TCP socket it waits on, or 0
	// What its stack said the last futex wait at these registers was: a worker
	// that waits in one place again and again is read once.
	regs    waitsStackKey
	futex   bool
	futexIs LongWaitKind
	futexOr LongWaitKind
}

type longConn struct {
	una, seq uint32
	since    time.Time
	told     bool
	over     bool
}

func newLongWaitTracker(want LongWaitKind, min time.Duration) *LongWaitTracker {
	return &LongWaitTracker{want: want, min: min, threads: map[longThread]*longState{}, conns: map[uint64]*longConn{}}
}

// Told has the waits of the last pass be new no more.
func (t *LongWaitTracker) Told() {
	for _, s := range t.threads {
		s.told = s.told || s.judged && s.is != 0
	}
	for _, c := range t.conns {
		c.told = c.told || c.over
	}
}

// pass takes one reading of every process, by cgroup.
func (t *LongWaitTracker) pass(groups map[uint64][]longProc) map[uint64]LongWaitScan {
	threads, conns := t.threads, t.conns
	t.threads, t.conns = make(map[longThread]*longState, len(threads)), make(map[uint64]*longConn, len(conns))
	out := make(map[uint64]LongWaitScan, len(groups))
	for id, procs := range groups {
		scan := LongWaitScan{Kinds: map[LongWaitKind]LongWaitSum{}}
		add := func(k LongWaitKind, waited time.Duration, pid int, thread string, told bool) {
			s := scan.Kinds[k]
			if waited > s.Longest {
				s.Longest, s.PID, s.Thread = waited, pid, thread
			}
			if thread != "" {
				s.Threads++
			} else {
				s.Connections++
			}
			s.New = s.New || !told
			scan.Kinds[k] = s
		}
		// A server's workers hold the connections, and at times the listener is
		// another process's of the same container.
		var listeners []netEndpoint
		socks := make([]*waitSockets, len(procs))
		for i, p := range procs {
			if p.failed {
				scan.Unread++
				continue
			}
			socks[i] = indexWaitSockets(p.socks)
			listeners = append(listeners, socks[i].listeners...)
		}
		// The connections first: a thread's wait can be on one of them.
		for i, p := range procs {
			if p.failed {
				continue
			}
			socks[i].listeners = listeners
			if t.want&LongWaitSocket != 0 {
				t.connections(conns, socks[i], p, add)
			}
		}
		for i, p := range procs {
			if p.failed {
				continue
			}
			scan.Threads += len(p.tasks)
			p.env.sockets, p.env.jiffyNs = socks[i], p.jiffyNs
			for _, task := range p.tasks {
				if !task.Asleep() {
					continue
				}
				key := longThread{p.pid, task.TID}
				s := threads[key]
				if s == nil {
					s = &longState{}
				}
				t.threads[key] = s
				if s.since.IsZero() || s.switches != task.Switches {
					s.switches, s.since, s.told, s.judged = task.Switches, p.after, false, false
				}
				waited := p.before.Sub(s.since)
				if waited < t.min {
					continue
				}
				if !s.judged {
					s.judge(task, p.env)
				}
				switch {
				case s.is&t.want != 0:
					if c := t.conns[s.sock]; c != nil && c.told {
						s.told = true // one wait, the thread's and its request's
					}
					add(s.is, waited, p.pid, threadName(task), s.told)
				case s.is == 0 && s.maybe&t.want != 0:
					scan.Undetermined++
				}
			}
		}
		out[id] = scan
	}
	return out
}

func threadName(t bpf.WaitsTask) string {
	if n := t.Name(); n != "" {
		return n
	}
	return "?" // "" is a connection
}

// connections adds a process's requests that have had no reply.
func (t *LongWaitTracker) connections(was map[uint64]*longConn, ws *waitSockets, p longProc, add func(LongWaitKind, time.Duration, int, string, bool)) {
	for _, i := range ws.list {
		s := ws.socks[i]
		kind, ago, acked := ws.pendingOf(s, p.jiffyNs)
		if kind != PendingSentWithoutReply || t.conns[s.Ino] != nil { // held by two processes
			continue
		}
		c := was[s.Ino]
		if c == nil || c.una != s.SndUna || c.seq != s.WriteSeq {
			c = &longConn{una: s.SndUna, seq: s.WriteSeq, since: p.after}
		}
		t.conns[s.Ino] = c
		waited := time.Duration(ago)
		if !acked {
			// The peer's last ACK can be from long before the request: it is
			// timed as a thread's wait is.
			waited = p.before.Sub(c.since)
		}
		if c.over = waited >= t.min; c.over {
			add(LongWaitSocket, waited, p.pid, "", c.told)
		}
	}
}

// judge says what a wait is, or what it may be.
func (s *longState) judge(t bpf.WaitsTask, env waitsEnv) {
	s.judged, s.sock = true, 0
	name := ""
	if t.Nr >= 0 {
		name = syscallName(uint32(t.Nr), env.table)
	}
	stack := env.stack
	switch name {
	case "futex", "futex_wait", "futex_waitv":
		if regs := stackKeyOf(t); s.futex && s.regs == regs {
			s.is, s.maybe = s.futexIs, s.futexOr
			return
		}
	default:
		stack = nil // no other wait is told by its stack
	}
	env.stack = stack
	wi := classifyWait(t, env)
	s.is, s.maybe = longKind(wi)
	s.sock = wi.sockIno
	if s.futex = stack != nil; s.futex {
		s.regs, s.futexIs, s.futexOr = stackKeyOf(t), s.is, s.maybe
	}
}

// longKind is the kind of a wait that is no idle worker's. Where that cannot be
// told, it is none, and maybe is what it could be.
func longKind(wi *waitInfo) (is, maybe LongWaitKind) {
	if wi.syscall == "io_uring_enter" {
		// The kernel accounts it as I/O wait whatever it waits for, a server's
		// next connection too.
		return 0, LongWaitSocket | LongWaitDisk
	}
	switch wi.kind {
	case WaitKindLock:
		return LongWaitLock, 0
	case WaitKindFutexUnclassified:
		return 0, LongWaitLock
	case WaitKindDisk:
		return LongWaitDisk, 0
	case WaitKindSocket:
		switch {
		case wi.direction == "accept":
			return 0, 0
		case wi.direction != "read":
			return LongWaitSocket, 0
		case wi.sock == nil:
			// Not TCP: nothing says whether an answer is due.
			return 0, LongWaitSocket
		case wi.sock.Origin == ConnOriginAccepted:
			return 0, 0
		}
		return LongWaitSocket, 0
	}
	return 0, 0
}

func longWaitTable() []string { return syscallTable(runtime.GOARCH) }
