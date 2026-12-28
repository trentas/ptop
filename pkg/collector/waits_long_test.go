package collector

import (
	"fmt"
	"testing"
	"time"

	"github.com/trentas/ptop/internal/bpf"
)

// longWorld is a cgroup's processes at one instant after another.
type longWorld struct {
	t     *testing.T
	tr    *LongWaitTracker
	now   time.Time
	reads int // stacks read
}

func newLongWorld(t *testing.T, want LongWaitKind) *longWorld {
	return &longWorld{t: t, tr: newLongWaitTracker(want, 5*time.Second), now: time.Unix(1000, 0)}
}

// at takes a pass d after the last, of processes whose stacks and fds are given.
func (w *longWorld) at(d time.Duration, procs ...longProc) LongWaitScan {
	w.now = w.now.Add(d)
	for i := range procs {
		p := &procs[i]
		p.before, p.after, p.jiffyNs = w.now, w.now.Add(time.Millisecond), 1e6
		stack := p.env.stack
		p.env.table = longWaitTable()
		p.env.stack = func(t bpf.WaitsTask) []WaitFrame {
			w.reads++
			if stack == nil {
				return nil
			}
			return stack(t)
		}
		if p.env.fd == nil {
			p.env.fd = func(int) (uint32, string) { return bpf.FdClassSocket, "" }
		}
	}
	return w.tr.pass(map[uint64][]longProc{7: procs})[7]
}

func procOf(pid int, stack []WaitFrame, socks []bpf.WaitsSock, tasks ...bpf.WaitsTask) longProc {
	return longProc{pid: pid, tasks: tasks, socks: socks, env: waitsEnv{stack: func(bpf.WaitsTask) []WaitFrame { return stack }}}
}

func longSay(s LongWaitScan) string {
	out := ""
	for _, k := range []LongWaitKind{LongWaitLock, LongWaitSocket, LongWaitDisk} {
		if x, ok := s.Kinds[k]; ok {
			out += fmt.Sprintf("%d:%dt%dc ", k, x.Threads, x.Connections)
		}
	}
	return out + fmt.Sprintf("?%d", s.Undetermined)
}

// tcp is a connection of 1ms ticks: who opened it, who spoke last, and when.
func tcp(fd uint32, sport uint16, sent, received time.Duration) bpf.WaitsSock {
	const now = 10_000_000
	return bpf.WaitsSock{FD: fd, Family: 2, State: bpf.TCPEstablished, Sport: sport, Dport: 5432, Ino: 100 + uint64(fd), Jiffies: now,
		LsndTime: now - uint32(sent.Milliseconds()), LrcvTime: now - uint32(received.Milliseconds()), RcvTstamp: now - uint32(received.Milliseconds()),
		DataSegsIn: 1, DataSegsOut: 1, SndUna: 50, SndNxt: 50, WriteSeq: 50}
}

func TestWhatALongWaitIs(t *testing.T) {
	const min = time.Minute
	listener := bpf.WaitsSock{FD: 3, Family: 2, State: bpf.TCPListen, Sport: 8080, Ino: 99}
	client, server := tcp(4, 40000, time.Hour, min), tcp(4, 8080, min, time.Hour) // both answered
	asked := tcp(4, 40000, min, time.Hour)
	iowait := func(name string) bpf.WaitsTask {
		w := task(t, 1, name, 4)
		w.State, w.Flags = bpf.TaskUninterruptible, bpf.WaitsFlagIOWait
		return w
	}
	stopped := task(t, 1, "read", 4)
	stopped.State = bpf.TaskStopped
	app := frames("syscall")
	pipe := func(int) (uint32, string) { return bpf.FdClassPipe, "" }
	for _, c := range []struct {
		name string
		p    longProc
		want string
	}{
		{"a mutex", procOf(1, frames("__lll_lock_wait", "pthread_mutex_lock"), nil, task(t, 1, "futex", 64)), "1:1t0c ?0"},
		{"a PI futex, its stack unread", procOf(1, nil, nil, task(t, 1, "futex", 64, futexCmdLockPI)), "1:1t0c ?0"},
		{"a pool on a condition", procOf(1, frames("pthread_cond_wait"), nil, task(t, 1, "futex", 64)), "?0"},
		{"a futex nothing names", procOf(1, app, nil, task(t, 1, "futex", 64)), "?1"},
		{"a futex whose stack is not libc's", procOf(1, nil, nil, task(t, 1, "futex", 64)), "?1"},
		{"a poll", procOf(1, nil, nil, task(t, 1, "ppoll")), "?0"},
		{"a sleep", procOf(1, nil, nil, task(t, 1, "clock_nanosleep")), "?0"},
		{"an accept", procOf(1, nil, []bpf.WaitsSock{listener}, task(t, 1, "accept4", 3)), "?0"},
		{"a connect", procOf(1, nil, nil, task(t, 1, "connect", 4)), "2:1t0c ?0"},
		{"a write nobody reads", procOf(1, nil, nil, task(t, 1, "write", 4)), "2:1t0c ?0"},
		{"a client's read", procOf(1, nil, []bpf.WaitsSock{client}, task(t, 1, "read", 4)), "2:1t0c ?0"},
		{"a server's read of the next request", procOf(1, nil, []bpf.WaitsSock{listener, server}, task(t, 1, "read", 4)), "?0"},
		{"a read of a unix socket", procOf(1, nil, nil, task(t, 1, "recvfrom", 4)), "?1"},
		{"a pipe's", longProc{pid: 1, tasks: []bpf.WaitsTask{task(t, 1, "read", 4)}, env: waitsEnv{fd: pipe}}, "?0"},
		{"a disk", procOf(1, nil, nil, iowait("pread64")), "4:1t0c ?0"},
		{"io_uring, which the kernel calls I/O wait", procOf(1, nil, nil, iowait("io_uring_enter")), "?1"},
		{"a stopped thread", procOf(1, nil, nil, stopped), "?0"},
		{"a request with no reply and no thread", procOf(1, nil, []bpf.WaitsSock{asked}, task(t, 1, "epoll_wait")), "2:0t1c ?0"},
		{"one a thread waits for", procOf(1, nil, []bpf.WaitsSock{asked}, task(t, 1, "read", 4)), "2:1t1c ?0"},
		{"a server that sent last", procOf(1, nil, []bpf.WaitsSock{listener, server}, task(t, 1, "epoll_wait")), "?0"},
	} {
		if c.name == "a poll" || c.name == "a request with no reply and no thread" || c.name == "a server that sent last" {
			if _, ok := syscallNumber("epoll_wait"); !ok { // arm64
				c.p.tasks[0] = task(t, 1, "epoll_pwait")
			}
		}
		w := newLongWorld(t, LongWaitAny)
		w.at(0, c.p)
		if got := longSay(w.at(6*time.Second, c.p)); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// A server's worker need not hold the listener: its parent does.
func TestALongWaitsListenerIsTheContainers(t *testing.T) {
	parent := procOf(1, nil, []bpf.WaitsSock{{FD: 3, Family: 2, State: bpf.TCPListen, Sport: 8080, Ino: 99}}, task(t, 1, "wait4"))
	worker := procOf(2, nil, []bpf.WaitsSock{tcp(4, 8080, time.Minute, time.Hour)}, task(t, 2, "read", 4))
	w := newLongWorld(t, LongWaitAny)
	w.at(0, parent, worker)
	if got := longSay(w.at(6*time.Second, parent, worker)); got != "?0" {
		t.Errorf("%q, want none", got)
	}
}

func TestALongWaitIsTimedFromLookToLook(t *testing.T) {
	w := newLongWorld(t, LongWaitAny)
	lock := frames("pthread_mutex_lock")
	th := func(switches uint64) longProc {
		x := task(t, 1, "futex", 64)
		x.Switches = switches
		return procOf(1, lock, nil, x)
	}
	w.at(0, th(10))
	if s := w.at(4*time.Second, th(10)); len(s.Kinds) != 0 {
		t.Errorf("after 4s: %v", s)
	}
	s := w.at(2*time.Second, th(10))
	if l := s.Kinds[LongWaitLock]; l.Longest != 6*time.Second-time.Millisecond || !l.New || l.PID != 1 || l.Thread != "fx" {
		t.Errorf("after 6s: %+v", l)
	}
	w.tr.Told()
	if l := w.at(time.Second, th(10)).Kinds[LongWaitLock]; l.New || l.Threads != 1 {
		t.Errorf("told of: %+v", l)
	}
	// It ran, and waits again: another wait, and its stack is the same one.
	if s := w.at(time.Second, th(12)); len(s.Kinds) != 0 {
		t.Errorf("a new wait: %v", s)
	}
	if l := w.at(6*time.Second, th(12)).Kinds[LongWaitLock]; !l.New {
		t.Errorf("a new wait, 6s on: %+v", l)
	}
	if w.reads != 1 {
		t.Errorf("the stack was read %d times, want once", w.reads)
	}
	// A look that missed the process lost sight of the wait.
	w.at(time.Second)
	if s := w.at(time.Second, th(12)); len(s.Kinds) != 0 {
		t.Errorf("not seen in between: %v", s)
	}
}

// A request that is not acknowledged has waited since it was seen, not since the
// peer's last word, which can be an hour old.
func TestAnUnacknowledgedRequestIsTimedFromWhenItWasSeen(t *testing.T) {
	c := tcp(4, 40000, time.Second, time.Hour)
	c.SndNxt, c.WriteSeq, c.Retransmits = 90, 90, 1
	idle := task(t, 1, "ppoll")
	w := newLongWorld(t, LongWaitSocket)
	if s := w.at(0, procOf(1, nil, []bpf.WaitsSock{c}, idle)); len(s.Kinds) != 0 {
		t.Errorf("at once: %v", s)
	}
	s := w.at(6*time.Second, procOf(1, nil, []bpf.WaitsSock{c}, idle)).Kinds[LongWaitSocket]
	if s.Connections != 1 || s.Longest > 6*time.Second || s.Thread != "" || !s.New {
		t.Errorf("6s on: %+v", s)
	}
	w.tr.Told()
	if s := w.at(time.Second, procOf(1, nil, []bpf.WaitsSock{c}, idle)).Kinds[LongWaitSocket]; s.New {
		t.Errorf("told of: %+v", s)
	}
	// Answered, and another request.
	c.SndUna, c.SndNxt, c.WriteSeq = 90, 120, 120
	if s := w.at(time.Second, procOf(1, nil, []bpf.WaitsSock{c}, idle)); len(s.Kinds) != 0 {
		t.Errorf("the next request: %v", s)
	}
}

func TestALongWaitTrackerLooksForItsKindAlone(t *testing.T) {
	p := procOf(1, frames("syscall"), nil, task(t, 1, "futex", 64), task(t, 2, "connect", 4))
	for want, say := range map[LongWaitKind]string{LongWaitLock: "?1", LongWaitSocket: "2:1t0c ?0", LongWaitDisk: "?0"} {
		w := newLongWorld(t, want)
		w.at(0, p)
		if got := longSay(w.at(6*time.Second, p)); got != say {
			t.Errorf("looking for %d: %q, want %q", want, got, say)
		}
	}
	w := newLongWorld(t, LongWaitAny)
	if s := w.at(0, longProc{pid: 1, failed: true}, p); s.Unread != 1 || s.Threads != 2 {
		t.Errorf("a process that could not be read: %+v", s)
	}
}

// The kernel has the time of a request, and a thread's wait is timed from the
// first look: the request is over the minimum first. They are one wait.
func TestAThreadWaitingForAToldRequestIsNoNewWait(t *testing.T) {
	asked := procOf(1, nil, []bpf.WaitsSock{tcp(4, 40000, 30*time.Second, time.Hour)}, task(t, 1, "read", 4))
	w := newLongWorld(t, LongWaitAny)
	if l := w.at(0, asked).Kinds[LongWaitSocket]; l.Connections != 1 || l.Threads != 0 || !l.New {
		t.Fatalf("at once: %+v", l)
	}
	w.tr.Told()
	if l := w.at(6*time.Second, asked).Kinds[LongWaitSocket]; l.Connections != 1 || l.Threads != 1 || l.New {
		t.Errorf("its thread, 6s on: %+v", l)
	}
	// Another thread's read, of a connection of its own, is.
	more := procOf(1, nil, []bpf.WaitsSock{tcp(4, 40000, 30*time.Second, time.Hour), tcp(5, 40001, time.Hour, time.Minute)},
		task(t, 1, "read", 4), task(t, 2, "read", 5))
	w.at(time.Second, more)
	if l := w.at(6*time.Second, more).Kinds[LongWaitSocket]; l.Threads != 2 || !l.New {
		t.Errorf("another's: %+v", l)
	}
}
