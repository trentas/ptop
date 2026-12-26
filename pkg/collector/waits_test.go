package collector

import (
	"runtime"
	"testing"

	"github.com/trentas/ptop/internal/bpf"
)

const nsSec = uint64(1e9)

// task builds an iterator record for a thread asleep in syscall name.
func task(t *testing.T, tid uint32, name string, args ...uint64) bpf.WaitsTask {
	t.Helper()
	w := bpf.WaitsTask{TID: tid, State: bpf.TaskInterruptible, Nr: -1}
	copy(w.Comm[:], "fx")
	if name != "" {
		nr, ok := syscallNumber(name)
		if !ok {
			t.Fatalf("no syscall %q on %s", name, runtime.GOARCH)
		}
		w.Nr = int32(nr)
	}
	copy(w.Args[:], args)
	w.PC = uint64(tid) << 12 // a stack key per thread
	return w
}

func syscallNumber(name string) (int, bool) {
	tbl := syscallTable(runtime.GOARCH)
	for i, n := range tbl {
		if n == name {
			return i, true
		}
	}
	return 0, false
}

// mem is a planted target memory: word address → value.
type mem map[uint64]uint32

func (m mem) read(addr uint64) (uint32, bool) { v, ok := m[addr]; return v, ok }

func frames(names ...string) []WaitFrame {
	out := make([]WaitFrame, len(names))
	for i, n := range names {
		out[i] = WaitFrame{Func: n, Module: "libc.so.6"}
	}
	return out
}

// env plants a snapshot's surroundings: every thread asleep since 100s
// before the reading unless since says otherwise, a stack per tid.
func env(stacks map[uint32][]WaitFrame, m mem, since map[uint32]uint64) waitsEnv {
	a := bpf.ThreadsAsleep{At: 1000 * nsSec, AttachedAt: 10 * nsSec, Since: map[uint32]uint64{}, Known: map[uint32]bool{}}
	for tid, s := range since {
		a.Since[tid], a.Known[tid] = s, true
	}
	return waitsEnv{
		threshold:   5 * nsSec,
		listCap:     64,
		table:       syscallTable(runtime.GOARCH),
		asleep:      a,
		stack:       func(t bpf.WaitsTask) []WaitFrame { return stacks[t.TID] },
		readU32:     m.read,
		fd:          func(int) (uint32, string) { return bpf.FdClassSocket, "" },
		memReadable: true,
	}
}

func TestWaitedFor(t *testing.T) {
	a := bpf.ThreadsAsleep{At: 100 * nsSec, AttachedAt: 40 * nsSec,
		Since: map[uint32]uint64{1: 90 * nsSec}, Known: map[uint32]bool{1: true, 2: true}}
	if got, since := waitedFor(1, a); got != 10*nsSec || since {
		t.Errorf("seen going to sleep at 90s: %d %v, want 10s exact", got, since)
	}
	if got, since := waitedFor(2, a); got != 0 || since {
		t.Errorf("known, not asleep in tid_state: %d %v, want 0 (it changed between the reads)", got, since)
	}
	if got, since := waitedFor(3, a); got != 60*nsSec || !since {
		t.Errorf("never switched out since the attach: %d %v, want ≥ 60s, a lower bound", got, since)
	}
}

func TestUnwindFrames(t *testing.T) {
	stack := map[uint64][2]uint64{ // fp → {saved fp, return address}
		0x1000: {0x1100, 0xa1},
		0x1100: {0x1200, 0xa2},
		0x1200: {0x1180, 0xa3}, // goes down: the walk stops after it
	}
	read := func(fp uint64) (uint64, uint64, bool) { r, ok := stack[fp]; return r[0], r[1], ok }
	got := unwindFrames(0xa0, 0x1000, 0, read, 32)
	want := []uint64{0xa0, 0xa1, 0xa2, 0xa3}
	if !equalU64(got, want) {
		t.Errorf("walk: %#x, want %#x", got, want)
	}
	// arm64: a leaf keeps its return address in lr; a record that saved the
	// same address is not a second frame.
	got = unwindFrames(0xa0, 0x1000, 0xa1, read, 32)
	if !equalU64(got, want) {
		t.Errorf("lr = the first record's return: %#x, want %#x", got, want)
	}
	got = unwindFrames(0xa0, 0x1000, 0xb0, read, 32)
	if want := []uint64{0xa0, 0xb0, 0xa1, 0xa2, 0xa3}; !equalU64(got, want) {
		t.Errorf("leaf with lr: %#x, want %#x", got, want)
	}
	if got := unwindFrames(0xa0, 0x1004, 0, read, 32); len(got) != 1 {
		t.Errorf("misaligned fp: %#x, want the pc alone", got)
	}
	if got := unwindFrames(0xa0, 0x1000, 0, read, 2); len(got) != 2 {
		t.Errorf("max 2: %#x", got)
	}
}

func equalU64(a, b []uint64) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestFutexFlavor(t *testing.T) {
	cases := []struct {
		name   string
		stack  []WaitFrame
		flavor LockFlavor
		kind   WaitKind
		why    OwnerUnknown
	}{
		{"glibc mutex, the leaf unexported", append([]WaitFrame{{Module: "libc.so.6"}}, frames("pthread_mutex_lock", "app")...), LockFlavorMutex, WaitKindLock, OwnerKnown},
		{"glibc mutex, unstripped", frames("__lll_lock_wait", "___pthread_mutex_lock", "app"), LockFlavorMutex, WaitKindLock, OwnerKnown},
		{"libc-internal lock", frames("__lll_lock_wait_private", "malloc"), LockFlavorInternal, WaitKindLock, OwnerNotRecorded},
		{"condition variable", frames("__futex_abstimed_wait_common", "pthread_cond_wait@@GLIBC_2.17", "app"), LockFlavorCondition, WaitKindCondition, OwnerNotALock},
		{"semaphore", frames("do_futex_wait", "__new_sem_wait_slow64", "sem_wait"), LockFlavorCondition, WaitKindCondition, OwnerNotALock},
		{"rwlock", frames("__futex_abstimed_wait_common", "pthread_rwlock_wrlock"), LockFlavorRWLock, WaitKindLock, OwnerNotRecorded},
		{"join", frames("__futex_abstimed_wait_common", "__pthread_clockjoin_ex", "pthread_join"), LockFlavorCondition, WaitKindCondition, OwnerNotALock},
		{"Go runtime lock", []WaitFrame{{Func: "runtime.futex"}, {Func: "runtime.futexsleep"}, {Func: "runtime.semasleep"}, {Func: "runtime.lock2"}}, LockFlavorGoRuntime, WaitKindLock, OwnerRuntimeLock},
		{"Go parked thread", []WaitFrame{{Func: "runtime.futex"}, {Func: "runtime.futexsleep"}, {Func: "runtime.notesleep"}, {Func: "runtime.stoplockedm"}}, LockFlavorGoRuntime, WaitKindCondition, OwnerRuntimeLock},
		// On x86 runtime.futex saves no frame pointer, so the walk goes from
		// it to futexsleep's caller: futexsleep is not on the stack.
		{"Go parked thread, x86", []WaitFrame{{Func: "runtime.futex"}, {Func: "runtime.notesleep"}, {Func: "runtime.mPark"}}, LockFlavorGoRuntime, WaitKindCondition, OwnerRuntimeLock},
		{"Go runtime lock, x86", []WaitFrame{{Func: "runtime.futex"}, {Func: "runtime.semasleep"}, {Func: "runtime.lock2"}}, LockFlavorGoRuntime, WaitKindLock, OwnerRuntimeLock},
		{"a stripped libc", []WaitFrame{{Module: "fx"}, {Module: "fx"}}, LockFlavorUnknown, WaitKindFutexUnclassified, OwnerUnsymbolized},
		{"a raw futex", frames("syscall", "my_spinlock_wait"), LockFlavorUnknown, WaitKindFutexUnclassified, OwnerNotRecognized},
		{"no stack", nil, LockFlavorUnknown, WaitKindFutexUnclassified, OwnerUnsymbolized},
	}
	for _, c := range cases {
		f, k, w := futexFlavor(c.stack)
		if f != c.flavor || k != c.kind || w != c.why {
			t.Errorf("%s: %v %v %q, want %v %v %q", c.name, f, k, w, c.flavor, c.kind, c.why)
		}
	}
}

// An ABBA deadlock: each thread holds the mutex the other waits on. One
// cycle, both owners named, no root.
func TestWaitsABBADeadlock(t *testing.T) {
	const a, b = 0x5000, 0x6000
	tasks := []bpf.WaitsTask{task(t, 101, "futex", a, 128, 2), task(t, 102, "futex", b, 128, 2)}
	stk := frames("__lll_lock_wait", "pthread_mutex_lock", "app")
	m := mem{a: 2, a + 8: 102, b: 2, b + 8: 101}
	w := buildWaits(tasks, env(map[uint32][]WaitFrame{101: stk, 102: stk}, m, nil))
	if len(w.Cycles) != 1 || len(w.Cycles[0].Edges) != 2 {
		t.Fatalf("cycles: %+v, want one of two edges", w.Cycles)
	}
	for _, e := range w.Cycles[0].Edges {
		if e.OwnerTID == 0 || e.LockID == 0 || e.OwnerTID == e.TID {
			t.Errorf("edge %+v: owner and lock must be named", e)
		}
	}
	if len(w.Roots) != 0 {
		t.Errorf("roots %+v: a thread in a cycle has none", w.Roots)
	}
	if len(w.Locks) != 2 || w.Locks[0].Flavor != LockFlavorMutex || w.Locks[0].OwnerTID == 0 {
		t.Errorf("locks: %+v", w.Locks)
	}
	if !w.Blocked[0].SinceAttach || w.Blocked[0].WaitedNs != 990*nsSec {
		t.Errorf("a wait from before the attach: %+v, want a 990s lower bound", w.Blocked[0])
	}
}

// Eight threads behind a mutex whose holder waits on a socket: one root, the
// holder's socket read, with eight behind it.
func TestWaitsConvoyRoot(t *testing.T) {
	const m0 = 0x7000
	tasks := []bpf.WaitsTask{task(t, 200, "read", 9, 0, 1)}
	stacks := map[uint32][]WaitFrame{200: frames("read", "handler")}
	for i := uint32(0); i < 8; i++ {
		tasks = append(tasks, task(t, 201+i, "futex", m0, 128, 2))
		stacks[201+i] = frames("__lll_lock_wait", "pthread_mutex_lock", "worker")
	}
	// The holder went to sleep 2s ago: under the threshold, still the root.
	w := buildWaits(tasks, env(stacks, mem{m0: 2, m0 + 8: 200}, map[uint32]uint64{200: 998 * nsSec}))
	if len(w.Roots) != 1 {
		t.Fatalf("roots: %+v, want one", w.Roots)
	}
	r := w.Roots[0]
	if r.TID != 200 || r.Behind != 8 || r.Kind != WaitKindSocket || r.Running || r.WaitedNs != 2*nsSec {
		t.Errorf("root %+v, want tid 200, socket, 8 behind, 2s", r)
	}
	if w.BlockedTotal != 8 || len(w.Locks) != 1 || len(w.Locks[0].Waiters) != 8 || w.Locks[0].OwnerTID != 200 {
		t.Errorf("blocked %d, locks %+v", w.BlockedTotal, w.Locks)
	}
	if len(w.Cycles) != 0 {
		t.Errorf("cycles: %+v", w.Cycles)
	}
}

// The owner is read, never guessed: each way of not knowing it says why.
func TestWaitsOwnerRules(t *testing.T) {
	stk := frames("__lll_lock_wait", "pthread_mutex_lock")
	one := func(m mem, readable bool, args ...uint64) WaitLock {
		t.Helper()
		e := env(map[uint32][]WaitFrame{301: stk, 302: frames("nanosleep")}, m, nil)
		e.memReadable = readable
		w := buildWaits([]bpf.WaitsTask{task(t, 301, "futex", args...), task(t, 302, "nanosleep")}, e)
		if len(w.Locks) != 1 {
			t.Fatalf("locks: %+v", w.Locks)
		}
		return w.Locks[0]
	}
	if l := one(mem{0x10: 2, 0x18: 302}, true, 0x10, 0, 2); l.OwnerTID != 302 || l.Unknown != OwnerKnown {
		t.Errorf("a glibc owner: %+v", l)
	}
	if l := one(mem{0x10: 2, 0x18: 0}, true, 0x10, 0, 2); l.OwnerTID != 0 || l.Unknown != OwnerNotRecorded {
		t.Errorf("owner field 0: %+v", l)
	}
	if l := one(mem{0x10: 0, 0x18: 302}, true, 0x10, 0, 2); l.OwnerTID != 0 || l.Unknown != OwnerNotRecorded {
		t.Errorf("the word released as it was read: %+v", l)
	}
	if l := one(mem{0x10: 2, 0x18: 999}, true, 0x10, 0, 2); l.OwnerTID != 0 || l.Unknown != OwnerStaleTID {
		t.Errorf("owner not a live thread: %+v", l)
	}
	// A normal mutex its owner takes again: a deadlock of one thread.
	e1 := env(map[uint32][]WaitFrame{301: stk}, mem{0x10: 2, 0x18: 301}, nil)
	self := buildWaits([]bpf.WaitsTask{task(t, 301, "futex", 0x10, 0, 2)}, e1)
	if l := self.Locks[0]; l.OwnerTID != 301 || l.Unknown != OwnerKnown {
		t.Errorf("the waiter itself: %+v", l)
	}
	if len(self.Cycles) != 1 || len(self.Cycles[0].Edges) != 1 || self.Cycles[0].Edges[0].OwnerTID != 301 || len(self.Roots) != 0 {
		t.Errorf("a self-deadlock: cycles %+v roots %+v, want one edge to itself and no root", self.Cycles, self.Roots)
	}
	if l := one(nil, false, 0x10, 0, 2); l.OwnerTID != 0 || l.Unknown != OwnerMemoryUnreadable {
		t.Errorf("memory unreadable: %+v", l)
	}
	// PI: the word holds the owner, with the waiters bit above it; no stack
	// needed.
	e := env(map[uint32][]WaitFrame{}, mem{0x20: 0x80000000 | 302}, nil)
	w := buildWaits([]bpf.WaitsTask{task(t, 301, "futex", 0x20, 6|128), task(t, 302, "nanosleep")}, e)
	if len(w.Locks) != 1 || w.Locks[0].Flavor != LockFlavorPI || w.Locks[0].OwnerTID != 302 || w.Blocked[0].Kind != WaitKindLock {
		t.Errorf("PI: %+v %+v", w.Locks, w.Blocked)
	}
	// A condition has nothing to own it, and nothing is read.
	e = env(map[uint32][]WaitFrame{301: frames("pthread_cond_wait")}, mem{}, nil)
	w = buildWaits([]bpf.WaitsTask{task(t, 301, "futex", 0x30, 128, 0)}, e)
	if w.Blocked[0].Kind != WaitKindCondition || w.Locks[0].Unknown != OwnerNotALock {
		t.Errorf("condition: %+v %+v", w.Blocked, w.Locks)
	}
}

// Who counts as blocked: asleep, at least the threshold. A runnable thread is
// waiting for a CPU, which is not a wait.
func TestWaitsThresholdAndCap(t *testing.T) {
	running := task(t, 400, "")
	running.State = 0
	tasks := []bpf.WaitsTask{running, task(t, 401, "nanosleep"), task(t, 402, "nanosleep"), task(t, 403, "epoll_pwait")}
	e := env(nil, nil, map[uint32]uint64{401: 999 * nsSec, 402: 990 * nsSec, 403: 900 * nsSec})
	e.listCap = 1
	w := buildWaits(tasks, e)
	if w.Threads != 4 || w.BlockedTotal != 2 || len(w.Blocked) != 1 {
		t.Fatalf("threads %d blocked %d listed %d, want 4, 2 (1s is under 5s), 1", w.Threads, w.BlockedTotal, len(w.Blocked))
	}
	if b := w.Blocked[0]; b.TID != 403 || b.Kind != WaitKindPoll || b.WaitedNs != 100*nsSec || b.SinceAttach {
		t.Errorf("the longest first: %+v", b)
	}
}

// A socket wait says which way it goes; a disk wait names its device.
func TestWaitsSocketAndDisk(t *testing.T) {
	e := env(nil, nil, nil)
	e.fd = func(fd int) (uint32, string) {
		if fd == 3 {
			return bpf.FdClassFile, "259:1"
		}
		return bpf.FdClassSocket, ""
	}
	disk := task(t, 501, "pread64", 3)
	disk.State = bpf.TaskUninterruptible
	disk.Flags = bpf.WaitsFlagIOWait
	w := buildWaits([]bpf.WaitsTask{task(t, 500, "connect", 4), disk}, e)
	got := map[int]BlockedThread{}
	for _, b := range w.Blocked {
		got[b.TID] = b
	}
	if b := got[500]; b.Kind != WaitKindSocket || b.Direction != "connect" {
		t.Errorf("connect: %+v", b)
	}
	if b := got[501]; b.Kind != WaitKindDisk || b.Device != "259:1" || b.FDClass != "file" || !b.IOWait || !b.Uninterruptible {
		t.Errorf("disk: %+v", b)
	}
}

// Which libc a stack went through is read from its modules, or from a name
// only one libc has; nothing else counts as evidence.
func TestLibcOf(t *testing.T) {
	cases := []struct {
		name  string
		stack []WaitFrame
		want  libcKind
	}{
		{"Alpine's musl", []WaitFrame{{Module: "/lib/ld-musl-aarch64.so.1"}}, libcMusl},
		{"musl through its libc link", []WaitFrame{{Module: "/lib/libc.musl-x86_64.so.1"}}, libcMusl},
		{"a distribution's musl, named libc.so", []WaitFrame{{Module: "/usr/lib/musl/lib/libc.so"}}, libcMusl},
		{"glibc", []WaitFrame{{Module: "/usr/lib/aarch64-linux-gnu/libc.so.6"}}, libcGlibc},
		{"glibc before 2.34", []WaitFrame{{Module: "/lib/x86_64-linux-gnu/libpthread-2.31.so"}}, libcGlibc},
		{"a static musl binary", []WaitFrame{{Module: "/app/srv"}, {Func: "__timedwait_cp", Module: "/app/srv"}}, libcMusl},
		{"a static glibc binary", []WaitFrame{{Func: "__lll_lock_wait", Module: "/app/srv"}}, libcGlibc},
		{"nothing either has", []WaitFrame{{Func: "pthread_mutex_lock", Module: "/app/srv"}, {Func: "main", Module: "/app/srv"}}, libcUnknown},
		{"glibc's libc.so is a linker script, never mapped", []WaitFrame{{Module: "/usr/lib/libc.so"}}, libcUnknown},
	}
	for _, c := range cases {
		if got := libcOf(c.stack); got != c.want {
			t.Errorf("%s: %d, want %d", c.name, got, c.want)
		}
	}
}

// musl keeps a mutex's owner in its word, and only for the kinds that need
// one: the type before the word says which (#244).
func TestWaitsMuslOwner(t *testing.T) {
	musl := []WaitFrame{{Module: "/lib/ld-musl-aarch64.so.1"}, {Module: "/lib/ld-musl-aarch64.so.1"},
		{Func: "pthread_mutex_timedlock", Module: "/lib/ld-musl-aarch64.so.1"}, {Func: "app", Module: "/app"}}
	one := func(stk []WaitFrame, m mem) WaitLock {
		t.Helper()
		e := env(map[uint32][]WaitFrame{301: stk, 302: frames("nanosleep")}, m, nil)
		w := buildWaits([]bpf.WaitsTask{task(t, 301, "futex", 0x10, 128, 0x80000000|302), task(t, 302, "nanosleep")}, e)
		if len(w.Locks) != 1 || w.Locks[0].Flavor != LockFlavorMutex {
			t.Fatalf("locks: %+v", w.Locks)
		}
		return w.Locks[0]
	}
	cases := []struct {
		name  string
		stk   []WaitFrame
		m     mem
		owner int
		why   OwnerUnknown
	}{
		{"errorcheck: the word holds the owner, the waiters bit above it", musl, mem{0x0c: 2, 0x10: 0x80000000 | 302}, 302, OwnerKnown},
		{"recursive, process-shared", musl, mem{0x0c: 1 | 128, 0x10: 302}, 302, OwnerKnown},
		{"robust normal records its owner too", musl, mem{0x0c: 4, 0x10: 302}, 302, OwnerKnown},
		{"a normal mutex stores EBUSY, never a tid", musl, mem{0x0c: 0, 0x10: 0x80000000 | 16}, 0, OwnerNotRecorded},
		{"a process-shared normal mutex records none either", musl, mem{0x0c: 128, 0x10: 16}, 0, OwnerNotRecorded},
		{"an owner not a live thread", musl, mem{0x0c: 6, 0x10: 999}, 0, OwnerStaleTID},
		{"an owner that exited holding it: musl leaves the died bit, no tid", musl, mem{0x0c: 2, 0x10: 0xc0000000}, 0, OwnerStaleTID},
		{"a type musl never writes: not a musl mutex", musl, mem{0x0c: 0xdead, 0x10: 302}, 0, OwnerNotRecognized},
		{"the type unreadable", musl, mem{0x10: 302}, 0, OwnerMemoryUnreadable},
		// glibc's layout read here would take 0x18 as the owner.
		{"glibc's owner field is never read in a musl mutex", musl, mem{0x0c: 0, 0x10: 16, 0x18: 302}, 0, OwnerNotRecorded},
		{"a libc the stack does not name", []WaitFrame{{Func: "pthread_mutex_lock", Module: "/app/srv"}}, mem{0x0c: 2, 0x10: 302, 0x18: 302}, 0, OwnerNotRecognized},
	}
	for _, c := range cases {
		if l := one(c.stk, c.m); l.OwnerTID != c.owner || l.Unknown != c.why {
			t.Errorf("%s: owner %d %q, want %d %q", c.name, l.OwnerTID, l.Unknown, c.owner, c.why)
		}
	}
}

// The call site is past libc, a static binary's libc, the Go runtime and sync.
func TestWaitCallSite(t *testing.T) {
	for _, tc := range []struct {
		stack []WaitFrame
		want  string
	}{
		{[]WaitFrame{{Func: "__lll_lock_wait", Module: "/usr/lib/libc.so.6"}, {Func: "take", Module: "app"}, {Func: "main", Module: "app"}}, "take"},
		{[]WaitFrame{{Func: "pthread_mutex_lock", Module: "app"}, {Func: "take", Module: "app"}}, "take"},
		{[]WaitFrame{{Func: "runtime.futex"}, {Func: "sync.(*Mutex).Lock"}, {Func: "main.work"}}, "main.work"},
		{[]WaitFrame{{Func: "runtime.futex"}, {Func: "runtime.mcall"}}, ""},
		{nil, ""},
	} {
		got, ok := WaitCallSite(tc.stack)
		if got.Func != tc.want || ok != (tc.want != "") {
			t.Errorf("%v = %q %v, want %q", tc.stack, got.Func, ok, tc.want)
		}
	}
}
