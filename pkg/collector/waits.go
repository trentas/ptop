package collector

import (
	"sort"
	"strings"
	"time"

	"github.com/trentas/ptop/internal/bpf"
)

// WaitsDefaultThreshold is how long a thread must have been asleep to count
// as blocked in a waits snapshot (#244).
const WaitsDefaultThreshold = 5 * time.Second

// The futex commands a snapshot reads (linux/futex.h). The private and
// realtime-clock flags are masked off first.
const (
	futexFlagsMask     = 128 | 256 // FUTEX_PRIVATE_FLAG | FUTEX_CLOCK_REALTIME
	futexCmdWait       = 0
	futexCmdLockPI     = 6
	futexCmdWaitBitset = 9
	futexCmdRequeuePI  = 11 // FUTEX_WAIT_REQUEUE_PI: a condition wait that ends on a PI mutex
	futexCmdLockPI2    = 13
	futexTIDMask       = 0x3fffffff // FUTEX_TID_MASK: the owner's tid in a PI word, and in a musl mutex that records one
	// musl's _m_type: the kind (normal 0, recursive 1, errorcheck 2), robust
	// 4, priority inheritance 8, process-shared 128.
	muslMutexKindBits = 15
	muslMutexTypeBits = 15 | 128
	muslOwnerDied     = 0x40000000 // in _m_lock: its owner exited holding it
)

// waitsEnv is everything buildWaits reads besides the iterator's records, as
// functions, so a test plants each answer.
type waitsEnv struct {
	threshold uint64
	listCap   int
	table     []string
	asleep    bpf.ThreadsAsleep
	// outer maps a tid inside the target's namespace to ptop's.
	outer func(inner uint32) int
	// stack is the thread's user stack, leaf first; nil when the target's
	// memory is unreadable.
	stack func(t bpf.WaitsTask) []WaitFrame
	// readU32 reads one word of the target's memory.
	readU32 func(addr uint64) (uint32, bool)
	// fd is the class of one of the target's fds and, for a file, its device.
	fd          func(fd int) (class uint32, device string)
	memReadable bool
	memErr      string
	// sockets is the target's TCP sockets, nil when they were not read, and
	// socketsErr why; jiffyNs is a kernel tick's length, 0 when not known.
	sockets    *waitSockets
	socketsErr string
	jiffyNs    float64
}

// waitsStackKey is one wait: a thread's registers while it sleeps.
type waitsStackKey struct {
	pc, sp, fp, lr uint64
	nr             int32
}

func stackKeyOf(t bpf.WaitsTask) waitsStackKey {
	return waitsStackKey{pc: t.PC, sp: t.SP, fp: t.FP, lr: t.LR, nr: t.Nr}
}

// waitInfo is one asleep thread, classified.
type waitInfo struct {
	task        bpf.WaitsTask
	waited      uint64
	sinceAttach bool
	kind        WaitKind
	syscall     string
	fdClass     uint32
	direction   string
	device      string
	stack       []WaitFrame
	// A socket wait on a TCP socket: the socket.
	sock    *WaitSocket
	sockIno uint64
	// A futex wait on one word: its address, and what the stack says it is.
	uaddr   uint64
	flavor  LockFlavor
	libc    libcKind // whose pthread_mutex_t the word is in, from the stack
	futexOp uint64
	unknown OwnerUnknown // when the stack already says there is no owner to read
}

// buildWaits turns one iterator pass into a snapshot.
func buildWaits(tasks []bpf.WaitsTask, env waitsEnv) Waits {
	w := Waits{ThresholdNs: env.threshold, Threads: len(tasks)}
	w.Coverage = WaitsCoverage{MemoryReadable: env.memReadable, MemoryError: env.memErr,
		SocketsRead: env.sockets != nil, SocketsError: env.socketsErr}

	live := make(map[uint32]bool, len(tasks))
	byTID := make(map[uint32]bpf.WaitsTask, len(tasks))
	for _, t := range tasks {
		live[t.TID] = true
		byTID[t.TID] = t
	}

	// Every asleep thread is classified lazily: the blocked ones, and the
	// owners a chain reaches.
	infos := map[uint32]*waitInfo{}
	classify := func(t bpf.WaitsTask) *waitInfo {
		if wi, ok := infos[t.TID]; ok {
			return wi
		}
		wi := classifyWait(t, env)
		infos[t.TID] = wi
		return wi
	}

	var blocked []*waitInfo
	for _, t := range tasks {
		if !t.Asleep() {
			continue
		}
		waited, since := waitedFor(t.TID, env.asleep)
		if waited < env.threshold {
			continue
		}
		wi := classify(t)
		wi.waited, wi.sinceAttach = waited, since
		blocked = append(blocked, wi)
	}

	// The futex words the blocked threads wait on, and their owners.
	type lockRec struct {
		uaddr   uint64
		flavor  LockFlavor
		owner   uint32 // inner tid; 0 unknown
		unknown OwnerUnknown
		waiters []uint32
	}
	locks := map[uint64]*lockRec{}
	var lockOrder []uint64
	for _, wi := range blocked {
		if wi.uaddr == 0 {
			continue
		}
		lr, ok := locks[wi.uaddr]
		if !ok {
			lr = &lockRec{uaddr: wi.uaddr, unknown: OwnerNotRecognized}
			locks[wi.uaddr] = lr
			lockOrder = append(lockOrder, wi.uaddr)
		}
		lr.waiters = append(lr.waiters, wi.task.TID)
		if lr.owner != 0 {
			continue
		}
		owner, flavor, why := futexOwner(wi, live, env)
		if lr.flavor == LockFlavorUnknown || owner != 0 {
			lr.flavor = flavor
		}
		if owner != 0 {
			lr.owner, lr.unknown = owner, OwnerKnown
		} else if lr.unknown == OwnerNotRecognized || why == OwnerMemoryUnreadable {
			lr.unknown = why
		}
	}

	// Who waits on whom: an edge only where the owner is known.
	edge := map[uint32]uint32{}     // waiter → owner
	edgeLock := map[uint32]uint64{} // waiter → the word
	for _, wi := range blocked {
		if lr := locks[wi.uaddr]; wi.uaddr != 0 && lr.owner != 0 {
			edge[wi.task.TID] = lr.owner
			edgeLock[wi.task.TID] = wi.uaddr
		}
	}

	// Lock ids: known owners first, then the most waited on.
	sort.SliceStable(lockOrder, func(i, j int) bool {
		a, b := locks[lockOrder[i]], locks[lockOrder[j]]
		if (a.owner != 0) != (b.owner != 0) {
			return a.owner != 0
		}
		return len(a.waiters) > len(b.waiters)
	})
	lockID := make(map[uint64]int, len(lockOrder))
	for i, ua := range lockOrder {
		lockID[ua] = i + 1
	}
	outer := func(inner uint32) int {
		if env.outer == nil {
			return int(inner)
		}
		return env.outer(inner)
	}
	name := func(inner uint32) string { return byTID[inner].Name() }

	// Cycles: follow each edge chain; one that comes back to a thread on it
	// is a deadlock, reported once (keyed by its smallest tid).
	seenCycle := map[uint32]bool{}
	inCycle := map[uint32]bool{}
	for _, wi := range blocked {
		start := wi.task.TID
		if _, ok := edge[start]; !ok {
			continue
		}
		pos := map[uint32]int{}
		var path []uint32
		for cur, ok := start, true; ok; cur, ok = next(edge, cur) {
			if i, again := pos[cur]; again {
				cyc := path[i:]
				min := cyc[0]
				for _, c := range cyc {
					if c < min {
						min = c
					}
				}
				for _, c := range cyc {
					inCycle[c] = true
				}
				if !seenCycle[min] {
					seenCycle[min] = true
					var wc WaitCycle
					for _, c := range cyc {
						wc.Edges = append(wc.Edges, WaitEdge{TID: outer(c), Name: name(c), LockID: lockID[edgeLock[c]], OwnerTID: outer(edge[c])})
					}
					w.Cycles = append(w.Cycles, wc)
				}
				break
			}
			pos[cur] = len(path)
			path = append(path, cur)
		}
	}

	// Roots: where each chain of known owners ends, with the blocked threads
	// behind it. A thread in a cycle has no root.
	behind := map[uint32]int{}
	for _, wi := range blocked {
		start := wi.task.TID
		if _, ok := edge[start]; !ok || inCycle[start] {
			continue
		}
		cur := start
		seen := map[uint32]bool{}
		for {
			nxt, ok := edge[cur]
			if !ok || seen[nxt] {
				break
			}
			seen[cur] = true
			cur = nxt
		}
		if !inCycle[cur] {
			behind[cur]++
		}
	}
	for tid, n := range behind {
		r := RootWait{TID: outer(tid), Name: name(tid), Behind: n}
		t, ok := byTID[tid]
		switch {
		case !ok:
		case !t.Asleep():
			r.Running = true
		default:
			wi := classify(t)
			r.Kind, r.Syscall, r.Stack = wi.kind, wi.syscall, wi.stack
			r.WaitedNs, r.SinceAttach = waitedFor(tid, env.asleep)
		}
		w.Roots = append(w.Roots, r)
	}
	sort.Slice(w.Roots, func(i, j int) bool {
		if w.Roots[i].Behind != w.Roots[j].Behind {
			return w.Roots[i].Behind > w.Roots[j].Behind
		}
		return w.Roots[i].TID < w.Roots[j].TID
	})

	// The lists, cut.
	sort.SliceStable(blocked, func(i, j int) bool {
		if blocked[i].waited != blocked[j].waited {
			return blocked[i].waited > blocked[j].waited
		}
		return blocked[i].task.TID < blocked[j].task.TID
	})
	w.BlockedTotal = len(blocked)
	for _, wi := range blocked {
		if env.listCap > 0 && len(w.Blocked) >= env.listCap {
			break
		}
		bt := BlockedThread{
			TID: outer(wi.task.TID), Name: wi.task.Name(), WaitedNs: wi.waited, SinceAttach: wi.sinceAttach,
			Kind: wi.kind, Syscall: wi.syscall, FDClass: waitFDClassName(wi.fdClass), Direction: wi.direction,
			Device: wi.device, Uninterruptible: wi.task.State&bpf.TaskUninterruptible != 0,
			Stopped: wi.task.State&(bpf.TaskStopped|bpf.TaskTraced) != 0, IOWait: wi.task.Flags&bpf.WaitsFlagIOWait != 0,
			LockID: lockID[wi.uaddr], Socket: wi.sock, Stack: wi.stack,
		}
		w.Blocked = append(w.Blocked, bt)
	}
	if env.sockets != nil {
		threads := map[uint64][]int{}
		for _, wi := range blocked {
			if wi.sock != nil {
				threads[wi.sockIno] = append(threads[wi.sockIno], outer(wi.task.TID))
			}
		}
		w.Pending, w.PendingTotal = env.sockets.pending(env.threshold, env.listCap, env.jiffyNs, threads)
	}
	w.LocksTotal = len(lockOrder)
	for _, ua := range lockOrder {
		if env.listCap > 0 && len(w.Locks) >= env.listCap {
			break
		}
		lr := locks[ua]
		wl := WaitLock{ID: lockID[ua], Flavor: lr.flavor, Unknown: lr.unknown}
		if lr.owner != 0 {
			wl.OwnerTID = outer(lr.owner)
		}
		for _, t := range lr.waiters {
			wl.Waiters = append(wl.Waiters, outer(t))
		}
		w.Locks = append(w.Locks, wl)
	}
	if env.listCap > 0 && len(w.Roots) > env.listCap {
		w.Roots = w.Roots[:env.listCap]
	}
	return w
}

func next(edge map[uint32]uint32, cur uint32) (uint32, bool) {
	n, ok := edge[cur]
	return n, ok
}

// waitedFor is how long the thread has been asleep: exact when the threads
// tracer saw it go to sleep, a lower bound (the time since the tracer
// attached) when it has not switched out since. A thread the tracer knows
// with no open asleep interval changed state between the two reads: 0.
func waitedFor(tid uint32, a bpf.ThreadsAsleep) (uint64, bool) {
	if since, ok := a.Since[tid]; ok {
		if a.At > since {
			return a.At - since, false
		}
		return 0, false
	}
	if a.Known[tid] {
		return 0, false
	}
	if a.At > a.AttachedAt {
		return a.At - a.AttachedAt, true
	}
	return 0, true
}

// classifyWait says what an asleep thread waits on: the offcpu reason first
// (#228), then, for a futex wait, what its stack says the word is.
func classifyWait(t bpf.WaitsTask, env waitsEnv) *waitInfo {
	wi := &waitInfo{task: t}
	if env.stack != nil {
		wi.stack = env.stack(t)
	}
	iowait := t.Flags&bpf.WaitsFlagIOWait != 0
	unint := t.State&bpf.TaskUninterruptible != 0
	stopped := t.State&(bpf.TaskStopped|bpf.TaskTraced) != 0
	if t.Nr >= 0 {
		wi.syscall = syscallName(uint32(t.Nr), env.table)
	}
	if env.fd != nil && fdFirstArg(wi.syscall) {
		wi.fdClass, wi.device = env.fd(int(int32(t.Args[0])))
	}
	switch offCPUReason(wi.syscall, wi.fdClass, iowait, unint, stopped) {
	case OffCPULock:
		wi.kind = WaitKindFutexUnclassified
		classifyFutex(wi)
	case OffCPUNet:
		wi.kind = WaitKindSocket
		wi.direction = socketDirection(wi.syscall)
		if env.sockets != nil && fdFirstArg(wi.syscall) {
			if s, ok := env.sockets.fd(int(int32(t.Args[0]))); ok {
				ws := env.sockets.waitSocketOf(s, env.jiffyNs)
				wi.sock, wi.sockIno = &ws, s.Ino
			}
		}
	case OffCPUPoll:
		wi.kind = WaitKindPoll
	case OffCPUDisk:
		wi.kind = WaitKindDisk
	case OffCPUSleep:
		wi.kind = WaitKindSleep
	case OffCPUFault:
		wi.kind = WaitKindFault
	default:
		wi.kind = WaitKindOther
	}
	if wi.kind != WaitKindDisk {
		wi.device = ""
	}
	return wi
}

// classifyFutex reads a futex wait: the word from the call's arguments, and
// what the word is from the stack.
func classifyFutex(wi *waitInfo) {
	t := wi.task
	switch wi.syscall {
	case "futex":
		wi.futexOp = t.Args[1] &^ futexFlagsMask
		switch wi.futexOp {
		case futexCmdLockPI, futexCmdLockPI2:
			// The word holds its owner: no stack needed to say what it is.
			wi.uaddr, wi.flavor, wi.kind = t.Args[0], LockFlavorPI, WaitKindLock
			return
		case futexCmdWait, futexCmdWaitBitset, futexCmdRequeuePI:
			wi.uaddr = t.Args[0]
		}
	case "futex_wait":
		wi.uaddr = t.Args[0]
	}
	flavor, kind, why := futexFlavor(wi.stack)
	wi.flavor, wi.kind, wi.unknown = flavor, kind, why
	wi.libc = libcOf(wi.stack)
}

// libcKind is the C library a futex wait went through.
type libcKind int

const (
	libcUnknown libcKind = iota
	libcGlibc
	libcMusl
)

// libcOf says which libc a stack went through, on evidence only: the module a
// frame is in, or a function only one of them has. The two lay a mutex out
// differently, so a wrong guess would read another field as the owner, and a
// wrong owner names an innocent thread.
func libcOf(stack []WaitFrame) libcKind {
	for _, f := range stack {
		if l := libcModule(f.Module); l != libcUnknown {
			return l
		}
		// A static binary has no libc module: its internal names say.
		switch f.Func {
		case "__timedwait_cp", "__timedwait", "__syscall_cp_c", "__syscall_cp_asm", "__futexwait":
			return libcMusl
		case "__lll_lock_wait", "__lll_lock_wait_private", "__futex_abstimed_wait_common",
			"__futex_abstimed_wait_common64", "__pthread_mutex_lock_full", "___pthread_mutex_lock":
			return libcGlibc
		}
	}
	return libcUnknown
}

// libcModule says which libc a mapped file is, by its name.
func libcModule(m string) libcKind {
	if i := strings.LastIndexByte(m, '/'); i >= 0 {
		if strings.Contains(m[:i+1], "/musl/") {
			return libcMusl
		}
		m = m[i+1:]
	}
	switch {
	case strings.HasPrefix(m, "ld-musl-"), strings.HasPrefix(m, "libc.musl-"):
		return libcMusl
	case strings.HasPrefix(m, "libc.so."), strings.HasPrefix(m, "libc-2."), strings.HasPrefix(m, "libpthread"):
		return libcGlibc
	}
	return libcUnknown
}

// futexFlavor names a futex wait by the first frame, from the leaf, that is a
// primitive this knows. Nothing named: futex_unclassified, and why.
func futexFlavor(stack []WaitFrame) (LockFlavor, WaitKind, OwnerUnknown) {
	goRuntime := false
	for _, f := range stack {
		fn := f.Func
		// runtime.futex is the syscall itself, and only futexsleep waits
		// through it. On x86 it is frameless and saves no frame pointer, so
		// a frame-pointer walk goes from it straight to futexsleep's caller.
		if fn == "runtime.futexsleep" || fn == "runtime.futex" {
			goRuntime = true
			continue
		}
		if goRuntime {
			switch fn {
			case "runtime.lock2", "runtime.lockWithRank", "runtime.lock", "runtime.lockSlow":
				return LockFlavorGoRuntime, WaitKindLock, OwnerRuntimeLock
			case "runtime.notesleep", "runtime.notetsleep", "runtime.notetsleep_internal", "runtime.notetsleepg":
				return LockFlavorGoRuntime, WaitKindCondition, OwnerRuntimeLock
			}
			continue
		}
		if flavor, kind, ok := libcPrimitive(fn); ok {
			why := OwnerKnown
			switch flavor {
			case LockFlavorCondition:
				why = OwnerNotALock
			case LockFlavorRWLock, LockFlavorInternal, LockFlavorUnknown:
				why = OwnerNotRecorded
			}
			return flavor, kind, why
		}
	}
	if goRuntime {
		return LockFlavorGoRuntime, WaitKindFutexUnclassified, OwnerRuntimeLock
	}
	if len(stack) == 0 || stack[0].Func == "" {
		return LockFlavorUnknown, WaitKindFutexUnclassified, OwnerUnsymbolized
	}
	return LockFlavorUnknown, WaitKindFutexUnclassified, OwnerNotRecognized
}

// libcPrimitive names a libc function a futex wait goes through: glibc's and
// musl's public entry points, which a stripped libc still exports, and the
// internal names an unstripped one adds.
func libcPrimitive(fn string) (LockFlavor, WaitKind, bool) {
	if fn == "" {
		return 0, 0, false
	}
	if i := strings.IndexByte(fn, '@'); i >= 0 {
		fn = fn[:i]
	}
	n := strings.TrimLeft(fn, "_")
	switch {
	case n == "lll_lock_wait_private":
		return LockFlavorInternal, WaitKindLock, true
	case n == "lll_lock_wait", strings.HasPrefix(n, "pthread_mutex_"):
		return LockFlavorMutex, WaitKindLock, true
	case strings.HasPrefix(n, "pthread_rwlock_"):
		return LockFlavorRWLock, WaitKindLock, true
	case strings.HasPrefix(n, "pthread_once"):
		return LockFlavorUnknown, WaitKindLock, true
	case strings.HasPrefix(n, "pthread_cond_"),
		strings.HasPrefix(n, "pthread_barrier_"),
		strings.HasPrefix(n, "pthread_join"),
		strings.HasPrefix(n, "pthread_clockjoin"),
		strings.HasPrefix(n, "pthread_timedjoin"),
		strings.HasPrefix(n, "sem_"),
		strings.HasPrefix(n, "new_sem_wait"),
		strings.HasPrefix(n, "old_sem_wait"):
		return LockFlavorCondition, WaitKindCondition, true
	}
	return 0, 0, false
}

// futexOwner reads the owner of the word a thread waits on, and accepts it
// only when the word's kind records one and the id is a live thread of the
// target other than the waiter. Otherwise 0, and why.
func futexOwner(wi *waitInfo, live map[uint32]bool, env waitsEnv) (uint32, LockFlavor, OwnerUnknown) {
	switch wi.flavor {
	case LockFlavorPI, LockFlavorMutex:
	default:
		return 0, wi.flavor, wi.unknown
	}
	if !env.memReadable || env.readU32 == nil {
		return 0, wi.flavor, OwnerMemoryUnreadable
	}
	word, ok := env.readU32(wi.uaddr)
	if !ok {
		return 0, wi.flavor, OwnerMemoryUnreadable
	}
	var owner uint32
	switch {
	case wi.flavor == LockFlavorPI:
		owner = word & futexTIDMask
	case word == 0:
		return 0, wi.flavor, OwnerNotRecorded
	case wi.libc == libcGlibc:
		// glibc's pthread_mutex_t: __lock, __count, __owner. The waiter's
		// stack went through pthread_mutex_*, so the word is __lock and
		// __owner is 8 bytes on, on every 64-bit layout since 2.17.
		o, ok := env.readU32(wi.uaddr + 8)
		if !ok {
			return 0, wi.flavor, OwnerMemoryUnreadable
		}
		owner = o
	case wi.libc == libcMusl:
		// musl's pthread_mutex_t: _m_type, _m_lock, _m_waiters… The word
		// is _m_lock, and _m_type is the 4 bytes before it. A normal
		// mutex stores EBUSY in the word, never a tid. A recursive,
		// errorcheck or robust one stores its owner's tid in the low 30
		// bits, and bit 31 says it has waiters. A thread that exits holding
		// one leaves bit 30 and no tid (pthread_exit walks every such
		// mutex the thread holds, robust or not).
		typ, ok := env.readU32(wi.uaddr - 4)
		if !ok {
			return 0, wi.flavor, OwnerMemoryUnreadable
		}
		switch {
		case typ&^muslMutexTypeBits != 0:
			// Not a type musl writes: the word is not in a musl mutex.
			return 0, wi.flavor, OwnerNotRecognized
		case typ&muslMutexKindBits == 0:
			return 0, wi.flavor, OwnerNotRecorded
		}
		owner = word & futexTIDMask
		if owner == 0 && word&muslOwnerDied != 0 {
			return 0, wi.flavor, OwnerStaleTID
		}
	default:
		// A mutex in a libc the stack does not name: its layout is unknown.
		return 0, wi.flavor, OwnerNotRecognized
	}
	switch {
	case owner == 0:
		return 0, wi.flavor, OwnerNotRecorded
	case !live[owner]:
		return 0, wi.flavor, OwnerStaleTID
	}
	// The waiter itself is an owner too: a normal mutex taken twice by one
	// thread, a deadlock of one.
	return owner, wi.flavor, OwnerKnown
}

// fdFirstArg is the calls whose first argument is the fd they wait on.
func fdFirstArg(name string) bool {
	if isReadWrite(name) {
		return true
	}
	switch name {
	case "accept", "accept4", "connect", "recvfrom", "recvmsg", "recvmmsg", "sendto", "sendmsg", "sendmmsg",
		"fsync", "fdatasync", "sync_file_range", "syncfs":
		return true
	}
	return false
}

// socketDirection is which way a socket wait goes.
func socketDirection(name string) string {
	switch name {
	case "accept", "accept4":
		return "accept"
	case "connect":
		return "connect"
	case "write", "writev", "pwrite64", "pwritev", "pwritev2", "sendto", "sendmsg", "sendmmsg":
		return "write"
	case "read", "readv", "pread64", "preadv", "preadv2", "recvfrom", "recvmsg", "recvmmsg":
		return "read"
	}
	return ""
}

// unwindFrames is the return addresses of a frame-pointer walk, leaf first:
// the pc, then on arm64 the link register (a leaf function keeps its return
// address there, not in a frame record), then each frame record's saved
// return address. A record is {saved fp, return address} at fp on both
// architectures. The walk stops at a null, misaligned or non-increasing fp,
// or a read that fails.
func unwindFrames(pc, fp, lr uint64, read func(addr uint64) (uint64, uint64, bool), max int) []uint64 {
	out := []uint64{pc}
	if lr != 0 && lr != pc {
		out = append(out, lr)
	}
	for len(out) < max && fp != 0 && fp&7 == 0 {
		nextFP, ret, ok := read(fp)
		if !ok || ret == 0 {
			break
		}
		if ret != out[len(out)-1] {
			out = append(out, ret)
		}
		if nextFP <= fp {
			break
		}
		fp = nextFP
	}
	return out
}

func waitFDClassName(c uint32) string {
	if c == 0 {
		return ""
	}
	return bpf.FdClassName(c)
}

// WaitCallSite is the frame that says where a blocked thread waits: the first
// from the leaf that is not the wait's machinery, by the rules that name a
// contended lock and an off-CPU site. false when the stack holds nothing else:
// a parked runtime thread, or a stack that was not read.
func WaitCallSite(stack []WaitFrame) (WaitFrame, bool) {
	for _, f := range stack {
		if isLoaderModule(f.Module) || isLockInfraFunc(f.Func) || isOffCPUInfraFunc(f.Func) {
			continue
		}
		if _, _, ok := libcPrimitive(f.Func); ok {
			continue // a static binary's libc is in no module of its own
		}
		return f, true
	}
	return WaitFrame{}, false
}
