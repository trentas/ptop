//go:build linux && ebpf

package main

import (
	"bufio"
	_ "embed"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/trentas/ptop/pkg/collector"
)

// ─── waits: the threads blocked right now, and who holds what (#244) ────────

//go:embed testdata/waits.c
var waitsSource []byte

// What waits.c plants, passed to it as -D defines.
const (
	waitsConvoy = 8 // threads behind the convoy's mutex
	waitsPool   = 3 // threads idle on one condition variable
)

// waitsThreshold is the case's threshold: every planted wait outlasts it
// long before the case reads, and the one that begins after the attach is
// listed after a second.
const waitsThreshold = time.Second

// waitsSlack bounds what a duration may miss by: a snapshot's time is taken
// after its threads are classified, and the planted thread prints its tid
// before it sleeps.
const waitsSlack = 150 * time.Millisecond

// waitsTarget is a planted program and the tids it printed, by role.
type waitsTarget struct {
	cmd   *exec.Cmd
	stdin interface{ Write([]byte) (int, error) }
	lines chan string
	roles map[string][]int
}

func startWaitsTarget(bin string, args ...string) (*waitsTarget, error) {
	cmd := exec.Command(bin, args...)
	cmd.Stderr = os.Stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	t := &waitsTarget{cmd: cmd, stdin: stdin, lines: make(chan string, 64), roles: map[string][]int{}}
	go func() {
		sc := bufio.NewScanner(stdout)
		for sc.Scan() {
			t.lines <- sc.Text()
		}
		close(t.lines)
	}()
	if err := t.until("ready"); err != nil {
		t.stop()
		return nil, err
	}
	return t, nil
}

// until reads role lines up to want.
func (t *waitsTarget) until(want string) error {
	timeout := time.After(10 * time.Second)
	for {
		select {
		case l, ok := <-t.lines:
			if !ok {
				return fmt.Errorf("the program exited before %q (its stderr says why)", want)
			}
			if l == want {
				return nil
			}
			f := strings.Fields(l)
			if len(f) != 2 {
				return fmt.Errorf("the program said %q", l)
			}
			tid, err := strconv.Atoi(f[1])
			if err != nil {
				return fmt.Errorf("the program said %q", l)
			}
			t.roles[f[0]] = append(t.roles[f[0]], tid)
			if want == f[0] {
				return nil
			}
		case <-timeout:
			return fmt.Errorf("the program did not say %q within 10s", want)
		}
	}
}

func (t *waitsTarget) one(role string) int {
	if ids := t.roles[role]; len(ids) == 1 {
		return ids[0]
	}
	return 0
}

func (t *waitsTarget) stop() {
	_ = t.cmd.Process.Kill()
	_ = t.cmd.Wait()
}

// waitsReading waits for a snapshot taken after `after` in which ok holds,
// and returns the last one taken either way.
func waitsReading(gat *gather, after time.Time, bound time.Duration, ok func(collector.Waits) bool) (collector.Waits, bool) {
	var last collector.Waits
	found := gat.waitFor(bound, func(v any) bool {
		w, isWaits := v.(collector.Waits)
		if !isWaits || w.Timestamp.Before(after) {
			return false
		}
		last = w
		return ok(w)
	})
	if !found {
		// The last snapshot seen, so a miss prints what was there.
		gat.mu.Lock()
		for _, v := range gat.vals {
			if w, isWaits := v.(collector.Waits); isWaits {
				last = w
			}
		}
		gat.mu.Unlock()
	}
	return last, found
}

// waitsIndex is a snapshot by tid and lock id.
type waitsIndex struct {
	blocked map[int]collector.BlockedThread
	locks   map[int]collector.WaitLock
	roots   map[int]collector.RootWait
}

func indexWaits(w collector.Waits) waitsIndex {
	x := waitsIndex{blocked: map[int]collector.BlockedThread{}, locks: map[int]collector.WaitLock{}, roots: map[int]collector.RootWait{}}
	for _, b := range w.Blocked {
		x.blocked[b.TID] = b
	}
	for _, l := range w.Locks {
		x.locks[l.ID] = l
	}
	for _, r := range w.Roots {
		x.roots[r.TID] = r
	}
	return x
}

func (x waitsIndex) lockOf(tid int) (collector.WaitLock, bool) {
	b, ok := x.blocked[tid]
	if !ok || b.LockID == 0 {
		return collector.WaitLock{}, false
	}
	l, ok := x.locks[b.LockID]
	return l, ok
}

func stackHas(stack []collector.WaitFrame, fn string) bool {
	for _, f := range stack {
		if f.Func == fn {
			return true
		}
	}
	return false
}

func lockString(l collector.WaitLock, ok bool) string {
	if !ok {
		return "no lock"
	}
	who := "owner " + strconv.Itoa(l.OwnerTID)
	if l.OwnerTID == 0 {
		who = "owner unknown: " + l.Unknown.String()
	}
	return fmt.Sprintf("%s, %s, %d waiters", l.Flavor, who, len(l.Waiters))
}

func checkWaits(g *grader, _ int) {
	dir, err := os.MkdirTemp("", "ptop-selftest-waits-")
	if err != nil {
		g.broken("waits", "a scratch directory", err)
		return
	}
	defer os.RemoveAll(dir)
	defines := []string{fmt.Sprintf("-DN_CONVOY=%d", waitsConvoy), fmt.Sprintf("-DN_POOL=%d", waitsPool)}
	bin, err := buildC(dir, "waits", waitsSource, append([]string{
		"-O1", "-g", "-pthread", "-fno-omit-frame-pointer", "-fno-optimize-sibling-calls",
	}, defines...))
	if err != nil {
		g.broken("waits", "building the planted program", err)
		return
	}
	// The same program, static and stripped: no frame of a wait names
	// anything, libc's included.
	stripped, err := buildC(dir, "waits-stripped", waitsSource, append([]string{
		"-O1", "-pthread", "-static", "-s", "-fno-omit-frame-pointer",
	}, defines...))
	if err != nil {
		g.broken("waits", "building the planted program static and stripped (libc.a: libc6-dev, glibc-static)", err)
		return
	}

	checkWaitsPlanted(g, bin)
	checkWaitsStripped(g, stripped)
	checkWaitsGo(g)
	checkWaitsSockets(g, dir)
}

// checkWaitsPlanted grades every wait waits.c plants, from one snapshot.
func checkWaitsPlanted(g *grader, bin string) {
	t, err := startWaitsTarget(bin)
	if err != nil {
		g.broken("waits", "the planted program", err)
		return
	}
	defer t.stop()
	pid := t.cmd.Process.Pid

	c := collector.NewWaitsEBPFCollector(nil)
	c.SetThreshold(waitsThreshold)
	c.SetListCap(64)
	beforeAttach := time.Now()
	gat, err := startGather(c, pid)
	if err != nil {
		g.broken("waits", "starting the waits collector", err)
		return
	}
	afterAttach := time.Now()
	defer gat.stop()

	// The one wait that begins after the attach.
	beforeGo := time.Now()
	if _, err := t.stdin.Write([]byte("g")); err != nil {
		g.broken("waits", "starting the late sleeper", err)
		return
	}
	if err := t.until("exact"); err != nil {
		g.broken("waits", "starting the late sleeper", err)
		return
	}
	afterGo := time.Now()
	exact := t.one("exact")

	var planted []int
	for _, ids := range t.roles {
		planted = append(planted, ids...)
	}
	// Every planted thread but the one that exited, each listed.
	stale := t.one("staleowner")
	w, ok := waitsReading(gat, afterGo.Add(waitsThreshold+waitsSlack), 10*time.Second, func(w collector.Waits) bool {
		x := indexWaits(w)
		for _, tid := range planted {
			if _, in := x.blocked[tid]; !in && tid != stale {
				return false
			}
		}
		return true
	})
	x := indexWaits(w)
	missing := 0
	for _, tid := range planted {
		if _, in := x.blocked[tid]; !in && tid != stale {
			missing++
		}
	}
	g.check("waits", "every planted wait is listed as blocked", ok,
		fmt.Sprintf("%d threads", len(planted)-1), fmt.Sprintf("%d missing, %d blocked in all", missing, w.BlockedTotal))
	g.check("waits", "the target's memory was read", w.Coverage.MemoryReadable, "readable", fmt.Sprintf("%v %s", w.Coverage.MemoryReadable, w.Coverage.MemoryError))

	// The deadlock: one cycle of two, each owner the other.
	a1, a2 := t.one("abba1"), t.one("abba2")
	var cyc *collector.WaitCycle
	for i := range w.Cycles {
		for _, e := range w.Cycles[i].Edges {
			if e.TID == a1 {
				cyc = &w.Cycles[i]
			}
		}
	}
	got := "no cycle"
	cycleOK := false
	if cyc != nil {
		var parts []string
		owner := map[int]int{}
		for _, e := range cyc.Edges {
			parts = append(parts, fmt.Sprintf("%d→%d", e.TID, e.OwnerTID))
			owner[e.TID] = e.OwnerTID
		}
		got = strings.Join(parts, " ")
		cycleOK = len(cyc.Edges) == 2 && owner[a1] == a2 && owner[a2] == a1
	}
	g.check("waits", "an AB/BA deadlock older than the capture is one cycle, each owner named", cycleOK,
		fmt.Sprintf("%d→%d %d→%d", a1, a2, a2, a1), got)
	g.check("waits", "the deadlocked threads' stacks reach the application function",
		stackHas(x.blocked[a1].Stack, "abba_take") && stackHas(x.blocked[a2].Stack, "abba_take"),
		"abba_take on both", fmt.Sprintf("%v / %v", stackHas(x.blocked[a1].Stack, "abba_take"), stackHas(x.blocked[a2].Stack, "abba_take")))

	// The convoy: one root, on a socket read, with every waiter behind it.
	holder := t.one("holder")
	r, isRoot := x.roots[holder]
	g.check("waits", "a convoy is one root, the holder's socket read, with every waiter behind it",
		isRoot && r.Kind == collector.WaitKindSocket && r.Syscall == "read" && r.Behind == waitsConvoy,
		fmt.Sprintf("socket read, %d behind", waitsConvoy), fmt.Sprintf("root %v: %s %s, %d behind", isRoot, r.Kind, r.Syscall, r.Behind))
	hb := x.blocked[holder]
	g.check("waits", "the holder's wait says which way and on what", hb.Direction == "read" && hb.FDClass == "socket",
		"read on a socket", fmt.Sprintf("%q on %q", hb.Direction, hb.FDClass))
	convoyOK, convoyGot := true, fmt.Sprintf("all %d", len(t.roles["convoy"]))
	for _, tid := range t.roles["convoy"] {
		l, has := x.lockOf(tid)
		if !has || l.Flavor != collector.LockFlavorMutex || l.OwnerTID != holder || len(l.Waiters) != waitsConvoy ||
			x.blocked[tid].Kind != collector.WaitKindLock || !stackHas(x.blocked[tid].Stack, "convoy_wait") {
			convoyOK, convoyGot = false, fmt.Sprintf("%d: %s, kind %s", tid, lockString(l, has), x.blocked[tid].Kind)
			break
		}
	}
	g.check("waits", "each convoy waiter waits on a mutex its holder owns, reached from its own function", convoyOK,
		fmt.Sprintf("mutex, owner %d, %d waiters, convoy_wait", holder, waitsConvoy), convoyGot)

	// Idle shapes: nothing owns a condition.
	condOK, condGot := true, fmt.Sprintf("all %d", len(t.roles["pool"])+len(t.roles["sem"]))
	for _, tid := range append(append([]int{}, t.roles["pool"]...), t.roles["sem"]...) {
		l, has := x.lockOf(tid)
		if x.blocked[tid].Kind != collector.WaitKindCondition || !has || l.Flavor != collector.LockFlavorCondition || l.Unknown != collector.OwnerNotALock {
			condOK, condGot = false, fmt.Sprintf("%d: kind %s, %s", tid, x.blocked[tid].Kind, lockString(l, has))
			break
		}
	}
	g.check("waits", "a condition-variable pool and a semaphore wait are conditions, owned by nothing", condOK,
		"condition, not_a_lock", condGot)

	// The owners a lock records, and the ones it does not.
	lockCheck := func(claim, role string, kind collector.WaitKind, flavor collector.LockFlavor, owner int, unknown collector.OwnerUnknown) {
		tid := t.one(role)
		l, has := x.lockOf(tid)
		b := x.blocked[tid]
		want := lockString(collector.WaitLock{Flavor: flavor, OwnerTID: owner, Unknown: unknown, Waiters: []int{tid}}, true)
		g.check("waits", claim, has && b.Kind == kind && l.Flavor == flavor && l.OwnerTID == owner && l.Unknown == unknown,
			fmt.Sprintf("%s: %s", kind, want), fmt.Sprintf("%s: %s", b.Kind, lockString(l, has)))
	}
	lockCheck("a priority-inheritance mutex names its owner from the word", "piwaiter",
		collector.WaitKindLock, collector.LockFlavorPI, t.one("piholder"), collector.OwnerKnown)
	lockCheck("an rwlock a reader holds records no owner", "writer",
		collector.WaitKindLock, collector.LockFlavorRWLock, 0, collector.OwnerNotRecorded)
	lockCheck("a stdio stream's lock is libc-internal and records no tid", "filewaiter",
		collector.WaitKindLock, collector.LockFlavorInternal, 0, collector.OwnerNotRecorded)
	lockCheck("a mutex whose owner exited holding it names no thread", "stale",
		collector.WaitKindLock, collector.LockFlavorMutex, 0, collector.OwnerStaleTID)
	lockCheck("a raw futex no primitive owns is unclassified", "raw",
		collector.WaitKindFutexUnclassified, collector.LockFlavorUnknown, 0, collector.OwnerNotRecognized)

	self := t.one("self")
	selfOK := false
	for _, c := range w.Cycles {
		if len(c.Edges) == 1 && c.Edges[0].TID == self && c.Edges[0].OwnerTID == self {
			selfOK = true
		}
	}
	g.check("waits", "a mutex its owner takes again is a deadlock of one", selfOK,
		fmt.Sprintf("%d→%d", self, self), fmt.Sprintf("%d cycles", len(w.Cycles)))
	g.check("waits", "the snapshot holds exactly the planted deadlocks", len(w.Cycles) == 2,
		"2 cycles", strconv.Itoa(len(w.Cycles)))

	// How long: exact for the wait the probe saw begin, a lower bound for
	// the ones older than the attach.
	at := w.Timestamp
	e := x.blocked[exact]
	lo, hi := at.Sub(afterGo)-waitsSlack, at.Sub(beforeGo)+waitsSlack
	g.check("waits", "a wait begun after the attach is timed from its start", !e.SinceAttach && e.Kind == collector.WaitKindSleep &&
		time.Duration(e.WaitedNs) >= lo && time.Duration(e.WaitedNs) <= hi,
		fmt.Sprintf("sleep, exact, %v..%v", lo.Round(time.Millisecond), hi.Round(time.Millisecond)),
		fmt.Sprintf("%s, since_attach %v, %v", e.Kind, e.SinceAttach, time.Duration(e.WaitedNs).Round(time.Millisecond)))
	pool := x.blocked[t.roles["pool"][0]]
	lo, hi = at.Sub(afterAttach)-waitsSlack, at.Sub(beforeAttach)+waitsSlack
	g.check("waits", "a wait older than the attach is the time since the attach, flagged a lower bound",
		pool.SinceAttach && time.Duration(pool.WaitedNs) >= lo && time.Duration(pool.WaitedNs) <= hi,
		fmt.Sprintf("since_attach, %v..%v", lo.Round(time.Millisecond), hi.Round(time.Millisecond)),
		fmt.Sprintf("since_attach %v, %v", pool.SinceAttach, time.Duration(pool.WaitedNs).Round(time.Millisecond)))
}

// checkWaitsStripped grades a lock wait whose stack names nothing: the
// program is static and stripped, so libc's frames are as nameless as its own.
func checkWaitsStripped(g *grader, bin string) {
	t, err := startWaitsTarget(bin, "mini")
	if err != nil {
		g.broken("waits", "the stripped program", err)
		return
	}
	defer t.stop()
	c := collector.NewWaitsEBPFCollector(nil)
	c.SetThreshold(waitsThreshold)
	c.SetListCap(64)
	gat, err := startGather(c, t.cmd.Process.Pid)
	if err != nil {
		g.broken("waits", "starting the waits collector on the stripped program", err)
		return
	}
	defer gat.stop()
	waiter := t.one("convoy")
	w, _ := waitsReading(gat, time.Now(), 5*time.Second, func(w collector.Waits) bool {
		_, in := indexWaits(w).blocked[waiter]
		return in
	})
	x := indexWaits(w)
	l, has := x.lockOf(waiter)
	g.check("waits", "a lock wait in a stripped static binary is unclassified, and says its stack named nothing",
		x.blocked[waiter].Kind == collector.WaitKindFutexUnclassified && has && l.Unknown == collector.OwnerUnsymbolized,
		"futex_unclassified, unsymbolized", fmt.Sprintf("%s, %s", x.blocked[waiter].Kind, lockString(l, has)))
}

// checkWaitsGo grades a Go thread parked because its goroutine waits on a
// sync.Mutex: the selftest is the target. The runtime records no owner.
func checkWaitsGo(g *grader) {
	var mu sync.Mutex
	mu.Lock()
	tidc := make(chan int, 1)
	done := make(chan struct{})
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		tidc <- unix.Gettid()
		mu.Lock()
		mu.Unlock()
		close(done)
	}()
	tid := <-tidc
	defer func() {
		mu.Unlock()
		<-done
	}()

	c := collector.NewWaitsEBPFCollector(nil)
	c.SetThreshold(waitsThreshold)
	c.SetListCap(64)
	gat, err := startGather(c, os.Getpid())
	if err != nil {
		g.broken("waits", "starting the waits collector on the selftest", err)
		return
	}
	defer gat.stop()
	w, _ := waitsReading(gat, time.Now(), 5*time.Second, func(w collector.Waits) bool {
		_, in := indexWaits(w).blocked[tid]
		return in
	})
	x := indexWaits(w)
	l, has := x.lockOf(tid)
	var names []string
	for _, f := range x.blocked[tid].Stack {
		if f.Func != "" {
			names = append(names, f.Func)
		}
	}
	sort.Strings(names)
	g.check("waits", "a Go thread parked behind a sync.Mutex is the runtime's own wait, owner unknown",
		x.blocked[tid].Kind == collector.WaitKindCondition && has && l.Flavor == collector.LockFlavorGoRuntime && l.Unknown == collector.OwnerRuntimeLock,
		"condition, go_runtime, runtime_lock", fmt.Sprintf("%s, %s (%d named frames)", x.blocked[tid].Kind, lockString(l, has), len(names)))
}
