//go:build linux && ebpf

package main

import (
	"context"
	"fmt"
	"math"
	"math/rand/v2"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/trentas/ptop/internal/bpf"
	"github.com/trentas/ptop/pkg/collector"
)

// The cases in this file grade what a COLLECTOR publishes — the value the wire
// carries — rather than the raw tracer underneath it. The bugs they guard
// against lived in the collectors: a call site cut before its stacks were
// folded (#109), a syscall left unnamed and its latency dropped (#139), a
// heap snapshot thrown away on the collector's own channel (#121). A tracer
// read would have passed every one of them.

// zBand is how many standard deviations a sampled share may stray from the
// planted one before the grade fails. At 4 a correct axis fails a given check
// about once in 16,000 runs; a wrong one (a share off by a factor, a function
// missing) misses by far more.
const zBand = 4

// shareBand is the half-width, in percentage points, of the zBand interval
// around share p (a fraction) for n independent samples.
func shareBand(p float64, n uint64) float64 {
	if n == 0 {
		return math.Inf(1)
	}
	return zBand * math.Sqrt(p*(1-p)/float64(n)) * 100
}

// collect starts c on pid, runs workload, waits settle so the window holding
// the workload's end is published, and returns every value c published, in
// order.
func collect(c collector.Collector, pid int, settle time.Duration, workload func()) ([]any, error) {
	if err := c.Start(pid); err != nil {
		return nil, err
	}
	ch := c.Subscribe()
	var (
		mu   sync.Mutex
		vals []any
	)
	done, drained := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(drained)
		for {
			select {
			case v := <-ch:
				mu.Lock()
				vals = append(vals, v)
				mu.Unlock()
			case <-done:
				return
			}
		}
	}()
	workload()
	time.Sleep(settle)
	close(done)
	<-drained
	c.Stop()
	return vals, nil
}

// collectReadings is collect with the settle counted in readings, not time:
// after workload returns it waits for n values that keep accepts, up to
// timeout, and fails past it. A fixed settle assumes the collector publishes
// on time. The futex collector's first reading symbolizes its sites, which
// parses this binary: measured at 0.43s to 6.4s, so a reading due at 1s came
// after a 1.2s settle had closed the window, and the restart case read no lock
// at all. The second reading after the workload is one whose map read came
// after it, wherever the first one's did.
func collectReadings(c collector.Collector, pid, n int, timeout time.Duration, keep func(any) bool, workload func()) ([]any, error) {
	if err := c.Start(pid); err != nil {
		return nil, err
	}
	ch := c.Subscribe()
	var (
		mu   sync.Mutex
		vals []any
	)
	done, drained := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(drained)
		for {
			select {
			case v := <-ch:
				mu.Lock()
				vals = append(vals, v)
				mu.Unlock()
			case <-done:
				return
			}
		}
	}()
	workload()
	mu.Lock()
	from := len(vals)
	mu.Unlock()
	got := 0
	for end := time.Now().Add(timeout); got < n && time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		mu.Lock()
		got = 0
		for _, v := range vals[from:] {
			if keep(v) {
				got++
			}
		}
		mu.Unlock()
	}
	close(done)
	<-drained
	c.Stop()
	if got < n {
		return vals, fmt.Errorf("%d of %d readings after the workload within %v", got, n, timeout)
	}
	return vals, nil
}

// quietThread runs f on a thread of its own with every signal blocked, and
// restores the mask before releasing the thread.
//
// A signal that lands on a blocking planted call changes what the call is: a
// sleep or a timed futex wait ends early with EINTR and has to be re-issued (one
// more real call). The Go runtime sends SIGURG to its own threads for
// preemption, most of all during a GC, so without this an exact count holds
// only when no signal happened to arrive — measured once in CI, 31 reads for
// 30, before the axes counted a call the kernel re-runs once (#160, #164). The
// restart case plants the signals on purpose instead.
func quietThread(f func()) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	var all, old unix.Sigset_t
	for i := range all.Val {
		all.Val[i] = ^uint64(0)
	}
	if err := unix.PthreadSigmask(unix.SIG_BLOCK, &all, &old); err == nil {
		defer func() { _ = unix.PthreadSigmask(unix.SIG_SETMASK, &old, nil) }()
	}
	f()
}

// ─── cpuprof: a planted 60/30/10 split (#125) ───────────────────────────────

// The three burners are identical but for their names, so any difference in
// what the axis attributes to them comes from the time each was given. Each
// body is call-free arithmetic with the deadline checked every few tens of
// microseconds, so the clock read is a rounding error in the leaf counts.

var cpuSplitSink uint64

//go:noinline
func plantedSixty(until time.Time) uint64 {
	var acc uint64
	for time.Now().Before(until) {
		for i := 0; i < 20_000; i++ {
			acc = acc*1664525 + 1013904223
		}
	}
	return acc
}

//go:noinline
func plantedThirty(until time.Time) uint64 {
	var acc uint64
	for time.Now().Before(until) {
		for i := 0; i < 20_000; i++ {
			acc = acc*1664525 + 1013904223
		}
	}
	return acc
}

//go:noinline
func plantedTen(until time.Time) uint64 {
	var acc uint64
	for time.Now().Before(until) {
		for i := 0; i < 20_000; i++ {
			acc = acc*1664525 + 1013904223
		}
	}
	return acc
}

// plantCPUSplit burns d of one thread, split 60/30/10 between the burners.
//
// Each cycle has a random length. A fixed-period workload sampled at a nearby
// fixed rate lands on the same phase of every cycle and splits the samples by
// phase, not by time — the aliasing the 99Hz default insures against (#125). A
// random cycle has no phase to lock to, so the expected split is the planted
// one whatever the sampler's period.
func plantCPUSplit(d time.Duration) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	r := rand.New(rand.NewPCG(155, 6030)) // fixed: a failure reproduces
	deadline := time.Now().Add(d)
	for now := time.Now(); now.Before(deadline); now = time.Now() {
		cycle := time.Duration(4_000+r.IntN(12_000)) * time.Microsecond
		t := now.Add(cycle * 6 / 10)
		cpuSplitSink += plantedSixty(t)
		t = t.Add(cycle * 3 / 10)
		cpuSplitSink += plantedThirty(t)
		t = t.Add(cycle / 10)
		cpuSplitSink += plantedTen(t)
	}
}

// spreadBurn is one function per type argument: each GC shape gets a stenciled
// body and a symbol of its own (main.spreadBurn[go.shape.int8], …). That is the
// cheapest way to have more hot functions than the profile lists, which the
// census check needs and the 60/30/10 split never produces.
//
//go:noinline
func spreadBurn[T any](until time.Time) uint64 {
	var acc uint64
	for time.Now().Before(until) {
		for i := 0; i < 20_000; i++ {
			acc = acc*1664525 + 1013904223
		}
	}
	return acc
}

var spreadBurners = []func(time.Time) uint64{
	spreadBurn[int8], spreadBurn[int16], spreadBurn[int32], spreadBurn[int64],
	spreadBurn[uint8], spreadBurn[uint16], spreadBurn[uint32], spreadBurn[uint64],
	spreadBurn[float32], spreadBurn[float64], spreadBurn[complex64], spreadBurn[complex128],
}

// plantCPUSpread burns d of one thread over the spread burners, a random one
// for a random slice each time.
//
// Not round-robin: twelve fixed 1ms slices make a 12ms cycle, and a ~10ms
// sampler stepping through it lands on every other burner and never the rest —
// measured, six of the twelve took all the samples. The same aliasing as in
// plantCPUSplit, found by this case before the random draw went in.
func plantCPUSpread(d time.Duration) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	r := rand.New(rand.NewPCG(155, 12))
	deadline := time.Now().Add(d)
	for now := time.Now(); now.Before(deadline); now = time.Now() {
		slice := time.Duration(500+r.IntN(1000)) * time.Microsecond
		cpuSplitSink += spreadBurners[r.IntN(len(spreadBurners))](now.Add(slice))
	}
}

// cpuCensus checks, window by window, that every sample is in exactly one
// place: a listed site, the unresolved bucket, or the volume the top-N cut
// omitted. A window where they do not add up has lost or invented samples, and
// its shares are wrong by that much.
type cpuCensus struct {
	windows, bad, cut int
	firstMiss         string
}

func (c *cpuCensus) add(p collector.CPUProfile) {
	c.windows++
	var listed uint64
	for _, s := range p.Sites {
		listed += s.Samples
	}
	if p.TotalSites > uint32(len(p.Sites)) {
		c.cut++
	}
	if sum := listed + p.UnresolvedSamples + p.OmittedSamples; sum != p.TotalSamples {
		c.bad++
		if c.firstMiss == "" {
			c.firstMiss = fmt.Sprintf("; first miss: %d listed + %d unresolved + %d omitted = %d, total says %d",
				listed, p.UnresolvedSamples, p.OmittedSamples, sum, p.TotalSamples)
		}
	}
}

func checkCPUProfile(g *grader, pid int) {
	const burn = 5 * time.Second
	c := collector.NewCPUProfEBPFCollector(bpf.CPUProfDefaultHz, nil)
	vals, err := collect(c, pid, 1500*time.Millisecond, func() { plantCPUSplit(burn) })
	if err != nil {
		g.broken("cpuprof", "attach", err)
		return
	}

	planted := []struct {
		fn    string
		share float64
	}{
		{"main.plantedSixty", 0.6},
		{"main.plantedThirty", 0.3},
		{"main.plantedTen", 0.1},
	}

	var census cpuCensus
	var total uint64
	byFunc := make(map[string]uint64)
	for _, v := range vals {
		p, ok := v.(collector.CPUProfile)
		if !ok {
			continue
		}
		census.add(p)
		for _, s := range p.Sites {
			byFunc[s.Func] += s.Samples
		}
		total += p.TotalSamples
	}
	if !g.check("cpuprof", "windows published", census.windows > 0, "> 0", fmt.Sprint(census.windows)) {
		return
	}

	var n uint64
	for _, p := range planted {
		n += byFunc[p.fn]
	}
	// Below this the interval around the 10% share is wider than the share
	// itself, and a grade would pass anything. 5s at 99Hz delivers ~495.
	const minSamples = 300
	if g.check("cpuprof", fmt.Sprintf("samples in the planted functions over %v", burn), n >= minSamples,
		fmt.Sprintf(">= %d", minSamples), fmt.Sprint(n)) {
		// The planted functions are all the target burned. What lands elsewhere
		// is the runtime's background work and the windows either side of the
		// burn.
		inPlanted := float64(n) / float64(total) * 100
		g.check("cpuprof", "share of all samples in the planted functions", inPlanted >= 90,
			">= 90%", fmt.Sprintf("%.1f%% (%d of %d)", inPlanted, n, total))

		for _, p := range planted {
			got := float64(byFunc[p.fn]) / float64(n) * 100
			band := shareBand(p.share, n)
			want := p.share * 100
			g.check("cpuprof", fmt.Sprintf("%s share of the planted samples", p.fn), math.Abs(got-want) <= band,
				fmt.Sprintf("%.0f%% ±%.1f (%dσ, n=%d)", want, band, zBand, n),
				fmt.Sprintf("%.1f%% (%d samples)", got, byFunc[p.fn]))
		}
		a, b, c3 := byFunc[planted[0].fn], byFunc[planted[1].fn], byFunc[planted[2].fn]
		g.check("cpuprof", "ranking", a > b && b > c3, "sixty > thirty > ten",
			fmt.Sprintf("%d / %d / %d samples", a, b, c3))
	}

	// Second burn: more hot functions than the profile lists, so the cut
	// applies and the omitted count carries real samples. Without it the census
	// below would only ever see omitted == 0, and pass by vacuity.
	c = collector.NewCPUProfEBPFCollector(bpf.CPUProfDefaultHz, nil)
	spread, err := collect(c, pid, 1500*time.Millisecond, func() { plantCPUSpread(2 * time.Second) })
	if err != nil {
		g.broken("cpuprof", "attach (spread burn)", err)
		return
	}
	cutBefore := census.cut
	for _, v := range spread {
		if p, ok := v.(collector.CPUProfile); ok {
			census.add(p)
		}
	}
	g.check("cpuprof", fmt.Sprintf("spread burn over %d functions: windows where the list was cut", len(spreadBurners)),
		census.cut > cutBefore, ">= 1", fmt.Sprint(census.cut-cutBefore))
	g.check("cpuprof", "every window's sites + unresolved + omitted = its total", census.bad == 0,
		fmt.Sprintf("%d of %d", census.windows, census.windows),
		fmt.Sprintf("%d of %d%s", census.windows-census.bad, census.windows, census.firstMiss))
}

// ─── syscalls: a known count, a known latency (#139) ────────────────────────

func checkSyscalls(g *grader, pid int) {
	// Both syscalls are ones nothing else in a Go process makes, so the counts
	// are exact. nanosleep would not do: the runtime's sysmon sleeps with it,
	// dozens of times a second.
	const (
		quick = 5000 // getppid(2)
		naps  = 20   // clock_nanosleep(2), which blocks for at least the time asked
		nap   = 5 * time.Millisecond
	)
	c := collector.NewSyscallsEBPFCollector()
	vals, err := collect(c, pid, 700*time.Millisecond, func() {
		for i := 0; i < quick; i++ {
			_ = unix.Getppid()
		}
		quietThread(func() {
			ts := unix.NsecToTimespec(int64(nap))
			for i := 0; i < naps; i++ {
				_ = unix.ClockNanosleep(unix.CLOCK_MONOTONIC, 0, &ts, nil)
			}
		})
	})
	if err != nil {
		g.broken("syscalls", "attach", err)
		return
	}
	// The snapshot is cumulative since attach, so the last one holds every
	// call that returned.
	var last []collector.SyscallEvent
	for _, v := range vals {
		if s, ok := v.([]collector.SyscallEvent); ok {
			last = s
		}
	}
	rows := make(map[string]collector.SyscallEvent, len(last))
	for _, r := range last {
		rows[r.Name] = r
	}

	gp, ok := rows["getppid"]
	if g.check("syscalls", "getppid has a named row (#139)", ok, "a row", rowOrNames(ok, last)) {
		g.check("syscalls", "getppid count", gp.Count == quick, fmt.Sprintf("exactly %d", quick), fmt.Sprint(gp.Count))
		mean := time.Duration(0)
		if gp.Count > 0 {
			mean = time.Duration(gp.LatencyNs / gp.Count)
		}
		// Measured, not exported as 0 (#139), and a call that does not block
		// costs well under a hundred microseconds even with the probe's own
		// overhead inside it.
		g.check("syscalls", "getppid mean latency", mean > 0 && mean < 100*time.Microsecond,
			"(0, 100µs)", mean.String())
	}

	ns, ok := rows["clock_nanosleep"]
	if g.check("syscalls", "clock_nanosleep has a named row", ok, "a row", rowOrNames(ok, last)) {
		g.check("syscalls", "clock_nanosleep count", ns.Count == naps, fmt.Sprintf("exactly %d", naps), fmt.Sprint(ns.Count))
		// The floor is the sleep asked for. The ceiling is twice that: a timer
		// that late is broken rather than loaded, and it is also what a latency
		// counted twice — entry and exit both accounted — would read.
		lat := time.Duration(ns.LatencyNs)
		lo, hi := naps*nap, 2*naps*nap
		g.check("syscalls", fmt.Sprintf("clock_nanosleep latency summed over %d naps of %v", naps, nap),
			lat >= lo && lat <= hi, fmt.Sprintf("[%v, %v]", lo, hi), round(lat).String())
	}
}

// rowOrNames says what a lookup by name found, and on a miss what the rows
// were called instead — an unnamed syscall shows up as its number.
func rowOrNames(found bool, rows []collector.SyscallEvent) string {
	if found {
		return "a row"
	}
	names := make([]string, 0, 8)
	for i, r := range rows {
		if i == 8 {
			break
		}
		names = append(names, r.Name)
	}
	return "none (busiest rows: " + strings.Join(names, ", ") + ")"
}

// ─── futex: waits on a known word, from a known function ────────────────────

// plantedFutexWord is the lock. Its address is the identity the axis keys on.
var plantedFutexWord uint32

const futexWaitPrivate = 0 | 128 // FUTEX_WAIT | FUTEX_PRIVATE_FLAG
const futexWakePrivate = 1 | 128 // FUTEX_WAKE | FUTEX_PRIVATE_FLAG

// plantedFutexWait blocks on plantedFutexWord until the timeout. Nobody wakes
// it, so every call is one wait of exactly the timeout, at least.
//
//go:noinline
func plantedFutexWait(timeout time.Duration) {
	ts := unix.NsecToTimespec(int64(timeout))
	_, _, _ = unix.Syscall6(unix.SYS_FUTEX, uintptr(unsafe.Pointer(&plantedFutexWord)), futexWaitPrivate,
		0, uintptr(unsafe.Pointer(&ts)), 0, 0)
}

func checkFutex(g *grader, pid int) {
	const (
		threads = 4
		waits   = 100 // per thread
		timeout = 5 * time.Millisecond
	)
	c := collector.NewFutexEBPFCollector(nil)
	vals, err := collect(c, pid, 2200*time.Millisecond, func() {
		var wg sync.WaitGroup
		for i := 0; i < threads; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				quietThread(func() {
					for j := 0; j < waits; j++ {
						plantedFutexWait(timeout)
					}
				})
			}()
		}
		wg.Wait()
	})
	if err != nil {
		g.broken("futex", "attach", err)
		return
	}

	// Waiters is cumulative, so the largest count seen is the whole run.
	addr := uint64(uintptr(unsafe.Pointer(&plantedFutexWord)))
	var best collector.LockEntry
	found := false
	for _, v := range vals {
		snap, ok := v.([]collector.LockEntry)
		if !ok {
			continue
		}
		for _, e := range snap {
			if e.UAddr == addr && (!found || e.Waiters > best.Waiters) {
				best, found = e, true
			}
		}
	}
	if !g.check("futex", fmt.Sprintf("the planted word (%#x) is in the lock graph", addr), found,
		"a row", rowFound(found)) {
		return
	}
	g.check("futex", "waits on it", best.Waiters == threads*waits,
		fmt.Sprintf("exactly %d (%d threads × %d)", threads*waits, threads, waits), fmt.Sprint(best.Waiters))
	// Each wait sleeps the full timeout: nobody wakes it. The ceiling is a
	// wake late by the timeout again, which no working timer produces.
	got := time.Duration(best.LatencyMs * float64(time.Millisecond))
	g.check("futex", "mean wait", got >= timeout && got <= 2*timeout,
		fmt.Sprintf("[%v, %v]", timeout, 2*timeout), got.Round(10*time.Microsecond).String())
	name := best.Func
	if name == "" {
		name = "no symbol"
	}
	g.check("futex", "the lock is named by the function that waited (#89)", best.Func == "main.plantedFutexWait",
		"main.plantedFutexWait", name)
}

// ─── futexrace: a row created on two CPUs at once keeps both counts (#251) ──

// futexRaceRounds is how many fresh locks the case plants: each is a key the
// probe has never seen, so each round is one more chance for two CPUs to
// create its row at the same moment.
const futexRaceRounds = 200

// plantedRaceWords are the locks, one per round. A word nobody has waited on
// has no row in futex_stats, so its round's first waits to end create it.
var plantedRaceWords [futexRaceRounds]uint32

// plantedFutexRaceWait waits on word while it holds 0. The coordinator sets it
// to 1 and wakes every waiter at once; a thread that gets there after the
// store returns EAGAIN at once. Either way it is one wait call.
//
//go:noinline
func plantedFutexRaceWait(word *uint32) {
	ts := unix.NsecToTimespec(int64(time.Second)) // a lost wake ends, not hangs
	_, _, _ = unix.Syscall6(unix.SYS_FUTEX, uintptr(unsafe.Pointer(word)), futexWaitPrivate,
		0, uintptr(unsafe.Pointer(&ts)), 0, 0)
}

// releaseTogether runs f on n quiet threads that one FUTEX_WAKE on gate
// releases at the same moment, and returns once every thread has run it. Each
// thread makes exactly one wait call on gate first. gate must hold 0.
func releaseTogether(gate *uint32, n int, f func()) {
	var ready, done sync.WaitGroup
	ready.Add(n)
	done.Add(n)
	for i := 0; i < n; i++ {
		go func() {
			defer done.Done()
			quietThread(func() {
				ready.Done()
				plantedFutexRaceWait(gate)
				f()
			})
		}()
	}
	ready.Wait()
	time.Sleep(2 * time.Millisecond) // long enough for all to block
	atomic.StoreUint32(gate, 1)
	_, _, _ = unix.Syscall6(unix.SYS_FUTEX, uintptr(unsafe.Pointer(gate)), futexWakePrivate,
		uintptr(math.MaxInt32), 0, 0, 0)
	done.Wait()
}

// checkFutexRace plants the race #251 was: the futex case's four threads
// started together, so their first waits on a word ended at nearly the same
// instant, and a probe that created a row with a blind update could let one
// CPU's insert replace another's. That case read 399 for 400 now and then.
// Here every round is a fresh word woken for eight threads at once, which
// makes the race the common case, not the rare one.
//
// It is also the case where a kernel that skips the probe shows (#261): from
// 7.2 a per-syscall event runs its program preemptible, and a run preempted
// inside it makes the kernel skip the program for every other thread's call
// on that CPU. Eight waiters woken together on a few CPUs is that, so the case
// grades the kernel's own count of skipped runs, which a short total only
// shows by chance.
func checkFutexRace(g *grader, pid int) {
	const threads = 8
	progs := []string{"handle_enter_futex", "handle_exit_futex", "handle_signal_deliver"}
	since := lastProgramID()
	c := collector.NewFutexEBPFCollector(nil)
	c.SetListCap(4 * futexRaceRounds) // every planted word, beside the runtime's own
	var (
		misses  map[string]uint64
		missErr error
	)
	vals, err := collect(c, pid, 2200*time.Millisecond, func() {
		for i := range plantedRaceWords {
			releaseTogether(&plantedRaceWords[i], threads, func() {}) // the wait is the plant
		}
		misses, missErr = recursionMisses(since, progs...) // before collect stops the probe
	})
	if err != nil {
		g.broken("futexrace", "attach", err)
		return
	}
	if missErr != nil {
		g.broken("futexrace", "read the probe's run statistics", missErr)
		return
	}

	// Waiters is cumulative, so the largest count seen per word is its total.
	want := make(map[uint64]bool, futexRaceRounds)
	for i := range plantedRaceWords {
		want[uint64(uintptr(unsafe.Pointer(&plantedRaceWords[i])))] = true
	}
	got := map[uint64]uint64{}
	for _, v := range vals {
		snap, ok := v.([]collector.LockEntry)
		if !ok {
			continue
		}
		for _, e := range snap {
			if want[e.UAddr] && e.Waiters > got[e.UAddr] {
				got[e.UAddr] = e.Waiters
			}
		}
	}
	var sum uint64
	short := 0
	for addr := range want {
		sum += got[addr]
		if got[addr] < threads {
			short++
		}
	}
	g.check("futexrace", "every fresh word has a row", len(got) == futexRaceRounds,
		fmt.Sprint(futexRaceRounds), fmt.Sprint(len(got)))
	g.check("futexrace", "waits on fresh words, woken together",
		sum == threads*futexRaceRounds,
		fmt.Sprintf("exactly %d (%d words × %d threads)", threads*futexRaceRounds, futexRaceRounds, threads),
		fmt.Sprintf("%d (%d words short)", sum, short))
	var skipped []string
	for _, p := range progs {
		n, ok := misses[p]
		switch {
		case !ok:
			skipped = append(skipped, p+" not found")
		case n > 0:
			skipped = append(skipped, fmt.Sprintf("%s %d", p, n))
		}
	}
	g.check("futexrace", "the kernel skipped none of the probe's runs (#261)", len(skipped) == 0,
		"0 recursion misses", orNone(strings.Join(skipped, ", ")))
}

// ─── syscallrace: a syscall's first calls, ending on several CPUs at once (#251)

// syscallRaceRounds is how many tracers the case opens. A syscall's row is new
// only once per attach, so each round attaches afresh.
const syscallRaceRounds = 100

// checkSyscallRace is futexrace for the syscalls axis, whose rows had the same
// blind first insert: per syscall id, and per id and fd class. Each round opens
// a tracer, so getppid has no row, and 16 threads released together each call
// it once; their exits create the row. The tracer's map is graded rather than
// the collector's value: the loss is in the kernel, and the collector copies
// the count as it finds it.
func checkSyscallRace(g *grader, pid int) {
	const threads = 16
	var sum uint64
	short := 0
	for r := 0; r < syscallRaceRounds; r++ {
		t, err := bpf.OpenSyscallTracer(bpf.TargetPID(pid))
		if err != nil {
			g.broken("syscallrace", "attach", err)
			return
		}
		var gate uint32
		releaseTogether(&gate, threads, func() {
			_, _, _ = unix.RawSyscall(unix.SYS_GETPPID, 0, 0, 0)
		})
		stats, err := t.Stats()
		_ = t.Close()
		if err != nil {
			g.broken("syscallrace", "read the counts", err)
			return
		}
		got := stats[uint32(unix.SYS_GETPPID)].Count
		sum += got
		if got < threads {
			short++
		}
	}
	g.check("syscallrace", "getppid calls, each round's first, released together",
		sum == threads*syscallRaceRounds,
		fmt.Sprintf("exactly %d (%d rounds × %d threads)", threads*syscallRaceRounds, syscallRaceRounds, threads),
		fmt.Sprintf("%d (%d rounds short)", sum, short))
}

func rowFound(found bool) string {
	if found {
		return "a row"
	}
	return "none"
}

// ─── goalloc: two call sites at a known rate and a known ratio (#108, #109) ─

// heapSink makes every planted allocation escape, so it is a real mallocgc.
var heapSink []byte

const plantedAllocSize = 16 << 10

//go:noinline
func plantedAllocMajor() { heapSink = make([]byte, plantedAllocSize) }

//go:noinline
func plantedAllocMinor() { heapSink = make([]byte, plantedAllocSize) }

// plantedAllocSpread is one call site per type argument (see spreadBurn): more
// sites than the top list holds, so the cut applies and the omitted totals
// carry real volume.
//
//go:noinline
func plantedAllocSpread[T any]() { heapSink = make([]byte, plantedAllocSize) }

var spreadAllocators = []func(){
	plantedAllocSpread[int8], plantedAllocSpread[int16], plantedAllocSpread[int32], plantedAllocSpread[int64],
	plantedAllocSpread[uint8], plantedAllocSpread[uint16], plantedAllocSpread[uint32], plantedAllocSpread[uint64],
	plantedAllocSpread[float32], plantedAllocSpread[float64], plantedAllocSpread[complex64], plantedAllocSpread[complex128],
}

func checkGoAlloc(g *grader, pid int) {
	const (
		rate   = 128 << 20 // bytes/s, planted
		tick   = 10 * time.Millisecond
		run    = 4 * time.Second
		pMajor = 0.75
	)
	perTick := int(rate / plantedAllocSize * int(tick) / int(time.Second))
	// The rate that ships. 0 here would be every allocation: the constructor
	// does not fill in the default the way SetConfig does.
	c := collector.NewHeapEBPFCollector(bpf.GoAllocDefaultSampleBytes, nil)
	var start, end time.Time
	var major, minor uint64
	vals, err := collect(c, pid, 1200*time.Millisecond, func() {
		r := rand.New(rand.NewPCG(155, 109))
		start = time.Now()
		next := start
		for next.Before(start.Add(run)) {
			for i := 0; i < perTick; i++ {
				if r.Float64() < pMajor {
					plantedAllocMajor()
					major++
				} else {
					plantedAllocMinor()
					minor++
				}
			}
			next = next.Add(tick)
			time.Sleep(time.Until(next))
		}
		end = time.Now()
		// After the rate windows, so it does not move the planted rate: 4 MiB
		// from each spread site, ~8 samples apiece at the default rate.
		for _, alloc := range spreadAllocators {
			for i := 0; i < (4<<20)/plantedAllocSize; i++ {
				alloc()
			}
		}
	})
	if err != nil {
		g.broken("goalloc", "attach", err)
		return
	}

	var last collector.HeapStats
	var rates []float64
	for _, v := range vals {
		h, ok := v.(collector.HeapStats)
		if !ok {
			continue
		}
		last = h
		// A window is (previous publish, this one]; only those wholly inside
		// the workload measure its rate.
		if h.Timestamp.After(start.Add(time.Second)) && !h.Timestamp.After(end) {
			rates = append(rates, h.AllocBytesRate)
		}
	}
	if !g.check("goalloc", "the Go lane published", last.Lane == collector.HeapLaneGo,
		"lane "+collector.HeapLaneGo, "lane "+fmt.Sprintf("%q", last.Lane)) {
		return
	}
	checkAttachPath(g, "goalloc", c.UprobeAttach())

	// The rate is exact on this lane — totals are counted, only the per-site
	// split is sampled — so the band is the pacing jitter plus the rest of this
	// process (the collector itself allocates), not sampling error.
	if g.check("goalloc", "windows wholly inside the workload", len(rates) >= 2, ">= 2", fmt.Sprint(len(rates))) {
		sort.Float64s(rates)
		med := rates[len(rates)/2]
		g.check("goalloc", "alloc rate (median window)", math.Abs(med-rate) <= rate*0.15,
			fmt.Sprintf("%s ±15%%", mib(rate)), mib(med))
	}

	sites := make(map[string]collector.HeapCallSite, len(last.TopCallSites))
	for _, s := range last.TopCallSites {
		sites[s.Func] = s
	}
	ma, okA := sites["main.plantedAllocMajor"]
	mi, okB := sites["main.plantedAllocMinor"]
	g.check("goalloc", "both planted call sites in the top list", okA && okB,
		"main.plantedAllocMajor and main.plantedAllocMinor", topFuncs(last.TopCallSites))

	// The census contract (#109): the list is complete exactly when the counts
	// agree, and otherwise the omitted volume is what says so. The spread sites
	// make sure it is the second half that gets checked.
	listed := uint32(len(last.TopCallSites))
	g.check("goalloc", fmt.Sprintf("spread over %d more call sites: the list was cut", len(spreadAllocators)),
		last.TotalCallSites > listed, fmt.Sprintf("more than %d sites", listed), fmt.Sprint(last.TotalCallSites))
	omitted := last.OmittedAllocCount + last.OmittedAllocBytes
	consistent := last.TotalCallSites >= listed && (last.TotalCallSites == listed) == (omitted == 0)
	g.check("goalloc", "census: omitted volume is zero exactly when the list is complete", consistent,
		"total_call_sites == listed ⟺ omitted == 0",
		fmt.Sprintf("total %d, listed %d, omitted %d allocs / %s", last.TotalCallSites, listed,
			last.OmittedAllocCount, mib(float64(last.OmittedAllocBytes))))

	if !okA || !okB {
		return
	}
	// Per-site bytes are an estimate: each recorded sample is credited with
	// everything allocated since the previous one, and the threshold is drawn
	// at random around SampleBytes. So the split behaves like a binomial over
	// the number of samples taken, widened by the spread of the credits (a
	// uniform threshold has a coefficient of variation of 1/√3, hence 1.15).
	plantedBytes := float64(major+minor) * plantedAllocSize
	sb := float64(last.SampleBytes)
	if sb == 0 {
		sb = 1
	}
	n := uint64(plantedBytes / sb)
	est := float64(ma.AllocBytes) + float64(mi.AllocBytes)
	gotShare := float64(ma.AllocBytes) / est * 100
	trueShare := float64(major) / float64(major+minor) * 100
	band := shareBand(trueShare/100, n) * 1.15
	g.check("goalloc", "major site's share of the planted bytes", math.Abs(gotShare-trueShare) <= band,
		fmt.Sprintf("%.1f%% ±%.1f (%dσ, ~%d samples of %s)", trueShare, band, zBand, n, mib(sb)),
		fmt.Sprintf("%.1f%% (%s of %s)", gotShare, mib(float64(ma.AllocBytes)), mib(est)))
	// And the two together account for what was planted: the sum of credits
	// is the exact total, less the tail after the last sample and whatever the
	// rest of the process allocated in between.
	g.check("goalloc", "planted sites' estimated bytes", math.Abs(est-plantedBytes) <= plantedBytes*0.1,
		fmt.Sprintf("%s ±10%%", mib(plantedBytes)), mib(est))
}

func mib(b float64) string { return fmt.Sprintf("%.1f MiB", b/(1<<20)) }

func topFuncs(sites []collector.HeapCallSite) string {
	names := make([]string, 0, len(sites))
	for _, s := range sites {
		n := s.Func
		if n == "" {
			n = s.AddrHex
		}
		names = append(names, n)
	}
	return strings.Join(names, ", ")
}

// ─── io: reads that block for a known time ──────────────────────────────────

// checkIO plants reads whose latency is known: each one waits on a pipe until
// another goroutine writes, which it does every ioDelay. The pipe is a raw,
// BLOCKING one. os.Pipe would not do: Go puts it in non-blocking mode under the
// netpoller, so the read returns EAGAIN at once and the wait happens in
// epoll_pwait, where this axis does not look.
//
// The writer is a thread of its own sleeping in clock_nanosleep, not a goroutine
// in time.Sleep. A Go timer can fire late: while the reader holds its P inside
// the syscall, a timer on that P waits for sysmon to retake it, and an idle
// sysmon sleeps up to 10ms — one planted 10ms read measured over 20ms that way.
//
// Then, on every CPU this process may run on, a thread pinned there writes a
// file of its own and unlinks files of its own. A probe that only runs on some
// CPUs drops whatever the target did on the others, and an unpinned workload
// reads that as a random fraction of writes going missing (#159). Pinned, the
// miss names the CPU.
func checkIO(g *grader, pid int) {
	const (
		reads   = 30
		ioDelay = 10 * time.Millisecond // mid-bucket: 5-20ms either side of any reasonable jitter
		perCPU  = 20                    // writes, and unlinks, planted on each CPU
	)
	cpus, err := allowedCPUs()
	if err != nil {
		g.broken("io", "the CPUs this process may run on", err)
		return
	}
	dir, err := os.MkdirTemp("", "ptop-selftest-io-")
	if err != nil {
		g.broken("io", "a scratch directory", err)
		return
	}
	defer os.RemoveAll(dir)
	var fds [2]int
	if err := unix.Pipe2(fds[:], unix.O_CLOEXEC); err != nil {
		g.broken("io", "pipe", err)
		return
	}
	defer unix.Close(fds[0])
	defer unix.Close(fds[1])
	var st unix.Stat_t
	if err := unix.Fstat(fds[0], &st); err != nil {
		g.broken("io", "fstat the pipe", err)
		return
	}
	pipePath := fmt.Sprintf("pipe:[%d]", st.Ino) // what /proc/<pid>/fd links it as

	var pinErr, reuseErr, churnErr error
	var readTook []time.Duration // each planted read, by the program's own clock
	reusedFD := -1
	var reusedNames []string
	c := collector.NewIOEBPFCollector()
	vals, err := collect(c, pid, 700*time.Millisecond, func() {
		// The collector's start is this process's too, and it is not over
		// when Start returns: loading a CO-RE program leaves tens of MB to
		// collect. Collected while the reads below wait on the writer, it held
		// the FIRST planted read up to 30ms on a 2-CPU host (#162), against
		// ~10.3ms on a build whose io program relocated nothing. A target is
		// another process and never waits on ptop's GC; only this case, which
		// grades a latency against a fixed bucket, needs to wait it out.
		runtime.GC()
		time.Sleep(200 * time.Millisecond)
		done := make(chan struct{})
		go func() {
			defer close(done)
			quietThread(func() {
				nap := unix.NsecToTimespec(int64(ioDelay))
				for i := 0; i < reads; i++ {
					_ = unix.ClockNanosleep(unix.CLOCK_MONOTONIC, 0, &nap, nil)
					_, _ = unix.Write(fds[1], []byte{1})
				}
			})
		}()
		quietThread(func() {
			buf := make([]byte, 1)
			for i := 0; i < reads; i++ {
				t0 := time.Now()
				_, _ = unix.Read(fds[0], buf)
				readTook = append(readTook, time.Since(t0))
			}
		})
		<-done

		// Each file is opened, written and closed at once, the way a log or a
		// config write is: closed long before the collector reads its events,
		// and its fd number free for the next one. The collector used to name
		// a file by its fd's link when it processed the event and remember it
		// by number, so these read "fd=N" or went to the previous file (#162).
		for _, cpu := range cpus {
			for j := 0; j < perCPU; j++ {
				// open+close and nothing else: os.WriteFile would issue a
				// zero-length write(2) on the way.
				if fd, err := unix.Open(unlinkPath(dir, cpu, j), unix.O_WRONLY|unix.O_CREAT|unix.O_CLOEXEC, 0o600); err == nil {
					_ = unix.Close(fd)
				}
			}
			if err := onCPU(cpu, func() {
				fd, err := unix.Open(writePath(dir, cpu), unix.O_WRONLY|unix.O_CREAT|unix.O_TRUNC|unix.O_CLOEXEC, 0o600)
				if err != nil {
					pinErr = fmt.Errorf("cpu %d: open: %w", cpu, err)
					return
				}
				for j := 0; j < perCPU; j++ {
					_, _ = unix.Write(fd, []byte{1})
				}
				_ = unix.Close(fd)
				for j := 0; j < perCPU; j++ {
					_ = unix.Unlinkat(unix.AT_FDCWD, unlinkPath(dir, cpu, j), 0)
				}
			}); err != nil && pinErr == nil {
				pinErr = fmt.Errorf("cpu %d: %w", cpu, err)
			}
		}

		// Two files on one fd number in turn, whatever the CPU count: the
		// second must not be credited to the first.
		reusedFD, reusedNames, reuseErr = plantReusedFD(dir)

		// More files than the probe's per-file map holds, each written once and
		// closed at once (#181). A close hands the key's counts over and frees
		// its slot, so none of these may go unattributed.
		churnErr = plantChurn(dir, churnFiles)
	})
	if err != nil {
		g.broken("io", "attach", err)
		return
	}
	if pinErr != nil {
		g.broken("io", "pin a thread to each CPU", pinErr)
		return
	}
	if reuseErr != nil {
		g.broken("io", "two files on one fd number", reuseErr)
		return
	}
	if churnErr != nil {
		g.broken("io", fmt.Sprintf("%d files written once and closed", churnFiles), churnErr)
		return
	}

	// The histogram resets every window; the file rows are cumulative.
	buckets := make(map[string]collector.LatencyBucket)
	var row collector.IOFileStats
	found := false
	writes := make(map[string]uint64) // path → writes; rows are cumulative, the last wins
	deleted := make(map[string]bool)
	for _, v := range vals {
		switch v := v.(type) {
		case collector.IOEBPFSnapshot:
			for _, b := range v.Buckets {
				acc := buckets[b.Label]
				acc.Read += b.Read
				acc.Write += b.Write
				buckets[b.Label] = acc
			}
			for _, f := range v.TopFiles {
				if f.Path == pipePath {
					row, found = f, true
				}
				writes[f.Path] = f.Writes
			}
		case collector.FSEvent:
			if v.Op == "deleted" {
				deleted[v.Path] = true
			}
		}
	}
	if g.check("io", "the pipe has a row, by its /proc path", found, pipePath, rowFound(found)) {
		g.check("io", "reads on it", row.Reads == reads, fmt.Sprint(reads), fmt.Sprint(row.Reads))
	}
	// The histogram is the whole process's, and the process is ptop: its io
	// collector reads /proc/self/fdinfo thousands of times here, and on a busy
	// host a read preempted for 5ms lands in the bucket too (31 for 30 beside
	// six CPU burners, the extra one an fdinfo read). So the bucket holds at
	// least the planted reads the program's own clock put in 5-20ms (the
	// kernel times the same call from inside it), and at most every planted
	// read past 5ms plus what the other reads could put there: each read in
	// the bucket took 5ms or more, so their summed latency over 5ms bounds how
	// many. A read the host held past 20ms is the host's, not a miss.
	var inBucket, past5 int
	for _, d := range readTook {
		if d >= 5*time.Millisecond {
			past5++
			if d < 20*time.Millisecond {
				inBucket++
			}
		}
	}
	var otherNs float64
	for p, f := range lastRows(vals) {
		if p != pipePath {
			otherNs += f.LatencyMs * 1e6 * float64(f.Reads+f.Writes)
		}
	}
	others := int(otherNs / float64(5*time.Millisecond))
	in := int(buckets["5-20ms"].Read)
	g.check("io", fmt.Sprintf("reads in the 5-20ms bucket (%d planted at %v)", reads, ioDelay),
		len(readTook) == reads && in >= inBucket && in <= past5+others,
		fmt.Sprintf("%d to %d (%d in it by the program's clock, %d other reads at most)", inBucket, past5+others, inBucket, others),
		readHistogram(buckets))

	for _, cpu := range cpus {
		w := writes[writePath(dir, cpu)]
		g.check("io", fmt.Sprintf("writes made on CPU %d, to a file closed at once (#159, #162)", cpu), w == perCPU, fmt.Sprint(perCPU), fmt.Sprint(w))
		n := 0
		for i := 0; i < perCPU; i++ {
			if deleted[unlinkPath(dir, cpu, i)] {
				n++
			}
		}
		g.check("io", fmt.Sprintf("unlinks made on CPU %d, as fs events (#159)", cpu), n == perCPU,
			fmt.Sprint(perCPU), fmt.Sprint(n))
	}

	for i, f := range reusedFiles {
		w := writes[filepath.Join(dir, reusedNames[i])]
		g.check("io", fmt.Sprintf("writes to %s, on fd %d in its turn (#162)", reusedNames[i], reusedFD),
			w == uint64(f.writes), fmt.Sprint(f.writes), fmt.Sprint(w))
	}
	unnamed := uint64(0)
	for path, w := range writes {
		if strings.HasPrefix(path, "fd=") {
			unnamed += w
		}
	}
	g.check("io", "writes credited to a bare fd number (#162)", unnamed == 0, "0", fmt.Sprint(unnamed))

	churned := uint64(0)
	for i := 0; i < churnFiles; i++ {
		churned += writes[churnPath(dir, i)]
	}
	g.check("io", fmt.Sprintf("writes to %d files closed at once, more than the map's %d keys (#181)", churnFiles, bpf.IOStatsMax),
		churned == churnFiles, fmt.Sprint(churnFiles), fmt.Sprint(churned))
	g.check("io", "calls the map had no room for (#181)", writes[collector.IOLostPath] == 0, "0", fmt.Sprint(writes[collector.IOLostPath]))
}

// churnFiles is more files than io_stats has keys: were a closed file's key
// not freed, the map would fill and the rest would go unattributed (#181).
const churnFiles = bpf.IOStatsMax + 4096

func churnPath(dir string, i int) string { return fmt.Sprintf("%s/c%d", dir, i) }

// plantChurn writes once to each of n files, closing each at once. The files
// stay until the case ends, so every write is to an inode, and so a key, of
// its own; the write is zero-length so that they take no disk.
func plantChurn(dir string, n int) error {
	for i := 0; i < n; i++ {
		fd, err := unix.Open(churnPath(dir, i), unix.O_WRONLY|unix.O_CREAT|unix.O_CLOEXEC, 0o600)
		if err != nil {
			return err
		}
		_, werr := unix.Write(fd, nil)
		_ = unix.Close(fd)
		if werr != nil {
			return werr
		}
	}
	return nil
}

// reusedFiles are written in turn on one fd number, each with its own count so
// that a write credited to the wrong one shows.
var reusedFiles = []struct {
	name   string
	writes int
}{{"reuse-a", 7}, {"reuse-b", 13}}

// plantReusedFD opens, writes and closes each of reusedFiles in turn, until a
// round in which the kernel gave them the same fd number, and returns that
// number and the round's file names. Without reuse the case would pass without
// testing it, so no such round is a failure of the case.
//
// It takes rounds because this process is its own target: the collector, in
// another thread, opens /proc/self/fdinfo/<n> to check a name, and an open
// landing between one file's close and the next one's open takes the number.
func plantReusedFD(dir string) (int, []string, error) {
	const rounds = 10
	for round := 0; round < rounds; round++ {
		fd0, same := -1, true
		var names []string
		for _, f := range reusedFiles {
			name := fmt.Sprintf("%s-%d", f.name, round)
			fd, err := unix.Open(filepath.Join(dir, name), unix.O_WRONLY|unix.O_CREAT|unix.O_TRUNC|unix.O_CLOEXEC, 0o600)
			if err != nil {
				return 0, nil, err
			}
			for j := 0; j < f.writes; j++ {
				_, _ = unix.Write(fd, []byte{1})
			}
			_ = unix.Close(fd)
			names = append(names, name)
			if fd0 < 0 {
				fd0 = fd
			} else if fd != fd0 {
				same = false
			}
		}
		if same {
			return fd0, names, nil
		}
	}
	return 0, nil, fmt.Errorf("no round of %d gave %s and %s one fd number", rounds, reusedFiles[0].name, reusedFiles[1].name)
}

func writePath(dir string, cpu int) string     { return fmt.Sprintf("%s/w%d", dir, cpu) }
func unlinkPath(dir string, cpu, i int) string { return fmt.Sprintf("%s/u%d-%d", dir, cpu, i) }

// allowedCPUs lists the CPUs this process may be scheduled on.
func allowedCPUs() ([]int, error) {
	var set unix.CPUSet
	if err := unix.SchedGetaffinity(0, &set); err != nil {
		return nil, err
	}
	var cpus []int
	for i := 0; i < len(set)*64; i++ {
		if set.IsSet(i) {
			cpus = append(cpus, i)
		}
	}
	return cpus, nil
}

// onCPU runs f on a signal-quiet thread pinned to cpu, and gives the thread its
// previous affinity back before releasing it.
func onCPU(cpu int, f func()) error {
	var err error
	quietThread(func() {
		var prev, only unix.CPUSet
		if err = unix.SchedGetaffinity(0, &prev); err != nil {
			return
		}
		only.Set(cpu)
		if err = unix.SchedSetaffinity(0, &only); err != nil {
			return
		}
		defer func() { _ = unix.SchedSetaffinity(0, &prev) }()
		f()
	})
	return err
}

// readHistogram renders the summed read histogram, in bucket order.
func readHistogram(b map[string]collector.LatencyBucket) string {
	order := []string{"<0.1ms", "0.1-1ms", "1-5ms", "5-20ms", ">20ms"}
	parts := make([]string, 0, len(order))
	for _, l := range order {
		parts = append(parts, fmt.Sprintf("%s:%g", l, b[l].Read))
	}
	return strings.Join(parts, " ")
}

// ─── blind must say blind (#112) ────────────────────────────────────────────

// checkBlind starts a Set in which nothing can observe: heap switched off by
// name, TLS asked for against a target with no libssl (this binary is static),
// everything else switched off. Both kinds of blindness have to be SAID, in the
// probe set a consumer reads before it reads any number, and neither may
// produce a value that looks like a quiet target.
func checkBlind(g *grader, pid int) {
	// The accepted --disable names ARE the subsystem list; reading it from there
	// means a subsystem added later is covered without editing this case.
	all := strings.Split(collector.KnownSubsystems(), ", ")
	disable := make(map[string]bool)
	for _, name := range all {
		if name != collector.SubsystemTLS {
			disable[name] = true
		}
	}
	s := collector.NewSet(collector.SetConfig{PID: pid, Disable: disable, TLS: true})
	defer s.Stop()

	statuses := make(map[string]collector.ProbeStatus)
	for _, st := range s.Probes() {
		statuses[st.Name] = st
	}
	var missing []string
	for _, name := range all {
		if _, ok := statuses[name]; !ok {
			missing = append(missing, name)
		}
	}
	got := fmt.Sprint(len(all) - len(missing))
	if len(missing) > 0 {
		got += " (missing: " + strings.Join(missing, ", ") + ")"
	}
	g.check("blind", "every subsystem has a status in the probe set", len(missing) == 0,
		fmt.Sprintf("all %d", len(all)), got)

	heap := statuses[collector.SubsystemHeap]
	g.check("blind", "heap, switched off by name", heap.State == collector.ProbeDisabled && heap.Detail != "",
		"disabled, with the reason", fmt.Sprintf("%s (%q)", heap.State, heap.Detail))
	tls := statuses[collector.SubsystemTLS]
	g.check("blind", "tls, asked for with no libssl to attach to", tls.State == collector.ProbeFailed && tls.Detail != "",
		"failed, with the error", fmt.Sprintf("%s (%q)", tls.State, tls.Detail))

	// Nothing is attached, so nothing may publish a measurement: a value here
	// would read as a target nobody was watching. The exceptions are context,
	// not any probe's reading of the target, and have no --disable name:
	// ProcContext, the target's identity (namespaces, cgroup, ids),
	// HostSample, the host's steal and the target cgroup's limits (#153), and
	// CaptureCost, what ptop itself costs (#154).
	//
	// The handler goes on before the bus starts draining, so a value published
	// in the first instant is not missed.
	ctx, cancel := context.WithCancel(context.Background())
	bus := collector.NewBus()
	var mu sync.Mutex
	var seen []string
	h := bus.AddHandler(func(v any) {
		switch v.(type) {
		case collector.ProcContext, collector.HostSample, collector.CaptureCost:
			return
		}
		mu.Lock()
		seen = append(seen, fmt.Sprintf("%T", v))
		mu.Unlock()
	})
	bus.Start(ctx, s.Collectors())
	time.Sleep(1500 * time.Millisecond)
	bus.RemoveHandler(h)
	cancel()
	mu.Lock()
	defer mu.Unlock()
	got = fmt.Sprint(len(seen))
	if len(seen) > 0 {
		got += " (" + strings.Join(firstN(seen, 5), ", ") + ")"
	}
	g.check("blind", "measurements published in 1.5s by a Set with nothing attached", len(seen) == 0, "0", got)
}

func firstN(s []string, n int) []string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
