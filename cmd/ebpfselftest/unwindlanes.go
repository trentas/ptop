//go:build linux && ebpf

package main

import (
	"bufio"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/trentas/ptop/internal/bpf"
	"github.com/trentas/ptop/pkg/collector"
	"github.com/trentas/ptop/pkg/symbol"
)

//go:embed testdata/unwindlanes.cc
var unwindLanesSource []byte

// What the fixture plants, shared with it as -D defines. The paced plants stay
// under a CPU's budget of copies (at least 5 per 100ms, 25 on up to 4 CPUs):
// with laneBudget they are a census, and graded exactly.
const (
	laneKeeps      = 20
	laneKeepBytes  = 10000
	laneDrops      = 200
	laneDropBytes  = 100
	laneBurstKeeps = 20
	laneBurstBytes = 1 << 20
	laneBurstDrops = 200000
	laneWaitsMost  = 30
	laneWaitsLess  = 10
	laneNapsShort  = 40
	laneShortNs    = 5000000
	laneNapsLong   = 8
	laneLongNs     = 40000000
	laneMaps       = 10

	// laneBudget is each CPU's budget for this case, so a host with many CPUs,
	// whose budget is smaller, plants the same census.
	laneBudget = 25
)

// stackResolver is a collector that resolves its stack ids.
type stackResolver interface {
	collector.Collector
	ResolveStack(uint64) ([]symbol.Frame, bool)
}

// laneRun is one collector over one run of the fixture.
type laneRun struct {
	last            any
	events          []collector.SecurityEvent
	shortNs, longNs uint64 // the sleeping thread's own clock
	shorts, longs   uint64 // its sleeps, by its voluntary switches
	stacks          map[int32][]symbol.Frame
	err             error
}

// frames is the functions of a stack the run resolved, leaf first.
func (r laneRun) frames(id int32) []string { return frameFuncs(r.stacks[id]) }

// checkUnwindLanes grades the stacks of the other lanes against a C++ program
// built without frame pointers (#221). In each lane two functions reach one
// primitive the same way, so the kernel's walk cannot tell them apart:
//
//   - heap: two callers of operator new, one that keeps its blocks and one
//     that frees them. Every live byte is the first one's;
//   - futex: one word waited on from two functions, 30 waits to 10;
//   - offcpu: 40 sleeps of 5ms and 8 of 40ms. Divided by count alone, the
//     short ones would be charged most of the long ones' time;
//   - security: executable mappings.
//
// Paced under the budget, every event is copied and the numbers are exact.
// Then flat out, 200,000 allocations with one in ten thousand kept: the copies
// are a sample, and the live bytes must still be the keeper's.
//
// The controls: unwound by frame pointers alone, no lane may name the planted
// functions' callers, or the fixture keeps frame pointers and the grades above
// are not the unwinder's. With no task registers the waits keep the kernel's
// stack, and say so.
func checkUnwindLanes(g *grader, _ int) {
	dir, err := os.MkdirTemp("", "ptop-selftest-unwindlanes-")
	if err != nil {
		g.broken("unwindlanes", "a scratch directory", err)
		return
	}
	defer os.RemoveAll(dir)
	var defs []string
	for name, v := range map[string]int{
		"KEEPS": laneKeeps, "KEEP_BYTES": laneKeepBytes, "DROPS": laneDrops, "DROP_BYTES": laneDropBytes,
		"BURST_KEEPS": laneBurstKeeps, "BURST_KEEP_BYTES": laneBurstBytes, "BURST_DROPS": laneBurstDrops,
		"WAITS_MOST": laneWaitsMost, "WAITS_LESS": laneWaitsLess,
		"NAPS_SHORT": laneNapsShort, "SHORT_NS": laneShortNs, "NAPS_LONG": laneNapsLong, "LONG_NS": laneLongNs,
		"MAPS": laneMaps,
	} {
		defs = append(defs, fmt.Sprintf("-D%s=%d", name, v))
	}
	// -fno-builtin: a new whose block nothing reads is one the compiler may
	// drop.
	bin, err := buildCXX(dir, "unwindlanes", unwindLanesSource,
		append(append([]string{"-g", "-fno-builtin"}, unwindFlags...), defs...))
	if err != nil {
		g.broken("unwindlanes", "build the fixture", err)
		return
	}
	defer bpf.StackCopyBudgetForSelftest(laneBudget)()

	newHeap := func() stackResolver {
		c := collector.NewHeapEBPFCollector(collector.HeapSampleEveryAllocation, nil)
		c.SetListCap(64)
		return c
	}
	newFutex := func() stackResolver { return collector.NewFutexEBPFCollector(nil) }
	newOff := func() stackResolver {
		c := collector.NewOffCPUEBPFCollector(nil)
		c.SetListCap(64)
		return c
	}

	// Each run is its own process under its own tracer, and its own budget.
	runs := runLanes(bin, map[string]lanePlant{
		"heap": {"heap", newHeap}, "burst": {"burst", newHeap},
		"futex": {"futex", newFutex}, "offcpu": {"offcpu", newOff},
		"security": {"security", nil},
	})
	gradeLaneHeap(g, runs["heap"])
	gradeLaneBurst(g, runs["burst"])
	gradeLaneFutex(g, runs["futex"])
	gradeLaneOffCPU(g, "offcpu", runs["offcpu"])
	gradeLaneSecurity(g, runs["security"])

	// Unwound by frame pointers alone: the names are lost.
	collector.UnwindFramePointersOnlyForSelftest(true)
	fp := runLanes(bin, map[string]lanePlant{
		"heap": {"heap", newHeap}, "futex": {"futex", newFutex}, "offcpu": {"offcpu", newOff},
	})
	collector.UnwindFramePointersOnlyForSelftest(false)
	for _, lane := range []string{"heap", "futex", "offcpu"} {
		r := fp[lane]
		if r.err != nil {
			g.broken("unwindlanes", lane+", frame pointers only", r.err)
			continue
		}
		whole := 0
		for _, fr := range r.stacks {
			fs := frameFuncs(fr)
			if slices.Contains(fs, laneThreads[lane]) {
				whole++
			}
		}
		g.check("unwindlanes", lane+", frame pointers only: no stack reaches the thread's function (control)",
			whole == 0 && len(r.stacks) > 0, "0 stacks", fmt.Sprintf("%d of %d", whole, len(r.stacks)))
	}

	// Tables with room for one entry, as they are once a program with no frame
	// pointer has filled them, a walk to nowhere at a time: the main thread's
	// sleep takes it, and the copies name every other wait all the same. Without
	// copies, those waits are lost: the control.
	for _, t := range []struct {
		what   string
		shrink func(int) func()
		short  func(collector.OffCPU) uint64
	}{
		{"offcpu, no room for its stacks", bpf.ShrinkOffCPUStacksForSelftest, func(o collector.OffCPU) uint64 { return o.StackLostCount }},
		{"offcpu, no room for its rows", bpf.ShrinkOffCPUSitesForSelftest, func(o collector.OffCPU) uint64 { return o.SiteOverflowCount }},
	} {
		restore := t.shrink(1)
		r := runLane(bin, lanePlant{"first offcpu", newOff})
		bpf.NoTaskRegsForSelftest(true)
		bare := runLane(bin, lanePlant{"first offcpu", newOff})
		bpf.NoTaskRegsForSelftest(false)
		restore()
		gradeLaneOffCPU(g, t.what, r)
		if r.err != nil || bare.err != nil {
			g.broken("unwindlanes", t.what, errors.Join(r.err, bare.err))
			continue
		}
		o, b := r.last.(collector.OffCPU), bare.last.(collector.OffCPU)
		g.check("unwindlanes", t.what+": nothing lost, and waits are lost without copies", !o.Partial && t.short(o) == 0 && b.Partial && t.short(b) > 0,
			"0, and some", fmt.Sprintf("%d, and %d", t.short(o), t.short(b)))
	}

	// A kernel without bpf_task_pt_regs: no copies, and the counts as ever.
	bpf.NoTaskRegsForSelftest(true)
	nr := runLanes(bin, map[string]lanePlant{"futex": {"futex", newFutex}, "offcpu": {"offcpu", newOff}})
	bpf.NoTaskRegsForSelftest(false)
	if r := nr["futex"]; r.err != nil {
		g.broken("unwindlanes", "futex, no task registers", r.err)
	} else if l, ok := laneLock(r); g.check("unwindlanes", "futex, no task registers: the word", ok, "40 waits", laneLocks(r)) {
		g.check("unwindlanes", "futex, no task registers: the stack is the kernel's walk, and says so",
			l.StackCopies == 0 && l.StackEnd == symbol.StackFramePointers,
			"0 copies, frame_pointers", fmt.Sprintf("%d copies, %s", l.StackCopies, l.StackEnd))
	}
	if r := nr["offcpu"]; r.err != nil {
		g.broken("unwindlanes", "offcpu, no task registers", r.err)
	} else {
		var n uint64
		ends := map[string]bool{}
		o := r.last.(collector.OffCPU)
		for _, s := range o.Sites {
			if s.Syscall == "nanosleep" {
				n += s.Count
				ends[s.StackEnd.String()] = true
			}
		}
		// On x86-64 the walk gives nearly every sleep a stack of its own, and one
		// whose bucket holds another is refused. With no copy to name it, it is
		// counted lost.
		want := r.shorts + r.longs
		g.check("unwindlanes", "offcpu, no task registers: every sleep counted, on the kernel's walk or as lost",
			n <= want && n+3 >= want && n+o.StackLostCount >= want && len(ends) == 1 && ends["frame_pointers"],
			fmt.Sprintf("%d, frame_pointers", want), fmt.Sprintf("%d, and %d lost, %v", n, o.StackLostCount, ends))
	}
}

// laneThreads is the thread function each paced plant runs in.
var laneThreads = map[string]string{"heap": "heap_paced", "futex": "futex_thread", "offcpu": "offcpu_thread"}

func gradeLaneHeap(g *grader, r laneRun) {
	if r.err != nil {
		g.broken("unwindlanes", "heap", r.err)
		return
	}
	st := r.last.(collector.HeapStats)
	keep, ok := heapSiteOf(st, "new_keeps")
	if g.check("unwindlanes", "heap: a site for the caller of operator new that keeps", ok, "new_keeps", heapSites(st)) {
		g.check("unwindlanes", "heap: its allocations and live bytes",
			keep.AllocCount == laneKeeps && keep.LiveBytes == laneKeeps*laneKeepBytes,
			fmt.Sprintf("%d, %d bytes", laneKeeps, laneKeeps*laneKeepBytes), fmt.Sprintf("%d, %d bytes", keep.AllocCount, keep.LiveBytes))
		fs := r.frames(keep.StackID)
		at := slices.Index(fs, "new_keeps")
		g.check("unwindlanes", "heap: its stack, through libstdc++ to the thread's start",
			at >= 1 && strings.HasPrefix(r.stacks[keep.StackID][0].Module, "libstdc++") &&
				hasPrefix(fs[at:], []string{"new_keeps", "heap_paced"}) && keep.StackEnd == symbol.StackComplete,
			"libstdc++… < new_keeps < heap_paced…, complete", fmt.Sprintf("%s, %s", strings.Join(fs, " < "), keep.StackEnd))
		g.check("unwindlanes", "heap: the copies behind the site", keep.StackCopies == laneKeeps,
			fmt.Sprint(laneKeeps), fmt.Sprint(keep.StackCopies))
	}
	drop, ok := heapSiteOf(st, "new_drops")
	if g.check("unwindlanes", "heap: a site for the caller that frees", ok, "new_drops", heapSites(st)) {
		g.check("unwindlanes", "heap: its allocations, and nothing live",
			drop.AllocCount == laneDrops && drop.LiveBytes == 0,
			fmt.Sprintf("%d, 0 bytes", laneDrops), fmt.Sprintf("%d, %d bytes", drop.AllocCount, drop.LiveBytes))
	}
}

func gradeLaneBurst(g *grader, r laneRun) {
	if r.err != nil {
		g.broken("unwindlanes", "heap, flat out", r.err)
		return
	}
	st := r.last.(collector.HeapStats)
	keep, ok := heapSiteOf(st, "new_keeps")
	if !g.check("unwindlanes", "flat out: a site for the caller that keeps", ok, "new_keeps", heapSites(st)) {
		return
	}
	want := uint64(laneBurstKeeps * laneBurstBytes)
	g.check("unwindlanes", "flat out: the live bytes are the keeper's, one allocation in ten thousand",
		withinPct(keep.LiveBytes, want, 0.02), fmt.Sprintf("%d ±2%%", want), fmt.Sprint(keep.LiveBytes))
	g.check("unwindlanes", "flat out: its allocations", keep.AllocCount >= laneBurstKeeps/2 && keep.AllocCount <= laneBurstKeeps*2,
		fmt.Sprintf("%d, within a factor of 2", laneBurstKeeps), fmt.Sprint(keep.AllocCount))
	drop, ok := heapSiteOf(st, "new_drops")
	if g.check("unwindlanes", "flat out: a site for the caller that frees", ok, "new_drops", heapSites(st)) {
		// What a reading's copies fall short of by more than a quarter stays on
		// the kernel's stack, which says so. Few enough copies do by chance, and a
		// reading is a quarter of the plant or so: one of them may.
		var walk uint64
		for _, s := range st.TopCallSites {
			if s.StackEnd == symbol.StackFramePointers {
				walk += s.AllocCount
			}
		}
		g.check("unwindlanes", "flat out: its allocations, from a sample of them, and any it left on the kernel's walk",
			withinPct(drop.AllocCount+walk, laneBurstDrops, 0.02) && walk < laneBurstDrops/2 && drop.StackCopies < laneBurstDrops/10,
			fmt.Sprintf("%d ±2%%, under half left, under %d copies", laneBurstDrops, laneBurstDrops/10),
			fmt.Sprintf("%d + %d left, %d copies", drop.AllocCount, walk, drop.StackCopies))
		g.check("unwindlanes", "flat out: almost nothing of it live", drop.LiveBytes < want/100,
			fmt.Sprintf("< %d bytes", want/100), fmt.Sprint(drop.LiveBytes))
	}
}

func gradeLaneFutex(g *grader, r laneRun) {
	if r.err != nil {
		g.broken("unwindlanes", "futex", r.err)
		return
	}
	l, ok := laneLock(r)
	if !g.check("unwindlanes", "futex: the word both functions wait on", ok, "40 waits", laneLocks(r)) {
		return
	}
	g.check("unwindlanes", "futex: named by the function that waits most", l.Func == "waits_most" && l.StackCopies == laneWaitsMost,
		fmt.Sprintf("waits_most, %d copies", laneWaitsMost), fmt.Sprintf("%s, %d copies", l.Func, l.StackCopies))
	fs := r.frames(l.StackID)
	at := slices.Index(fs, "waits_most")
	g.check("unwindlanes", "futex: its stack, from libc to the thread's start",
		at >= 1 && hasPrefix(fs[at:], []string{"waits_most", "futex_thread"}) && l.StackEnd == symbol.StackComplete,
		"libc… < waits_most < futex_thread…, complete", fmt.Sprintf("%s, %s", strings.Join(fs, " < "), l.StackEnd))
}

func gradeLaneOffCPU(g *grader, lane string, r laneRun) {
	if r.err != nil {
		g.broken("unwindlanes", lane, r.err)
		return
	}
	sites := map[string]collector.OffCPUSite{}
	var names []string
	for _, s := range r.last.(collector.OffCPU).Sites {
		sites[s.Func] = s
		names = append(names, fmt.Sprintf("%s ×%d", s.Func, s.Count))
	}
	for _, p := range []struct {
		fn       string
		n, floor uint64
		clock    uint64
	}{
		{"naps_short", r.shorts, r.shorts * laneShortNs, r.shortNs},
		{"naps_long", r.longs, r.longs * laneLongNs, r.longNs},
	} {
		s, ok := sites[p.fn]
		if !g.check("unwindlanes", lane+": a site for "+p.fn, ok, p.fn, strings.Join(names, ", ")) {
			continue
		}
		g.check("unwindlanes", lane+": "+p.fn+"'s sleeps, and their time by the thread's own clock",
			s.Count == p.n && s.SumNs >= p.floor && s.SumNs <= p.clock,
			fmt.Sprintf("%d, %.1f to %.1fms", p.n, float64(p.floor)/1e6, float64(p.clock)/1e6),
			fmt.Sprintf("%d, %.1fms (every sleep: %s)", s.Count, float64(s.SumNs)/1e6, laneSleeps(r)))
		fs := r.frames(s.StackID)
		at := slices.Index(fs, p.fn)
		g.check("unwindlanes", lane+": "+p.fn+"'s stack to the thread's start",
			at >= 1 && hasPrefix(fs[at:], []string{p.fn, "offcpu_thread"}) && s.StackEnd == symbol.StackComplete,
			"libc… < "+p.fn+" < offcpu_thread…, complete", fmt.Sprintf("%s, %s", strings.Join(fs, " < "), s.StackEnd))
	}
}

// laneSleeps is the kernel's own count of the sleeps, by log2(µs). Seen once: a
// count one short beside the whole time. Two sleeps taken for one would be here,
// a bucket up.
func laneSleeps(r laneRun) string {
	for _, x := range r.last.(collector.OffCPU).Reasons {
		if x.Reason != collector.OffCPUSleep {
			continue
		}
		var out []string
		for b, n := range x.Buckets {
			if n > 0 {
				out = append(out, fmt.Sprintf("%d of %d-%dµs", n, 1<<b, 2<<b))
			}
		}
		o := r.last.(collector.OffCPU)
		return fmt.Sprintf("%d, %s; with no site: %d by stack, %d by row", x.Count, strings.Join(out, ", "), o.StackLostCount, o.SiteOverflowCount)
	}
	return "none"
}

func gradeLaneSecurity(g *grader, r laneRun) {
	if r.err != nil {
		g.broken("unwindlanes", "security", r.err)
		return
	}
	named := 0
	got := map[string]int{}
	for _, e := range r.events {
		if e.Kind == "exec-map" && e.Op == "mmap" && e.Anon {
			got[fmt.Sprintf("%s, %s", e.Func, e.StackEnd)]++
			if e.Func == "maps_exec" && e.StackEnd == symbol.StackComplete {
				named++
			}
		}
	}
	g.check("unwindlanes", "security: every executable mapping names its caller", named == laneMaps && len(got) == 1,
		fmt.Sprintf("maps_exec, complete ×%d", laneMaps), fmt.Sprint(got))
}

// laneLock is the lock the fixture planted, by its waits.
func laneLock(r laneRun) (collector.LockEntry, bool) {
	for _, l := range r.last.([]collector.LockEntry) {
		if l.Waiters == laneWaitsMost+laneWaitsLess {
			return l, true
		}
	}
	return collector.LockEntry{}, false
}

func laneLocks(r laneRun) string {
	var out []string
	for _, l := range r.last.([]collector.LockEntry) {
		out = append(out, fmt.Sprintf("%s ×%d", l.Func, l.Waiters))
	}
	return strings.Join(out, ", ")
}

func heapSiteOf(st collector.HeapStats, fn string) (collector.HeapCallSite, bool) {
	for _, s := range st.TopCallSites {
		if s.Func == fn {
			return s, true
		}
	}
	return collector.HeapCallSite{}, false
}

func heapSites(st collector.HeapStats) string {
	var out []string
	for _, s := range st.TopCallSites {
		out = append(out, fmt.Sprintf("%s@%s ×%d", s.Func, s.Module, s.AllocCount))
	}
	return strings.Join(out, ", ")
}

func withinPct(got, want uint64, tol float64) bool {
	return float64(got) >= float64(want)*(1-tol) && float64(got) <= float64(want)*(1+tol)
}

// lanePlant is what one run of the fixture plants, and the collector that reads
// it. A nil collector is the security probe's, whose events are the reading.
type lanePlant struct {
	mode string
	open func() stackResolver
}

// runLanes runs the plants at once, each in a process and under a tracer of
// its own, and grades nothing: that is the caller's, in order.
func runLanes(bin string, plants map[string]lanePlant) map[string]laneRun {
	var mu sync.Mutex
	var wg sync.WaitGroup
	out := map[string]laneRun{}
	for name, p := range plants {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := runLane(bin, p)
			mu.Lock()
			out[name] = r
			mu.Unlock()
		}()
	}
	wg.Wait()
	return out
}

func runLane(bin string, p lanePlant) (out laneRun) {
	out.stacks = map[int32][]symbol.Frame{}
	cmd := exec.Command(bin, strings.Fields(p.mode)...)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return laneRun{err: err}
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return laneRun{err: err}
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		return laneRun{err: err}
	}
	defer func() {
		stdin.Close()
		_ = cmd.Wait()
	}()
	if err := waitMapped(cmd.Process.Pid, bin, "libc.so"); err != nil {
		return laneRun{err: err}
	}

	var c collector.Collector
	var res stackResolver
	if p.open != nil {
		res = p.open()
		c = res
	} else {
		c = collector.NewSecurityEBPFCollector(nil)
	}
	if err := c.Start(cmd.Process.Pid); err != nil {
		return laneRun{err: err}
	}
	defer c.Stop()

	if _, err := io.WriteString(stdin, "go\n"); err != nil {
		return laneRun{err: err}
	}
	done := make(chan error, 1)
	go func() {
		line, err := bufio.NewReader(stdout).ReadString('\n')
		if err == nil {
			_, err = fmt.Sscanf(line, "done %d %d %d %d", &out.shortNs, &out.longNs, &out.shorts, &out.longs)
		}
		done <- err
	}()
	planted, after := false, 0
	deadline := time.After(30 * time.Second)
	for after < 2 {
		select {
		case err := <-done:
			if err != nil {
				return laneRun{err: fmt.Errorf("%s %s: %w", filepath.Base(bin), p.mode, err)}
			}
			planted, done = true, nil
		case v := <-c.Subscribe():
			switch x := v.(type) {
			case collector.SecurityEvent:
				out.events = append(out.events, x)
				continue
			case collector.HeapStats, collector.OffCPU, []collector.LockEntry:
				if planted {
					after++
					out.last = x
				}
			}
		case <-time.After(time.Second):
			// The security probe publishes no readings: a second with no
			// event after the plant is the end of them.
			if planted && res == nil {
				after = 2
			}
		case <-deadline:
			return laneRun{err: fmt.Errorf("%s: no reading after the plant", p.mode)}
		}
	}
	keep := func(id int32) {
		if id < 0 {
			return
		}
		if fr, ok := res.ResolveStack(uint64(id)); ok {
			out.stacks[id] = fr
		}
	}
	switch v := out.last.(type) {
	case collector.HeapStats:
		for _, s := range v.TopCallSites {
			keep(s.StackID)
		}
	case collector.OffCPU:
		for _, s := range v.Sites {
			keep(s.StackID)
		}
	case []collector.LockEntry:
		for _, l := range v {
			keep(l.StackID)
		}
	}
	return out
}

// waitMapped waits for a process just started to run bin with a library mapped:
// a uprobe has nothing to attach to before. The start can return before the
// exec is through, and until then the process shows the selftest's own memory
// map, where the symbolizers have mapped libc.so too.
func waitMapped(pid int, bin, lib string) error {
	for range 200 {
		if exe, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid)); err != nil {
			return err
		} else if exe != bin {
			time.Sleep(10 * time.Millisecond)
			continue
		}
		b, err := os.ReadFile(fmt.Sprintf("/proc/%d/maps", pid))
		if err != nil {
			return err
		}
		if strings.Contains(string(b), lib) {
			return nil
		}
		time.Sleep(10 * time.Millisecond)
	}
	return fmt.Errorf("%s not mapped in pid %d", lib, pid)
}
