package collector

import (
	"fmt"
	"math"
	"testing"
	"time"

	"github.com/trentas/ptop/internal/bpf"
)

type fakeCostSource struct{ c bpf.ProbeCostCounters }

func (f *fakeCostSource) ProbeCost() (bpf.ProbeCostCounters, error) { return f.c, nil }

// The estimate is the measured program time per hit on every hit, plus the
// calibrated trap on each entry and each return.
func TestCostEstimate(t *testing.T) {
	src := &fakeCostSource{}
	c := NewCostCollector(map[string]CostSource{"heap": src})
	c.traps = map[bool]trapPrice{false: {cost: bpf.UprobeTrapCost{EntryNs: 500, ReturnNs: 150}, basis: "test"}}

	t0 := time.Unix(100, 0)
	first, _ := c.sample(t0)
	if first.PtopKnown || len(first.Probes) != 0 {
		t.Fatalf("the first sample has no window: %+v", first)
	}

	// One second: 1M entries and 1M returns, 31,250 of the 2M hits timed at
	// 100ns each.
	src.c = bpf.ProbeCostCounters{Entries: 1_000_000, Returns: 1_000_000, Timed: 31_250, TimedNs: 3_125_000}
	got, _ := c.sample(t0.Add(time.Second))
	if !got.PtopKnown || len(got.Probes) != 1 {
		t.Fatalf("second sample = %+v", got)
	}
	p := got.Probes[0]
	// 2M × 100ns + 1M × 500ns + 1M × 150ns = 850ms of a 1s window.
	if p.Probe != "heap" || p.Entries != 1_000_000 || p.Returns != 1_000_000 || p.ProgramNs != 100 ||
		math.Abs(p.EstimatePct-85) > 1e-9 || p.Calibration != "test" {
		t.Errorf("estimate = %+v, want 85%% of a core", p)
	}

	// A window that timed no hit keeps the last known program time.
	src.c = bpf.ProbeCostCounters{Entries: 1_000_100, Returns: 1_000_000, Timed: 31_250, TimedNs: 3_125_000}
	cc, _ := c.sample(t0.Add(2 * time.Second))
	p = cc.Probes[0]
	if p.Entries != 100 || p.ProgramNs != 100 || math.Abs(p.EstimatePct-0.006) > 1e-9 {
		t.Errorf("quiet window = %+v, want 100 entries at 600ns", p)
	}
}

// With no probe to measure, the capture still says what ptop itself costs.
func TestCostWithoutProbes(t *testing.T) {
	c := NewCostCollector(nil)
	c.sample(time.Unix(100, 0))
	got, _ := c.sample(time.Unix(101, 0))
	if !got.PtopKnown || got.PtopCPUPct < 0 || len(got.Probes) != 0 {
		t.Errorf("no-probe sample = %+v", got)
	}
}

// --overhead-budget: three windows in a row above the budget detach the probe,
// once, and say so; a window back under it resets the count.
func TestOverheadBudgetDetachesAfterThreeWindows(t *testing.T) {
	src := &fakeCostSource{}
	var target time.Duration
	var detached []string
	c := NewCostCollector(map[string]CostSource{"heap": src}).WithBudget(10, func(name, reason string) (ProbeStatus, error) {
		detached = append(detached, name+": "+reason)
		return ProbeStatus{Name: name, State: ProbeDisabled}, nil
	})
	c.traps = map[bool]trapPrice{false: {cost: bpf.UprobeTrapCost{EntryNs: 500}}}
	c.targetCPU = func() (time.Duration, bool) { return target, true }

	t0 := time.Unix(100, 0)
	c.sample(t0)
	// step advances one second in which the target used targetMs of CPU and
	// made hits entries, each estimated at 500ns of trap.
	step := func(i int, hits uint64, targetMs int) (CaptureCost, []ProbeChange) {
		src.c.Entries += hits
		target += time.Duration(targetMs) * time.Millisecond
		return c.sample(t0.Add(time.Duration(i) * time.Second))
	}
	// 200k hits × 500ns = 100ms of a 300ms target: a third of it, over 10%.
	cc, ch := step(1, 200_000, 300)
	if p := cc.Probes[0]; !p.TargetShareKnown || p.TargetSharePct < 33.3 || p.TargetSharePct > 33.4 || len(ch) != 0 {
		t.Fatalf("window 1: share %v (%v), changes %v", p.TargetSharePct, p.TargetShareKnown, ch)
	}
	step(2, 200_000, 300)
	// Back under the budget: 2k hits = 1ms of a 300ms target.
	if _, ch := step(3, 2_000, 300); len(ch) != 0 {
		t.Fatal("detached without three windows in a row")
	}
	step(4, 200_000, 300)
	step(5, 200_000, 300)
	_, ch = step(6, 200_000, 300)
	if len(ch) != 1 || ch[0].Status.Name != "heap" || ch[0].Status.State != ProbeDisabled || len(detached) != 1 {
		t.Fatalf("three windows over: changes %+v, detached %v", ch, detached)
	}
	// Detached: no more estimates for it, and no second detach.
	if cc, ch := step(7, 200_000, 300); len(cc.Probes) != 0 || len(ch) != 0 || len(detached) != 1 {
		t.Errorf("after the detach: probes %+v, changes %v, detached %v", cc.Probes, ch, detached)
	}
}

// A target that used under minTargetCPU in the window has too few ticks to
// weigh the probe against: the share is unknown, and an unknown share never
// counts toward the budget.
func TestTargetShareUnknownDoesNotCount(t *testing.T) {
	src := &fakeCostSource{}
	c := NewCostCollector(map[string]CostSource{"heap": src}).WithBudget(1, func(string, string) (ProbeStatus, error) {
		t.Fatal("detached on an unknown overhead")
		return ProbeStatus{}, nil
	})
	c.traps = map[bool]trapPrice{false: {cost: bpf.UprobeTrapCost{EntryNs: 500}}}
	var target time.Duration
	c.targetCPU = func() (time.Duration, bool) { return target, true }
	c.sample(time.Unix(100, 0))
	for i := 1; i <= 5; i++ {
		src.c.Entries += 200_000
		target += 40 * time.Millisecond // four ticks: under minTargetCPU
		cc, _ := c.sample(time.Unix(100+int64(i), 0))
		if cc.Probes[0].TargetShareKnown {
			t.Fatalf("window %d: share known on 40ms of target CPU", i)
		}
	}
}

// The case the budget exists for: the probe is nearly all the target does, and
// the estimate, a little high, exceeds what /proc counted. The share is capped
// at 100 and counts, where an overhead s/(1-s) would have had no value at all.
func TestTargetShareCapsAtTheTop(t *testing.T) {
	src := &fakeCostSource{}
	detached := 0
	c := NewCostCollector(map[string]CostSource{"heap": src}).WithBudget(5, func(string, string) (ProbeStatus, error) {
		detached++
		return ProbeStatus{State: ProbeDisabled}, nil
	})
	c.traps = map[bool]trapPrice{false: {cost: bpf.UprobeTrapCost{EntryNs: 700}}}
	var target time.Duration
	c.targetCPU = func() (time.Duration, bool) { return target, true }
	c.sample(time.Unix(100, 0))
	for i := 1; i <= 3; i++ {
		src.c.Entries += 1_500_000 // 1.05s estimated
		target += time.Second      // 1s counted
		cc, _ := c.sample(time.Unix(100+int64(i), 0))
		if p := cc.Probes[0]; !p.TargetShareKnown || p.TargetSharePct != 100 {
			t.Fatalf("window %d: share %v (%v), want 100", i, p.TargetSharePct, p.TargetShareKnown)
		}
	}
	if detached != 1 {
		t.Errorf("detached %d times, want once", detached)
	}
}

// The syscalls a probe makes the target enter are no row of the target's, and
// are not dropped either (#336).
func TestSplitTrampolines(t *testing.T) {
	rows, tr := splitTrampolines([]SyscallEvent{
		{Name: "read", Count: 3, LatencyNs: 30}, {Name: "uretprobe", Count: 2400, LatencyNs: 12_000},
		{Name: "uprobe", Count: 5, LatencyNs: 50}, {Name: "close", Count: 1},
	})
	if len(rows) != 2 || rows[0].Name != "read" || rows[1].Name != "close" {
		t.Errorf("rows = %+v, want read and close", rows)
	}
	if tr != (TrampolineSyscalls{Count: 2405, LatencyNs: 12_050}) {
		t.Errorf("trampolines = %+v", tr)
	}
	// The names are the kernel's own: a table that renamed one would put it
	// back among the target's.
	for nr, name := range map[uint32]string{335: "uretprobe", 336: "uprobe"} {
		if got := syscallName(nr, syscallTable("amd64")); got != name || !isTrampolineSyscall(got) {
			t.Errorf("amd64 syscall %d = %q, want %q", nr, got, name)
		}
	}
}

func TestCostCarriesTrampolines(t *testing.T) {
	known := false
	c := NewCostCollector(nil).WithTrampolines(func() (TrampolineSyscalls, bool) {
		return TrampolineSyscalls{Count: 9}, known
	})
	if got, _ := c.sample(time.Unix(100, 0)); got.Trampolines != nil {
		t.Errorf("not measured reads %+v", got.Trampolines)
	}
	known = true
	if got, _ := c.sample(time.Unix(101, 0)); got.Trampolines == nil || got.Trampolines.Count != 9 {
		t.Errorf("trampolines = %+v, want 9", got.Trampolines)
	}
}

// A probe that can go on with less (#213): over its own budget it does, says partial, and is
// weighed on; over it again, it is gone. Its share is of the CPU of what it runs in.
func TestOverheadBudgetInTwoSteps(t *testing.T) {
	src := &fakeServerSource{}
	states := []ProbeState{ProbePartial, ProbeDisabled}
	c := NewCostCollector(map[string]CostSource{"db": src}).WithBudget(0, func(name, _ string) (ProbeStatus, error) {
		st := ProbeStatus{Name: name, State: states[0]}
		states = states[1:]
		return st, nil
	})
	c.budgets = map[string]float64{"db": 3}
	c.traps = map[bool]trapPrice{false: {cost: bpf.UprobeTrapCost{EntryNs: 500}}}
	c.targetCPU = func() (time.Duration, bool) { return 0, true } // the postmaster's own: it does nothing
	c.sample(time.Unix(100, 0))
	var got []string
	for i := 1; i <= 8; i++ {
		src.c.Entries += 100_000 // 50ms, of a second
		src.cpu += time.Second
		_, ch := c.sample(time.Unix(100+int64(i), 0))
		for _, x := range ch {
			got = append(got, fmt.Sprintf("%d %s", i, x.Status.State))
		}
	}
	if want := "[3 partial 6 disabled]"; fmt.Sprint(got) != want {
		t.Errorf("changes %v, want %s", got, want)
	}
}

type fakeServerSource struct {
	fakeCostSource
	cpu time.Duration
}

func (f *fakeServerSource) TargetCPU() (time.Duration, bool) { return f.cpu, true }

type cheapSource struct{ CostSource }

func (cheapSource) cheapTrap() bool { return true }

// Two probes on different instructions are each priced at their own trap.
func TestCostPricesEachTrap(t *testing.T) {
	c := NewCostCollector(nil)
	c.sources = map[string]CostSource{"db": cheapSource{}, "heap": nil}
	c.traps = map[bool]trapPrice{false: {cost: bpf.UprobeTrapCost{EntryNs: 900}, basis: "stepped"}, true: {cost: bpf.UprobeTrapCost{EntryNs: 300}, basis: "push"}}
	for name, want := range map[string]float64{"db": 300, "heap": 900} {
		p := c.estimate(name, bpf.ProbeCostCounters{}, bpf.ProbeCostCounters{Entries: 1000}, time.Second)
		if p.TrapEntryNs != want || p.EstimatePct != want*1000/1e9*100 {
			t.Errorf("%s: %+v, want a trap of %vns", name, p, want)
		}
	}
}
