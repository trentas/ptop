package collector

import (
	"fmt"
	"sort"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/trentas/ptop/internal/bpf"
)

// ─── What the capture costs (#154) ───────────────────────────────────────────
//
// The cost table in the README is measured and honest, and it is read once,
// before the capture. The heap probe's cost is not a constant: it is a per-hit
// cost times the target's allocation rate, which ptop observes live. So every
// second the capture says what it is costing: an estimate of the CPU each
// uprobe charged to the target's threads, with the basis it was computed
// from, and ptop's own CPU beside it.

// CaptureCost is the capture's cost over one window.
type CaptureCost struct {
	Timestamp time.Time
	// PtopCPUPct is ptop's own CPU over the window, as % of one core: the
	// observer's cost to the host, not to the target. PtopKnown is false on
	// the first sample, which has no window.
	PtopCPUPct float64
	PtopKnown  bool
	Probes     []ProbeCost
	// Trampolines is the syscalls the target made only because something has a
	// uprobe or uretprobe on it, cumulative since the syscalls probe attached.
	// nil when that probe does not run: not measured.
	Trampolines *TrampolineSyscalls
}

// TrampolineSyscalls counts uretprobe(2) and uprobe(2) (#336). On x86-64 the
// kernel enters itself through them where a probe used to trap, uretprobe since
// 6.11: the target's code never makes them, so they are in no SyscallEvent. 0 is
// a kernel or architecture that traps instead, as much as a target with no such
// probe.
//
// The syscall does not say whose probe it is. ptop's return probes are the heap,
// resolver and TLS ones, and another tracer's on the same target count here too.
//
// LatencyNs is from the entry to the return, the probe's program included. It
// overlaps ProbeCost.EstimatePct, and the two are not to be added.
type TrampolineSyscalls struct {
	Count     uint64
	LatencyNs uint64
}

// isTrampolineSyscall says whether a syscall, by the kernel's name, is a
// probe's and not the program's.
func isTrampolineSyscall(name string) bool { return name == "uretprobe" || name == "uprobe" }

// splitTrampolines takes the probes' own calls out of the target's rows.
func splitTrampolines(rows []SyscallEvent) ([]SyscallEvent, TrampolineSyscalls) {
	var t TrampolineSyscalls
	kept := rows[:0]
	for _, r := range rows {
		if isTrampolineSyscall(r.Name) {
			t.Count += r.Count
			t.LatencyNs += r.LatencyNs
			continue
		}
		kept = append(kept, r)
	}
	return kept, t
}

// ProbeCost is one uprobe's estimated cost to the target's threads over the
// window. EstimatePct is % of one core:
//
//	(Entries + Returns) × ProgramNs + Entries × TrapEntryNs + Returns × TrapReturnNs
//
// ProgramNs is measured in the kernel on one hit in 64; the entry trap is
// calibrated on this host at startup (Calibration says how). TrapReturnNs is 0:
// it is not calibrated (see bpf.UprobeTrapCost). An
// estimate, published with its basis, not a measured overhead.
type ProbeCost struct {
	Probe                     string
	EstimatePct               float64
	Entries, Returns          uint64
	ProgramNs                 float64
	TrapEntryNs, TrapReturnNs float64
	Calibration               string
	// TargetSharePct is the estimate as a share of the target's CPU in the
	// window, its probe time included: 0-100, capped at 100 where the estimate
	// and /proc's 10ms ticks disagree near the top. It is what
	// --overhead-budget compares against. TargetShareKnown is false when the
	// target used under minTargetCPU in the window: too few ticks to weigh.
	//
	// It is not the README table's overhead (the extra CPU over the target's
	// own work): a share s is an overhead of s/(1-s), so 5% is ~5.3% and 50%
	// is 100%. The overhead runs to infinity as the probe takes over; a
	// share stays defined right up to the case a budget exists for.
	TargetSharePct   float64
	TargetShareKnown bool
}

// ProbeChange is a probe whose state changed in the middle of a capture
// (#154). The probe set otherwise travels only in the handshake, and a probe
// that stops without saying so reads, in the events alone, as a target that
// stopped doing the thing: a −100% regression inside one capture (#112).
type ProbeChange struct {
	Timestamp time.Time
	Status    ProbeStatus
}

// budgetWindows is how many windows in a row the estimate must stay above
// --overhead-budget before the probe is detached: one window over is a
// burst, three is the workload.
const budgetWindows = 3

// minTargetCPU is the least target CPU in a window worth weighing the probe
// against: five of /proc's 10ms ticks.
const minTargetCPU = 50 * time.Millisecond

// CostSource is a probe whose hits CostCollector can read: heap's, and db's
// (#213). Every other probe fires on kernel events and costs nothing measurable
// (README, "What it costs").
type CostSource interface {
	ProbeCost() (bpf.ProbeCostCounters, error)
}

// cheapTrap is a CostSource that says whether its uprobes are where the kernel runs the
// probed instruction itself, instead of having the CPU step over it: a trap less at each
// hit (bpf.CalibrateUprobeTraps). One that does not say is not.
type cheapTrap interface {
	cheapTrap() bool
}

// trapPrice is what an entry trap costs on this host, and how that was measured.
type trapPrice struct {
	cost  bpf.UprobeTrapCost
	basis string
}

// ownTarget is a CostSource that does not run in the target process alone: its cost
// is a share of this CPU time.
type ownTarget interface {
	TargetCPU() (time.Duration, bool)
}

// costInterval matches the other windows.
const costInterval = time.Second

// CostCollector publishes a CaptureCost every costInterval. It is context, like
// ProcContext: it measures the observer, not the target, and has no --disable
// name. A Set with no heap probe still reports ptop's own CPU.
type CostCollector struct {
	srcMu   sync.Mutex // sources: sample reads them, forget drops one from another goroutine
	sources map[string]CostSource
	ch      chan interface{}
	stop    chan struct{}
	once    sync.Once

	traps map[bool]trapPrice // by whether the kernel runs the probed instruction itself (cheapTrap)

	prev      map[string]bpf.ProbeCostCounters
	programNs map[string]float64 // last known, for windows that timed no hit
	prevCPU   time.Duration
	prevAt    time.Time

	// --overhead-budget (#154): 0 is off. detach stops a probe and records
	// why; over counts each probe's windows above budget in a row.
	trampolines func() (TrampolineSyscalls, bool) // nil without a syscalls probe

	budgetPct  float64
	budgets    map[string]float64 // of a probe with its own
	detach     func(name, reason string) (ProbeStatus, error)
	over       map[string]int
	targetCPU  func() (time.Duration, bool) // the target's CPU so far; nil in cgroup mode
	prevTarget time.Duration
	prevOwn    map[string]time.Duration
	haveTarget bool
}

func NewCostCollector(sources map[string]CostSource) *CostCollector {
	return &CostCollector{
		sources:   sources,
		ch:        make(chan interface{}, 4),
		stop:      make(chan struct{}),
		prev:      make(map[string]bpf.ProbeCostCounters),
		programNs: make(map[string]float64),
		over:      make(map[string]int),
		prevOwn:   make(map[string]time.Duration),
	}
}

// WithBudget makes the collector detach a probe whose estimated cost stays
// above pct of the target's CPU for budgetWindows windows in a row (#154).
// detach stops it and records why; on success the collector stops estimating
// it and publishes a ProbeChange.
func (c *CostCollector) WithBudget(pct float64, detach func(name, reason string) (ProbeStatus, error)) *CostCollector {
	c.budgetPct, c.detach = pct, detach
	return c
}

// WithTrampolines makes each CaptureCost carry what read returns, unless it
// returns false.
func (c *CostCollector) WithTrampolines(read func() (TrampolineSyscalls, bool)) *CostCollector {
	c.trampolines = read
	return c
}

// Start begins publishing. pid is the target, whose CPU the overhead is a share
// of; 0 in cgroup mode, where there is no heap probe to weigh.
func (c *CostCollector) Start(pid int) error {
	if pid > 0 {
		c.targetCPU = func() (time.Duration, bool) { return processCPU(pid) }
	}
	go c.loop()
	return nil
}

func (c *CostCollector) Stop() { c.once.Do(func() { close(c.stop) }) }

// forget stops estimating a probe, before something outside this collector
// stops the probe itself: the filter check, when the heap probe's filter
// matches nothing (#199). It returns once no sample is reading the probe.
func (c *CostCollector) forget(name string) {
	c.srcMu.Lock()
	defer c.srcMu.Unlock()
	delete(c.sources, name)
	delete(c.prev, name)
}

func (c *CostCollector) Subscribe() <-chan interface{} { return c.ch }

func (c *CostCollector) loop() {
	if len(c.sources) > 0 {
		c.calibrate()
	}
	c.emit(c.sample(time.Now()))
	t := time.NewTicker(costInterval)
	defer t.Stop()
	for {
		select {
		case <-c.stop:
			return
		case now := <-t.C:
			c.emit(c.sample(now))
		}
	}
}

func (c *CostCollector) emit(cc CaptureCost, changes []ProbeChange) {
	publish(c.ch, cc)
	for _, ch := range changes {
		publish(c.ch, ch)
	}
}

func (c *CostCollector) calibrate() {
	kinds := map[bool]bool{}
	c.srcMu.Lock()
	for _, s := range c.sources {
		kinds[isCheapTrap(s)] = true
	}
	c.srcMu.Unlock()
	c.traps = map[bool]trapPrice{}
	for cheap := range kinds {
		trap, err := bpf.CalibrateUprobeTraps(cheap)
		if err != nil {
			c.traps[cheap] = trapPrice{basis: fmt.Sprintf("trap cost not calibrated (%v): the estimate is the program time alone, a floor", err)}
			continue
		}
		where := "at the start of a function"
		if cheap {
			where = "on a push, as the probe is"
		}
		c.traps[cheap] = trapPrice{cost: trap, basis: fmt.Sprintf("entry trap: an empty uprobe "+where+", in a process ptop runs for it, %d calls, fastest of 5 rounds. "+
			"The return trap of a uretprobe is not calibrated, "+
			"so where there is one the estimate leaves it out: a floor", trap.Calls)}
	}
}

func isCheapTrap(s CostSource) bool {
	p, ok := s.(cheapTrap)
	return ok && p.cheapTrap()
}

func (c *CostCollector) sample(now time.Time) (CaptureCost, []ProbeChange) {
	c.srcMu.Lock()
	defer c.srcMu.Unlock()
	out := CaptureCost{Timestamp: now}
	var changes []ProbeChange
	window := now.Sub(c.prevAt)
	first := c.prevAt.IsZero()
	if cpu, ok := selfCPU(); ok {
		if !first && window > 0 {
			out.PtopCPUPct, out.PtopKnown = float64(cpu-c.prevCPU)/float64(window)*100, true
		}
		c.prevCPU = cpu
	}
	if c.trampolines != nil {
		if t, ok := c.trampolines(); ok {
			out.Trampolines = &t
		}
	}
	var targetNs float64
	targetKnown := false
	if c.targetCPU != nil {
		if cpu, ok := c.targetCPU(); ok {
			if c.haveTarget && !first {
				targetNs, targetKnown = float64(cpu-c.prevTarget), true
			}
			c.prevTarget, c.haveTarget = cpu, true
		}
	}
	names := make([]string, 0, len(c.sources))
	for name := range c.sources {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		cur, err := c.sources[name].ProbeCost()
		if err != nil {
			continue
		}
		targetNs, targetKnown := targetNs, targetKnown
		if own, ok := c.sources[name].(ownTarget); ok {
			cpu, ok := own.TargetCPU()
			was, had := c.prevOwn[name]
			delete(c.prevOwn, name)
			if ok {
				c.prevOwn[name] = cpu
			}
			targetNs, targetKnown = float64(cpu-was), ok && had && !first
		}
		prev, seen := c.prev[name]
		c.prev[name] = cur
		if !seen || first || window <= 0 {
			continue
		}
		p := c.estimate(name, prev, cur, window)
		if est := p.EstimatePct / 100 * float64(window); targetKnown && targetNs >= float64(minTargetCPU) {
			p.TargetSharePct, p.TargetShareKnown = min(est/targetNs*100, 100), true
		}
		out.Probes = append(out.Probes, p)
		if ch, ok := c.budget(p, now); ok {
			changes = append(changes, ch)
		}
	}
	c.prevAt = now
	return out, changes
}

// budget counts a probe's windows over --overhead-budget and detaches it after
// budgetWindows in a row. A window whose share is unknown breaks the run.
func (c *CostCollector) budget(p ProbeCost, now time.Time) (ProbeChange, bool) {
	budget := c.budgetPct
	if own, ok := c.budgets[p.Probe]; ok {
		budget = own
	}
	if budget <= 0 || c.detach == nil {
		return ProbeChange{}, false
	}
	if !p.TargetShareKnown || p.TargetSharePct <= budget {
		c.over[p.Probe] = 0
		return ProbeChange{}, false
	}
	c.over[p.Probe]++
	if c.over[p.Probe] < budgetWindows {
		return ProbeChange{}, false
	}
	reason := fmt.Sprintf("--overhead-budget %.4g%%: estimated at %.1f%% of the target's CPU for %d windows in a row",
		budget, p.TargetSharePct, budgetWindows)
	st, err := c.detach(p.Probe, reason)
	if err != nil {
		return ProbeChange{}, false
	}
	c.over[p.Probe] = 0
	if !st.State.Running() {
		delete(c.sources, p.Probe)
		delete(c.prev, p.Probe)
	}
	return ProbeChange{Timestamp: now, Status: st}, true
}

func (c *CostCollector) estimate(name string, prev, cur bpf.ProbeCostCounters, window time.Duration) ProbeCost {
	entries, returns := cur.Entries-prev.Entries, cur.Returns-prev.Returns
	if timed := cur.Timed - prev.Timed; timed > 0 {
		c.programNs[name] = float64(cur.TimedNs-prev.TimedNs) / float64(timed)
	}
	trap := c.traps[isCheapTrap(c.sources[name])]
	p := ProbeCost{
		Probe:        name,
		Entries:      entries,
		Returns:      returns,
		ProgramNs:    c.programNs[name],
		TrapEntryNs:  trap.cost.EntryNs,
		TrapReturnNs: trap.cost.ReturnNs,
		Calibration:  trap.basis,
	}
	ns := float64(entries+returns)*p.ProgramNs + float64(entries)*p.TrapEntryNs + float64(returns)*p.TrapReturnNs
	p.EstimatePct = ns / float64(window) * 100
	return p
}

// selfCPU is ptop's own user + system CPU time so far.
func selfCPU() (time.Duration, bool) {
	var ru unix.Rusage
	if unix.Getrusage(unix.RUSAGE_SELF, &ru) != nil {
		return 0, false
	}
	return time.Duration(ru.Utime.Nano() + ru.Stime.Nano()), true
}
