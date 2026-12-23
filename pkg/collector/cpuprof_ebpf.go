//go:build linux && ebpf

package collector

import (
	"errors"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/trentas/ptop/internal/bpf"
	"github.com/trentas/ptop/pkg/symbol"
)

// CPUProfEBPFCollector publishes a CPUProfile every window: which functions the
// sampler caught the target executing, and how many samples each one took
// (#125).
//
// It is the WHERE axis. CPUEBPFCollector publishes the HOW MUCH axis from the
// same subsystem's scheduler accounting, and the two are deliberately separate
// collectors publishing separate values — a magnitude that is exact and an
// attribution that is an estimate should never be reachable through one field.
// See programs/cpuprof.bpf.c.
//
// No /proc fallback exists and none is possible: nothing outside the kernel can
// tell you which function a process was in.
//
// Each sample arrives with the target's registers and a copy of its stack,
// and readLoop unwinds it with each module's .eh_frame (#221): the kernel's
// frame-pointer walk ended at the first function built without frame
// pointers.
type CPUProfEBPFCollector struct {
	prof *bpf.CPUProfiler
	sym  *symbol.Symbolizer // nil when /proc maps could not be parsed
	unw  *symbol.Unwinder   // readLoop-only; nil with sym
	syms *symbol.Debuginfod // optional off-ELF symbol source (#119)
	hz   int
	ch   chan interface{}
	stop chan struct{}
	read chan struct{} // closed when readLoop returns
	pid  int

	mu         sync.Mutex
	stacks     *cpuStacks
	siteCache  map[int32]rawCPUSite     // stack_id → resolved leaf (cache)
	stackCache map[int32][]symbol.Frame // stack_id → full leaf-first frames
	lastAt     time.Time                // publishLoop-only: window baseline
	lastFired  uint64                   // publishLoop-only: delivered samples
	lastLost   uint64                   // publishLoop-only: samples the ring had no room for
	listCap    int                      // sites per reading; set before Start
}

// framePointersOnlyForSelftest makes the unwind follow frame pointers alone,
// as the kernel's walk did before #221.
var framePointersOnlyForSelftest bool

// UnwindFramePointersOnlyForSelftest is that, for the selftest's control. Set
// it before Start.
func UnwindFramePointersOnlyForSelftest(on bool) { framePointersOnlyForSelftest = on }

const (
	// cpuProfTopSites matches heapTopCallSites: the list is a top-N and the
	// omitted totals are what make its truncation readable.
	cpuProfTopSites = DefaultListCap

	// cpuProfPublishInterval matches the CPU magnitude axis's cadence, so a
	// consumer lines the two up without resampling. At the default rate a busy
	// core contributes ~99 samples to a window, which is a usable top-N; a
	// nearly idle target contributes a handful, and TotalSamples is what says
	// so rather than the list pretending otherwise.
	cpuProfPublishInterval = time.Second
)

// NewCPUProfEBPFCollector builds the collector at hz samples per second per
// CPU. syms is the optional off-ELF symbol source (#119); nil resolves from the
// mapped image alone.
func NewCPUProfEBPFCollector(hz int, syms *symbol.Debuginfod) *CPUProfEBPFCollector {
	return &CPUProfEBPFCollector{
		hz:         hz,
		syms:       syms,
		ch:         make(chan interface{}, 16),
		stop:       make(chan struct{}),
		read:       make(chan struct{}),
		stacks:     newCPUStacks(),
		siteCache:  make(map[int32]rawCPUSite),
		stackCache: make(map[int32][]symbol.Frame),
		listCap:    cpuProfTopSites,
	}
}

// SetListCap sets how many sites a profile carries (SetConfig.ListCap). 0
// keeps the default. Call it before Start.
func (c *CPUProfEBPFCollector) SetListCap(n int) {
	if n > 0 {
		c.listCap = n
	}
}

// Start attaches the sampler to one process.
//
// PID mode only, and not a CgroupTargeter: the kernel filter would work over a
// subtree, but the aggregate would not. Sites are folded by function, which is
// resolved against ONE process's memory map — across a subtree the same address
// is a different function in every process, so folding them would not be
// unresolved, it would be wrong. See cgroupUnsupported.
func (c *CPUProfEBPFCollector) Start(pid int) error {
	prof, err := bpf.OpenCPUProfiler(bpf.TargetPID(pid), c.hz)
	if err != nil {
		return fmt.Errorf("cpuprof eBPF: %w", err)
	}
	c.prof = prof
	c.pid = pid

	// Symbolization is what this axis is FOR, but a failure still must not
	// fail Start: without it the sites come out as module+offset, which is
	// less than the point and more than nothing.
	if sym, err := symbol.NewSymbolizer(pid, symbol.WithDebuginfod(c.syms)); err == nil {
		c.sym = sym
		c.unw = sym.NewUnwinder()
		if framePointersOnlyForSelftest {
			c.unw.FramePointersOnly()
		}
	} else {
		fmt.Fprintf(os.Stderr, "cpuprof: symbolization unavailable for pid %d: %v\n", pid, err)
	}

	// The window starts at the attach: the ring holds nothing older.
	if r, err := c.prof.Rate(); err == nil {
		c.lastFired, c.lastLost = r.Fired, r.Lost
	}
	c.lastAt = time.Now()

	go c.readLoop(prof)
	go c.publishLoop()
	return nil
}

func (c *CPUProfEBPFCollector) Stop() {
	close(c.stop)
	if c.prof != nil {
		_ = c.prof.Close() // ends readLoop's Read
		<-c.read
		c.prof = nil
	}
}

// readLoop unwinds each sample as it arrives and counts it by stack. It owns
// the unwinder, whose rule cache is not shared.
func (c *CPUProfEBPFCollector) readLoop(prof *bpf.CPUProfiler) {
	defer close(c.read)
	var s bpf.CPUProfSample
	addrs := make([]uint64, 0, symbol.MaxUnwindFrames)
	for {
		if err := prof.Read(&s); err != nil {
			if errors.Is(err, bpf.ErrClosed) {
				return
			}
			select {
			case <-c.stop:
				return
			default:
			}
			fmt.Fprintf(os.Stderr, "cpuprof: reading a sample: %v\n", err)
			continue
		}
		var end symbol.StackEnd
		addrs, end = c.unwind(&s, addrs[:0])
		c.mu.Lock()
		c.stacks.record(addrs, end, s.Kernel)
		c.mu.Unlock()
	}
}

// unwind is one sample's stack, leaf first, and how it ended.
func (c *CPUProfEBPFCollector) unwind(s *bpf.CPUProfSample, out []uint64) ([]uint64, symbol.StackEnd) {
	switch {
	case s.Regs && c.unw != nil:
		return c.unw.Unwind(symbol.Regs{PC: s.PC, SP: s.SP, FP: s.FP, LR: s.LR},
			symbol.StackMemory{Base: s.Base, Bytes: s.Stack}, out)
	case s.Regs:
		// No mappings to unwind against: the leaf alone, said so.
		if s.PC == 0 {
			return out, symbol.StackLost
		}
		return append(out, s.PC), symbol.StackLost
	case len(s.FPStack) > 0:
		return append(out, s.FPStack...), symbol.StackFramePointers
	}
	return out, 0 // not captured
}

func (c *CPUProfEBPFCollector) Subscribe() <-chan interface{} { return c.ch }

func (c *CPUProfEBPFCollector) publishLoop() {
	t := time.NewTicker(cpuProfPublishInterval)
	defer t.Stop()
	for {
		select {
		case <-c.stop:
			return
		case <-t.C:
			p, err := c.snapshot()
			if err != nil {
				continue
			}
			publish(c.ch, p)
		}
	}
}

// snapshot drains the window's samples and turns them into a CPUProfile.
//
// It publishes even when the window is empty. A target that used no CPU took no
// samples, and saying so — TotalSamples 0, no sites — is a measurement; going
// silent would leave a consumer unable to tell an idle process from a collector
// that stopped.
func (c *CPUProfEBPFCollector) snapshot() (CPUProfile, error) {
	if c.prof == nil {
		return CPUProfile{}, fmt.Errorf("profiler not open")
	}
	rate, err := c.prof.Rate()
	if err != nil {
		return CPUProfile{}, err
	}
	c.mu.Lock()
	w := c.stacks.drain()
	c.mu.Unlock()

	now := time.Now()
	window := now.Sub(c.lastAt)
	firedDelta := rate.Fired - c.lastFired
	// The samples the ring had no room for are counted with no stack: they
	// are in the total, the unresolved count and not_captured.
	lost := rate.Lost - c.lastLost
	c.lastAt, c.lastFired, c.lastLost = now, rate.Fired, rate.Lost
	w.ends.NotCaptured += lost

	raw := make([]rawCPUSite, 0, len(w.byStack)+len(w.byLeaf)+1)
	for sid, n := range w.byStack {
		r := c.resolveSite(sid)
		r.Samples, r.Kernel = n.samples, n.kernel
		raw = append(raw, r)
	}
	for leaf, n := range w.byLeaf {
		r := rawCPUSite{Addr: leaf, StackID: -1, Samples: n.samples, Kernel: n.kernel, End: symbol.StackDepth}
		if c.sym != nil {
			r.Frame = c.sym.Symbolize(leaf)
		}
		raw = append(raw, r)
	}
	if n := w.none.samples + lost; n > 0 {
		raw = append(raw, rawCPUSite{StackID: -1, Samples: n, Kernel: w.none.kernel})
	}
	var total, kernel uint64
	for _, r := range raw {
		total += r.Samples
		kernel += r.Kernel
	}
	sites, unresolved := foldCPUSites(raw)
	top, omitted := topCPUSites(sites, c.listCap)
	for i := range top {
		top[i].Stack = c.siteStack(top[i].StackID)
	}

	return CPUProfile{
		Timestamp:         now,
		Sites:             withCPUShares(top, total),
		TotalSamples:      total,
		UnresolvedSamples: unresolved,
		WindowMs:          uint64(window.Milliseconds()),
		SampleRateHz:      achievedHz(firedDelta, window.Seconds(), c.prof.NumCPU()),
		RequestedRateHz:   float64(c.prof.RequestedHz()),
		TotalSites:        uint32(len(sites)),
		OmittedSamples:    omitted.Samples,
		StackScope:        StackScopeUser,
		KernelSamples:     kernel,
		LeafStates:        countLeafStates(raw),
		StackEnds:         w.ends,
	}, nil
}

// siteStack is a listed site's stack for the stream: its first
// CPUSiteStackFrames frames.
func (c *CPUProfEBPFCollector) siteStack(id int32) []symbol.Frame {
	fr, ok := c.ResolveStack(uint64(uint32(id)))
	if !ok || id < 0 {
		return nil
	}
	if len(fr) > CPUSiteStackFrames {
		fr = fr[:CPUSiteStackFrames]
	}
	return fr
}

// resolveSite resolves one stack id to its LEAF frame — the function that was
// executing — and caches it. Stacks are immutable for the process lifetime, and
// the cache is also what keeps ResolveStack answering for a site after the
// kernel's stack map has evicted it.
//
// No walking past machinery here, unlike the heap axis (pickAppFrame) and the
// lock axis (pickLockSite). Those walk because the allocator and the futex
// wrapper are the mechanism rather than the destination. On this axis the leaf
// IS the answer: if the target is in runtime.memmove, that is where its CPU
// went, and a consumer that wants to attribute it to a caller has StackID.
func (c *CPUProfEBPFCollector) resolveSite(stackID int32) rawCPUSite {
	c.mu.Lock()
	cached, ok := c.siteCache[stackID]
	st, found := c.stacks.stack(stackID)
	c.mu.Unlock()
	if ok {
		return cached
	}

	site := rawCPUSite{StackID: stackID}
	if found && len(st.addrs) > 0 {
		site.Addr, site.Stack, site.End = st.addrs[0], st.addrs, st.end
	}
	if c.sym != nil && site.Addr != 0 {
		site.Frame = c.sym.Symbolize(site.Addr)
	}

	c.mu.Lock()
	c.siteCache[stackID] = site
	c.mu.Unlock()
	return site
}

// ResolveStack returns the full leaf-first symbolized frames of a captured
// stack id, or ok=false when the id is unknown. Backs the
// EventStreamService.ResolveStack RPC for this source (#54/#89); safe for
// concurrent use.
func (c *CPUProfEBPFCollector) ResolveStack(stackID uint64) ([]symbol.Frame, bool) {
	if stackID > 1<<31-1 {
		return nil, false
	}
	sid := int32(stackID)
	c.mu.Lock()
	if fr, ok := c.stackCache[sid]; ok {
		c.mu.Unlock()
		return fr, true
	}
	st, ok := c.stacks.stack(sid)
	c.mu.Unlock()
	if !ok || len(st.addrs) == 0 {
		return nil, false
	}
	addrs := st.addrs
	frames := make([]symbol.Frame, len(addrs))
	for i, a := range addrs {
		if c.sym != nil {
			frames[i] = c.sym.Symbolize(a)
		} else {
			frames[i] = symbol.Frame{Offset: a}
		}
	}

	c.mu.Lock()
	c.stackCache[sid] = frames
	c.mu.Unlock()
	return frames, true
}

// ProcessBuildID returns the target executable's GNU build-id — the stable
// cache key for the stack ids this collector hands out. "" when there is none.
func (c *CPUProfEBPFCollector) ProcessBuildID() string {
	if c.sym == nil {
		return ""
	}
	return c.sym.ProcessBuildID()
}
