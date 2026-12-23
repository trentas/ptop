package collector

import (
	"encoding/binary"
	"fmt"
	"sort"

	"github.com/trentas/ptop/pkg/symbol"
)

// Pure aggregation helpers for the CPU attribution collector (#125), kept free
// of any kernel/eBPF dependency so they unit-test on every platform. The real
// collector (cpuprof_ebpf.go) feeds these from the BPF maps.

// rawCPUSite is ONE STACK's sample count, before stacks landing in the same
// function are folded together. Frame is the symbolization of the stack's LEAF
// — the function that was executing — and Addr its raw instruction pointer, 0
// when the walk failed.
type rawCPUSite struct {
	Addr    uint64
	Frame   symbol.Frame
	StackID int32
	Samples uint64
	Kernel  uint64 // of Samples, the ones that caught the CPU in kernel mode (#152)

	// Stack is the unwound stack's addresses, leaf first, and End how the
	// unwind ended (#221). Empty for a sample whose stack was not kept.
	Stack []uint64
	End   symbol.StackEnd
}

// cpuFoldKey is the identity two samples have to share to be the same site.
//
// This is where the heap axis's foldCallSites (#109) does NOT transfer, and
// getting it wrong is not a rounding error. An allocation call site is one
// specific call instruction, so folding heap aggregates by address is right. A
// CPU sample lands wherever the program counter happened to be inside a
// function body, so folding by address shatters one hot function into as many
// entries as it has sampled instructions — each holding one or two samples,
// none of them ranking, and a top-N that is pure noise.
//
// So: by function when there is one. By MODULE when the address resolved to a
// mapped image but no symbol — "the time is in libfoo.so, function unknown" is
// true, useful and keeps the list rankable, where folding a stripped binary by
// instruction offset would fragment it exactly the way folding by address does.
// There is no third branch. An address with neither a function nor a module is
// not a site at all — nothing can name it — so foldCPUSites routes it to the
// unresolved count before reaching here.
func cpuFoldKey(r rawCPUSite) string { return cpuSiteOf(r).Key() }

// Key is the identity two samples must share to be the same site — see
// cpuFoldKey for why it is a function and not an address.
//
// Exported because the fold happens twice: once in the collector, over one
// window's stacks, and again in any consumer merging several windows (the TUI
// aggregates ~30s of them, since one second of a lightly loaded target is too
// few samples to rank). Two copies of this rule would drift, and the drift
// would be silent — a consumer folding differently from the collector produces
// a plausible list that disagrees with the one on the wire.
//
// It is an identity within one process, not across processes: Module+Func is
// stable across runs and ASLR, but an unsymbolized site keys on its module and
// a wholly unresolved one on its raw address, which is not.
func (s CPUSite) Key() string {
	switch {
	case s.Func != "":
		return "f\x00" + s.Module + "\x00" + s.Func
	case s.Module != "":
		return "m\x00" + s.Module
	default:
		// Unreachable from foldCPUSites, which sends a frame with neither name
		// to the unresolved count. Kept as a total function for any other
		// caller, keyed so two such frames never merge.
		return fmt.Sprintf("a\x00%x", s.Addr)
	}
}

// foldCPUSites merges per-stack sample counts into per-function ones and
// returns them with the samples that could not be attributed at all.
//
// A stack with no usable leaf (Addr 0) is NOT given a bucket: it goes to the
// unresolved count. Letting it fold into a site would put "unknown" into the
// ranking, where on a capture the sampler cannot see into it would win every
// time and push out the handful of functions that did resolve — reporting a
// nearly blind axis as a confident one-item profile.
//
// Within a bucket the DOMINANT sample (the most-sampled leaf address) supplies
// the identity fields, which is what makes Line the hottest line inside the
// function rather than an arbitrary one: each distinct leaf address is its own
// stack id, so the dominant raw is by construction the busiest instruction.
func foldCPUSites(raw []rawCPUSite) (sites []CPUSite, unresolved uint64) {
	type acc struct {
		site     CPUSite
		dominant uint64 // samples held by the raw that donated the identity
	}
	order := make([]string, 0, len(raw))
	by := make(map[string]*acc, len(raw))
	for _, r := range raw {
		// No address, or an address that fell outside every mapped module: in
		// both cases nothing can name it, and in both cases it belongs in the
		// unresolved count rather than in the ranking.
		//
		// Letting the second kind through was measured to publish a lie: a
		// capture with three samples at a bare 0xfa5ac80bb7d0 reported
		// unresolved_samples 0 while that address sat in the list as a site,
		// so the axis claimed to have named everything it saw and then showed
		// a row with no name on it.
		if r.Addr == 0 || (r.Frame.Func == "" && r.Frame.Module == "") {
			unresolved += r.Samples
			continue
		}
		key := cpuFoldKey(r)
		a := by[key]
		if a == nil {
			by[key] = &acc{site: cpuSiteOf(r), dominant: r.Samples}
			order = append(order, key)
			continue
		}
		a.site.Samples += r.Samples
		a.site.KernelSamples += r.Kernel
		if r.Samples > a.dominant {
			// A new dominant sample re-donates every identity field, so Addr,
			// Line, Offset and StackID stay one coherent observation rather
			// than a mix of two.
			samples, kernel := a.site.Samples, a.site.KernelSamples
			a.site = cpuSiteOf(r)
			a.site.Samples, a.site.KernelSamples = samples, kernel
			a.dominant = r.Samples
		}
	}
	sites = make([]CPUSite, 0, len(order))
	for _, key := range order {
		sites = append(sites, by[key].site)
	}
	return sites, unresolved
}

// cpuSiteOf projects one raw stack onto the published shape.
func cpuSiteOf(r rawCPUSite) CPUSite {
	return CPUSite{
		Addr:    r.Addr,
		AddrHex: cpuAddrHex(r.Addr),
		Func:    r.Frame.Func,
		File:    r.Frame.File,
		Line:    r.Frame.Line,
		Module:  r.Frame.Module,
		Offset:  r.Frame.Offset,
		StackID: r.StackID,
		Samples: r.Samples,

		KernelSamples: r.Kernel,
		State:         cpuLeafState(r),
		StackDepth:    len(r.Stack),
		StackEnd:      r.End,
	}
}

// cpuLeafState is how much of a sample's leaf was named. A sample with no
// leaf at all is unresolved, as foldCPUSites counts it.
func cpuLeafState(r rawCPUSite) symbol.State {
	if r.Addr == 0 {
		return symbol.StateUnresolved
	}
	return r.Frame.State()
}

// countLeafStates counts raw's samples by their leaf's state. They sum to
// the samples in raw, and the unresolved ones equal foldCPUSites' count.
func countLeafStates(raw []rawCPUSite) SymbolStateCounts {
	var n SymbolStateCounts
	for _, r := range raw {
		switch cpuLeafState(r) {
		case symbol.StateSymbolized:
			n.Symbolized += r.Samples
		case symbol.StateFunctionOnly:
			n.FunctionOnly += r.Samples
		case symbol.StateModuleOffset:
			n.ModuleOffset += r.Samples
		default:
			n.Unresolved += r.Samples
		}
	}
	return n
}

// add counts n samples whose stack ended so.
func (e *StackEndCounts) add(end symbol.StackEnd, n uint64) {
	switch end {
	case symbol.StackComplete:
		e.Complete += n
	case symbol.StackDepth:
		e.Depth += n
	case symbol.StackCopy:
		e.Copy += n
	case symbol.StackLost:
		e.Lost += n
	case symbol.StackFramePointers:
		e.FramePointers += n
	default:
		e.NotCaptured += n
	}
}

// ─── Stacks (#221) ───────────────────────────────────────────────────────────

// cpuStackCap bounds the stacks a capture keeps. A sample whose stack finds
// the table full still counts, by its leaf, with no stack id.
const cpuStackCap = 16384

// cpuStack is one distinct stack: its addresses, leaf first, and how its
// unwind ended. Two unwinds that ended differently are two stacks.
type cpuStack struct {
	addrs []uint64
	end   symbol.StackEnd
}

type cpuCount struct{ samples, kernel uint64 }

// cpuStacks interns the unwound stacks and counts each window's samples by
// stack. The kernel's stack map did both before #221; the stacks are
// unwound in user space now, so their ids are handed out here, never reused
// within a capture.
type cpuStacks struct {
	ids    map[string]int32
	stacks []cpuStack
	key    []byte

	window map[int32]cpuCount  // this window's samples by stack id
	leaves map[uint64]cpuCount // stacks the table had no room for, by leaf
	none   cpuCount            // samples with no leaf at all
	ends   StackEndCounts
}

func newCPUStacks() *cpuStacks {
	return &cpuStacks{
		ids:    make(map[string]int32),
		window: make(map[int32]cpuCount),
		leaves: make(map[uint64]cpuCount),
	}
}

// record counts one sample with its unwound stack.
func (t *cpuStacks) record(addrs []uint64, end symbol.StackEnd, kernel bool) {
	t.ends.add(end, 1)
	k := uint64(0)
	if kernel {
		k = 1
	}
	if len(addrs) == 0 {
		t.none.samples++
		t.none.kernel += k
		return
	}
	t.key = t.key[:0]
	t.key = append(t.key, byte(end))
	for _, a := range addrs {
		t.key = binary.LittleEndian.AppendUint64(t.key, a)
	}
	id, ok := t.ids[string(t.key)]
	if !ok {
		if len(t.stacks) >= cpuStackCap {
			c := t.leaves[addrs[0]]
			c.samples++
			c.kernel += k
			t.leaves[addrs[0]] = c
			return
		}
		id = int32(len(t.stacks))
		t.stacks = append(t.stacks, cpuStack{addrs: append([]uint64(nil), addrs...), end: end})
		t.ids[string(t.key)] = id
	}
	c := t.window[id]
	c.samples++
	c.kernel += k
	t.window[id] = c
}

// stack is the stack with that id.
func (t *cpuStacks) stack(id int32) (cpuStack, bool) {
	if id < 0 || int(id) >= len(t.stacks) {
		return cpuStack{}, false
	}
	return t.stacks[id], true
}

// cpuWindow is one window's samples, taken from cpuStacks.
type cpuWindow struct {
	byStack map[int32]cpuCount
	byLeaf  map[uint64]cpuCount
	none    cpuCount
	ends    StackEndCounts
}

// drain hands over the window's counts and starts the next.
func (t *cpuStacks) drain() cpuWindow {
	w := cpuWindow{byStack: t.window, byLeaf: t.leaves, none: t.none, ends: t.ends}
	t.window = make(map[int32]cpuCount, len(w.byStack))
	t.leaves = make(map[uint64]cpuCount)
	t.none, t.ends = cpuCount{}, StackEndCounts{}
	return w
}

// cpuOmitted is what the top-N cut left outside a profile: how many functions
// did not fit and how many samples they held.
//
// Same contract as heapOmitted, for the same reason: with a truncated list a
// consumer cannot tell a function that stopped running from one that stopped
// being reported, and the two call for opposite responses. Sites == 0 says the
// list is a census; otherwise Samples bounds what any single missing function
// can account for.
type cpuOmitted struct {
	Sites   int
	Samples uint64
}

// outranksCPUSite reports whether a is more significant than b: samples first,
// then a deterministic tie-break so a profile does not reshuffle between
// windows for no reason.
func outranksCPUSite(a, b CPUSite) bool {
	switch {
	case a.Samples != b.Samples:
		return a.Samples > b.Samples
	case a.Func != b.Func:
		return a.Func < b.Func
	case a.Module != b.Module:
		return a.Module < b.Module
	default:
		return a.Addr < b.Addr
	}
}

// topCPUSites returns the n most-sampled functions, descending, with an account
// of what it dropped. n < 0 keeps all.
func topCPUSites(sites []CPUSite, n int) ([]CPUSite, cpuOmitted) {
	out := make([]CPUSite, len(sites))
	copy(out, sites)
	sort.Slice(out, func(i, j int) bool { return outranksCPUSite(out[i], out[j]) })
	if n < 0 || len(out) <= n {
		return out, cpuOmitted{}
	}
	var om cpuOmitted
	for _, s := range out[n:] {
		om.Sites++
		om.Samples += s.Samples
	}
	return out[:n], om
}

// withCPUShares fills SharePct against total, which INCLUDES the unresolved
// samples. The shares therefore sum to less than 100 exactly when the axis
// could not see part of what the target was doing, and that shortfall is the
// honest reading of it — normalising over the resolved samples alone would
// present a 6%-visible profile as if it were the whole picture.
func withCPUShares(sites []CPUSite, total uint64) []CPUSite {
	if total == 0 {
		return sites
	}
	for i := range sites {
		sites[i].SharePct = float64(sites[i].Samples) / float64(total) * 100
	}
	return sites
}

// cpuAddrHex formats a sample address for display; 0 means the stack walk
// failed, which foldCPUSites keeps out of the list entirely.
func cpuAddrHex(addr uint64) string {
	if addr == 0 {
		return "unknown"
	}
	return fmt.Sprintf("0x%x", addr)
}

// achievedHz turns the sampler's own delivery count into the per-CPU frequency
// it actually ran at over a window. Zero when there is nothing to divide by,
// never a fallback to the requested rate: publishing the requested rate as
// though it had been measured is the specific mistake #108 was about.
func achievedHz(firedDelta uint64, windowSeconds float64, ncpu int) float64 {
	if windowSeconds <= 0 || ncpu <= 0 {
		return 0
	}
	return float64(firedDelta) / windowSeconds / float64(ncpu)
}
