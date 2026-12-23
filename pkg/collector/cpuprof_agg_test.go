package collector

import (
	"testing"

	"github.com/trentas/ptop/pkg/symbol"
)

func rawAt(addr uint64, fn, module string, line int, sid int32, samples uint64) rawCPUSite {
	return rawCPUSite{
		Addr:    addr,
		Frame:   symbol.Frame{Func: fn, Module: module, Line: line, Offset: addr},
		StackID: sid,
		Samples: samples,
	}
}

// The defect this fold exists to prevent, stated as a test: CPU samples land
// all over a function's body, so folding by address the way the heap axis does
// shatters one hot function into an entry per sampled instruction. Six
// addresses inside one function are one site, not six.
func TestFoldCPUSitesFoldsOneFunctionReachedAtManyAddresses(t *testing.T) {
	raw := []rawCPUSite{
		rawAt(0x1000, "main.hot", "app", 10, 1, 40),
		rawAt(0x1008, "main.hot", "app", 11, 2, 30),
		rawAt(0x1010, "main.hot", "app", 12, 3, 20),
		rawAt(0x2000, "main.cold", "app", 99, 4, 5),
	}
	sites, unresolved := foldCPUSites(raw)
	if unresolved != 0 {
		t.Errorf("unresolved = %d, want 0", unresolved)
	}
	if len(sites) != 2 {
		t.Fatalf("got %d sites, want 2 (one per function): %+v", len(sites), sites)
	}
	var hot CPUSite
	for _, s := range sites {
		if s.Func == "main.hot" {
			hot = s
		}
	}
	if hot.Samples != 90 {
		t.Errorf("main.hot has %d samples, want 40+30+20=90", hot.Samples)
	}
	// The identity comes from the dominant sample, which is what makes Line
	// the hottest line in the function rather than an arbitrary one.
	if hot.Line != 10 || hot.Addr != 0x1000 || hot.StackID != 1 {
		t.Errorf("identity should come from the dominant sample (line 10, 0x1000, stack 1), got line %d, %#x, stack %d",
			hot.Line, hot.Addr, hot.StackID)
	}
}

// A later stack that outranks the first must re-donate EVERY identity field,
// not just the one being compared — otherwise a site reports one sample's
// address with another's line.
func TestFoldCPUSitesIdentityStaysOneObservation(t *testing.T) {
	sites, _ := foldCPUSites([]rawCPUSite{
		rawAt(0x1000, "main.hot", "app", 10, 1, 5),
		rawAt(0x1020, "main.hot", "app", 44, 7, 500),
	})
	if len(sites) != 1 {
		t.Fatalf("want 1 site, got %d", len(sites))
	}
	s := sites[0]
	if s.Samples != 505 {
		t.Errorf("samples = %d, want 505", s.Samples)
	}
	if s.Addr != 0x1020 || s.Line != 44 || s.StackID != 7 || s.Offset != 0x1020 {
		t.Errorf("identity should be entirely the dominant sample's, got %#x line %d stack %d offset %#x",
			s.Addr, s.Line, s.StackID, s.Offset)
	}
}

// An address that resolved to a module but to no symbol folds by MODULE. A
// stripped third-party library is then one readable entry, not one entry per
// sampled instruction — the same fragmentation, one level down.
func TestFoldCPUSitesFoldsUnsymbolizedFramesByModule(t *testing.T) {
	sites, unresolved := foldCPUSites([]rawCPUSite{
		rawAt(0x7f01, "", "libfoo.so", 0, 1, 10),
		rawAt(0x7f88, "", "libfoo.so", 0, 2, 25),
		rawAt(0x7fcc, "", "libbar.so", 0, 3, 3),
	})
	if unresolved != 0 {
		t.Errorf("a resolved module is not an unresolved sample: %d", unresolved)
	}
	if len(sites) != 2 {
		t.Fatalf("want one site per module, got %d: %+v", len(sites), sites)
	}
	for _, s := range sites {
		if s.Module == "libfoo.so" && s.Samples != 35 {
			t.Errorf("libfoo.so has %d samples, want 35", s.Samples)
		}
	}
}

// The blind-axis case. A failed stack walk must never take a slot in the
// ranking: on a target built without frame pointers it would win every time and
// present a nearly blind axis as a confident one-item profile.
func TestFoldCPUSitesKeepsFailedWalksOutOfTheRanking(t *testing.T) {
	sites, unresolved := foldCPUSites([]rawCPUSite{
		{Addr: 0, StackID: -14, Samples: 900},
		{Addr: 0, StackID: -22, Samples: 50},
		rawAt(0x1000, "main.hot", "app", 10, 1, 20),
	})
	if unresolved != 950 {
		t.Errorf("unresolved = %d, want 950", unresolved)
	}
	if len(sites) != 1 || sites[0].Func != "main.hot" {
		t.Fatalf("only the resolved function belongs in the list, got %+v", sites)
	}
}

// Shares are computed against the TOTAL, unresolved samples included, so they
// sum to less than 100 exactly when the axis is partly blind. Normalising over
// the resolved samples alone would report a 2%-visible profile as the whole
// picture.
func TestCPUSharesDoNotHideTheBlindFraction(t *testing.T) {
	sites := withCPUShares([]CPUSite{{Samples: 20}}, 1000)
	if got := sites[0].SharePct; got < 1.99 || got > 2.01 {
		t.Errorf("share = %v, want ~2 (20 of 1000, not 20 of 20)", got)
	}
}

func TestTopCPUSitesReportsWhatItDropped(t *testing.T) {
	sites := []CPUSite{
		{Func: "a", Samples: 100}, {Func: "b", Samples: 50},
		{Func: "c", Samples: 7}, {Func: "d", Samples: 3},
	}
	top, om := topCPUSites(sites, 2)
	if len(top) != 2 || top[0].Func != "a" || top[1].Func != "b" {
		t.Fatalf("top = %+v", top)
	}
	if om.Sites != 2 || om.Samples != 10 {
		t.Errorf("omitted = %+v, want 2 sites / 10 samples", om)
	}
	// Nothing dropped must report nothing dropped — that is the state in which
	// a consumer may read absence as zero.
	if _, om := topCPUSites(sites, 4); om.Sites != 0 || om.Samples != 0 {
		t.Errorf("a census should omit nothing, got %+v", om)
	}
}

// The rate is measured or it is absent. Falling back to the requested rate is
// the exact mistake #108 was about, so there is no path here that can invent
// one.
func TestAchievedHzIsMeasuredOrZero(t *testing.T) {
	if got := achievedHz(792, 4, 2); got != 99 {
		t.Errorf("achievedHz(792, 4s, 2cpu) = %v, want 99", got)
	}
	if got := achievedHz(100, 0, 2); got != 0 {
		t.Errorf("no window means no measurement, got %v", got)
	}
	if got := achievedHz(100, 1, 0); got != 0 {
		t.Errorf("no CPUs means no measurement, got %v", got)
	}
}

// A new collector value defaults to the snapshot class, which is what keeps a
// per-occurrence flood from starving it (#108/#121). Pinned because the default
// is the safe direction and a future edit could move it.
func TestCPUProfileIsShedAsASnapshot(t *testing.T) {
	if isPerOccurrenceValue(CPUProfile{}) {
		t.Error("CPUProfile is a periodic snapshot; classing it per-occurrence lets a flood shed it")
	}
}

// A frame with neither a function nor a module is not a site: nothing can name
// it. Letting it into the ranking published a lie — measured on a real capture,
// three samples at a bare 0xfa5ac80bb7d0 sat in the list as a row with no name
// while unresolved_samples read 0, so the axis claimed to have named everything
// it saw.
func TestFoldCPUSitesTreatsANamelessAddressAsUnresolved(t *testing.T) {
	sites, unresolved := foldCPUSites([]rawCPUSite{
		rawAt(0x1000, "main.hot", "app", 10, 1, 500),
		{Addr: 0xfa5ac80bb7d0, StackID: 7, Samples: 3}, // outside every mapped module
		{Addr: 0, StackID: -14, Samples: 2},            // the walk failed outright
	})
	if unresolved != 5 {
		t.Errorf("unresolved = %d, want 5 — a nameless address is not a named site", unresolved)
	}
	if len(sites) != 1 || sites[0].Func != "main.hot" {
		t.Fatalf("only the named function belongs in the list, got %+v", sites)
	}
	// And it must still be a site when the module alone is known.
	sites, unresolved = foldCPUSites([]rawCPUSite{
		rawAt(0x7f00, "", "libfoo.so", 0, 1, 9),
	})
	if unresolved != 0 || len(sites) != 1 || sites[0].Module != "libfoo.so" {
		t.Errorf("a module without a symbol is still an answer: sites=%+v unresolved=%d", sites, unresolved)
	}
}

// Kernel-mode samples fold with their function, and stay in its total (#152):
// "this function's 40% is 35 points of syscall" is read off one site.
func TestFoldCPUSitesCarriesKernelSamples(t *testing.T) {
	sys := symbol.Frame{Func: "syscall.Syscall6", Module: "app"}
	raw := []rawCPUSite{
		{Addr: 0x1000, Frame: sys, StackID: 1, Samples: 30, Kernel: 28},
		{Addr: 0x1004, Frame: sys, StackID: 2, Samples: 10, Kernel: 7},
		{Addr: 0x2000, Frame: symbol.Frame{Func: "main.work", Module: "app"}, StackID: 3, Samples: 50},
	}
	sites, _ := foldCPUSites(raw)
	by := map[string]CPUSite{}
	for _, s := range sites {
		by[s.Func] = s
	}
	if s := by["syscall.Syscall6"]; s.Samples != 40 || s.KernelSamples != 35 {
		t.Errorf("syscall wrapper = %d samples, %d in the kernel; want 40, 35", s.Samples, s.KernelSamples)
	}
	if s := by["main.work"]; s.KernelSamples != 0 {
		t.Errorf("a user-only function carries %d kernel samples", s.KernelSamples)
	}
}

// Stacks are interned by their addresses and how they ended: the same
// addresses cut at the copy and walked to the end are two stacks, and a
// window's counts are handed over once (#221).
func TestCPUStacksInternByAddressesAndEnd(t *testing.T) {
	st := newCPUStacks()
	a := []uint64{0x10, 0x20, 0x30}
	st.record(a, symbol.StackComplete, false)
	st.record(a, symbol.StackComplete, true)
	st.record(a, symbol.StackCopy, false)
	st.record(nil, symbol.StackLost, true)
	a[0] = 0x99 // the caller's buffer is reused: the table keeps its own copy
	w := st.drain()
	if len(w.byStack) != 2 || w.byStack[0] != (cpuCount{2, 1}) || w.byStack[1] != (cpuCount{1, 0}) {
		t.Errorf("by stack = %+v, want id 0 {2 1} and id 1 {1 0}", w.byStack)
	}
	if w.none != (cpuCount{1, 1}) {
		t.Errorf("no leaf = %+v, want {1 1}", w.none)
	}
	if w.ends != (StackEndCounts{Complete: 2, Copy: 1, Lost: 1}) {
		t.Errorf("ends = %+v", w.ends)
	}
	if s, ok := st.stack(0); !ok || s.addrs[0] != 0x10 || s.end != symbol.StackComplete {
		t.Errorf("stack 0 = %+v, %v", s, ok)
	}
	if _, ok := st.stack(2); ok {
		t.Error("an id never handed out resolved")
	}
	if w := st.drain(); len(w.byStack) != 0 || w.ends != (StackEndCounts{}) || w.none != (cpuCount{}) {
		t.Errorf("a second drain = %+v, want empty", w)
	}
}

// Past the table's cap a new stack still counts, by its leaf, with no id; a
// stack already interned keeps its own.
func TestCPUStacksOverflowCountsByLeaf(t *testing.T) {
	st := newCPUStacks()
	for i := range cpuStackCap {
		st.record([]uint64{uint64(i + 1), 0x1000}, symbol.StackComplete, false)
	}
	st.record([]uint64{0xfffff, 0x1000}, symbol.StackComplete, true)
	st.record([]uint64{1, 0x1000}, symbol.StackComplete, false)
	w := st.drain()
	if w.byLeaf[0xfffff] != (cpuCount{1, 1}) || w.byStack[0] != (cpuCount{2, 0}) || len(w.byStack) != cpuStackCap {
		t.Errorf("leaf %+v, stack 0 %+v, %d stacks", w.byLeaf[0xfffff], w.byStack[0], len(w.byStack))
	}
}

// Every sample has one leaf state; one with no leaf is unresolved, which is
// foldCPUSites' unresolved count.
func TestCountLeafStatesMatchesTheFold(t *testing.T) {
	raw := []rawCPUSite{
		{Addr: 1, Samples: 5, Frame: symbol.Frame{Func: "f", File: "f.c", Module: "m"}},
		{Addr: 2, Samples: 4, Frame: symbol.Frame{Func: "g", Module: "m"}},
		{Addr: 3, Samples: 3, Frame: symbol.Frame{Module: "m", Offset: 3, BuildID: "ab"}},
		{Addr: 4, Samples: 2, Frame: symbol.Frame{Offset: 4}},
		{Samples: 1},
	}
	n := countLeafStates(raw)
	if n != (SymbolStateCounts{Symbolized: 5, FunctionOnly: 4, ModuleOffset: 3, Unresolved: 3}) {
		t.Errorf("states = %+v", n)
	}
	if _, unresolved := foldCPUSites(raw); unresolved != n.Unresolved {
		t.Errorf("fold's unresolved %d, the states' %d", unresolved, n.Unresolved)
	}
	sites, _ := foldCPUSites(raw)
	for _, s := range sites {
		if s.Func == "f" && s.State != symbol.StateSymbolized || s.Module == "m" && s.Func == "" && s.State != symbol.StateModuleOffset {
			t.Errorf("site %s/%s state %s", s.Func, s.Module, s.State)
		}
	}
}
