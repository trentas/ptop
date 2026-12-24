package collector

import (
	"math/rand/v2"
	"testing"

	"github.com/trentas/ptop/internal/bpf"
	"github.com/trentas/ptop/pkg/symbol"
)

func partOf(parts []sharePart, stack int32) sharePart {
	for _, p := range parts {
		if p.stack == stack {
			return p
		}
	}
	return sharePart{stack: stack}
}

func sumParts(parts []sharePart, m int) (n uint64) {
	for _, p := range parts {
		n += p.v[m]
	}
	return n
}

const (
	stackA = fullStackBase
	stackB = fullStackBase + 1
)

func TestDivide(t *testing.T) {
	for _, tc := range []struct {
		name  string
		total uint64
		est   []float64
		want  []uint64
		left  uint64
	}{
		{"a census is exact", 40, []float64{30, 10}, []uint64{30, 10}, 0},
		{"a sample a little short is scaled", 100, []float64{45, 45}, []uint64{50, 50}, 0},
		{"a sample a little over is scaled", 100, []float64{60, 60}, []uint64{50, 50}, 0},
		{"the parts are whole and add up", 10, []float64{3, 3, 3}, []uint64{4, 3, 3}, 0},
		{"copies of half the row leave the rest", 100, []float64{50, 0}, []uint64{50, 0}, 50},
		{"no copies leave it all", 7, []float64{0, 0}, []uint64{0, 0}, 7},
		{"nothing to divide", 0, []float64{3}, []uint64{0}, 0},
	} {
		got, left := divide(tc.total, tc.est)
		if left != tc.left {
			t.Errorf("%s: left %d, want %d", tc.name, left, tc.left)
		}
		for i := range tc.want {
			if got[i] != tc.want[i] {
				t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
				break
			}
		}
	}
}

// A row whose every event was copied divides exactly, and an event copied
// after the row was read is the next reading's.
func TestSplitCensus(t *testing.T) {
	s := newStackShares()
	row := shareRow{scope: 9, stack: 3}
	for range 30 {
		s.add(row, stackA, 1, 1, [shareMetrics]float64{1})
	}
	s.add(row, stackB, 1, 1, [shareMetrics]float64{1})
	s.split(row, [shareMetrics]uint64{30}) // the last one is not in the row yet
	for range 9 {
		s.add(row, stackB, 1, 1, [shareMetrics]float64{1})
	}
	parts := s.split(row, [shareMetrics]uint64{40})
	if a, b := partOf(parts, stackA), partOf(parts, stackB); a.v[0] != 30 || b.v[0] != 10 || a.copies != 30 || b.copies != 10 {
		t.Errorf("A %d of %d copies, B %d of %d; want 30 of 30, 10 of 10", a.v[0], a.copies, b.v[0], b.copies)
	}
	if other := s.split(shareRow{scope: 8, stack: 3}, [shareMetrics]uint64{5}); len(other) != 1 || other[0].stack != 3 || other[0].v[0] != 5 {
		t.Errorf("a row with no copies: %+v, want all of it on its frame-pointer stack", other)
	}
}

// A consumer subtracts two readings, so no stack's part may shrink, and one
// that stopped must stop growing, whatever the sample's noise.
func TestSplitNeverTakesBack(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	s := newStackShares()
	row := shareRow{stack: 1}
	draw := func(stack int32, n int, p float64) {
		for range n {
			if r.Float64() < p {
				s.add(row, stack, 1, 1/p, [shareMetrics]float64{1})
			}
		}
	}
	draw(stackA, 1_000_000, 0.0002)
	draw(stackB, 1_000_000, 0.0002)
	total := uint64(2_000_000)
	prev := s.split(row, [shareMetrics]uint64{total})
	for i := range 20 {
		draw(stackB, 1000, 0.1) // only B, from here on
		total += 1000
		parts := s.split(row, [shareMetrics]uint64{total})
		if got := sumParts(parts, 0); got != total {
			t.Fatalf("reading %d: the parts add up to %d, want %d", i, got, total)
		}
		if a, was := partOf(parts, stackA).v[0], partOf(prev, stackA).v[0]; a != was {
			t.Fatalf("reading %d: A went from %d to %d with no event of its own", i, was, a)
		}
		if b, was := partOf(parts, stackB).v[0], partOf(prev, stackB).v[0]; b < was {
			t.Fatalf("reading %d: B went back from %d to %d", i, was, b)
		}
		prev = parts
	}
}

// What no copy accounts for stays with the kernel's stack, never spread.
func TestSplitLeavesWhatWasNotCopied(t *testing.T) {
	s := newStackShares()
	row := shareRow{stack: 1}
	for range 100 {
		s.add(row, stackA, 1, 1, [shareMetrics]float64{1, 5})
	}
	// 100 short waits copied, and one long one that was not.
	parts := s.split(row, [shareMetrics]uint64{101, 100500})
	a, fp := partOf(parts, stackA), partOf(parts, 1)
	if a.v[1] != 500 || fp.v[1] != 100000 || fp.copies != 0 {
		t.Errorf("A has %dns and the frame-pointer stack %dns; want 500 and 100000", a.v[1], fp.v[1])
	}
	if sumParts(parts, 0) != 101 {
		t.Errorf("counts add up to %d, want 101", sumParts(parts, 0))
	}
}

func TestSharesAreBounded(t *testing.T) {
	s := newStackShares()
	for i := range shareCap + 10 {
		s.add(shareRow{scope: uint64(i)}, stackA, 1, 1, [shareMetrics]float64{1})
	}
	if s.pairs != shareCap || len(s.rows) != shareCap {
		t.Errorf("%d pairs, %d rows; want %d", s.pairs, len(s.rows), shareCap)
	}
	tab := newStackTable()
	for i := range fullStackCap {
		if _, ok := tab.intern([]uint64{uint64(i + 1)}, symbol.StackComplete); !ok {
			t.Fatalf("stack %d refused", i)
		}
	}
	if _, ok := tab.intern([]uint64{1 << 40}, symbol.StackComplete); ok {
		t.Error("a stack past the cap was taken")
	}
	if id, ok := tab.intern([]uint64{1}, symbol.StackComplete); !ok || id != fullStackBase {
		t.Errorf("a known stack past the cap: %d, %v", id, ok)
	}
}

func TestWithoutCxxRuntime(t *testing.T) {
	frames := map[uint64]symbol.Frame{
		1: {Module: "libstdc++.so.6", Func: "_Znwm"},
		2: {Module: "libc.so.6", Func: "x"},
		3: {Module: "app", Func: "_ZnwmSt11align_val_t"},
		4: {Module: "app", Func: "mine"},
		5: {Module: "libstdc++.so.6", Func: "execute_native_thread_routine"},
	}
	resolve := func(a uint64) symbol.Frame { return frames[a] }
	for _, tc := range []struct{ in, want []uint64 }{
		{[]uint64{1, 4, 5}, []uint64{4, 5}},
		{[]uint64{2, 1, 4}, []uint64{2, 4}},
		{[]uint64{3, 4}, []uint64{4}},
		{[]uint64{1, 5}, []uint64{1, 5}},
	} {
		got := withoutCxxRuntime(tc.in, resolve)
		if len(got) != len(tc.want) {
			t.Errorf("%v: %v, want %v", tc.in, got, tc.want)
			continue
		}
		for i := range got {
			if got[i] != tc.want[i] {
				t.Errorf("%v: %v, want %v", tc.in, got, tc.want)
				break
			}
		}
	}
}

// A lock's busiest site is the one whose stacks wait most together, not the
// one with the busiest single stack.
func TestLockSiteStackSumsASitesStacks(t *testing.T) {
	site := func(id int32) lockSite { return lockSite{addr: uint64(id / 10)} }
	stack, copies := lockSiteStack([]lockSample{
		{StackID: 10, WaitCount: 5, Copies: 1},
		{StackID: 20, WaitCount: 4, Copies: 2},
		{StackID: 21, WaitCount: 3, Copies: 3},
		{StackID: -1, WaitCount: 100},
	}, site)
	if stack != 20 || copies != 5 {
		t.Errorf("stack %d with %d copies, want 20 with 5", stack, copies)
	}
	if stack, _ := lockSiteStack([]lockSample{{StackID: -14, WaitCount: 2}}, site); stack != -1 {
		t.Errorf("no stack at all: %d, want -1", stack)
	}
}

func TestSplitLockSamplesKeepsTheTotals(t *testing.T) {
	s := newStackShares()
	for i := range 4 {
		s.add(shareRow{scope: 7, stack: 1}, stackA+int32(i%2), 1, 1, [shareMetrics]float64{1})
	}
	out := splitLockSamples([]lockSample{{UAddr: 7, StackID: 1, WaitCount: 4, WakeCount: 9, LatSumNs: 80, LatCount: 4}}, s)
	var got lockSample
	for _, l := range out {
		got.WaitCount += l.WaitCount
		got.WakeCount += l.WakeCount
		got.LatSumNs += l.LatSumNs
		got.LatCount += l.LatCount
	}
	if len(out) != 2 || got.WaitCount != 4 || got.WakeCount != 9 || got.LatSumNs != 80 || got.LatCount != 4 {
		t.Errorf("%d parts, totals %+v", len(out), got)
	}
}

func TestHeapCopies(t *testing.T) {
	h := newHeapCopies()
	add := func(id uint64, stack int32, size uint64) {
		h.add(&bpf.StackCopy{ID: id, Aux: size, FPStack: 1, Weight: 1}, stack)
	}
	add(1, stackA, 1000)
	add(2, stackB, 10)
	add(3, stackB, 10)
	forget := h.settle(map[uint64]bpf.CopiedAlloc{
		1: {Size: 1000}, 2: {Size: 10, LifetimeNs: 50}, 3: {Size: 10, LifetimeNs: 70}, 99: {Size: 1},
	})
	if len(forget) != 3 { // the two freed, and one ptop never read
		t.Errorf("forget %v, want 3 ids", forget)
	}
	parts := h.split(1, 3, 120, 2, 1000)
	a, b := partOf(parts, stackA), partOf(parts, stackB)
	if a.v != [shareMetrics]uint64{1, 0, 0, 1000} || b.v != [shareMetrics]uint64{2, 120, 2, 0} {
		t.Errorf("A %v, B %v", a.v, b.v)
	}

	// The suspected one is the caller whose copied block is old.
	sus := h.suspects([]bpf.HeapLeak{{StackID: 1, Size: 1000, Copy: 1}})
	if !sus.has(1, a) || sus.has(1, b) {
		t.Errorf("suspected: A %v, B %v; want A alone", sus.has(1, a), sus.has(1, b))
	}

	// A copy the kernel had no room to follow is let go at the second reading.
	add(4, stackB, 10)
	h.settle(map[uint64]bpf.CopiedAlloc{1: {Size: 1000}})
	if h.live[4] == nil {
		t.Error("a copy whose row may still come was let go at once")
	}
	h.settle(map[uint64]bpf.CopiedAlloc{1: {Size: 1000}})
	if h.live[4] != nil {
		t.Error("a copy with no row was kept")
	}

	// Live bytes nobody copied stay with the kernel's stack.
	parts = h.split(1, 4, 120, 2, 1_000_000)
	if fp := partOf(parts, 1); fp.v[heapLiveBytes] != 999_000 {
		t.Errorf("%d live bytes left with the frame-pointer stack, want 999000", fp.v[heapLiveBytes])
	}
}

// Thinned, the live copies still stand for the same bytes.
func TestHeapCopiesThin(t *testing.T) {
	h := newHeapCopies()
	n := 0
	h.coin = func() bool { n++; return n%2 == 0 }
	kernel := map[uint64]bpf.CopiedAlloc{}
	for i := range uint64(heapLiveCopies + 2) {
		h.add(&bpf.StackCopy{ID: i + 1, Aux: 100, FPStack: 1, Weight: 1}, stackA)
		kernel[i+1] = bpf.CopiedAlloc{Size: 100}
	}
	forget := h.settle(kernel)
	if len(h.live) != (heapLiveCopies+2)/2 || len(forget) != (heapLiveCopies+2)/2 {
		t.Errorf("%d kept, %d forgotten; want half each", len(h.live), len(forget))
	}
	if got, want := h.bytes[1][stackA], float64((heapLiveCopies+2)*100); got != want {
		t.Errorf("the live copies stand for %.0f bytes, want %.0f", got, want)
	}
}
