package collector

import (
	"math/rand/v2"
	"slices"

	"github.com/trentas/ptop/internal/bpf"
)

// The quantities of a heap row, by sharePart metric. The first three only grow,
// and go through stackShares.
const (
	heapAllocs = iota
	heapLifetimeNs
	heapFrees
	heapLiveBytes
)

// heapCopies is what the copied allocations say of each frame-pointer stack's
// row (#221). Allocations, frees and lifetimes only grow, so they are kept as
// estimates. Live bytes come and go, so they are summed at each reading from
// the copied allocations still live: a leak is credited to the caller whose
// blocks stay, not to the one that allocates most.
type heapCopies struct {
	shares *stackShares
	live   map[uint64]*heapCopy
	coin   func() bool // which half stays when the live set is thinned

	// This reading's, from settle.
	bytes map[int32]map[int32]float64 // fp stack → stack → live bytes
}

// heapCopy is one copied allocation.
type heapCopy struct {
	fp, stack int32
	size      uint64
	weight    float64
	missing   int // readings of the kernel's set in a row without it
}

// heapLiveCopies is how many live copied allocations are followed. Past it
// half of them, drawn at random, are let go and the rest weigh twice, so the
// kernel's set (4,096) keeps room for the new ones.
const heapLiveCopies = 3072

func newHeapCopies() *heapCopies {
	return &heapCopies{
		shares: newStackShares(),
		live:   map[uint64]*heapCopy{},
		coin:   func() bool { return rand.IntN(2) == 0 },
	}
}

// add takes one copy, with the stack it showed.
func (h *heapCopies) add(c *bpf.StackCopy, stack int32) {
	h.shares.add(shareRow{stack: c.FPStack}, stack, 1, c.Weight, [shareMetrics]float64{heapAllocs: 1})
	h.live[c.ID] = &heapCopy{fp: c.FPStack, stack: stack, size: c.Aux, weight: c.Weight}
}

// settle matches the copied allocations with the kernel's set of them: the
// freed ones are credited with their lifetime and let go, and the live ones
// summed. It returns the ids the kernel can forget.
func (h *heapCopies) settle(kernel map[uint64]bpf.CopiedAlloc) (forget []uint64) {
	for id := range kernel {
		if h.live[id] == nil {
			forget = append(forget, id)
		}
	}
	for id, c := range h.live {
		k, ok := kernel[id]
		switch {
		case !ok:
			// The program writes the copy, then the row, so a copy read just
			// now may have its row in the next reading. With none there, the
			// kernel had no room for it.
			if c.missing++; c.missing > 1 {
				delete(h.live, id)
			}
		case k.LifetimeNs > 0:
			h.shares.add(shareRow{stack: c.fp}, c.stack, 0, c.weight,
				[shareMetrics]float64{heapLifetimeNs: float64(k.LifetimeNs), heapFrees: 1})
			delete(h.live, id)
			forget = append(forget, id)
		default:
			c.missing = 0
		}
	}
	if len(h.live) > heapLiveCopies {
		for id, c := range h.live {
			if h.coin() {
				delete(h.live, id)
				forget = append(forget, id)
				continue
			}
			c.weight *= 2
		}
	}
	h.bytes = map[int32]map[int32]float64{}
	for _, c := range h.live {
		if c.missing > 0 {
			continue
		}
		if h.bytes[c.fp] == nil {
			h.bytes[c.fp] = map[int32]float64{}
		}
		h.bytes[c.fp][c.stack] += c.weight * float64(c.size)
	}
	return forget
}

// split divides one row of the kernel's among the stacks its copies showed.
// Live bytes with no live copy behind them stay with the frame-pointer stack.
func (h *heapCopies) split(fp int32, allocs, lifetimeNs, frees, liveBytes uint64) []sharePart {
	parts := h.shares.split(shareRow{stack: fp}, [shareMetrics]uint64{
		heapAllocs: allocs, heapLifetimeNs: lifetimeNs, heapFrees: frees,
	})
	by := h.bytes[fp]
	ids := make([]int32, 0, len(by))
	for id := range by {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	est := make([]float64, len(ids))
	for i, id := range ids {
		est[i] = by[id]
	}
	live, left := divide(liveBytes, est)
	give := func(id int32, n uint64) {
		if n == 0 {
			return
		}
		for i := range parts {
			if parts[i].stack == id {
				parts[i].v[heapLiveBytes] += n
				return
			}
		}
		p := sharePart{stack: id}
		p.v[heapLiveBytes] = n
		parts = append(parts, p)
	}
	for i, id := range ids {
		give(id, live[i])
	}
	give(fp, left)
	return parts
}

// heapSuspects is which stacks have an allocation past the leak threshold.
type heapSuspects struct {
	rows  map[int32]bool           // frame-pointer stacks with one
	stack map[int32]map[int32]bool // of those, the full stacks of the copied ones
}

func (h *heapCopies) suspects(leaks []bpf.HeapLeak) heapSuspects {
	s := heapSuspects{rows: map[int32]bool{}, stack: map[int32]map[int32]bool{}}
	for _, lk := range leaks {
		s.rows[lk.StackID] = true
		c := h.live[lk.Copy]
		if lk.Copy == 0 || c == nil {
			continue
		}
		if s.stack[lk.StackID] == nil {
			s.stack[lk.StackID] = map[int32]bool{}
		}
		s.stack[lk.StackID][c.stack] = true
	}
	return s
}

// has says whether a part of fp's row is suspected. The copied allocations say
// which stacks are; where none past the threshold was copied, every part with
// live bytes may be.
func (s heapSuspects) has(fp int32, p sharePart) bool {
	if !s.rows[fp] {
		return false
	}
	if by := s.stack[fp]; len(by) > 0 {
		return by[p.stack] || (p.stack == fp && p.v[heapLiveBytes] > 0)
	}
	return p.v[heapLiveBytes] > 0
}
