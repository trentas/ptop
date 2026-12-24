package collector

import (
	"encoding/binary"
	"math"
	"sort"
	"strings"

	"github.com/trentas/ptop/pkg/symbol"
)

// The full stacks beside the kernel's frame-pointer ones (#221), kept free of
// any kernel dependency so the rules test on every platform.
//
// The futex, offcpu and heap programs count each event under the stack the
// kernel's frame-pointer walk gave it. Past a frame that keeps no frame
// pointer that stack is wrong, and it is shared: every C++ allocation comes
// from the same frame of operator new. The counts are exact all the same. A
// sample of the events also carries a copy of its stack, which ptop unwinds,
// and stackShares divides each row by what its copies showed.
//
// Dividing is an estimate wherever fewer than all the events were copied, and
// three rules keep it from being a confident wrong one:
//
//   - Each copy weighs what it stands for, 1 over the probability it was
//     drawn with, so a busy caller is not favoured by the sampler's pace.
//   - The parts of a row add up to the row, always.
//   - What the copies do not account for stays with the frame-pointer stack.
//     Spread over the stacks that were copied, a rare long sleep nobody
//     copied would be charged to the busy caller that shares its row.

// fullStackBase starts the ids of the stacks unwound in ptop. The kernel's
// stack-map ids are below its maps' sizes, at most 16,384, and the failed
// walks are negative.
const fullStackBase int32 = 1 << 30

// fullStackCap bounds the stacks a lane keeps, as cpuStackCap does. An event
// whose stack finds the table full stays with its frame-pointer stack.
const fullStackCap = 16384

// shareCap bounds the (row, stack) pairs a lane keeps evidence for.
const shareCap = 65536

// shareCovered is how much of a row its copies must account for to divide all
// of it. The estimate of a sampled row lands a little either side of the row,
// and under this it is short by more than noise.
const shareCovered = 0.75

// stackTable interns unwound stacks. Its ids are never reused in a capture.
type stackTable struct {
	ids    map[string]int32
	stacks []cpuStack
	key    []byte
}

func newStackTable() *stackTable { return &stackTable{ids: map[string]int32{}} }

// intern is the stack's id, or false when the table is full.
func (t *stackTable) intern(addrs []uint64, end symbol.StackEnd) (int32, bool) {
	t.key = append(t.key[:0], byte(end))
	for _, a := range addrs {
		t.key = binary.LittleEndian.AppendUint64(t.key, a)
	}
	if id, ok := t.ids[string(t.key)]; ok {
		return id, true
	}
	if len(t.stacks) >= fullStackCap {
		return 0, false
	}
	id := fullStackBase + int32(len(t.stacks))
	t.stacks = append(t.stacks, cpuStack{addrs: append([]uint64(nil), addrs...), end: end})
	t.ids[string(t.key)] = id
	return id, true
}

// stack is the stack with that id.
func (t *stackTable) stack(id int32) (cpuStack, bool) {
	if id < fullStackBase || int(id-fullStackBase) >= len(t.stacks) {
		return cpuStack{}, false
	}
	return t.stacks[id-fullStackBase], true
}

// shareMetrics is how many quantities of a row are divided at once.
const shareMetrics = 4

// shareRow is a row the kernel counted: a frame-pointer stack, and what else
// keys it (a futex word, a wait's class).
type shareRow struct {
	scope uint64
	stack int32
}

// sharePart is one stack's part of a row. Copies is 0 for the part left with
// the frame-pointer stack.
type sharePart struct {
	stack  int32
	copies uint64
	v      [shareMetrics]uint64
}

// stackShares divides the kernel's rows, reading by reading.
//
// A row only grows, and a reading divides what it grew by since the last one,
// by what the copies taken since then showed. What a stack was given before
// stays given. Dividing the whole row anew each time would move a stack's
// total by the sample's noise over the row's whole history, up or down, and a
// consumer subtracts two readings: of a million allocations, 0.3% of noise is
// 3,000 that nobody made in the window.
type stackShares struct {
	rows  map[shareRow]*shareLedger
	pairs int
}

// shareLedger is one row: the totals divided so far, and each stack's part.
type shareLedger struct {
	seen [shareMetrics]uint64
	by   map[int32]*shareEntry
	// drawn is whether a copy since the last reading stood for more than
	// itself, by metric.
	drawn [shareMetrics]bool
}

type shareEntry struct {
	copies uint64
	owed   [shareMetrics]float64 // shown by copies, not given yet
	given  [shareMetrics]uint64
}

func newStackShares() *stackShares {
	return &stackShares{rows: map[shareRow]*shareLedger{}}
}

// add records what copies showed of a stack, v being one event's quantities
// and weight how many events it stands for. Past shareCap it is dropped: the
// row's copies then fall short of it, and the rest stays with its
// frame-pointer stack.
func (s *stackShares) add(row shareRow, stack int32, copies uint64, weight float64, v [shareMetrics]float64) {
	l := s.rows[row]
	if l == nil {
		if s.pairs >= shareCap {
			return
		}
		l = &shareLedger{by: map[int32]*shareEntry{}}
		s.rows[row] = l
	}
	e := l.by[stack]
	if e == nil {
		if s.pairs >= shareCap {
			return
		}
		s.pairs++
		e = &shareEntry{}
		l.by[stack] = e
	}
	e.copies += copies
	for m, x := range v {
		if x > 0 {
			e.owed[m] += weight * x
			l.drawn[m] = l.drawn[m] || weight > 1
		}
	}
}

// split takes a row's totals at a reading and returns every stack's part of
// it so far, in a fixed order. The parts add up to totals.
func (s *stackShares) split(row shareRow, totals [shareMetrics]uint64) []sharePart {
	l := s.rows[row]
	if l == nil {
		return []sharePart{{stack: row.stack, v: totals}}
	}
	ids := make([]int32, 0, len(l.by)+1)
	for id := range l.by {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	est := make([]float64, len(ids))
	var rest [shareMetrics]uint64
	left := false
	for m, total := range totals {
		if total <= l.seen[m] {
			continue
		}
		grown := total - l.seen[m]
		l.seen[m] = total
		for i, id := range ids {
			est[i] = l.by[id].owed[m]
		}
		got, over := divide(grown, est)
		for i, id := range ids {
			e := l.by[id]
			e.given[m] += got[i]
			// Where every event was copied, what is still owed is of events
			// the kernel had not counted when the row was read: they are in
			// the next reading's. In a sample it is the sampling's error, and
			// is forgotten.
			if e.owed[m] = max(0, e.owed[m]-float64(got[i])); l.drawn[m] {
				e.owed[m] = 0
			}
		}
		l.drawn[m] = false
		rest[m] = over
		left = left || over > 0
	}
	if left {
		// A copy whose unwind gave less than the walk is evidence for the
		// frame-pointer stack itself: one part, not two.
		e := l.by[row.stack]
		if e == nil {
			e = &shareEntry{} // one per row at most: past shareCap too
			l.by[row.stack] = e
			ids = append(ids, row.stack)
			sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
		}
		for m := range rest {
			e.given[m] += rest[m]
		}
	}
	out := make([]sharePart, 0, len(ids))
	for _, id := range ids {
		if e := l.by[id]; e.given != ([shareMetrics]uint64{}) {
			out = append(out, sharePart{stack: id, copies: e.copies, v: e.given})
		}
	}
	if len(out) == 0 {
		return []sharePart{{stack: row.stack, v: totals}}
	}
	return out
}

// divide shares total in proportion to est, by largest remainder, so the
// parts are whole and add up to it. Estimates that cover less than
// shareCovered of the total get what they estimate, and the rest is left over.
func divide(total uint64, est []float64) (parts []uint64, left uint64) {
	parts = make([]uint64, len(est))
	sum := 0.0
	for _, e := range est {
		if e > 0 {
			sum += e
		}
	}
	if total == 0 {
		return parts, 0
	}
	if sum <= 0 {
		return parts, total
	}
	share := total
	if covered := sum / float64(total); covered < shareCovered {
		share = min(total, uint64(math.Round(sum)))
	}
	type rem struct {
		i int
		f float64
	}
	rems := make([]rem, 0, len(est))
	given := uint64(0)
	for i, e := range est {
		if e <= 0 {
			continue
		}
		x := e / sum * float64(share)
		// A float just under its whole number is the whole number: a census
		// must come out as it was counted.
		w := math.Floor(x + 1e-6)
		p := min(uint64(w), share-given)
		parts[i] = p
		given += p
		rems = append(rems, rem{i, x - w})
	}
	sort.SliceStable(rems, func(a, b int) bool { return rems[a].f > rems[b].f })
	for k := 0; given < share && len(rems) > 0; k = (k + 1) % len(rems) {
		// More than one round only where a float lost whole units, past 2^53.
		if short := share - given; short > uint64(len(rems)) {
			parts[rems[k].i] += short - uint64(len(rems)) + 1
			given += short - uint64(len(rems)) + 1
			continue
		}
		parts[rems[k].i]++
		given++
	}
	return parts, total - share
}

// isCxxRuntime reports whether a module is a C++ runtime library: operator
// new, a condition variable's wait, a container's growth. On a full stack it
// is a step on the way to the code that called it, as libc is. On a
// frame-pointer stack it is not stepped over: these libraries often keep no
// frame pointer, the walk has then skipped its caller, and the next frame is
// somebody else.
func isCxxRuntime(mod string) bool {
	if i := strings.LastIndexByte(mod, '/'); i >= 0 {
		mod = mod[i+1:]
	}
	for _, p := range []string{"libstdc++", "libc++", "libsupc++"} {
		if strings.HasPrefix(mod, p) {
			return true
		}
	}
	return false
}

// isOperatorNew matches the C++ allocation functions by their mangled names,
// for a binary with the runtime linked in.
func isOperatorNew(fn string) bool {
	return strings.HasPrefix(fn, "_Znw") || strings.HasPrefix(fn, "_Zna") ||
		strings.HasPrefix(fn, "operator new")
}

// withoutCxxRuntime is a full stack without the C++ runtime's frames, for the
// rules that pick the frame that names a site. A stack that is nothing else is
// returned whole.
func withoutCxxRuntime(addrs []uint64, resolve func(uint64) symbol.Frame) []uint64 {
	if resolve == nil {
		return addrs
	}
	out := make([]uint64, 0, len(addrs))
	for i, a := range addrs {
		fr := resolve(a)
		if isCxxRuntime(fr.Module) || isOperatorNew(fr.Func) {
			continue
		}
		out = append(out, a)
		if !isLoaderModule(fr.Module) {
			// The application's: the rest of the stack is not looked at.
			return append(out, addrs[i+1:]...)
		}
	}
	for _, a := range out {
		if a != 0 {
			return out
		}
	}
	return addrs
}
