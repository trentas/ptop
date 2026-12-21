package collector

import (
	"sort"
	"time"

	"github.com/trentas/ptop/internal/bpf"
)

// What a process waited on while it was meant to shut down (#241). The
// lifecycle probe sends a record at the target's first SIGTERM, and the
// collector asks the offcpu collector for a reading then (graceMark). At the
// exit it asks for another, and the difference is the window's (graceDiff).
// Build-tag-free: the arithmetic is what a reader has to trust.

// graceSource is the offcpu collector, as the lifecycle collector reads it.
type graceSource interface {
	graceMark(termNs uint64) (*graceMark, error)
	graceWaits(m *graceMark) (*GraceWaits, error)
}

// graceLink is a grace source, and whether what it reads is withheld: a
// filter that matches nothing leaves the offcpu maps empty, and their zeros
// would read as a process that never waited (#199).
type graceLink struct {
	src      graceSource
	withheld func() bool
}

// graceAcc is a reason's waits at one reading: those ended, and their time,
// with the open ones counted up to the reading.
type graceAcc struct{ count, ns uint64 }

// graceMark is the reading at the SIGTERM.
type graceMark struct {
	termNs  uint64 // the SIGTERM, CLOCK_MONOTONIC, as the kernel stamped it
	at      uint64 // the reading, CLOCK_MONOTONIC
	threads int
	base    [offCPUReasons]graceAcc
	unseen  [offCPUReasons]int
}

// graceTotals folds a reading to reasons. With open, a wait still open counts
// up to the reading, its time only: its count is the reading that sees it
// end. Without, only the ended waits count, which is the reading at the exit,
// where every thread has gone and every wait has ended. A thread's last
// switch-out at its exit closes no wait of its own (OFF_EXITED).
func graceTotals(r bpf.OffCPUReading, table []string, open bool) [offCPUReasons]graceAcc {
	var out [offCPUReasons]graceAcc
	for c, st := range r.Classes {
		reason, _ := classReason(c, table)
		out[reason].count += st.Count
		out[reason].ns += st.SumNs
	}
	if open {
		for _, o := range r.Open {
			reason, _ := classReason(o.Class, table)
			out[reason].ns += o.Ns
		}
	}
	return out
}

// graceDiff is the window: the reading at the exit less the one at the
// SIGTERM. A wait open at the mark was counted there up to the mark and is
// whole at the exit, so the difference holds the part after the mark. A
// reading taken while a wait ends can miss it (ThreadsTracer.OffCPU), so a
// reason can read lower at the exit than at the mark: it reads 0, never a
// wrap.
func graceDiff(m *graceMark, final [offCPUReasons]graceAcc) *GraceWaits {
	g := &GraceWaits{Threads: m.threads}
	if m.at > m.termNs {
		g.MarkLag = time.Duration(m.at - m.termNs)
	}
	for i := range final {
		var r GraceReason
		r.Reason = OffCPUReason(i)
		if final[i].count > m.base[i].count {
			r.Count = final[i].count - m.base[i].count
		}
		if final[i].ns > m.base[i].ns {
			r.SumNs = final[i].ns - m.base[i].ns
		}
		if r.Count > 0 || r.SumNs > 0 {
			g.Reasons = append(g.Reasons, r)
		}
		if m.unseen[i] > 0 {
			g.Unseen = append(g.Unseen, GraceUnseen{Reason: OffCPUReason(i), Threads: m.unseen[i]})
		}
	}
	sort.SliceStable(g.Reasons, func(a, b int) bool { return g.Reasons[a].SumNs > g.Reasons[b].SumNs })
	return g
}
