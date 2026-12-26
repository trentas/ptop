package tui

import (
	"fmt"
	"strings"

	"github.com/trentas/ptop/pkg/collector"
)

// What the capture costs the target, and what its probes lost (#334).

// captureCost is the last CaptureCost, and ptop's own CPU over the readings
// this view took.
type captureCost struct {
	last           collector.CaptureCost
	ptopSum, ptopN float64
}

func (c captureCost) add(v collector.CaptureCost) captureCost {
	c.last = v
	if v.PtopKnown {
		c.ptopSum, c.ptopN = c.ptopSum+v.PtopCPUPct, c.ptopN+1
	}
	return c
}

// showCostPct is the share of the target's CPU from which the status bar says
// what the probes cost; with a budget, half of the budget, when that is less.
const showCostPct = 1.0

// costSegment is the status bar's, "" when the cost is under the threshold or
// was not weighed. A budget is per probe, so the probe nearest to it is named.
func (m Model) costSegment() string {
	from := showCostPct
	if b := m.cfg.OverheadBudgetPct; b > 0 {
		from = min(from, b/2)
	}
	var top collector.ProbeCost
	for _, p := range m.Cost.last.Probes {
		if p.TargetShareKnown && p.TargetSharePct > top.TargetSharePct {
			top = p
		}
	}
	if top.Probe == "" || top.TargetSharePct < from {
		return ""
	}
	s := fmt.Sprintf("%s probe ~%.1f%% of target CPU", top.Probe, top.TargetSharePct)
	if b := m.cfg.OverheadBudgetPct; b > 0 {
		s += fmt.Sprintf(" (budget %.4g%%)", b)
	}
	return s
}

// probeCostNote is what the overlay adds to a probe's row; "" for one with no
// estimate, which costLines says of all of them at once.
func (m Model) probeCostNote(probe string) string {
	for _, p := range m.Cost.last.Probes {
		if p.Probe != probe {
			continue
		}
		if !p.TargetShareKnown {
			return fmt.Sprintf(" · costs ~%.1f%% of a core (estimate)", p.EstimatePct)
		}
		return fmt.Sprintf(" · costs ~%.1f%% of the target's CPU (estimate)", p.TargetSharePct)
	}
	return ""
}

// costLines are the overlay's rows on the cost: ptop's own, whose is estimated,
// and the calls the target made for a probe. nil before a reading.
func (m Model) costLines() [][2]string {
	c := m.Cost
	if c.last.Timestamp.IsZero() {
		return nil
	}
	own := "not measured"
	if c.ptopN > 0 {
		own = fmt.Sprintf("%.1f%% of a core on average, not the target's", c.ptopSum/c.ptopN)
		if c.last.PtopKnown {
			own = fmt.Sprintf("%.1f%% of a core, %.1f%% on average, not the target's", c.last.PtopCPUPct, c.ptopSum/c.ptopN)
		}
	}
	var names []string
	for _, p := range c.last.Probes {
		names = append(names, p.Probe)
	}
	est := "no running probe has an estimate"
	if len(names) > 0 {
		est = strings.Join(names, ", ") + "; the others are not estimated"
	}
	out := [][2]string{{"ptop itself", own}, {"estimated", est}}
	if t := c.last.Trampolines; t != nil && t.Count > 0 {
		out = append(out, [2]string{"probe syscalls", fmt.Sprintf("%s by the target, %s in all: ptop's probes or another tracer's",
			fmtCount(t.Count), fmtNs(float64(t.LatencyNs)))})
	}
	return out
}

// The notes on what a lane lost, each "" when it lost nothing. They are
// cumulative since the probe attached, as the panels they sit on are.

func (m Model) filesLostNote() string {
	if n := m.IOLost.Opens + m.IOLost.FirstCalls; n > 0 {
		return fmt.Sprintf("%s name%s lost: up to that many files read fd=N or are missing below", fmtCount(n), plural(int(n)))
	}
	return ""
}

func (m Model) fsEventsLostNote() string {
	if n := m.IOLost.FSEvents; n > 0 {
		return fmt.Sprintf("%s lost: denials, deletes or renames", fmtCount(n))
	}
	return ""
}

func (m Model) connsLostNote() string {
	var parts []string
	if n := m.NetThroughput.DroppedConnections; n > 0 {
		parts = append(parts, fmt.Sprintf("%s connection%s not recorded: no row, no bytes", fmtCount(n), plural(int(n))))
	}
	var skipped uint64
	for _, n := range m.NetThroughput.SkippedRuns {
		skipped += n
	}
	if skipped > 0 {
		parts = append(parts, fmt.Sprintf("%s probe run%s skipped by the kernel", fmtCount(skipped), plural(int(skipped))))
	}
	return strings.Join(parts, " · ")
}

func (m Model) procsLostNote() string {
	var parts []string
	if n := m.LifecycleLost.RingLost; n > 0 {
		parts = append(parts, fmt.Sprintf("%s fork, exec or exit event%s lost", fmtCount(n), plural(int(n))))
	}
	if n := m.LifecycleLost.Untracked; n > 0 {
		parts = append(parts, fmt.Sprintf("%s task%s not tracked", fmtCount(n), plural(int(n))))
	}
	return strings.Join(parts, " · ")
}

// lostTitle marks a panel's title where the panel has no row to spare for a note.
func lostTitle(title string, notes ...string) string {
	for _, n := range notes {
		if n != "" {
			return title + " · incomplete"
		}
	}
	return title
}

// withNote puts a note above a body of h rows, which it takes one of. A panel
// with a single row keeps it for the body.
func withNote(note string, w, h int, body func(h int) string) string {
	if note == "" || h < 2 {
		return body(h)
	}
	return DimStyle.Render(truncate(note, w)) + "\n" + body(h-1)
}

// nonZero is v for the export, or nil when it is empty.
func nonZero[T any](v T, empty bool) *T {
	if empty {
		return nil
	}
	return &v
}
