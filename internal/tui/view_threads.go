package tui

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/charmbracelet/lipgloss"

	"github.com/trentas/ptop/pkg/collector"
)

// renderThreadsView (F4) — assets/mockup.jsx → ThreadView
func renderThreadsView(m Model, w, h int) string {
	if w < minTerminalWidth || h < minContentHeight {
		return MutedStyle.Render("(terminal too small)")
	}
	leftW := w * 2 / 3
	rightW := w - leftW

	// Left: every thread over the ones blocked right now. Right: where the
	// asleep time went over the lock stream.
	blockedH, blocked := blockedPanel(m, leftW, h)
	threadsH := h - blockedH

	// The lock graph takes a third of what is left, and one row at the least.
	inner := threadsH - 3
	lockH := clampInt(inner/3, 1, 5)
	gap := "\n"
	tableH := inner - lockH
	if inner >= 9 {
		gap, tableH = "\n\n", tableH-1
	}
	body := m.orNoSource(srcThreads, leftW-2, tableH, func() string {
		return renderThreadTable(m.Threads, m.threadsSource == "eBPF", leftW-2, tableH)
	}) + gap + renderLockGraph(m, leftW-2, lockH)

	left := lipgloss.JoinVertical(lipgloss.Left, Panel("Thread State", body, leftW, threadsH), blocked)

	offH, off := offCPUPanel(m, rightW, h)
	stream := Panel("Lock Events",
		renderTimelineCompact(filterTimelineByCategory(m.Timeline, "lock"), rightW-2, h-offH-3),
		rightW, h-offH)

	return lipgloss.JoinHorizontal(lipgloss.Top, left, lipgloss.JoinVertical(lipgloss.Left, off, stream))
}

func clampInt(v, lo, hi int) int { return maxInt(lo, minInt(v, hi)) }

// blockedPanel is the Blocked Now panel in a column w by h and its height: what
// it needs, at most two fifths, and half when a thread holds others back.
func blockedPanel(m Model, w, h int) (int, string) {
	const title = "Blocked Now"
	if reason, none := m.noSource(srcWaits); none {
		ph := minInt(6, h*2/5+1)
		return ph, Panel(title, renderNoSource(reason, w-2, ph-3), w, ph)
	}
	if m.Waits == nil {
		return 4, Panel(title, MutedStyle.Render("(waiting for a reading)"), w, 4)
	}
	b := buildBlocked(m, w-2)
	most := h * 2 / 5
	if len(b.cycles)+len(b.roots) > 0 {
		most = h / 2
	}
	ph := minInt(3+b.height(), maxInt(most, 5))
	return ph, Panel(title, renderBlocked(b, w-2, ph-3), w, ph)
}

// offCPUPanel is the Off-CPU panel in a column w by h, and its height.
func offCPUPanel(m Model, w, h int) (int, string) {
	const title = "Off-CPU"
	if reason, none := m.noSource(srcOffCPU); none {
		ph := maxInt(h*2/5, 6)
		return ph, Panel(title, renderNoSource(reason, w-2, ph-3), w, ph)
	}
	s := m.OffCPUWin.fold()
	ph := offCPUHeight(s, h)
	return ph, Panel(title, renderOffCPU(s, w-2, ph-3), w, ph)
}

// renderLockGraph: compact list of the most contended futexes in the current
// window. On macOS the lock graph has no Tier 1 source at all (no public
// __ulock_wait hook); on Linux the futex probe can be off or fail to attach.
// Either way it says so: "no contention detected" is a reading only the probe
// can take (#149). It fits in h rows: with one, that is the most contended lock.
func renderLockGraph(m Model, w, h int) string {
	const title = "lock graph (futex)"
	say := func(what string) string {
		if h < 2 {
			return MutedStyle.Render(truncate(title+": "+what, w))
		}
		return MutedStyle.Render(truncate(title, w)) + "\n" + MutedStyle.Render(truncate(what, w))
	}
	if locksUnavailable {
		return say("not available on macOS — see ?")
	}
	if reason, none := m.noSource(srcLocks); none {
		return say("○ no source — " + reason)
	}
	if len(m.LockGraph) == 0 {
		// The probe counts the waits that begin while it watches. A thread
		// stuck since before the attach began none.
		if m.Waits != nil {
			for _, b := range m.Waits.Blocked {
				if b.Kind == collector.WaitKindLock || b.Kind == collector.WaitKindFutexUnclassified {
					return say("(no new wait seen; threads already stuck: Blocked Now)")
				}
			}
		}
		return say("(no contention detected)")
	}
	if h < 2 {
		return renderLockLine(m.LockGraph[0], w)
	}

	n := minInt(len(m.LockGraph), h-1)
	head, all := title, len(m.LockGraph)
	if m.LockTotals != nil {
		all = max(all, m.LockTotals.Locks)
	}
	if n < all {
		head += fmt.Sprintf(" · %d of %d", n, all)
	}
	lines := []string{MutedStyle.Render(truncate(head, w))}
	for _, e := range m.LockGraph[:n] {
		lines = append(lines, renderLockLine(e, w))
	}
	return strings.Join(lines, "\n")
}

// renderLockLine: "pool.acquire (db.go:42) · ↑42 · 3.2ms · tid=1247".
// The lock is named by the call site contending on it (#89) and falls back to
// the futex word address — see lockSiteLabel. The name absorbs whatever width
// the fixed-size right-hand fields leave, so a long symbol can't overflow the
// panel.
func renderLockLine(e collector.LockEntry, w int) string {
	deltaColor := ColorMuted
	switch {
	case e.WaitDelta >= 100:
		deltaColor = ColorRed
	case e.WaitDelta >= 30:
		deltaColor = ColorAmber
	case e.WaitDelta > 0:
		deltaColor = ColorGreen
	}
	delta := lipgloss.NewStyle().Foreground(deltaColor).Background(ColorPanel).
		Render(fmt.Sprintf("↑%d", e.WaitDelta))

	parts := []string{delta, MutedStyle.Render(fmt.Sprintf("%.1fms", e.LatencyMs))}
	if e.LastWaitTID != 0 {
		parts = append(parts, MutedStyle.Render(fmt.Sprintf("tid=%d", e.LastWaitTID)))
	}
	sep := MutedStyle.Render(" · ")
	tail := strings.Join(parts, sep)

	avail := w - lipgloss.Width(tail) - lipgloss.Width(sep)
	if avail < 8 {
		avail = 8 // never squeeze the name to nothing; the row may wrap instead
	}
	name := lipgloss.NewStyle().Foreground(ColorAmber).Background(ColorPanel).
		Render(truncate(lockSiteLabel(e), avail))

	return name + sep + tail
}

// lockSiteLabel names a lock by the most specific form available, mirroring
// heapSiteLabel:
//
//	func (file:line)  — contention site resolved with a line table (Go)
//	func              — resolved by symbol name only (no line info in the module)
//	module+0xoffset   — stripped module, located by load offset
//	futex@0xADDR      — no site: stack walk failed, /proc mode, or cgroup mode
//
// The first three survive ASLR; the address does not (it is this run's futex
// word), which is why it is the last resort.
func lockSiteLabel(e collector.LockEntry) string {
	if e.Func != "" {
		if e.File != "" && e.Line > 0 {
			return fmt.Sprintf("%s (%s:%d)", e.Func, filepath.Base(e.File), e.Line)
		}
		return e.Func
	}
	if e.Module != "" {
		return fmt.Sprintf("%s+0x%x", e.Module, e.Offset)
	}
	return fmt.Sprintf("futex@0x%x", e.UAddr)
}
