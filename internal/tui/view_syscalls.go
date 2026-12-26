package tui

import (
	"github.com/charmbracelet/lipgloss"

	"github.com/trentas/ptop/pkg/collector"
)

// renderSyscallsView (F2) — assets/mockup.jsx → SyscallView
//
//   ┌── Syscall Frequency (2/3) ────────────┬── Event Stream (1/3) ───┐
//   │ name   ▇▇▇▇▇▇▇▇  count  err  avg  pct │ 12:34:56 SYS read fd=3  │
//   │ ...                                   │ ...                     │
//   ├── Failed Calls ───────────────────────┤                         │
//   │ ! sendmsg ECONNRESET socket    3  …   │                         │
//   └───────────────────────────────────────┴─────────────────────────┘
func renderSyscallsView(m Model, w, h int) string {
	if w < minTerminalWidth || h < minContentHeight {
		return MutedStyle.Render("(terminal too small)")
	}
	if syscallsUnavailable {
		return Panel("Syscalls",
			renderUnavailablePanel(
				"Per-syscall counts + latency not available on macOS",
				"DTrace is unreliable on Apple Silicon and ESF only covers a subset; libproc has no equivalent of Linux tracepoint:raw_syscalls.",
				w-2, h-3),
			w, h)
	}
	if reason, none := m.noSource(srcSyscalls); none {
		return noSourcePanel("Syscalls", reason, w, h)
	}
	leftW := w * 2 / 3
	rightW := w - leftW

	failH := failuresHeight(m.SyscallRows, h)
	freqH := h - failH
	freq := Panel("Syscall Frequency",
		renderSyscallTable(m.SyscallCounts, m.SyscallLatNs, m.SyscallRows, leftW-2, freqH-3),
		leftW, freqH)
	failed := Panel("Failed Calls",
		renderSyscallFailures(m.SyscallRows, leftW-2, failH-3),
		leftW, failH)

	stream := Panel("Event Stream",
		renderTimelineCompact(filterTimelineByCategory(m.Timeline, "syscall"), rightW-2, h-3),
		rightW, h)

	return lipgloss.JoinHorizontal(lipgloss.Top, lipgloss.JoinVertical(lipgloss.Left, freq, failed), stream)
}

func filterTimelineByCategory(events []collector.TimelineEvent, cat string) []collector.TimelineEvent {
	out := make([]collector.TimelineEvent, 0, len(events))
	for _, e := range events {
		if e.Category == cat {
			out = append(out, e)
		}
	}
	return out
}
