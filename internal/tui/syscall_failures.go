package tui

import (
	"fmt"
	"sort"
	"strings"

	"github.com/charmbracelet/lipgloss"

	"github.com/trentas/ptop/pkg/collector"
)

// syscallFailureRow is one kind of failure with the syscall it belongs to.
type syscallFailureRow struct {
	Syscall string
	collector.SyscallFailure
}

// verdictRank orders failures by what the table of expected errors says:
// unexpected, undetermined, expected. A busy event loop's EAGAIN is the most
// frequent failure there is and the least news.
func verdictRank(v collector.ErrorExpectation) int {
	switch v {
	case collector.ErrorUnexpected:
		return 0
	case collector.ErrorExpected:
		return 2
	}
	return 1
}

// verdictLook is a verdict's mark and color. Undetermined is neither an alarm
// nor all right.
func verdictLook(v collector.ErrorExpectation) (string, lipgloss.Color) {
	switch v {
	case collector.ErrorUnexpected:
		return "!", ColorRed
	case collector.ErrorExpected:
		return " ", ColorMuted
	}
	return "?", ColorText
}

// syscallErrCell is the ERR cell of one syscall: its failed calls, in the color
// of the worst verdict among them. Blank is a measured none.
func syscallErrCell(rows []collector.SyscallEvent) (string, lipgloss.Color) {
	var n, unkeyed uint64
	worst := collector.ErrorExpected
	for _, r := range rows {
		n += r.Errors
		unkeyed += r.UnkeyedErrors
		for _, f := range r.Failures {
			if verdictRank(f.Verdict) < verdictRank(worst) {
				worst = f.Verdict
			}
		}
	}
	if n == 0 {
		return "", ColorDim
	}
	if unkeyed > 0 && worst == collector.ErrorExpected {
		worst = collector.ErrorUndetermined // some of them nobody judged
	}
	_, color := verdictLook(worst)
	return fmtCount(n), color
}

// failureRows is every kind of failure, unexpected first and then by count, and
// how many failed calls the kernel had no room to classify.
func failureRows(rows []collector.SyscallEvent) (out []syscallFailureRow, unkeyed uint64) {
	for _, r := range rows {
		unkeyed += r.UnkeyedErrors
		for _, f := range r.Failures {
			out = append(out, syscallFailureRow{r.Name, f})
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if ra, rb := verdictRank(a.Verdict), verdictRank(b.Verdict); ra != rb {
			return ra < rb
		}
		if a.Count != b.Count {
			return a.Count > b.Count
		}
		return a.Syscall < b.Syscall
	})
	return out, unkeyed
}

// failureTarget is what the failed call acted on. One marked F3 is counted there
// too, from its connection: one event seen twice, never two.
func failureTarget(f collector.SyscallFailure) string {
	s := f.Class
	if f.Nonblock {
		s += " nonblock"
	}
	if f.NetworkKind != "" {
		s += " (F3)"
	}
	return s
}

// renderSyscallFailures is the F2 panel of failed calls (#242), since attach as
// the table above it. LAST is when that failure last happened.
func renderSyscallFailures(rows []collector.SyscallEvent, w, h int) string {
	if h <= 0 {
		return ""
	}
	if rows == nil {
		return MutedStyle.Render("(failures not counted)")
	}
	fails, unkeyed := failureRows(rows)
	if len(fails) == 0 && unkeyed == 0 {
		return GreenStyle.Render("✓ no failed syscalls")
	}

	const markW, countW, lastW = 1, 7, 8
	nameW, errnoW := 18, 15
	showLast := true
	targetW := w - markW - nameW - errnoW - countW - lastW - 5
	if targetW < 10 {
		showLast = false
		targetW += lastW + 1
	}
	if targetW < 10 {
		nameW, errnoW = 10, 10
		targetW = w - markW - nameW - errnoW - countW - 4
		if targetW < 6 {
			targetW = 0
		}
	}

	line := func(mark, name, errno, target, count, last string, c lipgloss.Color) string {
		cell := func(text string, cw int, a lipgloss.Position) string {
			return lipgloss.NewStyle().Foreground(c).Background(ColorPanel).Width(cw).Align(a).Render(truncate(text, cw))
		}
		parts := []string{cell(mark, markW, lipgloss.Left), cell(name, nameW, lipgloss.Left), cell(errno, errnoW, lipgloss.Left)}
		if targetW > 0 {
			parts = append(parts, cell(target, targetW, lipgloss.Left))
		}
		parts = append(parts, cell(count, countW, lipgloss.Right))
		if showLast {
			parts = append(parts, cell(last, lastW, lipgloss.Right))
		}
		return panelRow(parts...)
	}

	var lines []string
	if h >= 3 {
		lines = append(lines, line("", "SYSCALL", "ERRNO", "ON", "COUNT", "LAST", ColorMuted))
	}
	room := h - len(lines)
	// The last row says what is missing, when something is.
	if len(fails) > room || unkeyed > 0 {
		if h >= 2 {
			room--
		}
	}
	shown := minInt(len(fails), room)
	for _, f := range fails[:shown] {
		mark, c := verdictLook(f.Verdict)
		lines = append(lines, line(mark, f.Syscall, f.ErrnoName, failureTarget(f.SyscallFailure),
			fmtCount(f.Count), f.Last.Format("15:04:05"), c))
	}
	var missing []string
	if n := len(fails) - shown; n > 0 {
		missing = append(missing, fmt.Sprintf("%d more kind%s", n, plural(n)))
	}
	if unkeyed > 0 {
		missing = append(missing, fmt.Sprintf("%s failed calls not classified", fmtCount(unkeyed)))
	}
	if len(missing) > 0 && len(lines) < h {
		lines = append(lines, MutedStyle.Render(truncate("+ "+strings.Join(missing, " · "), w)))
	}
	return strings.Join(lines, "\n")
}

// failuresHeight is the outer height of the failures panel in an F2 h rows
// tall: what its rows need, at most two fifths.
func failuresHeight(rows []collector.SyscallEvent, h int) int {
	fails, unkeyed := failureRows(rows)
	need := 4
	if len(fails) > 0 || unkeyed > 0 {
		need = 4 + len(fails) // borders, title, header
		if unkeyed > 0 {
			need++
		}
	}
	return minInt(need, maxInt(h*2/5, 4))
}
