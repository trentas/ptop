package tui

import (
	"fmt"
	"math"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/charmbracelet/lipgloss"

	"github.com/trentas/ptop/pkg/collector"
)

// ─── CPU ─────────────────────────────────────────────────────────────────────

// cpuScale is the CPU sparkline's ceiling: the peak of the last n samples
// rounded up to whole cores, and never under one core.
func cpuScale(history []float64, n int) float64 {
	if n > 0 && len(history) > n {
		history = history[len(history)-n:]
	}
	peak := 0.0
	for _, v := range history {
		peak = math.Max(peak, v)
	}
	return math.Max(100, math.Ceil(peak/100)*100)
}

// renderCPU draws a sparkline + current value on the right.
//
// The value is top-style, single-core percent: two busy cores read 200%. The
// sparkline's ceiling is therefore whole cores (cpuScale), not the mockup's
// fixed 100, which flattened a process using more than one core against the
// top. It steps only when the drawn window's peak crosses a core boundary,
// so it does not rescale every tick; the label names the ceiling once it is
// above one core. known is false when the cpu subsystem has no source and
// the panel is kept only for its hot functions: the value then reads "—",
// not a 0% nobody measured (#149).
func renderCPU(history []float64, held []heldLine, sites cpuSiteSummary, known bool, w, h int) string {
	if w < 12 {
		return MutedStyle.Render("…")
	}
	cur := 0.0
	if len(history) > 0 {
		cur = history[len(history)-1]
	}
	color := ColorGreen
	switch {
	case cur > 80:
		color = ColorRed
	case cur > 50:
		color = ColorAmber
	}

	val := lipgloss.NewStyle().Foreground(color).Background(ColorPanel).Bold(true).Render(fmt.Sprintf("%.0f%%", cur))
	if !known {
		val = DimStyle.Render("—")
	}
	// The scale is the peak of what the sparkline draws, and the label that
	// names it can be wider than "cpu usage", which narrows the sparkline by
	// a few cells: the scale is taken over the wider window, and those
	// cells hold the oldest samples.
	layout := func(lbl string) (rightW, sparkW int) {
		rightW = maxInt(lipgloss.Width(val), lipgloss.Width(lbl))
		return rightW, maxInt(4, w-rightW-2)
	}
	_, widest := layout("cpu usage")
	scale := cpuScale(history, widest*brailleSamplesPerCell)
	lblText := "cpu usage"
	if scale > 100 {
		lblText = fmt.Sprintf("cpu · 0–%.0f%%", scale)
	}
	lbl := MutedStyle.Render(lblText)
	rightW, sparkW := layout(lblText)
	spark := SparklineWithMax(history, sparkW, scale, color)

	right := lipgloss.JoinVertical(lipgloss.Right,
		lipgloss.NewStyle().Width(rightW).Background(ColorPanel).Align(lipgloss.Right).Render(val),
		lipgloss.NewStyle().Width(rightW).Background(ColorPanel).Align(lipgloss.Right).Render(lbl),
	)

	top := lipgloss.JoinHorizontal(lipgloss.Top, spark, panelSp2, right)

	// The sparkline block is two rows; whatever is left of the panel goes to
	// the attribution list, and a panel with no room simply keeps the classic
	// layout rather than truncating a ranking into meaninglessness.
	//
	// What held the target back comes first: it says how to read both halves.
	for _, l := range held[:minInt(len(held), maxInt(h-2, 0))] {
		top += "\n" + l.render(w)
	}
	body := renderCPUSites(sites, w, h-2-len(held))
	if body == "" {
		return top
	}
	return top + "\n" + body
}

// renderCPUSites is the lower half of the F1 CPU panel (#125): WHICH functions
// the target's CPU time went into, under the sparkline that says HOW MUCH of it
// there was.
//
// The two halves come from different instruments and the panel does not blur
// them. The percentage above is scheduler-accounted time, exact. The percentages
// below are shares of a sample count, and every one of them is printed beside
// the count it came from, because a share alone cannot be refused by the reader.
//
// h is the rows available; 0 or fewer renders nothing, so a short terminal keeps
// the classic sparkline-only panel.
func renderCPUSites(sum cpuSiteSummary, w, h int) string {
	if h <= 0 || sum.WindowMs == 0 {
		return ""
	}
	head := renderCPUSitesHeader(sum, w)
	if !sum.Ranked() {
		// Refusing is the honest output. At 99Hz a target using 2.5% of a core
		// contributes a couple of samples a second, and a top-N built from a
		// dozen of them is an ordering of noise that a reader will believe.
		return head + "\n" + MutedStyle.Render(truncate(
			fmt.Sprintf("too few samples to rank — %d in %ds", sum.Total, sum.WindowMs/1000), w))
	}

	lines := []string{head}
	if blind := sum.BlindPct(); blind >= cpuSiteBlindWarnPct {
		// Actionable only by the human in front of the terminal, which is the
		// whole reason this panel carries it: a stream consumer can record that
		// the axis came back blind but cannot rebuild the binary.
		lines = append(lines, AmberStyle.Render(truncate(
			fmt.Sprintf("%.0f%% of samples unnamed — no symbols for the hot module", blind), w)))
	}
	rows := h - len(lines)
	for i, site := range sum.Sites {
		if i >= rows {
			break
		}
		lines = append(lines, renderCPUSiteRow(site, w))
	}
	return strings.Join(lines, "\n")
}

// cpuSiteBlindWarnPct is where an unnamed fraction stops being a footnote. A
// tenth of the samples missing does not change what the list says; a third does.
const cpuSiteBlindWarnPct = 30

// renderCPUSitesHeader states what the numbers below are made of: how many
// samples, over how long, at what rate the kernel ACTUALLY delivered.
//
// The achieved rate and not the requested one, and it is here rather than
// hidden because #108 measured them diverging by 10-20% on a quiet host. It is
// also the one diagnostic on this panel that points at the machine rather than
// at the code.
func renderCPUSitesHeader(sum cpuSiteSummary, w int) string {
	full := "hot functions"
	if sum.Truncated() {
		// Say the list is a selection. A reader watching a function leave the
		// list cannot otherwise tell that from the function going quiet.
		full = fmt.Sprintf("hot functions (top %d of %d)", len(sum.Sites), sum.TotalSites)
	}
	right := fmt.Sprintf("%s samples · %ds · %.0fHz",
		fmtCount(sum.Total), sum.WindowMs/1000, sum.RateHz)

	// Priority-based segment dropping, the pattern header.go uses: a strip that
	// overflows its width wraps, and a wrapped line inside a bordered panel
	// pushes every row below it out of the box. The sample count is the last
	// thing to go, since it is what makes the shares refusable.
	for _, pair := range [][2]string{
		{full, right},
		{"hot functions", right},
		{"", right},
		{full, ""},
	} {
		label, rhs := pair[0], pair[1]
		gap := w - lipgloss.Width(label) - lipgloss.Width(rhs)
		if gap < 1 {
			continue
		}
		return MutedStyle.Render(label) +
			lipgloss.NewStyle().Background(ColorPanel).Render(strings.Repeat(" ", gap)) +
			MutedStyle.Render(rhs)
	}
	return MutedStyle.Render(truncate(right, w))
}

// renderCPUSiteRow lays out one function: its name, a share bar, the share, and
// the sample count the share was computed from.
//
// The count is not decoration. 38% of 2400 samples and 38% of 24 are the same
// number and completely different claims, and the second one should not survive
// contact with a reader who can see both.
func renderCPUSiteRow(s collector.CPUSite, w int) string {
	const pctW, cntW, minNameW = 5, 7, 12
	const maxBarW = 20

	// Columns are dropped in reverse order of what they are for: the name says
	// WHERE, the share says how much of the window, the count says whether the
	// share can be believed, and the bar is the only decorative one. Each drop
	// is checked against the width rather than assumed to fit, because a row
	// one column too wide wraps and takes the whole panel with it.
	name := truncate(cpuSiteLabel(s), w)
	pct := fmt.Sprintf("%.0f%%", s.SharePct)
	cnt := fmtCount(s.Samples)

	barW := maxBarW
	for {
		nameW := w - barW - pctW - cntW - 3
		if barW > 0 && nameW < minNameW {
			if barW -= 4; barW < 4 {
				barW = 0
			}
			continue
		}
		if barW > 0 {
			return CyanStyle.Width(nameW).Render(truncate(cpuSiteLabel(s), nameW)) + panelSp1 +
				renderShareBar(s.SharePct, barW) + panelSp1 +
				BrightStyle.Width(pctW).Align(lipgloss.Right).Render(pct) + panelSp1 +
				MutedStyle.Width(cntW).Align(lipgloss.Right).Render(cnt)
		}
		break
	}
	if nameW := w - pctW - cntW - 2; nameW >= 6 {
		return CyanStyle.Width(nameW).Render(truncate(cpuSiteLabel(s), nameW)) + panelSp1 +
			BrightStyle.Width(pctW).Align(lipgloss.Right).Render(pct) + panelSp1 +
			MutedStyle.Width(cntW).Align(lipgloss.Right).Render(cnt)
	}
	if nameW := w - pctW - 1; nameW >= 4 {
		return CyanStyle.Width(nameW).Render(truncate(cpuSiteLabel(s), nameW)) + panelSp1 +
			BrightStyle.Width(pctW).Align(lipgloss.Right).Render(pct)
	}
	return CyanStyle.Render(name)
}

// renderShareBar draws a share as a filled fraction of barW. Clamped, because a
// share is of the window total and rounding at the last site can exceed 100.
func renderShareBar(pct float64, barW int) string {
	filled := int(pct / 100 * float64(barW))
	if filled < 0 {
		filled = 0
	}
	if filled > barW {
		filled = barW
	}
	return lipgloss.NewStyle().Foreground(ColorCyan).Background(ColorPanel).Render(strings.Repeat("█", filled)) +
		lipgloss.NewStyle().Foreground(ColorDim).Background(ColorPanel).Render(strings.Repeat("░", barW-filled))
}

// cpuSiteLabel renders a sampled function the same way heapSiteLabel renders a
// call site, and for the same reason — one visual vocabulary for "where in the
// code" across every axis that has an answer.
//
// The line is the HOTTEST line inside the function, not its declaration, which
// is why a function appears once with one line rather than once per line.
func cpuSiteLabel(s collector.CPUSite) string {
	if s.Func != "" {
		if s.File != "" && s.Line > 0 {
			return fmt.Sprintf("%s (%s:%d)", s.Func, filepath.Base(s.File), s.Line)
		}
		return s.Func
	}
	if s.Module != "" {
		return s.Module
	}
	return s.AddrHex
}

// ─── Syscall bars ────────────────────────────────────────────────────────────

var syscallBarColors = []lipgloss.Color{
	ColorCyan, ColorBlue, ColorPurple, ColorPink, ColorAmber, ColorGreen, ColorRed, ColorMuted,
}

type syscallEntry struct {
	name  string
	count uint64
}

func sortedSyscalls(counts map[string]uint64) []syscallEntry {
	out := make([]syscallEntry, 0, len(counts))
	for k, v := range counts {
		out = append(out, syscallEntry{k, v})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].count == out[j].count {
			return out[i].name < out[j].name
		}
		return out[i].count > out[j].count
	})
	return out
}

// renderSyscallBars: compact table for the overview (up to 8 rows).
// Receives the list of names in STABLE order (from m.topSyscallNames) and
// only renders those; counts are read from the map (updated every tick).
// When names is nil or empty, falls back to dynamic behavior (top-N by count
// reordered each call — useful only for the first frame before the refresh).
func renderSyscallBars(counts map[string]uint64, names []string, w, h int) string {
	entries := stableSyscallEntries(counts, names)
	if h > 0 && len(entries) > h {
		entries = entries[:h]
	}
	if len(entries) == 0 {
		return ""
	}

	maxCount := uint64(1)
	for _, s := range entries {
		if s.count > maxCount {
			maxCount = s.count
		}
	}

	const nameW = 13
	const countW = 7
	barW := w - nameW - countW - 2
	if barW < 5 {
		barW = 5
	}

	lines := make([]string, 0, len(entries))
	for i, s := range entries {
		c := syscallBarColors[i%len(syscallBarColors)]
		name := lipgloss.NewStyle().Foreground(c).Background(ColorPanel).Width(nameW).Render(truncate(s.name, nameW))
		bar := HorizontalBar(float64(s.count), float64(maxCount), barW, c)
		count := lipgloss.NewStyle().
			Foreground(c).Background(ColorPanel).Width(countW).Align(lipgloss.Right).
			Render(fmt.Sprintf("%d", s.count))
		lines = append(lines, panelRow(name, bar, count))

	}
	return strings.Join(lines, "\n")
}

// stableSyscallEntries builds the list of entries respecting `names` if
// provided; otherwise takes the top-8 by count.
func stableSyscallEntries(counts map[string]uint64, names []string) []syscallEntry {
	if len(names) > 0 {
		out := make([]syscallEntry, 0, len(names))
		for _, n := range names {
			out = append(out, syscallEntry{name: n, count: counts[n]})
		}
		return out
	}
	all := sortedSyscalls(counts)
	if len(all) > 8 {
		all = all[:8]
	}
	return all
}

// renderSyscallTable: full version for F2 (all syscalls + mean latency +
// percentage + total). Shows ALL syscalls — in F2 reordering by count is
// desirable (the whole screen is dedicated). To reduce oscillation, we use a
// cumulative max (the peak ever seen) instead of the current max.
//
// AVG is latencyNs/count: wall-clock per call, blocking included, so a wait
// syscall's large mean is idleness rather than slowness. A syscall with no
// entry in latencyNs was never timed and shows "—", not "0ns" (#139).
//
// ERR is how many of COUNT failed (#242), blank when none did and "—" when rows
// is nil: nobody counted. A read or write that hit several classes of fd (#176)
// is split under its row, since one mean over a socket and an eventfd says
// nothing of either.
func renderSyscallTable(counts, latencyNs map[string]uint64, rows []collector.SyscallEvent, w, h int) string {
	all := sortedSyscalls(counts)
	if len(all) == 0 {
		return MutedStyle.Render("(no data)")
	}
	var total uint64
	for _, s := range all {
		total += s.count
	}
	maxCount := all[0].count
	if maxCount == 0 {
		maxCount = 1
	}
	byName := make(map[string][]collector.SyscallEvent, len(rows))
	for _, r := range rows {
		byName[r.Name] = append(byName[r.Name], r)
	}

	// The names come from the kernel's own table now, and many are longer
	// than the curated list's were (sched_getaffinity, clock_nanosleep).
	nameW := 18
	const countW = 8
	const errW = 6
	const avgW = 9
	const pctW = 7
	const minBarW = 5
	// The columns that do not fit go whole, the derivable one first: % is
	// COUNT over the total.
	if nameW+1+minBarW+1+countW > w {
		nameW = maxInt(w-minBarW-countW-2, 6)
	}
	used := nameW + 1 + minBarW + 1 + countW
	showErr := used+1+errW <= w
	if showErr {
		used += 1 + errW
	}
	showAvg := used+1+avgW <= w
	if showAvg {
		used += 1 + avgW
	}
	showPct := used+1+pctW <= w
	if showPct {
		used += 1 + pctW
	}
	barW := minBarW + maxInt(w-used, 0)

	cell := func(text string, cw int, c lipgloss.Color) string {
		return lipgloss.NewStyle().Foreground(c).Background(ColorPanel).Width(cw).Align(lipgloss.Right).Render(text)
	}
	line := func(name, bar, count, errs, avg, pct string) string {
		parts := []string{name, bar, count}
		if showErr {
			parts = append(parts, errs)
		}
		if showAvg {
			parts = append(parts, avg)
		}
		if showPct {
			parts = append(parts, pct)
		}
		return panelRow(parts...)
	}
	mean := func(latNs, count uint64) string {
		return cell(fmtNs(float64(latNs)/float64(count)), avgW, ColorText)
	}

	lines := []string{line(
		MutedStyle.Render(padRight("SYSCALL", nameW)), MutedStyle.Render(padRight(truncate("FREQUENCY", barW), barW)),
		cell("COUNT", countW, ColorMuted), cell("ERR", errW, ColorMuted), cell("AVG", avgW, ColorMuted), cell("%", pctW, ColorMuted))}
	maxRows := maxInt(h-3, 0)
	split := maxRows >= 12 // below that the split costs more syscalls than it explains
	shown := 0
	for i, s := range all {
		if len(lines)-1 >= maxRows {
			break
		}
		shown++
		c := syscallBarColors[i%len(syscallBarColors)]
		name := lipgloss.NewStyle().Foreground(c).Background(ColorPanel).Width(nameW).Render(truncate(s.name, nameW))
		avg := cell("—", avgW, ColorDim)
		if lat, timed := latencyNs[s.name]; timed && s.count > 0 {
			avg = mean(lat, s.count)
		}
		pct := 0.0
		if total > 0 {
			pct = float64(s.count) / float64(total) * 100
		}
		errText, errColor := "—", ColorDim
		if rows != nil {
			errText, errColor = syscallErrCell(byName[s.name])
		}
		lines = append(lines, line(name, HorizontalBar(float64(s.count), float64(maxCount), barW, c),
			cell(fmt.Sprintf("%d", s.count), countW, ColorText), cell(errText, errW, errColor), avg,
			cell(fmt.Sprintf("%.1f%%", pct), pctW, ColorMuted)))

		if !split {
			continue
		}
		for _, r := range byName[s.name] {
			classes := append([]collector.FdClassStat(nil), r.FdClasses...)
			// All of them or none: a part of the split would read as the whole.
			if len(classes) < 2 || len(lines)-1+len(classes) > maxRows {
				continue
			}
			sort.SliceStable(classes, func(i, j int) bool { return classes[i].Count > classes[j].Count })
			for _, cl := range classes {
				clAvg := cell("—", avgW, ColorDim)
				if cl.Count > 0 {
					clAvg = mean(cl.LatencyNs, cl.Count)
				}
				lines = append(lines, line(MutedStyle.Render(padRight(truncate("  "+cl.Class, nameW), nameW)), panelGap(barW),
					cell(fmt.Sprintf("%d", cl.Count), countW, ColorMuted), panelGap(errW), clAvg, panelGap(pctW)))
			}
		}
	}

	footer := MutedStyle.Render("total events  ") + BrightStyle.Render(fmt.Sprintf("%d", total))
	if n := len(all) - shown; n > 0 {
		footer += MutedStyle.Render(fmt.Sprintf("  · %d more syscall%s", n, plural(n)))
	}
	return strings.Join(lines, "\n") + "\n" + DimStyle.Render(strings.Repeat("─", w)) + "\n" + footer
}

// ─── Threads ─────────────────────────────────────────────────────────────────

func threadStateGlyph(state string) (string, lipgloss.Color) {
	switch state {
	case "running":
		return "▶", ColorGreen
	case "blocked":
		return "■", ColorRed
	case "sleeping":
		return "·", ColorMuted
	default:
		return "·", ColorMuted
	}
}

// renderThreadList: compact list for the overview.
func renderThreadList(threads []collector.ThreadInfo, w, h int) string {
	const nameW = 11
	const cpuW = 5
	const waitW = 14
	barW := w - nameW - cpuW - waitW - 5
	if barW < 5 {
		barW = 5
	}

	lines := make([]string, 0, len(threads))
	for _, t := range threads {
		if h > 0 && len(lines) >= h {
			break
		}
		glyph, color := threadStateGlyph(t.State)
		gly := lipgloss.NewStyle().Foreground(color).Background(ColorPanel).Render(glyph)
		name := lipgloss.NewStyle().Foreground(ColorBright).Background(ColorPanel).Width(nameW).Render(truncate(t.Name, nameW))

		bar := threadCPUBar(t, barW)

		cpuLabel := fmt.Sprintf("%.0f%%", t.CPUPct)
		cpuStr := lipgloss.NewStyle().Foreground(ColorMuted).Background(ColorPanel).Width(cpuW).Align(lipgloss.Right).Render(cpuLabel)

		wait := ""
		if t.Waiting != "" {
			wait = AmberStyle.Render(truncate("⏳ "+t.Waiting, waitW))
		}
		waitCol := lipgloss.NewStyle().Width(waitW).Background(ColorPanel).Render(wait)

		lines = append(lines, panelRow(gly, name, bar, cpuStr, waitCol))

	}
	return strings.Join(lines, "\n")
}

// threadCPUBar draws a thread's CPU share over the window. It used to draw
// only for a thread whose state was "running", but the state is one sample
// taken at read time and the share covers the whole window: a thread at 60%
// that happened to be asleep when read showed an empty bar beside "60%".
func threadCPUBar(t collector.ThreadInfo, barW int) string {
	if t.CPUPct <= 0 {
		return lipgloss.NewStyle().Foreground(ColorDim).Background(ColorPanel).Render(strings.Repeat("░", barW))
	}
	color := ColorGreen
	if t.State != "running" {
		color = ColorTeal // on a CPU in the window, not at the moment it was read
	}
	return HorizontalBar(t.CPUPct, 100, barW, color)
}

// renderThreadTable: full version for F4 (wider, with textual STATE).
//
// offKnown says the threads lane splits off-CPU time (the eBPF sched_switch
// tracer): OFF% and RUNQ% are then readings, 0 included. The /proc and libproc
// lanes never measure them, and they read "—" there.
func renderThreadTable(threads []collector.ThreadInfo, offKnown bool, w, h int) string {
	const nameW = 14
	const stateW = 10
	const cpuW = 5
	const offW = 5
	const runqW = 5
	// Columns that do not fit go whole, the least telling first: the bar repeats
	// ON%, and the glyph the state. WAITING ON takes what is left.
	waitW := 18
	showState, showRunq, showOff := true, true, true
	barW := w - 2 - nameW - stateW - cpuW - offW - runqW - waitW - 6
	if barW < 5 {
		barW = 0
		waitW = w - 2 - nameW - stateW - cpuW - offW - runqW - 5
		for _, c := range []struct {
			show *bool
			w    int
		}{{&showState, stateW}, {&showRunq, runqW}, {&showOff, offW}} {
			if waitW < 8 {
				*c.show = false
				waitW += c.w + 1
			}
		}
	}
	row := func(name, state, bar, on, off, runq, wait string) string {
		parts := []string{name}
		for _, c := range []struct {
			show bool
			text string
		}{{showState, state}, {barW > 0, bar}, {true, on}, {showOff, off}, {showRunq, runq}, {waitW > 0, wait}} {
			if c.show {
				parts = append(parts, c.text)
			}
		}
		return panelRow(parts...)
	}
	// The last row counts the threads that do not fit, when there is room to.
	room := len(threads)
	if h > 0 {
		room = h - 1
		if room < len(threads) && h >= 4 {
			room--
		}
	}

	rightCol := func(s string) string {
		return lipgloss.NewStyle().Width(cpuW).Background(ColorPanel).Align(lipgloss.Right).Render(s)
	}
	header := MutedStyle.Render(row(padRight("  NAME", 2+nameW), padRight("STATE", stateW), padRight("CPU", barW),
		rightCol("ON%"), rightCol("OFF%"), rightCol("RUNQ%"), padRight(truncate("WAITING ON", waitW), waitW)))

	lines := []string{header}
	for _, t := range threads {
		if len(lines) > room {
			break
		}
		glyph, color := threadStateGlyph(t.State)
		gly := lipgloss.NewStyle().Foreground(color).Background(ColorPanel).Width(2).Render(glyph)
		name := lipgloss.NewStyle().Foreground(ColorBright).Background(ColorPanel).Width(nameW).Render(truncate(t.Name, nameW))
		state := lipgloss.NewStyle().Foreground(color).Background(ColorPanel).Width(stateW).Render(strings.ToUpper(t.State))

		bar := threadCPUBar(t, barW)
		cpuLabel := fmt.Sprintf("%.0f%%", t.CPUPct)
		cpuStr := lipgloss.NewStyle().Foreground(ColorMuted).Background(ColorPanel).Width(cpuW).Align(lipgloss.Right).Render(cpuLabel)

		// off-CPU%: time blocked/waiting (not idle). High off-CPU on a blocked
		// thread is the stall signal — flag it amber; otherwise stay muted so
		// idle sleepers don't read as alarms.
		offLabel, offColor := "—", ColorDim
		if offKnown {
			offLabel, offColor = fmt.Sprintf("%.0f%%", t.OffCpuPct), ColorMuted
			if t.State == "blocked" && t.OffCpuPct >= 50 {
				offColor = ColorAmber
			}
		}
		offStr := lipgloss.NewStyle().Foreground(offColor).Background(ColorPanel).Width(offW).Align(lipgloss.Right).Render(offLabel)

		// run-queue%: runnable but not on a CPU after a preemption (#150) —
		// the thread had work and waited for a core, not for something else.
		runqLabel, runqColor := "—", ColorDim
		if offKnown {
			runqLabel, runqColor = fmt.Sprintf("%.0f%%", t.RunqWaitPct), ColorMuted
			if t.RunqWaitPct >= 25 {
				runqColor = ColorAmber
			}
		}
		runqStr := lipgloss.NewStyle().Foreground(runqColor).Background(ColorPanel).Width(runqW).Align(lipgloss.Right).Render(runqLabel)

		wait := "–"
		waitColor := ColorDim
		if t.Waiting != "" {
			wait = t.Waiting
			waitColor = ColorAmber
		}
		waitStr := lipgloss.NewStyle().Foreground(waitColor).Background(ColorPanel).Width(waitW).Render(truncate(wait, waitW))

		lines = append(lines, row(gly+name, state, bar, cpuStr, offStr, runqStr, waitStr))
	}
	if n := len(threads) - (len(lines) - 1); n > 0 && len(lines) < h {
		lines = append(lines, MutedStyle.Render(fmt.Sprintf("+ %d more thread%s", n, plural(n))))
	}
	return strings.Join(lines, "\n")
}

// ─── I/O Throughput mini (overview) ──────────────────────────────────────────

// renderIOMini: read/write sparklines + compact stats.
// maxRead/maxWrite come from the model with slow decay — without this the
// sparkline rescales every tick and gives an impression of instability.
// known says which of io's fields hold anything (Model.ioKnown); the rest
// show as unmeasured.
func renderIOMini(io collector.IOStats, readH, writeH []float64, maxRead, maxWrite float64, known ioKnown, pressure string, w int) string {
	if w < 24 {
		return MutedStyle.Render("…")
	}
	curR := 0.0
	curW := 0.0
	if len(readH) > 0 {
		curR = readH[len(readH)-1]
	}
	if len(writeH) > 0 {
		curW = writeH[len(writeH)-1]
	}

	// "write/s " plus the widest rate fmtBytesPerSec prints ("1023.9MB"). At
	// 12 a rate past 999B wrapped the label onto a third line, which pushed the
	// stats row out of the panel.
	rightW := 16
	sparkW := w - rightW - 2
	if sparkW < 5 {
		sparkW = 5
	}

	rSpark := SparklineWithMax(readH, sparkW, maxRead, ColorCyan)
	wSpark := SparklineWithMax(writeH, sparkW, maxWrite, ColorOrange)

	rLabel := MutedStyle.Render("read/s ") +
		lipgloss.NewStyle().Foreground(ColorCyan).Background(ColorPanel).Bold(true).Render(fmtBytesPerSec(curR))
	wLabel := MutedStyle.Render("write/s ") +
		lipgloss.NewStyle().Foreground(ColorOrange).Background(ColorPanel).Bold(true).Render(fmtBytesPerSec(curW))
	right := padRight(rLabel, rightW) + "\n" + padRight(wLabel, rightW)

	sparks := rSpark + "\n" + wSpark
	header := lipgloss.JoinHorizontal(lipgloss.Top, sparks, panelSp2, right)

	// The ops are cumulative since the process started, so a long-lived one
	// has six-digit counts, and the row used to wrap its last item onto a line
	// of its own. fmtCount keeps the order of magnitude in fewer columns; past
	// that, items go by priority (fsyncs, which only the demo measures, first)
	// rather than wrap.
	stats := []string{
		MutedStyle.Render("read ops ") + fmtIOValue(fmtCount(io.ReadOps), known.Syscalls, CyanStyle),
		MutedStyle.Render("write ops ") + fmtIOValue(fmtCount(io.WriteOps), known.Syscalls, OrangeStyle),
		MutedStyle.Render("fsyncs ") + fmtIOValue(fmt.Sprintf("%d", io.Fsyncs), known.Counters, colorByThreshold(io.Fsyncs, 20)),
		MutedStyle.Render("io-wait ") + fmtIOValue(fmt.Sprintf("%.1f%%", io.IOWaitPct), known.IOWait, colorByPctThreshold(io.IOWaitPct, 15)),
		pressure,
	}
	join := func() string {
		kept := make([]string, 0, len(stats))
		for _, s := range stats {
			if s != "" {
				kept = append(kept, s)
			}
		}
		return strings.Join(kept, panelSp2)
	}
	bottom := join()
	for _, drop := range []int{2, 3, 1} { // fsyncs, io-wait, write ops
		if lipgloss.Width(bottom) <= w {
			break
		}
		stats[drop] = ""
		bottom = join()
	}

	return header + "\n" + bottom
}

// renderIOLargeThroughput: larger dual sparkline for F5.
// Uses decaying max (same as mini) to keep the scale stable.
func renderIOLargeThroughput(io collector.IOStats, readH, writeH []float64, maxRead, maxWrite float64, w, h int) string {
	if w < 30 {
		return MutedStyle.Render("…")
	}
	rightW := 14
	sparkW := w - rightW - 2
	if sparkW < 10 {
		sparkW = 10
	}

	curR, curW := 0.0, 0.0
	if len(readH) > 0 {
		curR = readH[len(readH)-1]
	}
	if len(writeH) > 0 {
		curW = writeH[len(writeH)-1]
	}

	rSpark := SparklineWithMax(readH, sparkW, maxRead, ColorCyan)
	wSpark := SparklineWithMax(writeH, sparkW, maxWrite, ColorOrange)

	rRight := MutedStyle.Render("read/s\n") +
		lipgloss.NewStyle().Foreground(ColorCyan).Background(ColorPanel).Bold(true).Render(fmtBytesPerSec(curR))
	wRight := MutedStyle.Render("write/s\n") +
		lipgloss.NewStyle().Foreground(ColorOrange).Background(ColorPanel).Bold(true).Render(fmtBytesPerSec(curW))

	first := lipgloss.JoinHorizontal(lipgloss.Top,
		rSpark, panelSp2,
		lipgloss.NewStyle().Width(rightW).Background(ColorPanel).Render(rRight),
	)
	second := lipgloss.JoinHorizontal(lipgloss.Top,
		wSpark, panelSp2,
		lipgloss.NewStyle().Width(rightW).Background(ColorPanel).Render(wRight),
	)
	return first + "\n" + second
}

// ─── FD breakdown / mini ─────────────────────────────────────────────────────

// fdTypeOrder is every type the fd collectors emit, in the order the filter
// chips cycle through them.
var fdTypeOrder = []string{"file", "socket", "pipe", "epoll", "timer", "event", "other"}

func fdBreakdownCounts(fds []collector.FDEntry) map[string]int {
	m := make(map[string]int, len(fdTypeOrder))
	for _, t := range fdTypeOrder {
		m[t] = 0
	}
	for _, f := range fds {
		m[f.Type]++
	}
	return m
}

func renderFDMini(fds []collector.FDEntry, w int) string {
	counts := fdBreakdownCounts(fds)
	maxC := 1
	for _, c := range counts {
		if c > maxC {
			maxC = c
		}
	}
	const nameW = 8
	const countW = 4
	barW := w - nameW - countW - 2
	if barW < 5 {
		barW = 5
	}

	headerLine := MutedStyle.Render(padRight("open fds", w-6)) +
		lipgloss.NewStyle().Foreground(ColorBright).Background(ColorPanel).Bold(true).Render(fmt.Sprintf("%4d", len(fds)))

	// Busiest type first, and only types with an fd: the panel is a few rows
	// tall, and a fixed order would cut whichever type came last, however
	// many fds it held.
	types := make([]string, 0, len(fdTypeOrder))
	for _, t := range fdTypeOrder {
		if counts[t] > 0 {
			types = append(types, t)
		}
	}
	sort.SliceStable(types, func(i, j int) bool { return counts[types[i]] > counts[types[j]] })

	lines := []string{headerLine}
	for _, t := range types {
		c := counts[t]
		color := FDTypeColor(t)
		name := lipgloss.NewStyle().Foreground(ColorMuted).Background(ColorPanel).Width(nameW).Render(t)
		bar := HorizontalBar(float64(c), float64(maxC), barW, color)
		count := lipgloss.NewStyle().Foreground(color).Background(ColorPanel).Width(countW).Align(lipgloss.Right).Render(fmt.Sprintf("%d", c))
		lines = append(lines, panelRow(name, bar, count))

	}
	return strings.Join(lines, "\n")
}

// ─── Network mini / table ────────────────────────────────────────────────────

func netStateColor(state string) lipgloss.Color {
	switch state {
	case "WAIT":
		return ColorAmber
	case "RECV":
		return ColorCyan
	case "ESTABLISHED":
		return ColorGreen
	case "SYN_SENT", "SYN_RECV":
		// A handshake in flight: normal for an instant, a stuck peer if it stays.
		return ColorBlue
	case "CLOSE_WAIT":
		// The peer closed and the target has not: the state a leaked socket
		// sits in until the process ends.
		return ColorRed
	default:
		return ColorMuted
	}
}

// renderNetMini renders the connection table (TYPE REMOTE STATE LAT). When
// showTraffic is set it appends a TX/RX column carrying NetConn.Tx/RxBytes —
// only the dedicated F3 view enables it; the narrow F1 overview panel omits
// it to keep REMOTE readable.
//
// TX/RX semantics are OS-dependent (the field is the same, the meaning is not):
// on Linux/eBPF the values are cumulative bytes sent/received; on macOS libproc
// has no cumulative counter, so they are the current send/recv socket-buffer
// occupancy (a backlog gauge). The ? overlay reports the active source so the
// user can tell which reading they're looking at.
// renderNetThroughput is the tx/rx trend that sits above the connection list,
// the network counterpart of the I/O Throughput panel.
//
// The two series are stacked rather than summed: a link saturating upstream and
// one saturating downstream are different problems with different fixes, and a
// single "network bytes/s" line cannot tell them apart. Same reason the I/O
// panel keeps read and write on their own rows.
//
// Returns "" when there is nothing to draw, so a target with no sockets keeps
// the plain connection list instead of two flat lines implying measurement.
func renderNetThroughput(txH, rxH []float64, maxTx, maxRx float64, w, h int) string {
	if w < 24 || (len(txH) == 0 && len(rxH) == 0) || h <= 0 {
		return ""
	}
	cur := func(h []float64) float64 {
		if len(h) == 0 {
			return 0
		}
		return h[len(h)-1]
	}

	const labelW = 12
	sparkW := w - labelW - 1
	if sparkW < 5 {
		sparkW = 5
	}

	label := func(name string, v float64, c lipgloss.Color) string {
		return lipgloss.NewStyle().Width(labelW).Background(ColorPanel).Render(
			MutedStyle.Render(name) +
				lipgloss.NewStyle().Foreground(c).Background(ColorPanel).Bold(true).Render(fmtBytesPerSec(v)))
	}

	// One row cannot hold two directions, and rendering only the first is the
	// worst of the three options: the panel looks complete and is half true.
	// Showing both figures without their charts says less and lies about
	// nothing. (The panel's MaxHeight would otherwise truncate the second row
	// silently — measured on F3, which gave this panel a single body row and
	// published tx with rx nowhere on screen.)
	if h == 1 {
		return lipgloss.NewStyle().Width(w).Background(ColorPanel).Render(
			MutedStyle.Render("tx ") +
				lipgloss.NewStyle().Foreground(ColorGreen).Background(ColorPanel).Bold(true).Render(fmtBytesPerSec(cur(txH))) +
				MutedStyle.Render("   rx ") +
				lipgloss.NewStyle().Foreground(ColorBlue).Background(ColorPanel).Bold(true).Render(fmtBytesPerSec(cur(rxH))))
	}

	sparks := SparklineWithMax(txH, sparkW, maxTx, ColorGreen) + "\n" +
		SparklineWithMax(rxH, sparkW, maxRx, ColorBlue)
	labels := label("tx ", cur(txH), ColorGreen) + "\n" + label("rx ", cur(rxH), ColorBlue)
	return lipgloss.JoinHorizontal(lipgloss.Top, sparks, panelSp1, labels)
}

// renderNetMini is the connection table, F1's and, with showTraffic, F3's. The
// arrow is which way most bytes went (NetConn.Dir); who opened the connection
// (#195) is a word in a column of its own, so the two never read as one. The
// last columns go, whole, when the peer would be left no room.
func renderNetMini(conns []collector.NetConn, w, h int, showTraffic bool) string {
	const typeW = 5
	const stateW = 12
	const latW = 7
	const originW = 8
	const txrxW = 18
	const minRemoteW = 16
	remoteW := w - (typeW + stateW + latW + 3)
	if showTraffic = showTraffic && remoteW-(txrxW+1) >= minRemoteW; showTraffic {
		remoteW -= txrxW + 1
	}
	showOrigin := showTraffic && remoteW-(originW+1) >= minRemoteW
	if showOrigin {
		remoteW -= originW + 1
	}
	showLat := remoteW >= 8
	if !showLat {
		remoteW = maxInt(remoteW+latW+1, 8)
	}

	right := func(text string, cw int, c lipgloss.Color) string {
		return lipgloss.NewStyle().Foreground(c).Background(ColorPanel).Width(cw).Align(lipgloss.Right).Render(text)
	}
	head := []string{padRight("TYPE", typeW), padRight("REMOTE", remoteW)}
	if showOrigin {
		head = append(head, padRight("ORIGIN", originW))
	}
	head = append(head, padRight("STATE", stateW))
	if showLat {
		head = append(head, right("LAT", latW, ColorMuted))
	}
	if showTraffic {
		head = append(head, right("TX/RX", txrxW, ColorMuted))
	}

	lines := []string{MutedStyle.Render(strings.Join(head, " "))}
	for _, c := range conns {
		if h > 0 && len(lines) >= h {
			break
		}
		dir := c.Dir
		if dir == "" {
			dir = "↔"
		}
		cells := []string{
			lipgloss.NewStyle().Foreground(ColorBlue).Background(ColorPanel).Width(typeW).Render(c.Type),
			lipgloss.NewStyle().Foreground(ColorBright).Background(ColorPanel).Width(remoteW).Render(truncate(dir+" "+c.Remote+connName(c), remoteW)),
		}
		if showOrigin {
			text, color := connOrigin(c)
			cells = append(cells, lipgloss.NewStyle().Foreground(color).Background(ColorPanel).Width(originW).Render(text))
		}
		state := lipgloss.NewStyle().Foreground(netStateColor(c.State)).Background(ColorPanel).Render(truncate(c.State, stateW-1))
		if len(connStalls(c)) > 0 {
			state += AmberStyle.Render("⚠")
		}
		cells = append(cells, padRight(state, stateW))
		if showLat {
			latText, latColor := netLatency(c, "%.0fms")
			cells = append(cells, right(latText, latW, latColor))
		}
		if showTraffic {
			cells = append(cells, right(fmt.Sprintf("↑%s ↓%s", fmtBytes(c.TxBytes), fmtBytes(c.RxBytes)), txrxW, ColorMuted))
		}
		lines = append(lines, panelRow(cells...))
	}
	return strings.Join(lines, "\n")
}

// connOrigin says who opened a connection. "—" is unknown, never a guess.
func connOrigin(c collector.NetConn) (string, lipgloss.Color) {
	switch c.Origin {
	case collector.ConnOriginConnected:
		return "opened", ColorText
	case collector.ConnOriginAccepted:
		return "accepted", ColorTeal
	}
	return "—", ColorDim
}

// connName is what follows a connection's peer: the name it was resolved from
// (#217), with a ? where that is not certain.
func connName(c collector.NetConn) string {
	switch {
	case len(c.Names) == 0:
		return ""
	case c.NameState == collector.ConnNameResolved:
		return " " + c.Names[0]
	}
	return " " + c.Names[0] + "?"
}

// ─── Memory ──────────────────────────────────────────────────────────────────

// kvGap joins a pre-styled label and value, right-aligning the value to fill w.
func kvGap(left, right string, w int) string {
	gap := w - lipgloss.Width(left) - lipgloss.Width(right)
	if gap < 1 {
		gap = 1
	}
	return left + panelGap(gap) + right
}

// kvLine renders a "label … value" row filling width w (value right-aligned).
func kvLine(label, value string, color lipgloss.Color, w int) string {
	return kvGap(MutedStyle.Render(label),
		lipgloss.NewStyle().Foreground(color).Background(ColorPanel).Render(value), w)
}

// renderMemMini renders the F1 Memory panel. Without eBPF heap data it shows the
// four rows of the mockup's MemPanel, named for what they measure (#205): the
// mockup's "Heap" was the data segment's virtual size and its "Allocs/s" the
// page-fault rate. When the heap collector (#53) is active it adds a live-heap
// sparkline, the real allocation rate, a suspected-leak summary, and the top
// allocating call sites.
//
// memKnown is false when the memory subsystem has no source and the panel is
// kept only for the heap detail: its rows then read "—" (#149).
func renderMemMini(s collector.MemStats, heap collector.HeapStats, liveHist []float64, memKnown bool, limit string, w, h int) string {
	if len(heap.TopCallSites) == 0 {
		rows := []string{
			memLine("RSS", fmt.Sprintf("%.0f MB", float64(s.RSSBytes)/(1<<20)), ColorCyan, memKnown, w),
			anonLine(s, memKnown, w),
			memLine("Page faults", fmt.Sprintf("%d", s.PageFaults), ColorAmber, memKnown, w),
			memLine("Faults/s", fmt.Sprintf("%d", s.FaultsPerS), ColorGreen, memKnown, w),
		}
		if limit != "" { // beside RSS, which it bounds: the last rows are cut first
			rows = slices.Insert(rows, 1, limit)
		}
		return strings.Join(rows, "\n")
	}
	return renderMemHeap(s, heap, liveHist, memKnown, limit, w, h)
}

// anonLine is the anonymous part of RSS, or "—" where nothing reads it.
func anonLine(s collector.MemStats, memKnown bool, w int) string {
	return memLine("RSS anon", fmt.Sprintf("%.0f MB", float64(s.AnonBytes)/(1<<20)), ColorPurple, memKnown && s.AnonKnown, w)
}

// memLine is kvLine for a MemStats row, or "—" when nothing measured it.
func memLine(label, value string, color lipgloss.Color, known bool, w int) string {
	if !known {
		return kvLine(label, "—", ColorDim, w)
	}
	return kvLine(label, value, color, w)
}

// heapLiveShown reports whether the live-set fields (live heap, per-site live
// bytes, leak suspicion) should be presented as measurements.
//
// It keys on the lane rather than reading HeapStats.LiveMeasured directly so
// that the EMPTY snapshot — before any sample has arrived, when Lane is "" —
// keeps the live layout. Reading the bool there would flip the panel into "not
// measured on the go lane" for a target whose lane is not yet known, and flip
// it back a moment later.
func heapLiveShown(heap collector.HeapStats) bool {
	return heap.Lane != collector.HeapLaneGo
}

func renderMemHeap(s collector.MemStats, heap collector.HeapStats, liveHist []float64, memKnown bool, limit string, w, h int) string {
	lines := []string{
		memLine("RSS", fmt.Sprintf("%.0f MB", float64(s.RSSBytes)/(1<<20)), ColorCyan, memKnown, w),
		anonLine(s, memKnown, w),
	}
	if limit != "" {
		lines = append(lines, limit)
	}

	// The headline row is whichever quantity this lane actually measures: the
	// live set where allocations are paired with their frees, allocation
	// throughput where they are not. Rendering "Live heap 0 B" on the Go lane
	// would be a measurement the collector never took, shown as a fact.
	label := MutedStyle.Render("Live heap")
	val := TealStyle.Render(fmtBytes(heap.LiveHeapBytes))
	if !heapLiveShown(heap) {
		label = MutedStyle.Render("Alloc bytes")
		val = TealStyle.Render(fmtBytesPerSec(heap.AllocBytesRate))
	}
	sparkW := w - lipgloss.Width(label) - lipgloss.Width(val) - 2
	if sparkW < 4 {
		sparkW = 4
	}
	lines = append(lines, label+panelSp1+Sparkline(liveHist, sparkW, ColorTeal)+panelSp1+val)

	// Real allocation rate from allocator events (not the /proc fault proxy).
	lines = append(lines, kvLine("Alloc rate", fmtRate(heap.AllocRate), ColorGreen, w))

	switch {
	case !heapLiveShown(heap):
		// Leak detection needs to know an allocation is still live, which
		// needs a free to observe. The Go GC frees in bulk from the sweeper,
		// naming no object — so this is not "no leaks", it is "no answer", and
		// saying "✓ none" here would be a false all-clear.
		lines = append(lines, kvGap(MutedStyle.Render("Leaks"),
			MutedStyle.Render("— n/a on the go lane"), w))
	case heap.SuspectedLeakBytes > 0:
		nLeak := 0
		for _, cs := range heap.TopCallSites {
			if cs.Suspected {
				nLeak++
			}
		}
		lines = append(lines, kvGap(MutedStyle.Render("Suspected leak"),
			RedStyle.Render(fmt.Sprintf("⚠ %s · %d site%s", fmtBytes(heap.SuspectedLeakBytes), nLeak, plural(nLeak))), w))
	default:
		lines = append(lines, kvGap(MutedStyle.Render("Leaks"), GreenStyle.Render("✓ none"), w))
	}

	// Top allocating call sites — fill whatever vertical room is left (one line
	// reserved for the header).
	if avail := h - len(lines) - 1; avail >= 1 {
		lines = append(lines, DimStyle.Render(truncate(heapSitesHeader(heap), w)))
		sites := heap.TopCallSites
		if len(sites) > avail {
			sites = sites[:avail]
		}
		for _, cs := range sites {
			lines = append(lines, renderHeapSiteRow(cs, w, heapLiveShown(heap)))
		}
	}
	return strings.Join(lines, "\n")
}

// heapSitesHeader labels the call-site list with what its numbers are: the live
// set, cumulative allocation, or — when the Go lane is sampling its stack walks
// (#108) — cumulative allocation SPLIT BY ESTIMATE. The totals are still exact;
// the share each site gets is sampled, and a panel that did not say so would be
// presenting an estimate as a census.
func heapSitesHeader(heap collector.HeapStats) string {
	label := "top alloc sites (live)"
	if !heapLiveShown(heap) {
		label = "top alloc sites (cumulative)"
		if heap.SampleBytes > 0 {
			label = "top alloc sites (cumulative, sampled)"
		}
	}
	return "─ " + label + " " + strings.Repeat("─", 48)
}

// renderHeapSiteRow lays out one call site: leak marker, symbolized site label
// (#54), a byte figure, and the cumulative allocation count.
//
// The byte column is live bytes when the lane pairs frees, and bytes ever
// allocated when it does not — the same reason the headline row switches. Both
// answer "how much of the heap does this line account for"; only the second is
// available on the Go lane.
func renderHeapSiteRow(cs collector.HeapCallSite, w int, liveMeasured bool) string {
	leak := MutedStyle.Render("  ")
	if cs.Suspected {
		leak = RedStyle.Render("⚠ ")
	}
	const bytesW, countW = 8, 7
	bytes := cs.LiveBytes
	if !liveMeasured {
		bytes = cs.AllocBytes
	}
	bytesSpan := BrightStyle.Width(bytesW).Align(lipgloss.Right).Render(fmtBytes(bytes))
	countSpan := MutedStyle.Width(countW).Align(lipgloss.Right).Render(fmt.Sprintf("×%d", cs.AllocCount))

	siteW := w - lipgloss.Width(leak) - bytesW - countW - 2
	if siteW < 6 {
		siteW = 6
	}
	siteSpan := CyanStyle.Width(siteW).Render(truncate(heapSiteLabel(cs), siteW))
	return leak + siteSpan + panelSp1 + bytesSpan + panelSp1 + countSpan
}

// heapSiteLabel renders a call site as the most specific form available:
//
//	func (file:line)  — resolved with a line table (Go)
//	func              — resolved by symbol name only (no line info in the module)
//	module+0xoffset   — stripped module, located by load offset
//	0x… / unknown     — stack walk failed or address fell outside every module
func heapSiteLabel(cs collector.HeapCallSite) string {
	if cs.Func != "" {
		if cs.File != "" && cs.Line > 0 {
			return fmt.Sprintf("%s (%s:%d)", cs.Func, filepath.Base(cs.File), cs.Line)
		}
		return cs.Func
	}
	if cs.Module != "" {
		return fmt.Sprintf("%s+0x%x", cs.Module, cs.Offset)
	}
	return cs.AddrHex
}

// ─── Timeline ────────────────────────────────────────────────────────────────

func renderTimelineCompact(events []collector.TimelineEvent, w, h int) string {
	if h <= 0 {
		return ""
	}
	visible := events
	if len(visible) > h {
		visible = visible[:h]
	}
	const tsW = 12
	const catW = 4
	msgW := w - tsW - catW - 2
	if msgW < 8 {
		msgW = 8
	}

	lines := make([]string, 0, len(visible))
	for _, e := range visible {
		ts := lipgloss.NewStyle().Foreground(ColorDim).Background(ColorPanel).Width(tsW).
			Render(e.Timestamp.Format("15:04:05.000"))
		c := CategoryColor(e.Category)
		cat := lipgloss.NewStyle().
			Foreground(c).Background(ColorPanel).Width(catW).Align(lipgloss.Center).
			Render(strings.TrimSpace(CategoryLabel(e.Category)))
		msg := lipgloss.NewStyle().Foreground(ColorText).Background(ColorPanel).Width(msgW).
			Render(truncate(e.Message, msgW))
		lines = append(lines, panelRow(ts, cat, msg))

	}
	return strings.Join(lines, "\n")
}

// ─── visual helpers ──────────────────────────────────────────────────────────

// ioKnown says which IOStats fields beside throughput hold anything. Fsyncs
// and Opens are measured by no collector, so only the demo fills them; iowait
// has a /proc source of its own that can be missing (macOS has none). An
// unmeasured field renders "—", since a 0 there would read as "the target did
// none" (#149).
type ioKnown struct {
	Throughput bool // IOStats.{Read,Write}BytesPerS, Disk{Read,Write}Bytes
	Syscalls   bool // IOStats.{Read,Write}Ops, {Read,Write}Bytes
	Counters   bool // IOStats.Fsyncs, IOStats.Opens
	IOWait     bool // IOStats.IOWaitPct
}

// fmtIOValue renders value in style when known, else a dim "—".
func fmtIOValue(value string, known bool, style lipgloss.Style) string {
	if !known {
		return DimStyle.Render("—")
	}
	return style.Render(value)
}

func colorByThreshold(value uint64, warn uint64) lipgloss.Style {
	switch {
	case value > warn*2:
		return RedStyle
	case value > warn:
		return AmberStyle
	default:
		return GreenStyle
	}
}

func colorByPctThreshold(value, warn float64) lipgloss.Style {
	switch {
	case value > warn*2:
		return RedStyle
	case value > warn:
		return AmberStyle
	default:
		return GreenStyle
	}
}

// netLatency renders a connection's handshake RTT and picks its color. One the
// probe did not time — an accepted connection, one older than the capture —
// shows as "—": printing 0ms would claim an instant connect.
func netLatency(c collector.NetConn, format string) (string, lipgloss.Color) {
	if !c.RTTMeasured {
		return "—", ColorMuted
	}
	switch {
	case c.LatencyMs > 100:
		return fmt.Sprintf(format, c.LatencyMs), ColorRed
	case c.LatencyMs > 30:
		return fmt.Sprintf(format, c.LatencyMs), ColorAmber
	}
	return fmt.Sprintf(format, c.LatencyMs), ColorGreen
}
