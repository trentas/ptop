package tui

import (
	"fmt"
	"sort"
	"strings"

	"github.com/charmbracelet/lipgloss"

	"github.com/trentas/ptop/pkg/collector"
)

// renderIOView (F5) — assets/mockup.jsx → IOView
//
//   ┌── Throughput (large left) ──┐  ┌── I/O Stats ────┐
//   │ dual sparkline              │  │ Total read ...  │
//   ├── Top Files ────────────────┤  ├── Anomalies ────┤
//   │ db /data/db   88KB ...      │  │ ⚠ fsyncs high   │
//   ├── Latency Distribution ─────┤  ├── I/O Events ───┤
//   │ <0.1ms ▇▇  42 / 28          │  │ 12:34 IO read … │
//   └─────────────────────────────┘  └─────────────────┘
func renderIOView(m Model, w, h int) string {
	if w < minTerminalWidth || h < minContentHeight {
		return MutedStyle.Render("(terminal too small)")
	}
	// No io lane at all (--disable io): one panel says so, rather than six.
	if reason, none := m.noSource(srcIOThroughput); none && !m.has(srcIOWait) && !m.has(srcIOFiles) {
		return noSourcePanel("I/O", reason, w, h)
	}
	leftW := w * 22 / 32 // ratio 2.2 vs 1.0
	rightW := w - leftW

	leftHs := splitFlex([]float64{1.0, 2.5, 1.4}, h)

	// The stats panel is as tall as its rows, and the other two share the
	// rest. A flex share of the height cut its last row (I/O wait) at 40 rows.
	statsBody := renderIOStats(m.IOStats, m.ioKnown(), rightW-2)
	statsH := lipgloss.Height(statsBody) + 3
	if statsH > h/2 {
		statsH = h / 2
	}
	rightHs := append([]int{statsH}, splitFlex([]float64{0.5, 2.0}, h-statsH)...)

	throughput := Panel("Disk throughput — read (cyan) · write (orange)",
		m.orNoSource(srcIOThroughput, leftW-2, leftHs[0]-3, func() string {
			return renderIOLargeThroughput(m.IOStats, m.IOReadHist, m.IOWriteHist, m.ioMaxRead, m.ioMaxWrite, leftW-2, leftHs[0]-3)
		}),
		leftW, leftHs[0])

	topFiles := Panel("Top Files",
		m.orNoSource(srcIOFiles, leftW-2, leftHs[1]-3, func() string {
			return withNote(m.filesLostNote(), leftW-2, leftHs[1]-3, func(h int) string {
				return renderIOTopFiles(m.IOStats.TopFiles, m.topFilesPaths, leftW-2, h)
			})
		}),
		leftW, leftHs[1])

	latDist := Panel("Latency Distribution",
		m.orNoSource(srcIOFiles, leftW-2, leftHs[2]-3, func() string {
			return renderIOLatencyDist(m.IOStats.LatencyBuckets, leftW-2, leftHs[2]-3)
		}),
		leftW, leftHs[2])

	stats := Panel("I/O Stats", statsBody, rightW, rightHs[0])

	anomalies := Panel("Anomalies",
		renderIOAnomalies(m, rightW-2, rightHs[1]-3),
		rightW, rightHs[1])

	events := Panel("I/O Events",
		withNote(m.fsEventsLostNote(), rightW-2, rightHs[2]-3, func(h int) string {
			return renderTimelineCompact(filterTimelineByCategory(m.Timeline, "io"), rightW-2, h)
		}),
		rightW, rightHs[2])

	left := lipgloss.JoinVertical(lipgloss.Left, throughput, topFiles, latDist)
	right := lipgloss.JoinVertical(lipgloss.Left, stats, anomalies, events)
	return lipgloss.JoinHorizontal(lipgloss.Top, left, right)
}

// stableTopFiles returns the files in the given order (paths), or order by
// ops if the list is empty. Files whose paths aren't in the list are
// ignored (they fell out of the top since the last refresh).
func stableTopFiles(files []collector.IOFileStats, displayPaths []string) []collector.IOFileStats {
	if len(displayPaths) == 0 {
		out := make([]collector.IOFileStats, len(files))
		copy(out, files)
		sort.Slice(out, func(i, j int) bool {
			return out[i].Reads+out[i].Writes > out[j].Reads+out[j].Writes
		})
		return out
	}
	byPath := make(map[string]collector.IOFileStats, len(files))
	for _, f := range files {
		byPath[f.Path] = f
	}
	out := make([]collector.IOFileStats, 0, len(displayPaths))
	for _, p := range displayPaths {
		if f, ok := byPath[p]; ok {
			out = append(out, f)
		}
	}
	return out
}

func ioFileTypeColor(t string) lipgloss.Color {
	switch t {
	case "db":
		return ColorPurple
	case "log":
		return ColorCyan
	case "cfg":
		return ColorAmber
	case "tmp":
		return ColorMuted
	case "proc":
		return ColorPink
	default:
		return ColorMuted
	}
}

func renderIOTopFiles(files []collector.IOFileStats, displayPaths []string, w, h int) string {
	if len(files) == 0 {
		return MutedStyle.Render("(no data)")
	}
	// If we have a stable order from the model, use it; otherwise sort
	// by ops (used only on the first frame, before the model refresh).
	sorted := stableTopFiles(files, displayPaths)

	const typeW = 5
	const opsW = 6
	const bytesW = 9
	const latW = 8
	const fsyncW = 7
	pathW := w - typeW - opsW - bytesW - latW - fsyncW - 5
	if pathW < 12 {
		pathW = 12
	}

	header := MutedStyle.Render(
		padRight("TYPE", typeW) + " " +
			padRight("PATH", pathW) + " " +
			lipgloss.NewStyle().Width(opsW).Background(ColorPanel).Align(lipgloss.Right).Render("OPS") + " " +
			lipgloss.NewStyle().Width(bytesW).Background(ColorPanel).Align(lipgloss.Right).Render("BYTES") + " " +
			lipgloss.NewStyle().Width(latW).Background(ColorPanel).Align(lipgloss.Right).Render("LAT") + " " +
			lipgloss.NewStyle().Width(fsyncW).Background(ColorPanel).Align(lipgloss.Right).Render("FSYNC"),
	)

	maxOps := uint64(1)
	for _, f := range sorted {
		if f.Reads+f.Writes > maxOps {
			maxOps = f.Reads + f.Writes
		}
	}

	lines := []string{header}
	for _, f := range sorted {
		if h > 0 && len(lines) >= h {
			break
		}
		ops := f.Reads + f.Writes
		typeColor := ioFileTypeColor(f.Type)

		typeStr := lipgloss.NewStyle().Foreground(typeColor).Background(ColorPanel).Width(typeW).Render(f.Type)
		path := lipgloss.NewStyle().Foreground(ColorText).Background(ColorPanel).Width(pathW).Render(truncate(f.Path, pathW))
		opsStr := lipgloss.NewStyle().Foreground(ColorBright).Background(ColorPanel).Width(opsW).Align(lipgloss.Right).Render(fmt.Sprintf("%d", ops))
		bytesStr := lipgloss.NewStyle().Foreground(ColorMuted).Background(ColorPanel).Width(bytesW).Align(lipgloss.Right).Render(fmtBytes(f.Bytes))

		latColor := ColorGreen
		if f.LatencyMs > 1 {
			latColor = ColorAmber
		}
		if f.LatencyMs > 5 {
			latColor = ColorRed
		}
		latStr := lipgloss.NewStyle().Foreground(latColor).Background(ColorPanel).Width(latW).Align(lipgloss.Right).Render(fmt.Sprintf("%.1fms", f.LatencyMs))

		fsyncColor := ColorDim
		fsyncLabel := "–"
		if f.Fsyncs > 0 {
			fsyncLabel = fmt.Sprintf("%d ⚡", f.Fsyncs)
			fsyncColor = ColorAmber
		}
		if f.Fsyncs > 10 {
			fsyncColor = ColorRed
		}
		fsyncStr := lipgloss.NewStyle().Foreground(fsyncColor).Background(ColorPanel).Width(fsyncW).Align(lipgloss.Right).Render(fsyncLabel)

		lines = append(lines, panelRow(typeStr, path, opsStr, bytesStr, latStr, fsyncStr))

	}
	return strings.Join(lines, "\n")
}

func renderIOLatencyDist(buckets []collector.LatencyBucket, w, h int) string {
	if len(buckets) == 0 {
		return MutedStyle.Render("(no data)")
	}
	maxV := 1.0
	for _, b := range buckets {
		if b.Read > maxV {
			maxV = b.Read
		}
		if b.Write > maxV {
			maxV = b.Write
		}
	}
	const labelW = 9
	const numW = 5
	barW := w - labelW - numW*2 - 4
	if barW < 8 {
		barW = 8
	}
	lines := []string{}
	for _, b := range buckets {
		if h > 0 && len(lines) >= h {
			break
		}
		label := lipgloss.NewStyle().Foreground(ColorMuted).Background(ColorPanel).Width(labelW).Render(b.Label)
		readBar := HorizontalBar(b.Read, maxV, barW, ColorCyan)
		writeBar := HorizontalBar(b.Write, maxV, barW, ColorOrange)
		readNum := lipgloss.NewStyle().Foreground(ColorCyan).Background(ColorPanel).Width(numW).Align(lipgloss.Right).Render(fmt.Sprintf("%.0f", b.Read))
		writeNum := lipgloss.NewStyle().Foreground(ColorOrange).Background(ColorPanel).Width(numW).Align(lipgloss.Right).Render(fmt.Sprintf("%.0f", b.Write))

		stack := lipgloss.JoinVertical(lipgloss.Left,
			lipgloss.JoinHorizontal(lipgloss.Top, label, panelSp1, readBar, panelSp1, readNum),
			lipgloss.JoinHorizontal(lipgloss.Top, padRight("", labelW), panelSp1, writeBar, panelSp1, writeNum),
		)
		lines = append(lines, stack)
	}
	return strings.Join(lines, "\n")
}

// renderIOStats: the F5 counters table. known says which fields hold
// anything (Model.ioKnown); the rest show as unmeasured, never as 0 (#149).
func renderIOStats(s collector.IOStats, known ioKnown, w int) string {
	type row struct {
		label string
		value string
		color lipgloss.Color
	}
	field := func(label, value string, color lipgloss.Color, ok bool) row {
		if !ok {
			return row{label, "—", ColorDim}
		}
		return row{label, value, color}
	}
	// The totals are cumulative since the process started, like the ops. They
	// used to print the current disk RATE under the label "Total": a process
	// that had read 4GB, all of it from the page cache, read "Total read 0B".
	// "Total" is every read and write call (rchar/wchar); "Disk" is what
	// reached storage, the layer the throughput chart draws.
	rows := []row{
		field("Total read", fmtBytes(s.ReadBytes), ColorCyan, known.Syscalls),
		field("Total write", fmtBytes(s.WriteBytes), ColorOrange, known.Syscalls),
		field("Disk read", fmtBytes(s.DiskReadBytes), ColorCyan, known.Throughput),
		field("Disk write", fmtBytes(s.DiskWriteBytes), ColorOrange, known.Throughput),
		field("Read ops", fmt.Sprintf("%d", s.ReadOps), ColorCyan, known.Syscalls),
		field("Write ops", fmt.Sprintf("%d", s.WriteOps), ColorOrange, known.Syscalls),
		field("fsyncs", fmt.Sprintf("%d", s.Fsyncs), thresholdColor(float64(s.Fsyncs), 20), known.Counters),
		field("File opens", fmt.Sprintf("%d", s.Opens), ColorMuted, known.Counters),
		field("I/O wait", fmt.Sprintf("%.1f%%", s.IOWaitPct), thresholdColor(s.IOWaitPct, 15), known.IOWait),
	}
	lines := []string{}
	for _, r := range rows {
		left := MutedStyle.Render(r.label)
		right := lipgloss.NewStyle().Foreground(r.color).Background(ColorPanel).Render(r.value)
		gap := w - lipgloss.Width(left) - lipgloss.Width(right)
		if gap < 1 {
			gap = 1
		}
		lines = append(lines, left+panelGap(gap)+right)
	}
	return strings.Join(lines, "\n")
}

// renderIOAnomalies surfaces, newest-first: real permission denials (#57, only
// the eBPF io collector emits them), then the IOStats-derived fsync/I/O-wait
// threshold anomalies. The fsync line and the "/proc/self/status polling"
// heuristic are invented, so they appear only in the demo. With a real source
// and nothing wrong it reports a healthy filesystem, and without the eBPF io
// probe it says denials are not being watched rather than that there are none.
func renderIOAnomalies(m Model, w, h int) string {
	lines := []string{}
	room := func() bool { return h <= 0 || len(lines) < h }

	// Permission denials are the headline anomaly. Deletes/renames are events,
	// not anomalies — they flow to the I/O Events feed, not here.
	for _, e := range m.FSEvents {
		if e.Op != "denied" || !room() {
			continue
		}
		style := lipgloss.NewStyle().Foreground(fsEventColor(e.Op)).Background(ColorPanel)
		lines = append(lines, style.Render(truncate("⚠ "+fsEventMessage(e), w)))
	}

	s := m.IOStats
	// Demo only: no collector counts fsyncs, and the path is invented.
	if m.demo && s.Fsyncs > 15 && room() {
		lines = append(lines, RedStyle.Render("⚠ high fsync freq → /data/db"))
	}
	if m.has(srcIOWait) && s.IOWaitPct > 15 && room() {
		// The wait is all the number says: one slow device, an fsync storm
		// and a network filesystem all read the same (#204).
		lines = append(lines, RedStyle.Render(fmt.Sprintf("⚠ I/O wait %.1f%%: blocked on block I/O", s.IOWaitPct)))
	}
	if m.demo && room() {
		lines = append(lines, AmberStyle.Render("⚠ /proc/self/status: polling (×12/s)"))
	}

	if len(lines) == 0 {
		// Denials come only from the eBPF io probe: without it, "none" would
		// be a reading nobody took.
		if !m.has(srcIOFiles) {
			return MutedStyle.Render("(permission denials need the eBPF io probe)")
		}
		return GreenStyle.Render("✓ no permission denials")
	}
	return strings.Join(lines, "\n")
}

// fsEventMessage renders an FSEvent as a one-line cause + path(s), used both by
// the F5 Anomalies panel (denials) and the synthesized I/O-timeline entry
// (every fs event).
func fsEventMessage(e collector.FSEvent) string {
	switch e.Op {
	case "denied":
		return fmt.Sprintf("denied %s (%s)", e.Path, e.Err)
	case "deleted":
		if e.Errno != 0 {
			return fmt.Sprintf("delete failed %s (%s)", e.Path, e.Err)
		}
		return fmt.Sprintf("deleted %s", e.Path)
	case "renamed":
		if e.Errno != 0 {
			return fmt.Sprintf("rename failed %s → %s (%s)", e.Path, e.NewPath, e.Err)
		}
		return fmt.Sprintf("renamed %s → %s", e.Path, e.NewPath)
	default:
		return fmt.Sprintf("%s %s", e.Op, e.Path)
	}
}

// fsEventColor maps an fs op to a severity color: a denial is red (a blocked
// access), a delete amber (destructive), a rename muted (benign bookkeeping).
func fsEventColor(op string) lipgloss.Color {
	switch op {
	case "denied":
		return ColorRed
	case "deleted":
		return ColorAmber
	default:
		return ColorMuted
	}
}

func thresholdColor(value, warn float64) lipgloss.Color {
	switch {
	case value > warn*2:
		return ColorRed
	case value > warn:
		return ColorAmber
	default:
		return ColorGreen
	}
}
