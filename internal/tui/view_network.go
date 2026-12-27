package tui

import (
	"fmt"
	"sort"
	"strings"

	"github.com/charmbracelet/lipgloss"

	"github.com/trentas/ptop/pkg/collector"
)

// renderNetworkView (F3) — assets/mockup.jsx → NetworkView
//
//	┌── Throughput ─────────────────────────────┬── Network Events ─┐
//	│ ⣀⣤⣶⣿⣶⣤⣀ tx 5.4KB                          │                   │
//	│ ⣿⣶⣤⣀⣤⣶⣿ rx 109.6KB                        │                   │
//	├── Active Connections ─────────────────────┤                   │
//	│ TCP 12  ESTABLISHED 9  CLOSE_WAIT 2  UDP 1 │                   │
//	│ TYPE REMOTE  ORIGIN  STATE   LAT   TX/RX   │ 12:34 NET TCP …   │
//	│ ...                                         │                   │
//	├── Anomalies ────────────────────────┤                          │
//	│ ⚠ peer not reading → 10.0.1.5:5432 …│                          │
//	│ ⚠ refused → 10.0.1.5:5432 (RST 1.5ms)│                          │
//	├── Latency Trend ────────────────────┤                          │
//	│ remote        ▇▇▇▇▇▇  42ms          │                          │
//	└─────────────────────────────────────┴──────────────────────────┘
func renderNetworkView(m Model, w, h int) string {
	if w < minTerminalWidth || h < minContentHeight {
		return MutedStyle.Render("(terminal too small)")
	}
	if reason, none := m.noSource(srcNetwork); none {
		return noSourcePanel("Network", reason, w, h)
	}
	leftW := w * 2 / 3
	rightW := w - leftW

	shares := []float64{0.45, 1.0, 0.7, 1.3}
	if m.showPeers { // the trend is per connection, and the peers' round trips are in their table
		shares = []float64{0.45, 1.9, 0.7, 0.4}
	}
	leftHs := splitFlex(shares, h)

	// Throughput first: the table below says who the target is talking to and
	// how much each connection has moved IN TOTAL, which is a different
	// question from how much is moving right now. A cumulative column cannot
	// show a transfer starting or stopping.
	// Floor the throughput panel at two body rows. splitFlex hands it three
	// rows at ordinary terminal heights — border, title, border and nothing
	// left — so without this it renders as an empty box, and with one row it
	// would have to drop a direction.
	const throughputH = 5
	if leftHs[0] < throughputH {
		leftHs[1] -= throughputH - leftHs[0]
		leftHs[0] = throughputH
	}

	throughput := Panel("Throughput",
		renderNetThroughput(m.NetTxHist, m.NetRxHist, m.netMaxTx, m.netMaxRx, leftW-2, leftHs[0]-3),
		leftW, leftHs[0])

	// The table is cut at the panel's height, so its rows cannot say how many
	// connections there are. The summary line can, and it is the only place
	// the states are counted. It costs the table a row, so it is dropped when
	// that would leave the header with nothing under it.
	connBody := withNote(m.connsLostNote(), leftW-2, leftHs[1]-3, func(h int) string {
		if summary := renderNetConnSummary(m.NetConns, leftW-2); summary != "" && h >= 3 {
			return summary + "\n" + renderNetMini(m.NetConns, leftW-2, h-1, true)
		}
		return renderNetMini(m.NetConns, leftW-2, h, true)
	})
	conns := Panel("Active Connections · c peers", connBody, leftW, leftHs[1])
	if m.showPeers {
		title := "Peers"
		if _, _, d, ok := m.PeerTrail.span(); ok {
			title += " in " + fmtSpan(d) + ", medians"
		}
		conns = Panel(title+" · c connections", withNote(m.peersLostNote(), leftW-2, leftHs[1]-3, func(h int) string {
			return renderPeers(m, leftW-2, h)
		}), leftW, leftHs[1])
	}

	anomalies := Panel("Anomalies",
		renderNetAnomalies(m, leftW-2, leftHs[2]-3),
		leftW, leftHs[2])

	latency := Panel("Latency Trend",
		renderNetLatencyTrend(m, leftW-2),
		leftW, leftHs[3])

	stream := Panel("Network Events",
		renderTimelineCompact(filterTimelineByCategory(m.Timeline, "net"), rightW-2, h-3),
		rightW, h)

	left := lipgloss.JoinVertical(lipgloss.Left, throughput, conns, anomalies, latency)
	return lipgloss.JoinHorizontal(lipgloss.Top, left, stream)
}

// connStall is one side of a connection that stopped reading (#229).
type connStall struct {
	conn   collector.NetConn
	target bool // the target's side; false: the peer's
	ms     float64
}

// connStalls is which sides of c stopped reading, by the report's rule: only a
// window that is 0 is a stall. One that is not can hold data back too.
func connStalls(c collector.NetConn) []connStall {
	var out []connStall
	if c.RecvFull {
		out = append(out, connStall{c, true, c.RecvFullMs})
	}
	if c.SendWaiting && c.WindowsRead && c.SendWindow == 0 {
		out = append(out, connStall{c, false, c.SendWaitMs})
	}
	return out
}

// netStalls is every stall, longest first.
func netStalls(conns []collector.NetConn) []connStall {
	var out []connStall
	for _, c := range conns {
		out = append(out, connStalls(c)...)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].ms > out[j].ms })
	return out
}

// stallMessage says which side stopped reading and for how long. Whose fault it
// is the windows do not say.
func stallMessage(s connStall) string {
	if s.target {
		return fmt.Sprintf("target not reading ← %s for %s, %s unread", s.conn.Remote, fmtIdle(s.ms), fmtBytes(s.conn.UnreadBytes))
	}
	msg := fmt.Sprintf("peer not reading → %s for %s, %s unsent", s.conn.Remote, fmtIdle(s.ms), fmtBytes(s.conn.UnsentBytes))
	if s.conn.RwndMeasured && s.conn.RwndLimitedMs > s.ms {
		msg += fmt.Sprintf(" (%s in all)", fmtIdle(s.conn.RwndLimitedMs))
	}
	return msg
}

// windowsNote is what the panel says of the windows when none is shut, or ""
// with no TCP connection to say it of. The windows are read per connection, and
// not at all in cgroup mode or before Linux 6.1.
func windowsNote(conns []collector.NetConn) string {
	var tcp, read int
	for _, c := range conns {
		if c.Type != "TCP" {
			continue
		}
		tcp++
		if c.WindowsRead {
			read++
		}
	}
	switch {
	case tcp == 0:
		return ""
	case read == 0:
		return MutedStyle.Render("(socket windows not read)")
	case read < tcp:
		return GreenStyle.Render("✓ no side stopped reading") + MutedStyle.Render(fmt.Sprintf(" (%d of %d read)", read, tcp))
	}
	return GreenStyle.Render("✓ no side stopped reading")
}

// renderNetAnomalies lists the connections where a side stopped reading (#229),
// which hold now, and then the recent kernel network errors (#56) newest-first.
// Errors only ever come from the real eBPF collector — never simulated — so a
// mock network source honestly reports that they're unavailable rather than
// inventing anomalies.
func renderNetAnomalies(m Model, w, h int) string {
	stalls := netStalls(m.NetConns)
	if len(m.NetErrors) == 0 && len(stalls) == 0 {
		// Refused, reset and retransmit come only from the eBPF network
		// probe. Any other lane (the demo, macOS's libproc) watched for none,
		// and an all-clear there would be a reading nobody took.
		switch {
		case m.netSource == "eBPF":
			ok := GreenStyle.Render("✓ no network errors")
			if note := windowsNote(m.NetConns); note != "" && h != 1 {
				ok += "\n" + note
			}
			return ok
		case netErrorsUnavailable:
			return MutedStyle.Render("(network errors are not measured on macOS)")
		default:
			return MutedStyle.Render("(net errors need eBPF)")
		}
	}
	lines := []string{}
	for i, s := range stalls {
		if h > 0 && len(lines) >= h {
			break
		}
		// The errors are history and these hold now, but a wall of stalls
		// must not hide that there are errors, nor how many stalls there are.
		if left := len(stalls) - i; h > 0 && i > 0 && i >= h-1-minInt(len(m.NetErrors), h/3) && left > 1 {
			lines = append(lines, AmberStyle.Render(truncate(fmt.Sprintf("⚠ %d more where a side stopped reading", left), w)))
			break
		}
		lines = append(lines, AmberStyle.Render(truncate("⚠ "+stallMessage(s), w)))
	}
	for _, e := range m.NetErrors {
		if h > 0 && len(lines) >= h {
			break
		}
		style := lipgloss.NewStyle().Foreground(netErrorColor(e.Kind)).Background(ColorPanel)
		lines = append(lines, style.Render(truncate("⚠ "+netErrorMessage(e), w)))
	}
	return strings.Join(lines, "\n")
}

// netErrorMessage renders a NetError as a one-line cause + peer + timing, used
// both by the Anomalies panel and the synthesized net-timeline entry.
func netErrorMessage(e collector.NetError) string {
	switch e.Kind {
	case "refused":
		if e.DetailMs > 0 {
			return fmt.Sprintf("refused → %s (RST %.1fms)", e.Remote, e.DetailMs)
		}
		return fmt.Sprintf("refused → %s", e.Remote)
	case "reset":
		switch {
		case e.Phase == "after_idle" && e.SendGapMs != nil:
			return fmt.Sprintf("reset → %s on a send after %s idle", e.Remote, fmtIdle(*e.SendGapMs))
		case e.Phase == "after_idle" && e.IdleMs != nil:
			return fmt.Sprintf("reset → %s after %s idle", e.Remote, fmtIdle(*e.IdleMs))
		case e.DetailMs > 0:
			return fmt.Sprintf("reset → %s mid-stream (%.1fms)", e.Remote, e.DetailMs)
		}
		return fmt.Sprintf("reset → %s mid-stream", e.Remote)
	case "timeout":
		if e.Phase == "handshake" {
			return fmt.Sprintf("connect timeout → %s (%s)", e.Remote, fmtIdle(e.DetailMs))
		}
		return fmt.Sprintf("timeout → %s", e.Remote)
	case "unreachable":
		return fmt.Sprintf("unreachable → %s (%s)", e.Remote, e.Errno)
	case "abandoned":
		return fmt.Sprintf("connect abandoned → %s after %s", e.Remote, fmtIdle(e.DetailMs))
	case "error":
		return fmt.Sprintf("%s → %s", e.Errno, e.Remote)
	case "reset_sent":
		return fmt.Sprintf("RST sent → %s (%s)", e.Remote, e.Reason)
	case "retransmit":
		return fmt.Sprintf("retransmit ×%d → %s", e.Retransmits, e.Remote)
	case "synack_retransmit":
		return fmt.Sprintf("SYN-ACK ×%d ← %s on %s", e.Retransmits, e.Remote, e.Local)
	default:
		return fmt.Sprintf("%s → %s", e.Kind, e.Remote)
	}
}

// fmtIdle is a duration in milliseconds, in the unit that reads at a glance.
func fmtIdle(ms float64) string {
	if ms >= 1000 {
		return fmt.Sprintf("%.1fs", ms/1000)
	}
	return fmt.Sprintf("%.0fms", ms)
}

// netErrorColor maps an error kind to a severity color: a connection that
// ended is red, a retransmit or a repeated SYN-ACK (recoverable backoff) is
// amber.
func netErrorColor(kind string) lipgloss.Color {
	if kind == "retransmit" || kind == "synack_retransmit" {
		return ColorAmber
	}
	return ColorRed
}

// netTypeOrder and netStateOrder fix the order of the summary's segments. A
// count that moved places from one frame to the next would be unreadable, so
// nothing here is ordered by the counts themselves; a type or state missing
// from these lists follows them, alphabetically.
var (
	netTypeOrder  = []string{"TCP", "UDP", "UNIX"}
	netStateOrder = []string{
		"ESTABLISHED", "SYN_SENT", "SYN_RECV", "FIN_WAIT1", "FIN_WAIT2",
		"CLOSE_WAIT", "LAST_ACK", "CLOSING", "TIME_WAIT", "CLOSE",
	}
)

// orderedCounts returns the keys of counts: those in order first, in that
// order, then the rest sorted.
func orderedCounts(counts map[string]int, order []string) []string {
	keys := make([]string, 0, len(counts))
	known := make(map[string]bool, len(order))
	for _, k := range order {
		known[k] = true
		if counts[k] > 0 {
			keys = append(keys, k)
		}
	}
	var rest []string
	for k, n := range counts {
		if !known[k] && n > 0 {
			rest = append(rest, k)
		}
	}
	sort.Strings(rest)
	return append(keys, rest...)
}

// renderNetConnSummary is the one-line count above the connection table: how
// many connections of each type, and for TCP how many in each state, e.g.
//
//	TCP 12  ESTABLISHED 9  CLOSE_WAIT 2  SYN_SENT 1  UDP 1
//
// States carry the kernel's names, the ones the STATE column shows, and
// netStateColor's colors. Returns "" when there are no connections.
//
// When the line does not fit in w, the per-state counts go first, last one
// first, and an ellipsis says so; the per-type totals are the last to go. The
// line is never cut mid-segment: half a count is a wrong count.
func renderNetConnSummary(conns []collector.NetConn, w int) string {
	if len(conns) == 0 || w <= 0 {
		return ""
	}
	types := map[string]int{}
	states := map[string]int{}
	for _, c := range conns {
		types[c.Type]++
		if c.Type == "TCP" && c.State != "" {
			states[c.State]++
		}
	}

	seg := func(label string, n int, c lipgloss.Color) string {
		return MutedStyle.Render(label) + panelSp1 +
			lipgloss.NewStyle().Foreground(c).Background(ColorPanel).Render(fmt.Sprintf("%d", n))
	}
	typeKeys := orderedCounts(types, netTypeOrder)
	stateKeys := orderedCounts(states, netStateOrder)

	build := func(nTypes, nStates int) string {
		var parts []string
		for _, t := range typeKeys[:nTypes] {
			label := t
			if label == "" {
				label = "?"
			}
			parts = append(parts, seg(label, types[t], ColorBright))
			if t != "TCP" {
				continue
			}
			for _, s := range stateKeys[:nStates] {
				parts = append(parts, seg(s, states[s], netStateColor(s)))
			}
			if nStates < len(stateKeys) {
				parts = append(parts, DimStyle.Render("…"))
			}
		}
		if nTypes < len(typeKeys) {
			parts = append(parts, DimStyle.Render("…"))
		}
		return strings.Join(parts, panelSp2)
	}

	for nStates := len(stateKeys); nStates >= 0; nStates-- {
		if line := build(len(typeKeys), nStates); lipgloss.Width(line) <= w {
			return line
		}
	}
	for nTypes := len(typeKeys) - 1; nTypes >= 1; nTypes-- {
		if line := build(nTypes, 0); lipgloss.Width(line) <= w {
			return line
		}
	}
	return ""
}

func renderNetLatencyTrend(m Model, w int) string {
	if len(m.NetConns) == 0 {
		return MutedStyle.Render("(no connections)")
	}
	const labelW = 28
	barW := w - labelW - 10
	if barW < 8 {
		barW = 8
	}
	lines := []string{}
	for _, c := range m.NetConns {
		latText, latColor := netLatency(c, "%.1fms")
		left := lipgloss.NewStyle().Foreground(ColorMuted).Background(ColorPanel).Width(labelW).Render(truncate(c.Remote, labelW))
		bar := HorizontalBar(c.LatencyMs, 100, barW, latColor) // 0 when unmeasured: an empty track
		val := lipgloss.NewStyle().Foreground(latColor).Background(ColorPanel).Width(8).Align(lipgloss.Right).
			Render(latText)
		lines = append(lines, panelRow(left, bar, val))

	}
	return strings.Join(lines, "\n\n") // spacing between rows
}
