package tui

import (
	"fmt"
	"math"
	"net"
	"sort"
	"strings"

	"github.com/charmbracelet/lipgloss"

	"github.com/trentas/ptop/pkg/collector"
)

// How each peer is doing (#328): F3's other table, one row per remote address.
// Every figure is the change over the trail's window, as held.go's are.

// peerReading is what the table needs of one NetThroughputSample.
type peerReading struct {
	health []collector.PeerHealth
	accept []collector.AcceptPort
	tickNs float64
}

func (m Model) applyPeers(v collector.NetThroughputSample) Model {
	if v.PeerHealth != nil || v.AcceptPorts != nil || v.TickNs > 0 {
		m.PeerTrail = m.PeerTrail.add(v.Timestamp, peerReading{v.PeerHealth, v.AcceptPorts, v.TickNs})
	}
	return m
}

// peerRow is one peer's window. older is a record of connections from before
// the capture, which has round trips alone.
type peerRow struct {
	peer           string
	names          []string
	totalNames     int
	older          bool
	now            int
	opened, closed uint64
	connect, rtt   []uint64
	life, requests []uint64
	rttSamples     uint64
	rwndTicks      uint64
	ever           uint64 // since the attach: the order, which a window's would shuffle
}

func bucketsOver(a, b [collector.PeerHealthBuckets]uint64) []uint64 {
	out := make([]uint64, len(b))
	for i := range b {
		if b[i] > a[i] {
			out[i] = b[i] - a[i]
		}
	}
	return out
}

func over(a, b uint64) uint64 { return b - min(a, b) }

// peerRows is the peers with something in the window or a connection open now,
// the busiest since the attach first. idle is how many others there are.
func peerRows(t trail[peerReading], conns []collector.NetConn) (rows []peerRow, idle int) {
	first, last, _, ok := t.span()
	if !ok {
		return nil, 0
	}
	type key struct{ peer, origin string }
	was := make(map[key]collector.PeerHealth, len(first.health))
	for _, p := range first.health {
		was[key{p.Peer, p.Origin}] = p
	}
	now := map[key]int{}
	for _, c := range conns {
		if host, _, err := net.SplitHostPort(c.Remote); err == nil && c.Type == "TCP" {
			switch c.State {
			case "SYN_SENT", "SYN_RECV", "TIME_WAIT", "CLOSE": // not yet, or no longer
			default:
				now[key{host, c.Origin}]++
			}
		}
	}
	for _, p := range last.health {
		k := key{p.Peer, p.Origin}
		a := was[k] // a peer first seen in the window started from nothing
		r := peerRow{
			peer: p.Peer, names: p.Names, totalNames: p.TotalNames, older: p.Origin == "", now: now[k],
			opened: over(a.Opened, p.Opened), closed: over(a.Closed, p.Closed),
			connect: bucketsOver(a.Connect, p.Connect), rtt: bucketsOver(a.RTT, p.RTT),
			life: bucketsOver(a.Lifetime, p.Lifetime), requests: bucketsOver(a.Requests, p.Requests),
			rttSamples: over(a.RTTSamples, p.RTTSamples), rwndTicks: over(a.RwndTicks, p.RwndTicks),
			ever: p.Opened + p.Closed + p.RTTSamples,
		}
		if r.now == 0 && r.opened == 0 && r.closed == 0 && r.rttSamples == 0 && r.rwndTicks == 0 {
			idle++
			continue
		}
		rows = append(rows, r)
	}
	sort.SliceStable(rows, func(i, j int) bool {
		if rows[i].ever != rows[j].ever {
			return rows[i].ever > rows[j].ever
		}
		return rows[i].peer < rows[j].peer
	})
	return rows, idle
}

// medianBucket is the bucket the median is in, -1 for an empty histogram.
func medianBucket(b []uint64) int {
	var total, seen uint64
	for _, n := range b {
		total += n
	}
	for i, n := range b {
		if seen += n; total > 0 && 2*seen >= total {
			return i
		}
	}
	return -1
}

// medianTime and medianCount are a median as its bucket bounds it: a range, and
// "" with nothing measured.
func medianTime(b []uint64) string {
	i := medianBucket(b)
	switch lo := uint64(1000) << max(i, 0); {
	case i < 0:
		return ""
	case i == 0:
		return "<" + fmtNsShort(2*lo)
	case i == len(b)-1:
		return "≥" + fmtNsShort(lo)
	default:
		return shortRange(fmtNsShort(lo), fmtNsShort(2*lo))
	}
}

func medianCount(b []uint64) string {
	i := medianBucket(b)
	switch {
	case i < 0:
		return ""
	case i <= 1:
		return fmt.Sprint(i)
	case i == len(b)-1:
		return "≥" + fmtCount(uint64(1)<<(i-1))
	}
	return fmtCount(uint64(1)<<(i-1)) + "–" + fmtCount(uint64(1)<<i-1)
}

// shortRange writes 1ms and 2ms as 1–2ms.
func shortRange(lo, hi string) string {
	unit := strings.TrimLeft(hi, "0123456789.")
	if strings.TrimLeft(lo, "0123456789.") == unit {
		lo = strings.TrimSuffix(lo, unit)
	}
	return lo + "–" + hi
}

// waited is the time the target's data waited on the peer's window: ticks until
// ptop has measured the kernel's.
func (r peerRow) waited(tickNs float64) string {
	switch {
	case r.rwndTicks == 0:
		return "0"
	case tickNs <= 0:
		return fmt.Sprintf("%dticks", r.rwndTicks)
	}
	return fmtNs(math.Round(float64(r.rwndTicks) * tickNs))
}

// label is the address and what the target resolved to it. With several names,
// which one a connection was for is not known, so none stands alone.
func (r peerRow) label() string {
	s := r.peer
	switch n := max(r.totalNames, len(r.names)); {
	case n == 1 && len(r.names) == 1:
		s += " " + r.names[0]
	case n > 1 && len(r.names) > 0:
		s += fmt.Sprintf(" %s or %d more", r.names[0], n-1)
	}
	if r.older {
		s += " (from before)"
	}
	return s
}

// peerCol is a column of the table. drop is the order they go in when the panel
// is narrow, the highest first; a figure an older record does not have is blank.
type peerCol struct {
	head  string
	w     int
	drop  int
	older bool
	color lipgloss.Color
	cell  func(r peerRow, tickNs float64) string
}

var peerCols = []peerCol{
	{"OPEN", 5, 3, true, ColorGreen, func(r peerRow, _ float64) string { return fmt.Sprint(r.now) }},
	{"NEW", 6, 0, false, ColorBright, func(r peerRow, _ float64) string { return fmtCount(r.opened) }},
	{"CLOSED", 6, 7, false, ColorMuted, func(r peerRow, _ float64) string { return fmtCount(r.closed) }},
	{"REQ/CONN", 9, 1, false, ColorCyan, func(r peerRow, _ float64) string { return medianCount(r.requests) }},
	{"LIFETIME", 10, 4, false, ColorCyan, func(r peerRow, _ float64) string { return medianTime(r.life) }},
	{"CONNECT", 10, 5, false, ColorText, func(r peerRow, _ float64) string { return medianTime(r.connect) }},
	{"RTT", 10, 2, true, ColorText, func(r peerRow, _ float64) string { return medianTime(r.rtt) }},
	{"WAITED", 8, 6, false, ColorAmber, func(r peerRow, t float64) string { return r.waited(t) }},
}

const (
	peerMinW  = 15 // an IPv4 address
	peerNameW = 32 // an address and a name: worth the first column to go, and no other
)

// renderPeers is the table. h counts its header and, when the target accepted
// anything, the line of the ports, which are no peer's.
func renderPeers(m Model, w, h int) string {
	if h <= 0 {
		return ""
	}
	first, last, span, ok := m.PeerTrail.span()
	switch {
	case !m.demo && m.netSource != "eBPF":
		return MutedStyle.Render(truncate("(per-peer figures need eBPF)", w))
	case !ok:
		return MutedStyle.Render("(measuring…)")
	}
	rows, idle := peerRows(m.PeerTrail, m.NetConns)
	var lines []string
	if s := acceptedLine(first.accept, last.accept); s != "" && h >= 4 {
		lines = append(lines, MutedStyle.Render(truncate(s, w)))
	}
	if len(rows) == 0 {
		msg := fmt.Sprintf("(no connection the target opened, in %s)", fmtSpan(span))
		return strings.Join(append(lines, MutedStyle.Render(truncate(msg, w))), "\n")
	}

	cols, widest := peerCols, 0
	for _, r := range rows {
		widest = max(widest, min(lipgloss.Width(r.label()), peerNameW))
	}
	for {
		used, worst := peerMinW, 0
		if len(cols) == len(peerCols) {
			used = max(used, widest)
		}
		for i, c := range cols {
			used += c.w + 1
			if c.drop > cols[worst].drop {
				worst = i
			}
		}
		if used <= w || len(cols) == 1 {
			break
		}
		cols = append(append([]peerCol{}, cols[:worst]...), cols[worst+1:]...)
	}
	peerW := w
	head := ""
	for _, c := range cols {
		peerW -= c.w + 1
		head += " " + padLeft(c.head, c.w)
	}
	peerW = max(peerW, 1)
	lines = append(lines, MutedStyle.Render(padRight("PEER", peerW)+head))

	room := h - len(lines)
	hidden := 0
	if len(rows) > room {
		hidden = len(rows) - max(room-1, 0)
		rows = rows[:max(room-1, 0)]
	}
	for _, r := range rows {
		line := lipgloss.NewStyle().Foreground(ColorText).Background(ColorPanel).Render(padRight(truncate(r.label(), peerW), peerW))
		for _, c := range cols {
			s := ""
			if !r.older || c.older {
				s = c.cell(r, last.tickNs)
			}
			color := c.color
			if s == "0" {
				color = ColorDim
			}
			line += lipgloss.NewStyle().Foreground(color).Background(ColorPanel).Render(" " + padLeft(s, c.w))
		}
		lines = append(lines, line)
	}
	switch {
	case room <= 0:
	case hidden > 0:
		lines = append(lines, DimStyle.Render(truncate(fmt.Sprintf("… %d more peer%s, %d with nothing in %s", hidden, plural(hidden), idle, fmtSpan(span)), w)))
	case idle > 0 && len(rows) < room:
		lines = append(lines, DimStyle.Render(truncate(fmt.Sprintf("%d more peer%s with nothing in %s", idle, plural(idle), fmtSpan(span)), w)))
	}
	return strings.Join(lines, "\n")
}

func padLeft(s string, w int) string {
	return strings.Repeat(" ", max(w-lipgloss.Width(s), 0)) + s
}

// acceptedLine counts the connections accepted in the window by local port, the
// busiest port since the attach first, with what never got there where there was any
// (#236). "" for a target that accepted none.
func acceptedLine(first, last []collector.AcceptPort) string {
	was := map[uint16]collector.AcceptPort{}
	for _, p := range first {
		was[p.Port] = p
	}
	ports := append([]collector.AcceptPort(nil), last...)
	sort.SliceStable(ports, func(i, j int) bool {
		if ports[i].Accepted != ports[j].Accepted {
			return ports[i].Accepted > ports[j].Accepted
		}
		return ports[i].Port < ports[j].Port
	})
	val := func(v *uint64) uint64 {
		if v == nil {
			return 0
		}
		return *v
	}
	var parts []string
	for _, p := range ports {
		w := was[p.Port]
		s := fmt.Sprintf(":%d %s", p.Port, fmtCount(over(w.Accepted, p.Accepted)))
		var bad []string
		if n := over(val(w.QueueFullSYN)+val(w.QueueFullACK), val(p.QueueFullSYN)+val(p.QueueFullACK)); n > 0 {
			bad = append(bad, fmtCount(n)+" dropped, queue full")
		}
		if n := over(val(w.Late), val(p.Late)); n > 0 {
			bad = append(bad, fmtCount(n)+" late")
		}
		if len(bad) > 0 {
			s += " (" + strings.Join(bad, ", ") + ")"
		}
		parts = append(parts, s)
	}
	if len(parts) == 0 {
		return ""
	}
	return "accepted by port  " + strings.Join(parts, "  ")
}

// peersLostNote is what the peers' maps had no room for.
func (m Model) peersLostNote() string {
	var parts []string
	if n := m.NetThroughput.PeerHealthLost; n > 0 {
		parts = append(parts, fmt.Sprintf("%s peer sample%s lost", fmtCount(n), plural(int(n))))
	}
	if n := m.NetThroughput.AcceptPortsLost; n > 0 {
		parts = append(parts, fmt.Sprintf("%s accept%s not counted", fmtCount(n), plural(int(n))))
	}
	if n := m.NetThroughput.InboundLost; n > 0 {
		parts = append(parts, fmt.Sprintf("%s failed before accept with no port kept", fmtCount(n)))
	}
	if s := m.connsLostNote(); s != "" {
		parts = append(parts, s)
	}
	return strings.Join(parts, " · ")
}
