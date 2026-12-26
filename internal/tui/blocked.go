package tui

import (
	"fmt"
	"sort"
	"strings"

	"github.com/charmbracelet/lipgloss"

	"github.com/trentas/ptop/pkg/collector"
)

// The Blocked Now panel (#244): the threads asleep at this instant, what each
// waits for and who holds it. A snapshot, where the Off-CPU panel is a total.

// ownerUnknownText says why a lock has no owner, in a table cell.
var ownerUnknownText = map[collector.OwnerUnknown]string{
	collector.OwnerNotALock:         "nothing owns it",
	collector.OwnerRuntimeLock:      "the Go runtime records no owner",
	collector.OwnerNotRecorded:      "the lock records no owner",
	collector.OwnerStaleTID:         "its owner is no live thread here",
	collector.OwnerUnsymbolized:     "owner unknown: stack not named",
	collector.OwnerNotRecognized:    "owner unknown: lock not recognized",
	collector.OwnerMemoryUnreadable: "owner not read",
}

// idleShaped: a pool waiting for work looks like this. Never an alarm.
func idleShaped(k collector.WaitKind) bool {
	return k == collector.WaitKindCondition || k == collector.WaitKindPoll || k == collector.WaitKindSleep
}

func waitKindText(k collector.WaitKind) string {
	if k == collector.WaitKindFutexUnclassified {
		return "futex ?"
	}
	return k.String()
}

// fmtWaited is how long a wait has lasted; "≥" when it began before the attach
// and only a lower bound is known.
func fmtWaited(ns uint64, sinceAttach bool) string {
	s := fmtNs(float64(ns))
	if sec := ns / 1e9; sec >= 3600 {
		s = fmt.Sprintf("%dh%02dm", sec/3600, sec/60%60)
	} else if sec >= 60 {
		s = fmt.Sprintf("%dm%02ds", sec/60, sec%60)
	} else if sec >= 1 {
		s = fmt.Sprintf("%.1fs", float64(ns)/1e9)
	}
	if sinceAttach {
		return "≥" + s
	}
	return s
}

func threadLabel(name string, tid int) string {
	if name == "" {
		return fmt.Sprintf("tid %d", tid)
	}
	return fmt.Sprintf("%s(%d)", name, tid)
}

// waitNames maps every thread the snapshot or the thread table names.
func waitNames(m Model) map[int]string {
	names := map[int]string{}
	for _, t := range m.Threads {
		names[t.TID] = t.Name
	}
	for _, r := range m.Waits.Roots {
		names[r.TID] = r.Name
	}
	for _, b := range m.Waits.Blocked {
		names[b.TID] = b.Name
	}
	return names
}

// waitDetail is what a blocked thread waits on, and where in its code.
func waitDetail(b collector.BlockedThread, locks map[int]collector.WaitLock, names map[int]string) string {
	var parts []string
	switch {
	case b.Stopped:
		parts = append(parts, "stopped by a signal or a tracer")
	case b.LockID != 0 && b.Kind != collector.WaitKindCondition:
		l, listed := locks[b.LockID]
		switch {
		case l.OwnerTID != 0:
			parts = append(parts, "held by "+threadLabel(names[l.OwnerTID], l.OwnerTID))
		case listed:
			parts = append(parts, ownerUnknownText[l.Unknown])
		default:
			parts = append(parts, "owner not listed")
		}
	case b.Socket != nil:
		parts = append(parts, strings.TrimSpace(b.Direction+" "+b.Socket.Remote))
	default:
		what := b.Syscall
		if b.FDClass != "" {
			what += " " + b.FDClass
		}
		if b.Device != "" {
			what += " on " + b.Device
		}
		if what != "" {
			parts = append(parts, what)
		}
	}
	if f, ok := collector.WaitCallSite(b.Stack); ok {
		if s := frameLabel(f.Func, f.File, f.Line, f.Module, f.Offset); s != "" {
			parts = append(parts, s)
		}
	}
	return strings.Join(parts, " · ")
}

func cycleLine(c collector.WaitCycle) string {
	if len(c.Edges) == 1 {
		return "deadlock: " + threadLabel(c.Edges[0].Name, c.Edges[0].TID) + " waits for a lock it holds"
	}
	var b strings.Builder
	b.WriteString("deadlock: ")
	for _, e := range c.Edges {
		b.WriteString(threadLabel(e.Name, e.TID) + " → ")
	}
	if len(c.Edges) > 0 {
		b.WriteString(threadLabel(c.Edges[0].Name, c.Edges[0].TID))
	}
	return b.String()
}

func rootLine(r collector.RootWait, m Model, locks map[int]collector.WaitLock, names map[int]string) string {
	s := fmt.Sprintf("%d thread%s behind %s: ", r.Behind, plural(r.Behind), threadLabel(r.Name, r.TID))
	if r.Running {
		return s + "running"
	}
	b := collector.BlockedThread{TID: r.TID, Kind: r.Kind, Syscall: r.Syscall, Stack: r.Stack}
	for _, t := range m.Waits.Blocked {
		if t.TID == r.TID {
			b = t // the same wait, with its socket
		}
	}
	return s + waitKindText(r.Kind) + " " + fmtWaited(r.WaitedNs, r.SinceAttach) + ", " + waitDetail(b, locks, names)
}

// pendingLine states which side sent last and no more: a long poll looks the
// same as a request that is stuck.
func pendingLine(p collector.PendingConnection, names map[int]string) string {
	what := "no answer"
	switch p.Kind {
	case collector.PendingSentWithoutReply:
		what = "sent, no reply"
		if !p.Acknowledged {
			what = "sent, not acknowledged"
		}
	case collector.PendingReceivedWithoutReply:
		what = "received, not answered"
	}
	s := fmt.Sprintf("conn %s: %s for %s", p.Socket.Remote, what, fmtWaited(p.WaitedNs, false))
	if n := p.Socket.Retransmits; n > 0 {
		s += fmt.Sprintf(" · %d retransmit%s", n, plural(n))
	}
	if n := len(p.Threads); n > 0 {
		s += " · " + threadLabel(names[p.Threads[0]], p.Threads[0])
		if n > 1 {
			s += fmt.Sprintf(" and %d more", n-1)
		}
	}
	return s
}

// waitsNote says what the snapshot could not read: without it a missing owner
// or an empty list would read as an answer.
func waitsNote(c collector.WaitsCoverage) string {
	var parts []string
	if !c.MemoryReadable {
		parts = append(parts, "no lock owners or stacks, a deadlock would not show: "+orUnknown(c.MemoryError))
	}
	if !c.SocketsRead {
		parts = append(parts, "connections not read: "+orUnknown(c.SocketsError))
	}
	if len(parts) == 0 {
		return ""
	}
	return "○ " + strings.Join(parts, " · ")
}

func orUnknown(s string) string {
	if s == "" {
		return "no reason given"
	}
	return s
}

// blockedLines is every row of the panel before any cut, by section.
type blockedLines struct {
	cycles, roots, threads, pending []string
	status, note                    string
	// Threads and connections the collector itself cut from its lists.
	cutThreads, cutPending int
}

func buildBlocked(m Model, w int) blockedLines {
	v := m.Waits
	var out blockedLines
	names := waitNames(m)
	locks := make(map[int]collector.WaitLock, len(v.Locks))
	for _, l := range v.Locks {
		locks[l.ID] = l
	}
	say := func(c lipgloss.Color, s string) string {
		return lipgloss.NewStyle().Foreground(c).Background(ColorPanel).Render(truncate(s, w))
	}
	for _, c := range v.Cycles {
		out.cycles = append(out.cycles, say(ColorRed, cycleLine(c)))
	}
	for _, r := range v.Roots {
		out.roots = append(out.roots, say(ColorAmber, rootLine(r, m, locks, names)))
	}

	least := fmtNs(float64(v.ThresholdNs))
	if v.ThresholdNs >= 1e9 {
		least = fmt.Sprintf("%gs", float64(v.ThresholdNs)/1e9)
	}
	at := v.Timestamp.Format("15:04:05")
	if v.BlockedTotal == 0 && len(v.Blocked) == 0 {
		out.status = GreenStyle.Render(truncate(fmt.Sprintf("✓ no thread asleep for %s or more · %s", least, at), w))
	} else {
		out.status = MutedStyle.Render(truncate(fmt.Sprintf("%d of %d threads asleep for %s or more · %s", v.BlockedTotal, v.Threads, least, at), w))
	}
	if n := waitsNote(v.Coverage); n != "" {
		out.note = AmberStyle.Render(truncate(n, w))
	}

	// Longest first, but what is shaped like idle after the rest: a parked
	// pool is the longest wait there is.
	blocked := append([]collector.BlockedThread(nil), v.Blocked...)
	sort.SliceStable(blocked, func(i, j int) bool {
		return !idleShaped(blocked[i].Kind) && idleShaped(blocked[j].Kind)
	})
	nameW, kindW, waitW := 18, 9, 8
	if w < 60 {
		nameW = 12
	}
	detailW := w - nameW - kindW - waitW - 3
	if detailW < 8 {
		detailW = 0
		nameW = maxInt(w-kindW-waitW-2, 4)
	}
	for _, b := range blocked {
		c, kc := ColorText, ColorText
		switch {
		case idleShaped(b.Kind):
			c, kc = ColorMuted, ColorMuted
		case b.Kind == collector.WaitKindLock || b.Kind == collector.WaitKindFutexUnclassified:
			kc = ColorAmber
		}
		cell := func(text string, cw int, col lipgloss.Color, a lipgloss.Position) string {
			return lipgloss.NewStyle().Foreground(col).Background(ColorPanel).Width(cw).Align(a).Render(truncate(text, cw))
		}
		who := threadLabel(b.Name, b.TID)
		if lipgloss.Width(who) > nameW && b.Name != "" {
			who = b.Name // half a tid names nobody
		}
		parts := []string{cell(who, nameW, c, lipgloss.Left),
			cell(waitKindText(b.Kind), kindW, kc, lipgloss.Left),
			cell(fmtWaited(b.WaitedNs, b.SinceAttach), waitW, c, lipgloss.Right)}
		if detailW > 0 {
			parts = append(parts, cell(waitDetail(b, locks, names), detailW, c, lipgloss.Left))
		}
		out.threads = append(out.threads, panelRow(parts...))
	}
	for _, p := range v.Pending {
		out.pending = append(out.pending, say(ColorText, pendingLine(p, names)))
	}
	out.cutThreads = maxInt(v.BlockedTotal-len(v.Blocked), 0)
	out.cutPending = maxInt(v.PendingTotal-len(v.Pending), 0)
	return out
}

func (b blockedLines) height() int {
	n := 1 + len(b.cycles) + len(b.roots) + len(b.threads) + len(b.pending)
	if b.note != "" {
		n++
	}
	if b.cutThreads+b.cutPending > 0 {
		n++
	}
	return n
}

// renderBlocked fits the sections in h rows: deadlocks before everything, then
// the queues, the threads and the connections. The last row counts what is cut.
func renderBlocked(b blockedLines, w, h int) string {
	if h <= 0 {
		return ""
	}
	fits := b.height() <= h
	footer := !fits || b.cutThreads+b.cutPending > 0
	room := h
	take := func(want int) int {
		n := maxInt(minInt(want, room), 0)
		room -= n
		return n
	}
	if footer && h >= 2 {
		room--
	}
	// The top deadlock outranks the status line and the note.
	cycles := take(minInt(len(b.cycles), 1))
	note, status := 0, 0
	if b.note != "" {
		note = take(1)
	}
	status = take(1)
	cycles += take(len(b.cycles) - cycles)
	roots := take(minInt(len(b.roots), maxInt(room-1, minInt(room, 1))))
	pending := 0
	if room >= 3 {
		pending = minInt(len(b.pending), room/3)
	}
	room -= pending
	threads := take(len(b.threads))
	pending += take(len(b.pending) - pending)

	lines := append([]string(nil), b.cycles[:cycles]...)
	if status > 0 {
		lines = append(lines, b.status)
	}
	if note > 0 {
		lines = append(lines, b.note)
	}
	lines = append(lines, b.roots[:roots]...)
	lines = append(lines, b.threads[:threads]...)
	lines = append(lines, b.pending[:pending]...)
	if footer && len(lines) < h {
		var cut []string
		say := func(n int, one string) {
			if n > 0 {
				cut = append(cut, fmt.Sprintf("%d more %s%s", n, one, plural(n)))
			}
		}
		say(len(b.cycles)-cycles, "deadlock")
		say(len(b.roots)-roots, "queue")
		say(len(b.threads)-threads+b.cutThreads, "thread")
		say(len(b.pending)-pending+b.cutPending, "connection")
		if len(cut) > 0 {
			lines = append(lines, MutedStyle.Render(truncate("+ "+strings.Join(cut, " · "), w)))
		}
	}
	return strings.Join(lines, "\n")
}
