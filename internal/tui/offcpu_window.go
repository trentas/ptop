package tui

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/charmbracelet/lipgloss"

	"github.com/trentas/ptop/pkg/collector"
)

// The Off-CPU panel's state (#228): the readings are cumulative, so the panel
// differences them, over the last offCPUWindowSteps steps between two readings.
const (
	offCPUWindowSteps = 10
	// A step longer than this is a pause of the display, or a collector that
	// went quiet. Its time is no recent second's, so the window starts again
	// instead of showing it.
	offCPUMaxStep = 5 * time.Second
)

// offCPURow is one reason's or one site's waits over some span.
type offCPURow struct {
	Count, Ns uint64
}

func (r *offCPURow) add(o offCPURow) { r.Count += o.Count; r.Ns += o.Ns }

type offCPUStep struct {
	span    time.Duration
	reasons map[collector.OffCPUReason]offCPURow
	sites   map[string]offCPURow
	since   uint64 // asleep since before the attach: in reasons, with no count and no site
	lock    uint64 // on a lock, since's part apart: the lock graph has those sites
	noStack uint64 // the wait's stack was lost, or the site table was full
}

// offCPUWindow holds the steps, oldest first, and the highest value seen of
// each cumulative total: a wait that ends while a reading is taken is in
// neither half of it, so a total can dip for one reading.
type offCPUWindow struct {
	steps   []offCPUStep
	at      time.Time
	cut     bool // the last reading listed only some of its sites
	threads int
	top     map[string]offCPURow
	label   map[string]collector.OffCPUSite
}

func offCPUSiteKey(s collector.OffCPUSite) string {
	k := fmt.Sprintf("site %d %s %s ", s.Reason, s.Syscall, s.FDClass)
	if s.Func == "" && s.Module == "" {
		return k + fmt.Sprint(s.StackID)
	}
	return k + s.Module + " " + s.Func + " " + fmt.Sprintf("%x", s.Offset)
}

// add differences a reading with the ones before it. The first one after a gap
// is the baseline. The maps are new each time: a Model is copied by value.
func (w offCPUWindow) add(v collector.OffCPU) offCPUWindow {
	span := v.Timestamp.Sub(w.at)
	baseline := w.at.IsZero() || span > offCPUMaxStep
	if !baseline && span <= 0 {
		return w
	}
	n := offCPUWindow{at: v.Timestamp, cut: v.TotalSites > len(v.Sites), threads: v.Threads,
		top: make(map[string]offCPURow, len(w.top)), label: make(map[string]collector.OffCPUSite, len(w.label))}
	if !baseline {
		n.steps = append(n.steps, w.steps...)
		for k, r := range w.top {
			n.top[k] = r
		}
		for k, s := range w.label {
			n.label[k] = s
		}
	}
	// see is the growth of one total. One not seen before grew from zero,
	// unless it may have been cut from the readings before this one.
	see := func(key string, r offCPURow, mayBeOld bool) offCPURow {
		last, known := n.top[key]
		if !known && (baseline || mayBeOld) {
			last = r
		}
		hi := offCPURow{Count: max(last.Count, r.Count), Ns: max(last.Ns, r.Ns)}
		n.top[key] = hi
		return offCPURow{Count: hi.Count - last.Count, Ns: hi.Ns - last.Ns}
	}

	st := offCPUStep{span: span, reasons: map[collector.OffCPUReason]offCPURow{}, sites: map[string]offCPURow{}}
	var since, lock uint64
	for _, r := range v.Reasons {
		if d := see("reason "+r.Reason.String(), offCPURow{r.Count, r.SumNs}, false); d.Ns > 0 || d.Count > 0 {
			st.reasons[r.Reason] = d
		}
		since += r.SinceAttachNs
		if r.Reason == collector.OffCPULock && r.SumNs > r.SinceAttachNs {
			lock = r.SumNs - r.SinceAttachNs
		}
	}
	for _, s := range v.Sites {
		k := offCPUSiteKey(s)
		n.label[k] = s
		if d := see(k, offCPURow{s.Count, s.SumNs}, w.cut); d.Ns > 0 {
			st.sites[k] = d
		}
	}
	st.since = see("since", offCPURow{Ns: since}, false).Ns
	st.lock = see("lock", offCPURow{Ns: lock}, false).Ns
	st.noStack = see("no stack", offCPURow{Ns: v.StackLostNs + v.SiteOverflowNs}, false).Ns
	if baseline {
		return n
	}
	n.steps = append(n.steps, st)
	if extra := len(n.steps) - offCPUWindowSteps; extra > 0 {
		n.steps = n.steps[extra:]
	}
	return n
}

type offCPUReasonRow struct {
	Reason collector.OffCPUReason
	offCPURow
}

type offCPUSiteRow struct {
	Site collector.OffCPUSite
	offCPURow
}

// offCPUSummary is the folded window: what the panel draws.
type offCPUSummary struct {
	Span    time.Duration // 0: no two readings yet
	Threads int
	Total   uint64
	Reasons []offCPUReasonRow // most time first
	Sites   []offCPUSiteRow   // most time first
	SinceNs uint64
	NoStack uint64
	LockNs  uint64 // not in SinceNs
	// Unlisted is time due a site that no listed one holds: the collector's
	// own cut, or a wait whose stack was not taken.
	Unlisted uint64
}

func (w offCPUWindow) fold() offCPUSummary {
	s := offCPUSummary{Threads: w.threads}
	reasons := map[collector.OffCPUReason]offCPURow{}
	sites := map[string]offCPURow{}
	for _, st := range w.steps {
		s.Span += st.span
		s.SinceNs += st.since
		s.LockNs += st.lock
		s.NoStack += st.noStack
		for k, r := range st.reasons {
			t := reasons[k]
			t.add(r)
			reasons[k] = t
		}
		for k, r := range st.sites {
			t := sites[k]
			t.add(r)
			sites[k] = t
		}
	}
	for k, r := range reasons {
		s.Total += r.Ns
		s.Reasons = append(s.Reasons, offCPUReasonRow{k, r})
	}
	named := s.SinceNs + s.NoStack + s.LockNs
	for k, r := range sites {
		named += r.Ns
		s.Sites = append(s.Sites, offCPUSiteRow{w.label[k], r})
	}
	if s.Total > named {
		s.Unlisted = s.Total - named
	}
	sort.Slice(s.Reasons, func(i, j int) bool {
		a, b := s.Reasons[i], s.Reasons[j]
		return a.Ns > b.Ns || a.Ns == b.Ns && a.Reason < b.Reason
	})
	sort.Slice(s.Sites, func(i, j int) bool {
		a, b := s.Sites[i], s.Sites[j]
		return a.Ns > b.Ns || a.Ns == b.Ns && offCPUSiteKey(a.Site) < offCPUSiteKey(b.Site)
	})
	return s
}

// offCPUColor: polls and timers are shaped like idle, so they stay muted.
func offCPUColor(r collector.OffCPUReason) lipgloss.Color {
	switch r {
	case collector.OffCPULock:
		return ColorAmber
	case collector.OffCPUDisk:
		return ColorOrange
	case collector.OffCPUNet:
		return ColorCyan
	case collector.OffCPUFault:
		return ColorPink
	case collector.OffCPUPoll, collector.OffCPUSleep:
		return ColorMuted
	}
	return ColorText
}

// frameLabel names a frame by the most specific form there is, as
// lockSiteLabel does; "" when nothing names it.
func frameLabel(fn, file string, line int, module string, offset uint64) string {
	switch {
	case fn != "" && file != "" && line > 0:
		return fmt.Sprintf("%s (%s:%d)", fn, baseName(file), line)
	case fn != "":
		return fn
	case module != "":
		return fmt.Sprintf("%s+0x%x", baseName(module), offset)
	}
	return ""
}

func baseName(p string) string { return p[strings.LastIndexByte(p, '/')+1:] }

// renderOffCPU is the F4 panel of where the threads' asleep time went (#228).
func renderOffCPU(s offCPUSummary, w, h int) string {
	if h <= 0 {
		return ""
	}
	if s.Span == 0 {
		return MutedStyle.Render(truncate("(waiting for two readings)", w))
	}
	head := fmt.Sprintf("%s asleep in %.0fs · %d thread%s", fmtNs(float64(s.Total)), s.Span.Seconds(), s.Threads, plural(s.Threads))
	lines := []string{MutedStyle.Render(truncate(head, w))}

	// What the rows below cannot say, most important first.
	var notes []string
	if s.SinceNs > 0 {
		notes = append(notes, fmt.Sprintf("%s of it since before the attach: no count, no site", fmtNs(float64(s.SinceNs))))
	}
	if s.NoStack > 0 {
		notes = append(notes, fmt.Sprintf("%s with its stack lost", fmtNs(float64(s.NoStack))))
	}
	if s.LockNs > 0 {
		notes = append(notes, "lock sites: see the lock graph")
	}

	room := h - 1
	noteN := minInt(len(notes), maxInt(room-len(s.Reasons), 0))
	room -= noteN
	reasonN := minInt(len(s.Reasons), room)
	if reasonN < len(s.Reasons) && reasonN > 0 {
		reasonN-- // the row that says what is cut
	}
	for _, r := range s.Reasons[:reasonN] {
		lines = append(lines, renderOffCPUReason(r, s.Total, w))
	}
	if cut := s.Reasons[reasonN:]; len(cut) > 0 && len(lines) < h {
		var ns uint64
		for _, r := range cut {
			ns += r.Ns
		}
		lines = append(lines, MutedStyle.Render(truncate(fmt.Sprintf("+ %d more reason%s · %s", len(cut), plural(len(cut)), fmtNs(float64(ns))), w)))
	}

	room = h - len(lines) - noteN
	if room >= 2 && (len(s.Sites) > 0 || s.Unlisted > 0) {
		if room >= 4 {
			lines = append(lines, MutedStyle.Render(truncate("where", w)))
			room--
		}
		shown := minInt(len(s.Sites), room)
		if (shown < len(s.Sites) || s.Unlisted > 0) && shown == room {
			shown--
		}
		for _, r := range s.Sites[:shown] {
			lines = append(lines, renderOffCPUSite(r, w))
		}
		rest := s.Unlisted
		for _, r := range s.Sites[shown:] {
			rest += r.Ns
		}
		if rest > 0 {
			lines = append(lines, MutedStyle.Render(truncate(fmt.Sprintf("+ %s in places not listed", fmtNs(float64(rest))), w)))
		}
	}
	for _, n := range notes[:noteN] {
		lines = append(lines, MutedStyle.Render(truncate("· "+n, w)))
	}
	return strings.Join(lines, "\n")
}

func renderOffCPUReason(r offCPUReasonRow, total uint64, w int) string {
	const timeW, pctW, countW = 7, 4, 8
	labelW := 12
	if w < 34 {
		labelW = 7
	}
	c := offCPUColor(r.Reason)
	cell := func(text string, cw int, col lipgloss.Color, a lipgloss.Position) string {
		return lipgloss.NewStyle().Foreground(col).Background(ColorPanel).Width(cw).Align(a).Render(truncate(text, cw))
	}
	parts := []string{cell(r.Reason.String(), labelW, c, lipgloss.Left)}
	pct := 0.0
	if total > 0 {
		pct = float64(r.Ns) / float64(total) * 100
	}
	tail := []string{cell(fmtNs(float64(r.Ns)), timeW, ColorText, lipgloss.Right)}
	used := labelW + 1 + timeW
	if used+1+pctW <= w {
		tail = append(tail, cell(fmt.Sprintf("%.0f%%", pct), pctW, ColorMuted, lipgloss.Right))
		used += 1 + pctW
	}
	if used+1+countW+1+8 <= w {
		waits := "—" // no wait of this reason ended, or only since-attach time
		if r.Count > 0 {
			waits = "×" + fmtCount(r.Count)
		}
		tail = append(tail, cell(waits, countW, ColorMuted, lipgloss.Right))
		used += 1 + countW
	}
	if barW := w - used - 1; barW >= 3 {
		full := minInt(int(pct/100*float64(barW)+0.5), barW)
		parts = append(parts, lipgloss.NewStyle().Foreground(c).Background(ColorPanel).Render(strings.Repeat("█", full))+
			DimStyle.Render(strings.Repeat("░", barW-full)))
	}
	return panelRow(append(parts, tail...)...)
}

func renderOffCPUSite(r offCPUSiteRow, w int) string {
	const timeW = 7
	callW := 0
	switch {
	case w >= 60:
		callW = 18
	case w >= 36:
		callW = 12
	}
	what := r.Site.Syscall
	if what == "" {
		what = r.Site.Reason.String()
	}
	if r.Site.FDClass != "" {
		what += " " + r.Site.FDClass
	}
	label := frameLabel(r.Site.Func, r.Site.File, r.Site.Line, r.Site.Module, r.Site.Offset)
	if label == "" {
		label = "(no call site)"
		if callW == 0 {
			label = what
		}
	}
	siteW := w - timeW - 1
	if callW > 0 {
		siteW -= callW + 1
	}
	cell := func(text string, cw int, c lipgloss.Color, a lipgloss.Position) string {
		return lipgloss.NewStyle().Foreground(c).Background(ColorPanel).Width(cw).Align(a).Render(truncate(text, cw))
	}
	parts := []string{cell(label, maxInt(siteW, 1), offCPUColor(r.Site.Reason), lipgloss.Left)}
	if callW > 0 {
		parts = append(parts, cell(what, callW, ColorMuted, lipgloss.Left))
	}
	return panelRow(append(parts, cell(fmtNs(float64(r.Ns)), timeW, ColorText, lipgloss.Right))...)
}

// offCPUHeight is the outer height of the panel in a column h rows tall: what
// its rows need, at most three fifths.
func offCPUHeight(s offCPUSummary, h int) int {
	need := 3 + 1 + len(s.Reasons) + 3
	if len(s.Sites) > 0 || s.Unlisted > 0 {
		need += 2 + len(s.Sites)
	}
	return minInt(maxInt(need, 6), maxInt(h*3/5, 6))
}
