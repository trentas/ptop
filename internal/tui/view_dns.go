package tui

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/charmbracelet/lipgloss"

	"github.com/trentas/ptop/pkg/collector"
)

// renderDNSView (F8) is what became of the target's name lookups (#331):
//
//	┌── Queries on port 53 ────────────────┬── Lookups ──────────┐
//	│ RESOLVER  TYPE OUTCOME  10S TOTAL …  │ getaddrinfo …       │
//	├── Names that failed ─────────────────┤ search list …       │
//	│ TIMEOUT 12  api.example.com 12 …     ├── Most asked zones ─┤
//	└──────────────────────────────────────┴─────────────────────┘
//
// On a narrow terminal they are one column.
func renderDNSView(m Model, w, h int) string {
	if w < minTerminalWidth || h < minContentHeight {
		return MutedStyle.Render("(terminal too small)")
	}
	dnsWhy, noDNS := m.notRunning(collector.SubsystemDNS, m.dnsSource, "needs eBPF (raw_syscalls, BTF)")
	callsWhy, noCalls := m.notRunning(collector.SubsystemResolver, m.resolverSource, "needs eBPF (uprobes on libc and Go's dialer)")
	if noDNS && noCalls {
		return noSourcePanel("DNS · c TLS", dnsWhy, w, h)
	}

	queries := func(w, h int) string {
		return Panel("Queries on port 53 · c TLS", dnsBody(m, noDNS, dnsWhy, w-2, h-3, renderDNSRows), w, h)
	}
	failed := func(w, h int) string {
		return Panel("Names that failed", dnsBody(m, noDNS, dnsWhy, w-2, h-3, renderDNSFailures), w, h)
	}
	lookups := func(w, h int) string {
		return Panel("Lookups", renderLookups(m, noDNS, noCalls, callsWhy, w-2, h-3), w, h)
	}
	zones := func(w, h int) string {
		return Panel("Most asked zones", dnsBody(m, noDNS, dnsWhy, w-2, h-3, renderDNSZones), w, h)
	}
	if w < 110 {
		// What went wrong first: on a short terminal the zones go, then the lookups.
		boxes, shares := []func(w, h int) string{queries, failed, lookups, zones}, []float64{1.5, 1, 1, 0.7}
		switch {
		case h < 18:
			boxes, shares = boxes[:2], shares[:2]
		case h < 28:
			boxes, shares = boxes[:3], shares[:3]
		}
		var out []string
		for i, bh := range splitFlex(shares, h) {
			out = append(out, boxes[i](w, bh))
		}
		return lipgloss.JoinVertical(lipgloss.Left, out...)
	}
	leftW := w * 3 / 5
	rightW := w - leftW
	hs := splitFlex([]float64{1.3, 1}, h)
	return lipgloss.JoinHorizontal(lipgloss.Top,
		lipgloss.JoinVertical(lipgloss.Left, queries(leftW, hs[0]), failed(leftW, hs[1])),
		lipgloss.JoinVertical(lipgloss.Left, lookups(rightW, hs[0]), zones(rightW, hs[1])))
}

// notRunning says why a probe that is never simulated outside the demo has no
// data: its recorded reason, or what it needs where nothing was recorded.
func (m Model) notRunning(probe, source, needs string) (string, bool) {
	if m.demo || source != "" {
		return "", false
	}
	if why, off := m.probeOff(probe); off {
		return why, true
	}
	if m.cfg.NoEBPF && strings.HasPrefix(needs, "needs eBPF") {
		return "disabled: --no-ebpf", true
	}
	return needs, true
}

func dnsBody(m Model, none bool, why string, w, h int, body func(collector.DNS, trail[collector.DNS], int, int) string) string {
	last := lastOf(m.DNSTrail)
	switch {
	case none:
		return renderNoSource(why, w, h)
	case last == nil:
		return MutedStyle.Render("(measuring…)")
	}
	return body(*last, m.DNSTrail, w, h)
}

// dnsLine is one line of the table: a DNSRow, of which the NXDOMAIN answers that
// were steps of a search list are a line of their own, since they are no failure.
type dnsLine struct {
	resolver, qtype, outcome string
	color                    lipgloss.Color
	total, recent            uint64
	latency                  []uint64
}

func dnsOutcomeColor(o collector.DNSOutcome) lipgloss.Color {
	switch {
	case o == collector.DNSAnswered:
		return ColorGreen
	case o == collector.DNSNXDomain:
		return ColorAmber
	case o.Failure():
		return ColorRed
	}
	return ColorMuted
}

func dnsOutcomeText(o collector.DNSOutcome, detail string) string {
	switch o {
	case collector.DNSNoData:
		return "no such type"
	case collector.DNSNXDomain, collector.DNSServFail, collector.DNSRefused:
		return strings.ToUpper(o.String())
	case collector.DNSOtherError, collector.DNSSocketError:
		if detail != "" {
			return detail
		}
	case collector.DNSSuperseded:
		return "other answered first"
	case collector.DNSUnread:
		return "answer not read"
	}
	return strings.ReplaceAll(o.String(), "_", " ")
}

type dnsRowKey struct {
	resolver, qtype, detail string
	outcome                 collector.DNSOutcome
}

func dnsKey(r collector.DNSRow) dnsRowKey {
	return dnsRowKey{r.Resolver, r.QType, r.Detail, r.Outcome}
}

// dnsLines is the table: totals since the attach, exact, and of them the ones of
// the window.
func dnsLines(t trail[collector.DNS]) []dnsLine {
	first, last, _, ok := t.span()
	if !ok {
		if n := lastOf(t); n != nil {
			first, last = *n, *n
		}
	}
	was := map[dnsRowKey]collector.DNSRow{}
	for _, r := range first.Rows {
		was[dnsKey(r)] = r
	}
	var out []dnsLine
	for _, r := range last.Rows {
		a := was[dnsKey(r)]
		l := dnsLine{resolver: r.Resolver, qtype: r.QType, outcome: dnsOutcomeText(r.Outcome, r.Detail), color: dnsOutcomeColor(r.Outcome),
			total: r.Count - min(r.SearchPath, r.Count), latency: r.LatencyBuckets}
		l.recent = over(a.Count-min(a.SearchPath, a.Count), l.total)
		if r.Resolver == "" && r.QType == "" {
			l.resolver = "(others: table full)"
		}
		if l.total > 0 {
			out = append(out, l)
		}
		if r.SearchPath > 0 {
			l.outcome, l.color = "search step", ColorMuted
			l.total, l.recent = r.SearchPath, over(a.SearchPath, r.SearchPath)
			out = append(out, l)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].total > out[j].total })
	return out
}

func renderDNSRows(d collector.DNS, t trail[collector.DNS], w, h int) string {
	lines := []string{dnsSummary(d, w)}
	if note := dnsLostNote(d); note != "" && h >= 4 {
		lines = append(lines, DimStyle.Render(truncate(note, w)))
	}
	rows := dnsLines(t)
	if len(rows) == 0 {
		return strings.Join(append(lines, MutedStyle.Render(truncate("(no answer yet, and none that failed)", w))), "\n")
	}
	const typeW, numW, latW = 6, 6, 10
	outW := 20
	if w < 64 {
		outW = 12
	}
	resW := max(w-typeW-outW-2*numW-latW-5, 8)
	show := w >= 8+typeW+outW+2*numW+latW+5
	if !show { // the latency goes first
		resW = max(w-typeW-outW-2*numW-4, 8)
	}
	recent := "RECENT"
	if _, _, span, ok := t.span(); ok {
		recent = "IN " + fmtSpan(span)
	}
	cells := func(res, typ, out, n, total, lat string) string {
		s := padRight(truncate(res, resW), resW) + " " + padRight(truncate(typ, typeW), typeW) + " " + padRight(truncate(out, outW), outW) +
			" " + padLeft(n, numW) + " " + padLeft(total, numW)
		if show {
			s += " " + padLeft(lat, latW)
		}
		return truncate(s, w)
	}
	lines = append(lines, MutedStyle.Render(cells("RESOLVER", "TYPE", "OUTCOME", recent, "TOTAL", "MEDIAN")))
	return strings.Join(append(lines, cutRows(len(rows), len(rows), h-len(lines), w, "row", func(i int) string {
		r := rows[i]
		return lipgloss.NewStyle().Foreground(r.color).Background(ColorPanel).Render(
			cells(r.resolver, r.qtype, r.outcome, fmtCount(r.recent), fmtCount(r.total), medianTime(r.latency)))
	})...), "\n")
}

// cutRows is the first of n rows that fit in room, the last of them a count of
// the rest when they do not all fit. have is how many of the n there are to draw.
func cutRows(have, n, room, w int, what string, row func(i int) string) []string {
	if room <= 0 {
		return nil
	}
	show := have
	if n > have || n > room {
		show = min(have, room-1)
	}
	var out []string
	for i := 0; i < show; i++ {
		out = append(out, row(i))
	}
	if show < n {
		out = append(out, DimStyle.Render(truncate(fmt.Sprintf("… %d more %s%s", n-show, what, plural(n-show)), w)))
	}
	return out
}

// dnsSummary is every query and where it stands.
func dnsSummary(d collector.DNS, w int) string {
	if d.Queries == 0 {
		return MutedStyle.Render(truncate("no query on port 53 (DNS over HTTPS and a local cache's answers are not seen)", w))
	}
	l := heldLine{BrightStyle.Render(fmtCount(d.Queries)) + MutedStyle.Render(fmt.Sprintf(" quer%s", ies(d.Queries)))}
	if d.Pending > 0 {
		l = append(l, MutedStyle.Render(fmtCount(d.Pending)+" waiting"))
	}
	if d.Retransmits > 0 {
		s := fmtCount(d.Retransmits) + " sent again"
		if gap := medianTime(d.RetransmitGaps); gap != "" {
			s += ", median " + gap + " later"
		}
		l = append(l, AmberStyle.Render(s))
	}
	if d.TCPQueries > 0 {
		l = append(l, MutedStyle.Render(fmtCount(d.TCPQueries)+" over TCP"))
	}
	if d.LateAnswers > 0 {
		l = append(l, MutedStyle.Render(fmtCount(d.LateAnswers)+" answered after the timeout"))
	}
	return l.render(w)
}

func ies(n uint64) string {
	if n == 1 {
		return "y"
	}
	return "ies"
}

// dnsLostNote is what the figures leave out.
func dnsLostNote(d collector.DNS) string {
	var parts []string
	add := func(n uint64, s string) {
		if n > 0 {
			parts = append(parts, fmtCount(n)+" "+s)
		}
	}
	add(d.Encrypted, "sent over TLS, names not seen")
	add(d.RingLost, "messages lost")
	add(d.Untracked, "queries with no outcome: too many waiting")
	add(d.Unread, "messages not readable")
	if !d.KernelKnown {
		parts = append(parts, "lost and encrypted messages not measured")
	}
	return strings.Join(parts, " · ")
}

// renderDNSFailures is the names by what became of them, the outcome with the
// most failures first. A step of a search list is not one.
func renderDNSFailures(d collector.DNS, _ trail[collector.DNS], w, h int) string {
	type failedName struct {
		outcome collector.DNSOutcome
		name    string
		n       uint64
	}
	var names []failedName
	var omitted uint64
	more := false
	for _, f := range d.Failures {
		for _, n := range f.Names {
			if c := n.Count - min(n.SearchPath, n.Count); c > 0 {
				names = append(names, failedName{f.Outcome, n.Name, c})
			}
		}
		omitted += f.OmittedQueries
		more = more || f.Overflowed || f.TotalNames > len(f.Names)
	}
	if len(names) == 0 && omitted == 0 {
		return GreenStyle.Render("✓ no name failed")
	}
	sort.SliceStable(names, func(i, j int) bool { return names[i].n > names[j].n })
	const outW, numW = 9, 6
	nameW := max(w-outW-numW-2, 8)
	var lines []string
	if more && h >= 2 {
		lines = append(lines, DimStyle.Render(truncate(fmt.Sprintf("%s quer%s of other names not listed", fmtCount(omitted), ies(omitted)), w)))
	}
	return strings.Join(append(lines, cutRows(len(names), len(names), h-len(lines), w, "name", func(i int) string {
		n := names[i]
		return lipgloss.NewStyle().Foreground(dnsOutcomeColor(n.outcome)).Background(ColorPanel).Render(padRight(truncate(dnsOutcomeText(n.outcome, "error"), outW), outW)) +
			BrightStyle.Render(" "+padLeft(fmtCount(n.n), numW)+" ") + MutedStyle.Render(truncate(n.name, nameW))
	})...), "\n")
}

// renderLookups is the program's side: its calls to the resolver, and what a
// search list made of them.
func renderLookups(m Model, noDNS, noCalls bool, why string, w, h int) string {
	var lines, unmeasured []string // the second last: the first rows are the ones a short panel shows
	say := func(s lipgloss.Style, format string, args ...interface{}) {
		lines = append(lines, s.Render(truncate(fmt.Sprintf(format, args...), w)))
	}
	r := m.Resolver
	switch {
	case noCalls:
		say(MutedStyle, "resolver calls not measured: %s", why)
	case r == nil:
		say(MutedStyle, "(measuring…)")
	default:
		if r.LibC {
			s := fmt.Sprintf("getaddrinfo  %s call%s", fmtCount(r.Lookups), plural(int(r.Lookups)))
			if r.Lookups > 0 {
				s += ", mean " + fmtNs(float64(r.LookupNs)/float64(r.Lookups))
			}
			say(BrightStyle, "%s", s)
			if r.Failed > 0 {
				var codes []string
				for _, f := range r.Failures {
					codes = append(codes, fmt.Sprintf("%s %s", f.Code, fmtCount(f.Count)))
				}
				say(RedStyle, "%s failed: %s", fmtCount(r.Failed), strings.Join(codes, ", "))
			}
		} else {
			unmeasured = append(unmeasured, "getaddrinfo  not measured")
		}
		if r.Go {
			say(BrightStyle, "Go dialer    %s address%s dialled for a name", fmtCount(r.Dials), map[bool]string{true: "", false: "es"}[r.Dials == 1])
		} else {
			unmeasured = append(unmeasured, "Go dialer    not measured")
		}
		if n := r.Unread + r.RingLost + r.DialUnknown; n > 0 {
			say(DimStyle, "%s call%s not in these figures: lost or not readable", fmtCount(n), plural(int(n)))
		}
	}
	if d := lastOf(m.DNSTrail); d != nil && !noDNS {
		for _, s := range d.Search {
			say(AmberStyle, "search list  %s: %s lookup%s took %s extra quer%s", s.QType, fmtCount(s.Lookups), plural(int(s.Lookups)),
				fmtCount(s.Expansions), ies(s.Expansions))
		}
	}
	for _, s := range unmeasured {
		say(DimStyle, "%s", s)
	}
	return strings.Join(lines[:min(len(lines), max(h, 0))], "\n")
}

func renderDNSZones(d collector.DNS, _ trail[collector.DNS], w, h int) string {
	if len(d.Zones) == 0 {
		return MutedStyle.Render("(none yet)")
	}
	zones := append([]collector.DNSZone(nil), d.Zones...)
	sort.SliceStable(zones, func(i, j int) bool { return zones[i].Queries > zones[j].Queries })
	const numW = 7
	zoneW := max(w-2*numW-2, 8)
	var lines []string
	if h >= 2 {
		lines = append(lines, MutedStyle.Render(truncate(padRight("ZONE", zoneW)+" "+padLeft("QUERIES", numW)+" "+padLeft("NAMES", numW), w)))
	}
	// The zones the collector left out are counted with the ones that do not fit.
	rows := cutRows(len(zones), max(d.TotalZones, len(zones)), h-len(lines), w, "zone", func(i int) string {
		z := zones[i]
		names := fmtCount(z.NewNames)
		if z.Untold > 0 {
			names = "≥" + names
		}
		return MutedStyle.Render(padRight(truncate(z.Zone, zoneW), zoneW)) + BrightStyle.Render(" "+padLeft(fmtCount(z.Queries), numW)) +
			MutedStyle.Render(" "+padLeft(names, numW))
	})
	return strings.Join(append(lines, rows...), "\n")
}

// applyDNS keeps the reading and puts on the timeline the queries that timed out
// or got SERVFAIL since the last one. The first reading of a view tells no news.
func (m Model) applyDNS(d collector.DNS) Model {
	m.DNSTrail = m.DNSTrail.add(d.Timestamp, d)
	a, b, _, ok := m.DNSTrail.step().span()
	if !ok {
		return m
	}
	for _, o := range []collector.DNSOutcome{collector.DNSTimedOut, collector.DNSServFail} {
		if msg := dnsNews(a, b, o); msg != "" {
			m = m.addTimeline(collector.TimelineEvent{Timestamp: d.Timestamp, Category: "net", Message: msg})
		}
	}
	return m
}

// dnsNews is the queries that came to an outcome between two readings, with the
// resolvers and the names of the ones that are listed; "" for none.
func dnsNews(a, b collector.DNS, o collector.DNSOutcome) string {
	was, wasName := map[dnsRowKey]uint64{}, map[string]uint64{}
	for _, r := range a.Rows {
		was[dnsKey(r)] = r.Count
	}
	var n uint64
	var resolvers, names []string
	for _, r := range b.Rows {
		if d := over(was[dnsKey(r)], r.Count); r.Outcome == o && d > 0 {
			n += d
			if r.Resolver != "" {
				resolvers = append(resolvers, r.Resolver)
			}
		}
	}
	if n == 0 {
		return ""
	}
	for _, f := range a.Failures {
		if f.Outcome == o {
			for _, x := range f.Names {
				wasName[x.Name] = x.Count
			}
		}
	}
	for _, f := range b.Failures {
		if f.Outcome == o {
			for _, x := range f.Names {
				if x.Count > wasName[x.Name] {
					names = append(names, x.Name)
				}
			}
		}
	}
	msg := fmt.Sprintf("DNS %s ×%d", dnsOutcomeText(o, ""), n)
	if u := uniqueSorted(resolvers); len(u) > 0 {
		msg += " ← " + strings.Join(u, ", ")
	}
	if len(names) > 0 {
		msg += ": " + strings.Join(names[:min(len(names), 2)], ", ")
		if len(names) > 2 {
			msg += fmt.Sprintf(" and %d more", len(names)-2)
		}
	}
	return msg
}

func uniqueSorted(s []string) []string {
	sort.Strings(s)
	var out []string
	for _, x := range s {
		if len(out) == 0 || out[len(out)-1] != x {
			out = append(out, x)
		}
	}
	return out
}

// simDNS adds the demo's reading for at: a search list, a name that does not
// exist and a resolver that times out now and then.
func (m *Model) simDNS(at time.Time, up float64) {
	n := uint64(up * 3)
	hist := func(i int, n uint64) []uint64 { b := make([]uint64, 32); b[i] = n; return b }
	row := func(res, typ string, o collector.DNSOutcome, n, search uint64, bucket int) collector.DNSRow {
		r := collector.DNSRow{Resolver: res, QType: typ, Outcome: o, Count: n, SearchPath: search}
		if bucket > 0 {
			r.LatencyBuckets, r.LatencyCount = hist(bucket, n), n
		}
		return r
	}
	late := uint64(up / 20)
	d := collector.DNS{Timestamp: at, KernelKnown: true, Queries: 5*n + n/10 + late, Retransmits: late, RetransmitGaps: hist(22, late),
		Rows: []collector.DNSRow{
			row("10.96.0.10", "A", collector.DNSAnswered, 2*n, 0, 9), row("10.96.0.10", "A", collector.DNSNXDomain, 3*n+n/10, 3*n, 8),
			row("10.96.0.10", "AAAA", collector.DNSTimedOut, late, 0, 0)},
		Failures: []collector.DNSFailure{
			{Outcome: collector.DNSNXDomain, TotalNames: 1, Names: []collector.DNSName{{Name: "cahce.internal", Count: n / 10}}},
			{Outcome: collector.DNSTimedOut, TotalNames: 1, Names: []collector.DNSName{{Name: "api.example.com", Count: late}}}},
		Search:     []collector.DNSSearch{{QType: "A", Lookups: n, Expansions: 3 * n}},
		Zones:      []collector.DNSZone{{Zone: "example.com", Queries: 4 * n, NewNames: 5}, {Zone: "internal", Queries: n, NewNames: 2}},
		TotalZones: 2}
	*m = m.applyDNS(d)
	m.Resolver = &collector.Resolver{Timestamp: at, LibC: true, KernelKnown: true, Lookups: 2 * n, LookupNs: 2 * n * 1.8e6, Failed: n / 10,
		Failures: []collector.ResolverFailure{{Code: "EAI_NONAME", Count: n / 10}}}
}
