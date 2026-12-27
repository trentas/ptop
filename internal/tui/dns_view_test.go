package tui

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/trentas/ptop/pkg/collector"
)

func log2At(i int, n uint64) []uint64 { b := make([]uint64, 32); b[i] = n; return b }

// plantedDNS is a resolver that drops, refuses, breaks and denies, and a search
// list of five: each lookup is four names that do not exist and one that does.
func plantedDNS(i int) collector.DNS {
	n := uint64(i)
	row := func(o collector.DNSOutcome, count, search uint64) collector.DNSRow {
		return collector.DNSRow{Resolver: "10.0.0.2", QType: "A", Outcome: o, Count: count, SearchPath: search, LatencyBuckets: log2At(9, count)}
	}
	drop := collector.DNSRow{Resolver: "10.0.0.2", QType: "A", Outcome: collector.DNSTimedOut, Count: 7}
	fail := func(o collector.DNSOutcome, name string, c, s uint64) collector.DNSFailure {
		return collector.DNSFailure{Outcome: o, TotalNames: 1, Names: []collector.DNSName{{Name: name, Count: c, SearchPath: s}}}
	}
	return collector.DNS{Timestamp: sec(i), KernelKnown: true, Queries: 5*n + 7 + 5 + 3 + 2 + 1, Pending: 1, Retransmits: 4, RetransmitGaps: log2At(22, 4),
		Rows: []collector.DNSRow{row(collector.DNSAnswered, n, 0), row(collector.DNSNXDomain, 4*n+2, 4*n), drop,
			row(collector.DNSRefused, 5, 0), row(collector.DNSServFail, 3, 0)},
		Failures: []collector.DNSFailure{fail(collector.DNSNXDomain, "nope.example", 2, 0), fail(collector.DNSNXDomain, "db.ns.svc.cluster.local", 4*n, 4*n),
			fail(collector.DNSTimedOut, "slow.example", 7, 0)},
		Search: []collector.DNSSearch{{QType: "A", Lookups: n, Expansions: 4 * n}},
		Zones:  []collector.DNSZone{{Zone: "example", Queries: 9, NewNames: 2, Untold: 1}}, TotalZones: 3}
}

func dnsModel(n int) Model {
	m := Model{Width: 140, Height: 40, dnsSource: "eBPF", resolverSource: "eBPF"}
	return feed(m, n, func(i int) []interface{} {
		return []interface{}{plantedDNS(i), collector.Resolver{Timestamp: sec(i), LibC: true, Lookups: 40, LookupNs: 80e6, Failed: 3,
			Failures: []collector.ResolverFailure{{Code: "EAI_NONAME", Count: 2}, {Code: "EAI_AGAIN", Count: 1}}}}
	})
}

func squash(s string) string { return strings.Join(strings.Fields(s), " ") }

func TestDNSOutcomes(t *testing.T) {
	m := dnsModel(31)
	d := *lastOf(m.DNSTrail)
	out := ansiRe.ReplaceAllString(renderDNSRows(d, m.DNSTrail, 82, 12), "")
	for _, want := range []string{
		"168 queries · 1 waiting · 4 sent again, median 4.2–8.4s later",
		"RESOLVER TYPE OUTCOME IN 10s TOTAL MEDIAN",
		"10.0.0.2 A search step 40 120 512µs–1ms", // of a list of five, no failure
		"10.0.0.2 A answered 10 30 512µs–1ms",
		"10.0.0.2 A timeout 0 7",
		"10.0.0.2 A REFUSED 0 5 512µs–1ms",
		"10.0.0.2 A SERVFAIL 0 3 512µs–1ms",
		"10.0.0.2 A NXDOMAIN 0 2 512µs–1ms",
	} {
		if !strings.Contains(squash(out), want) {
			t.Errorf("no %q in\n%s", want, out)
		}
	}
	names := ansiRe.ReplaceAllString(renderDNSFailures(d, m.DNSTrail, 60, 8), "")
	if got, want := squash(names), "timeout 7 slow.example NXDOMAIN 2 nope.example"; got != want {
		t.Errorf("names = %q, want %q", got, want)
	}
	if zones := squash(ansiRe.ReplaceAllString(renderDNSZones(d, m.DNSTrail, 40, 5), "")); zones != "ZONE QUERIES NAMES example 9 ≥2 … 2 more zones" {
		t.Errorf("zones = %q", zones)
	}
	lookups := ansiRe.ReplaceAllString(renderLookups(m, false, false, "", 80, 8), "")
	want := "getaddrinfo  40 calls, mean 2.0ms\n3 failed: EAI_NONAME 2, EAI_AGAIN 1\nsearch list  A: 30 lookups took 120 extra queries\nGo dialer    not measured"
	if lookups != want {
		t.Errorf("lookups:\n%s\nwant\n%s", lookups, want)
	}
}

func TestDNSSaysWhatItMissed(t *testing.T) {
	if got := dnsLostNote(collector.DNS{KernelKnown: true}); got != "" {
		t.Errorf("nothing lost = %q", got)
	}
	got := dnsLostNote(collector.DNS{KernelKnown: true, Encrypted: 5, RingLost: 4, Untracked: 3, Unread: 2})
	if want := "5 sent over TLS, names not seen · 4 messages lost · 3 queries with no outcome: too many waiting · 2 messages not readable"; got != want {
		t.Errorf("= %q", got)
	}
	if got := dnsLostNote(collector.DNS{}); got != "lost and encrypted messages not measured" {
		t.Errorf("the program's counts not read = %q", got)
	}
	quiet := ansiRe.ReplaceAllString(renderDNSRows(collector.DNS{KernelKnown: true}, trail[collector.DNS]{}, 100, 6), "")
	if !strings.Contains(quiet, "no query on port 53 (DNS over HTTPS and a local cache's answers are not seen)") {
		t.Errorf("no query = %q", quiet)
	}
}

func TestDNSNoSource(t *testing.T) {
	failed := func(names ...string) Model {
		m := dnsModel(3)
		for _, n := range names {
			m = one(m, collector.ProbeChange{Timestamp: heldAt, Status: collector.ProbeStatus{Name: n, State: collector.ProbeFailed, Detail: "needs CAP_" + strings.ToUpper(n)}})
		}
		return m
	}
	view := func(m Model) string { return ansiRe.ReplaceAllString(renderDNSView(m, 140, 36), "") }
	if got := view(failed("dns", "resolver")); !strings.Contains(got, "needs CAP_DNS") || strings.Contains(got, "getaddrinfo") {
		t.Errorf("neither:\n%s", got)
	}
	if got := view(failed("dns")); !strings.Contains(got, "needs CAP_DNS") || !strings.Contains(got, "getaddrinfo  40 calls") || strings.Contains(got, "search list") {
		t.Errorf("the resolver alone:\n%s", got)
	}
	if got := view(failed("resolver")); !strings.Contains(got, "resolver calls not measured: ") || !strings.Contains(got, "168") && !strings.Contains(got, "queries") {
		t.Errorf("the queries alone:\n%s", got)
	}
	if got := view(Model{cfg: Config{NoEBPF: true}}); !strings.Contains(got, "disabled: --no-ebpf") {
		t.Errorf("the flag is not named:\n%s", got)
	}
	if got := view(Model{dnsSource: "eBPF", resolverSource: "eBPF"}); !strings.Contains(got, "(measuring…)") {
		t.Errorf("before a reading:\n%s", got)
	}
}

func TestDNSTimeline(t *testing.T) {
	m := dnsModel(3) // its seven timeouts are older than the view
	if len(m.Timeline) != 0 {
		t.Fatalf("old news: %+v", m.Timeline)
	}
	d := plantedDNS(3)
	d.Rows[2].Count += 2
	d.Rows[1].Count += 9 // NXDOMAIN is no event
	d.Failures[2].Names = append(d.Failures[2].Names, collector.DNSName{Name: "b.example", Count: 1}, collector.DNSName{Name: "c.example", Count: 1})
	m = one(m, d)
	if len(m.Timeline) != 1 || m.Timeline[0].Message != "DNS timeout ×2 ← 10.0.0.2: b.example, c.example" || m.Timeline[0].Category != "net" {
		t.Errorf("timeline = %+v", m.Timeline)
	}
}

func TestDNSViewFits(t *testing.T) {
	m := dnsModel(12)
	for i := range m.DNSTrail.vals {
		d := &m.DNSTrail.vals[i]
		for j := 0; j < 50; j++ {
			d.Rows = append(d.Rows, collector.DNSRow{Resolver: fmt.Sprintf("2001:db8:aaaa:bbbb:cccc:dddd:eeee:%x", j), QType: "TYPE65535", Outcome: collector.DNSOtherError, Detail: strings.Repeat("X", 40), Count: 1e9})
			d.Failures[0].Names = append(d.Failures[0].Names, collector.DNSName{Name: strings.Repeat("n", 250), Count: 3})
			d.Zones = append(d.Zones, collector.DNSZone{Zone: strings.Repeat("z", 250), Queries: 1e9})
		}
		d.Encrypted, d.RingLost, d.TotalZones, d.Failures[0].Overflowed = 1e6, 1e6, 900, true
	}
	for w := minTerminalWidth; w < 220; w += 3 {
		for h := minContentHeight; h < 60; h += 5 {
			out := renderDNSView(m, w, h)
			if lipgloss.Width(out) > w || lipgloss.Height(out) != h {
				t.Fatalf("%dx%d: drawn %dx%d", w, h, lipgloss.Width(out), lipgloss.Height(out))
			}
			if !strings.Contains(out, "more row") || !strings.Contains(out, "more name") {
				t.Fatalf("%dx%d does not say what it cut:\n%s", w, h, ansiRe.ReplaceAllString(out, ""))
			}
		}
	}
}

func TestTabBarFitsWithEveryTab(t *testing.T) {
	m := NewModel(Config{FPS: 5})
	next, _ := m.Update(tea.KeyMsg{Type: tea.KeyF8})
	if m = next.(Model); m.ActiveTab != TabDNS {
		t.Fatalf("F8 opens tab %d", m.ActiveTab)
	}
	for m.Width = minTerminalWidth; m.Width < 200; m.Width++ {
		out := ansiRe.ReplaceAllString(renderTabBar(m), "")
		if got := lipgloss.Width(out); got != m.Width {
			t.Fatalf("%d columns: the tab bar is %d wide", m.Width, got)
		}
		for i := 1; i <= TabCount; i++ {
			if !strings.Contains(out, fmt.Sprintf("F%d", i)) {
				t.Fatalf("%d columns: no F%d in %q", m.Width, i, out)
			}
		}
	}
}

func TestDNSInTheExport(t *testing.T) {
	b, err := json.Marshal(buildSnapshot(dnsModel(3)).Data)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"dns":{`, `"resolver":{`, `"nxdomain"`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("no %s in the export", want)
		}
	}
	if b, _ := json.Marshal(buildSnapshot(Model{}).Data); strings.Contains(string(b), `"dns":`) {
		t.Error("a reading nobody took is in the export")
	}
}
