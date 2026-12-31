package tui

import (
	"fmt"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/trentas/ptop/pkg/collector"
)

// twoClients is second i of a target with a kept connection and one that opens
// ten a second, both busy long before the window.
func twoClients(i int) collector.NetThroughputSample {
	n := uint64(1000 + 10*i)
	kept := collector.PeerHealth{Peer: "10.0.0.1", Origin: "connected", Opened: 1, RTTSamples: 5 * n, Names: []string{"db"}, TotalNames: 1}
	kept.RTT[7], kept.Connect[7] = 5*n, 1
	each := collector.PeerHealth{Peer: "10.0.0.2", Origin: "connected", Opened: n, Closed: n, RTTSamples: n, RwndTicks: 25 * uint64(i),
		Names: []string{"a", "b"}, TotalNames: 6}
	each.RTT[10], each.Connect[10], each.Lifetime[11], each.Requests[1] = n, n, n, n
	old := collector.PeerHealth{Peer: "2001:db8::1", RTTSamples: uint64(i)}
	old.RTT[0] = uint64(i)
	gone := collector.PeerHealth{Peer: "10.0.0.9", Origin: "connected", Opened: 9e6, Closed: 9e6}
	return collector.NetThroughputSample{Timestamp: sec(i), TickNs: 4e6, PeerHealth: []collector.PeerHealth{gone, each, old, kept},
		AcceptPorts: []collector.AcceptPort{{Port: 9090, Accepted: 3}, {Port: 8080, Accepted: 100 + 2*uint64(i)}}}
}

func peersModel(n int) Model {
	m := liveModel(200, Config{})
	m.ActiveTab, m.showPeers = TabNetwork, true
	m = feed(m, n, func(i int) []interface{} { return []interface{}{twoClients(i)} })
	m.NetConns = []collector.NetConn{
		{Type: "TCP", Remote: "10.0.0.1:5432", State: "ESTABLISHED", Origin: "connected"},
		{Type: "TCP", Remote: "10.0.0.1:41000", State: "ESTABLISHED", Origin: "accepted"}, // a caller at the same address
		{Type: "TCP", Remote: "10.0.0.2:443", State: "TIME_WAIT", Origin: "connected"},
		{Type: "TCP", Remote: "[2001:db8::1]:443", State: "ESTABLISHED"},
	}
	return m
}

func TestPeersOverTheWindow(t *testing.T) {
	out := ansiRe.ReplaceAllString(renderPeers(peersModel(30), 110, 12), "")
	for prefix, want := range map[string]string{
		"accepted":    "accepted by port :8080 20 :9090 0",
		"PEER":        "PEER OPEN NEW CLOSED REQ/CONN LIFETIME CONNECT RTT WAITED",
		"10.0.0.1":    "10.0.0.1 db 1 0 0 128–256µs 0",
		"10.0.0.2":    "10.0.0.2 a or 5 more 0 100 100 1 2–4.1ms 1–2ms 1–2ms 1.00s",
		"2001:db8::1": "2001:db8::1 (from before) 1 <2µs",
		"1 more":      "1 more peer with nothing in 10s",
	} {
		got := strings.Join(strings.Fields(lineWith(out, prefix)), " ")
		if got != want {
			t.Errorf("%s:\n got %q\nwant %q", prefix, got, want)
		}
	}
	if a, b := strings.Index(out, "10.0.0.1 "), strings.Index(out, "10.0.0.2 "); a > b {
		t.Errorf("the busier peer is not first:\n%s", out)
	}
	// Before the kernel's tick is measured, ticks are what there is.
	m := peersModel(30)
	for i := range m.PeerTrail.vals {
		m.PeerTrail.vals[i].tickNs = 0
	}
	if got := lineWith(ansiRe.ReplaceAllString(renderPeers(m, 110, 12), ""), "10.0.0.2"); !strings.Contains(got, "250ticks") {
		t.Errorf("no tick length: %q", got)
	}
}

func TestPeersWithNothingToShow(t *testing.T) {
	text := func(m Model) string { return ansiRe.ReplaceAllString(renderPeers(m, 60, 10), "") }
	if got := text(peersModel(1)); got != "(measuring…)" {
		t.Errorf("one reading: %q", got)
	}
	m := feed(liveModel(200, Config{}), 5, func(i int) []interface{} {
		return []interface{}{collector.NetThroughputSample{Timestamp: sec(i), TickNs: 4e6}}
	})
	if got := text(m); got != "(no connection the target opened, in 4s)" {
		t.Errorf("no peer: %q", got)
	}
	m.netSource = "/proc"
	if got := text(m); got != "(per-peer figures need eBPF)" {
		t.Errorf("another source: %q", got)
	}
}

func TestMedianIsARange(t *testing.T) {
	at := func(i int) []uint64 { b := make([]uint64, collector.PeerHealthBuckets); b[i] = 3; return b }
	for _, c := range []struct {
		i           int
		time, count string
	}{
		{0, "<2µs", "0"}, {1, "2–4µs", "1"}, {2, "4–8µs", "2–3"}, {9, "512µs–1ms", "256–511"}, {17, "131–262ms", "66k–131k"},
		{31, "≥2147s", "≥1073.7M"},
	} {
		if got := medianTime(at(c.i)); got != c.time {
			t.Errorf("time bucket %d = %q, want %q", c.i, got, c.time)
		}
		if got := medianCount(at(c.i)); got != c.count {
			t.Errorf("count bucket %d = %q, want %q", c.i, got, c.count)
		}
	}
	none := make([]uint64, collector.PeerHealthBuckets)
	if medianTime(none)+medianCount(none) != "" {
		t.Error("a median of nothing")
	}
	split := make([]uint64, collector.PeerHealthBuckets)
	split[3], split[20] = 3, 2
	if medianBucket(split) != 3 {
		t.Error("the median is not in the bucket with the half")
	}
}

func TestPeersFit(t *testing.T) {
	m := peersModel(12)
	for i := range m.PeerTrail.vals {
		for j := 0; j < 40; j++ {
			p := collector.PeerHealth{Peer: fmt.Sprintf("2001:db8:aaaa:bbbb:cccc:dddd:eeee:%x", j), Origin: "connected", Opened: uint64(i * 1e6),
				Names: []string{strings.Repeat("n", 90)}, TotalNames: 1}
			m.PeerTrail.vals[i].health = append(m.PeerTrail.vals[i].health, p)
		}
	}
	for w := 20; w < 140; w++ {
		for h := 1; h < 14; h++ {
			out := renderPeers(m, w, h)
			if lipgloss.Width(out) > w || lipgloss.Height(out) > h {
				t.Fatalf("%dx%d: drawn %dx%d\n%s", w, h, lipgloss.Width(out), lipgloss.Height(out), out)
			}
			if h > 2 && !strings.Contains(out, " more peers") {
				t.Fatalf("%dx%d does not say what it left out:\n%s", w, h, out)
			}
		}
	}
	// At 80 columns the two clients still read apart.
	if got := lineWith(ansiRe.ReplaceAllString(renderPeers(m, 51, 6), ""), "PEER"); !strings.Contains(got, "NEW") || !strings.Contains(got, "REQ/CONN") {
		t.Errorf("at 80 columns: %q", got)
	}
}

func TestPeersKey(t *testing.T) {
	press := func(m Model, k string) Model {
		next, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(k)})
		return next.(Model)
	}
	m := NewModel(Config{FPS: 5})
	m.Width, m.Height = 140, 40
	view := func(m Model) string { return ansiRe.ReplaceAllString(renderNetworkView(m, 140, 36), "") }
	if press(m, "c").showPeers {
		t.Error("c switches the table from another tab")
	}
	m.ActiveTab = TabNetwork
	if got := view(m); !strings.Contains(got, "ACTIVE CONNECTIONS · C PEERS") {
		t.Errorf("the key is not said:\n%s", got)
	}
	m = press(m, "c")
	if got := view(m); !strings.Contains(got, "PEERS IN 10S, MEDIANS · C CONNECTIONS") || !strings.Contains(got, "10.0.1.5 db.internal") || !strings.Contains(got, "accepted by port  :443 30") {
		t.Errorf("no peers:\n%s", got)
	}
	if press(m, "c").showPeers {
		t.Error("c does not go back")
	}
}

func TestPeersLostNote(t *testing.T) {
	m := one(peersModel(3), collector.NetThroughputSample{Timestamp: sec(3), PeerHealthLost: 2, AcceptPortsLost: 1, DroppedConnections: 4})
	want := "2 peer samples lost · 1 accept not counted · 4 connections not recorded: no row, no bytes"
	if got := m.peersLostNote(); got != want {
		t.Errorf("= %q", got)
	}
	if out := ansiRe.ReplaceAllString(renderNetworkView(m, 200, 40), ""); !strings.Contains(out, want) {
		t.Errorf("not on the panel:\n%s", out)
	}
}

// What never reached accept is beside what did, over the same window (#236).
func TestAcceptedLineInbound(t *testing.T) {
	n := func(v uint64) *uint64 { return &v }
	first := []collector.AcceptPort{{Port: 80, Accepted: 10, QueueFullSYN: n(1), QueueFullACK: n(0), Late: n(2)}}
	last := []collector.AcceptPort{
		{Port: 81, Accepted: 0, Late: n(3)},
		{Port: 80, Accepted: 15, QueueFullSYN: n(3), QueueFullACK: n(2), Late: n(2)},
		{Port: 82, Accepted: 1},
	}
	want := "accepted by port  :80 5 (4 dropped, queue full)  :82 1  :81 0 (3 late)"
	if got := acceptedLine(first, last); got != want {
		t.Errorf("= %q, want %q", got, want)
	}
}
