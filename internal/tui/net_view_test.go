package tui

import (
	"strings"
	"testing"
	"time"

	"github.com/trentas/ptop/pkg/collector"
)

// TestNetErrorMsgUpdatesState verifies a NetErrorMsg lands in the model
// (newest-first), is mirrored into the net timeline feed, marks the network
// source as real, and that F3 then renders the anomaly in the Anomalies panel.
func TestNetErrorMsgUpdatesState(t *testing.T) {
	m := NewModel(Config{PID: 1, FPS: 5, NoEBPF: true})
	ne := collector.NetError{
		Timestamp: time.Now(),
		Kind:      "refused",
		Remote:    "10.0.1.5:5432",
		DetailMs:  1.5,
	}
	nm, _ := m.Update(NetErrorMsg(ne))
	mm := nm.(Model)

	if len(mm.NetErrors) != 1 || mm.NetErrors[0].Remote != ne.Remote {
		t.Fatalf("NetErrors not recorded: %+v", mm.NetErrors)
	}
	if mm.usingMockNet {
		t.Errorf("a real net error should clear usingMockNet")
	}
	// The error is mirrored into the timeline under the "net" category.
	netTL := filterTimelineByCategory(mm.Timeline, "net")
	if len(netTL) == 0 || !strings.Contains(netTL[0].Message, "refused") {
		t.Errorf("net error not synthesized into the timeline: %+v", netTL)
	}

	mm.Width, mm.Height = 180, 50
	mm.ActiveTab = TabNetwork
	out := mm.View()
	for _, want := range []string{"ANOMALIES", "refused", "10.0.1.5:5432"} {
		if !strings.Contains(out, want) {
			t.Errorf("F3 network view missing %q with a net error present", want)
		}
	}
}

// TestNetErrorsNewestFirstCapped confirms the panel keeps the most recent
// errors first and bounds the retained list.
func TestNetErrorsNewestFirstCapped(t *testing.T) {
	m := NewModel(Config{PID: 1, FPS: 5, NoEBPF: true})
	for i := 0; i < 60; i++ {
		nm, _ := m.Update(NetErrorMsg(collector.NetError{
			Timestamp:   time.Now(),
			Kind:        "retransmit",
			Remote:      "1.2.3.4:443",
			Retransmits: uint32(i),
		}))
		m = nm.(Model)
	}
	mm := m
	if len(mm.NetErrors) != 40 {
		t.Errorf("NetErrors len = %d, want cap 40", len(mm.NetErrors))
	}
	// Newest-first: the last appended (Retransmits=59) is at the head.
	if mm.NetErrors[0].Retransmits != 59 {
		t.Errorf("head Retransmits = %d, want 59 (newest-first)", mm.NetErrors[0].Retransmits)
	}
}

// TestNetErrorMessage covers the one-line rendering per error kind.
func TestNetErrorMessage(t *testing.T) {
	f := func(v float64) *float64 { return &v }
	cases := []struct {
		name string
		e    collector.NetError
		want string
	}{
		{"refused with timing", collector.NetError{Kind: "refused", Remote: "10.0.1.5:5432", DetailMs: 1.5},
			"refused → 10.0.1.5:5432 (RST 1.5ms)"},
		{"refused no timing", collector.NetError{Kind: "refused", Remote: "10.0.1.5:5432"},
			"refused → 10.0.1.5:5432"},
		{"reset mid-stream", collector.NetError{Kind: "reset", Remote: "1.2.3.4:443", DetailMs: 42},
			"reset → 1.2.3.4:443 mid-stream (42.0ms)"},
		{"retransmit count", collector.NetError{Kind: "retransmit", Remote: "1.2.3.4:443", Retransmits: 7},
			"retransmit ×7 → 1.2.3.4:443"},
		{"reset on an idle send", collector.NetError{Kind: "reset", Phase: "after_idle", Remote: "1.2.3.4:443",
			IdleMs: f(2), SendGapMs: f(45000)}, "reset → 1.2.3.4:443 on a send after 45.0s idle"},
		{"reset into silence", collector.NetError{Kind: "reset", Phase: "after_idle", Remote: "1.2.3.4:443",
			IdleMs: f(2500)}, "reset → 1.2.3.4:443 after 2.5s idle"},
		{"connect timeout", collector.NetError{Kind: "timeout", Phase: "handshake", Remote: "1.2.3.4:443", DetailMs: 3000},
			"connect timeout → 1.2.3.4:443 (3.0s)"},
		{"unreachable", collector.NetError{Kind: "unreachable", Remote: "1.2.3.4:443", Errno: "EHOSTUNREACH"},
			"unreachable → 1.2.3.4:443 (EHOSTUNREACH)"},
		{"abandoned", collector.NetError{Kind: "abandoned", Remote: "1.2.3.4:443", DetailMs: 250},
			"connect abandoned → 1.2.3.4:443 after 250ms"},
		{"reset sent", collector.NetError{Kind: "reset_sent", Remote: "1.2.3.4:443", Reason: "tcp_abort_on_close"},
			"RST sent → 1.2.3.4:443 (tcp_abort_on_close)"},
		{"synack", collector.NetError{Kind: "synack_retransmit", Remote: "1.2.3.4:51000", Local: "10.0.0.9:8080", Retransmits: 2},
			"SYN-ACK ×2 ← 1.2.3.4:51000 on 10.0.0.9:8080"},
		{"unknown kind", collector.NetError{Kind: "weird", Remote: "h:1"}, "weird → h:1"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := netErrorMessage(c.e); got != c.want {
				t.Errorf("netErrorMessage = %q, want %q", got, c.want)
			}
		})
	}
}

// TestNetAnomaliesHonestSource confirms the panel never invents anomalies or
// an all-clear: only the eBPF network probe watches for refused, reset and
// retransmit, so only it can read healthy. macOS's libproc lane lists
// connections and watches for none, and it used to say "✓ no network errors".
func TestNetAnomaliesHonestSource(t *testing.T) {
	ebpf := Model{netSource: "eBPF"}
	if got := renderNetAnomalies(ebpf, 40, 5); !strings.Contains(got, "no network errors") {
		t.Errorf("eBPF source, no errors = %q, want healthy", got)
	}
	for _, m := range []Model{
		{netSource: "libproc"},              // macOS: real connections, no error probe
		{netSource: "", usingMockNet: true}, // the demo
	} {
		if got := renderNetAnomalies(m, 40, 5); strings.Contains(got, "no network errors") {
			t.Errorf("source %q with no error probe = %q, an all-clear nobody measured", m.netSource, got)
		}
	}
	mock := Model{usingMockNet: true}
	if got := renderNetAnomalies(mock, 40, 5); !strings.Contains(got, "eBPF") {
		t.Errorf("mock source = %q, want eBPF hint", got)
	}
}

// netSummaryConns is a connection list with every kind of thing the summary
// counts: three TCP states, a stateless UDP socket and a UNIX one.
func netSummaryConns() []collector.NetConn {
	var conns []collector.NetConn
	add := func(n int, typ, state string) {
		for i := 0; i < n; i++ {
			conns = append(conns, collector.NetConn{Type: typ, State: state, Remote: "10.0.0.1:443"})
		}
	}
	add(1, "UNIX", "")
	add(2, "CLOSE_WAIT_NOT_TCP", "CLOSE_WAIT") // a state on a non-TCP type is not a TCP state
	add(1, "TCP", "SYN_SENT")
	add(2, "TCP", "CLOSE_WAIT")
	add(1, "UDP", "")
	add(9, "TCP", "ESTABLISHED")
	add(1, "TCP", "SOME_NEW_STATE")
	return conns
}

// TestNetConnSummaryCounts: the totals per type and the TCP states, in a fixed
// order whatever order the connections arrive in.
func TestNetConnSummaryCounts(t *testing.T) {
	const want = "TCP 13  ESTABLISHED 9  SYN_SENT 1  CLOSE_WAIT 2  SOME_NEW_STATE 1  UDP 1  UNIX 1  CLOSE_WAIT_NOT_TCP 2"
	conns := netSummaryConns()
	for i := 0; i < 20; i++ { // map iteration must not reach the output
		if got := renderNetConnSummary(conns, 200); got != want {
			t.Fatalf("summary\n got %q\nwant %q", got, want)
		}
	}
	if got := renderNetConnSummary(nil, 200); got != "" {
		t.Errorf("no connections should render no summary, got %q", got)
	}
}

// TestNetConnSummaryFitsWidth: at every width the line fits, drops whole
// segments only, and marks what it dropped.
func TestNetConnSummaryFitsWidth(t *testing.T) {
	conns := netSummaryConns()
	full := renderNetConnSummary(conns, 200)
	for w := 1; w <= len(full)+2; w++ {
		got := renderNetConnSummary(conns, w)
		if n := len([]rune(got)); n > w {
			t.Fatalf("w=%d: summary is %d columns: %q", w, n, got)
		}
		if got == "" || got == full {
			continue
		}
		if !strings.Contains(got, "…") {
			t.Errorf("w=%d: segments dropped without a mark: %q", w, got)
		}
		for _, seg := range strings.Split(got, "  ") {
			if seg != "…" && !strings.Contains(full, seg) {
				t.Errorf("w=%d: %q is not a whole segment of %q", w, seg, full)
			}
		}
	}
	// The per-type totals outlive the per-state counts.
	if got := renderNetConnSummary(conns, 50); !strings.HasPrefix(got, "TCP 13  ") || !strings.Contains(got, "UDP 1") {
		t.Errorf("at 50 columns the type totals should survive: %q", got)
	}
}

// TestNetworkViewShowsConnSummary: F3 carries the summary above the table, and
// gives the row back when the panel is too short to hold both.
func TestNetworkViewShowsConnSummary(t *testing.T) {
	m := NewModel(Config{PID: 1, FPS: 5, NoEBPF: true})
	// The first row of the table is in a state no other connection is in, so
	// the state's name shows twice exactly when the summary and a row both do.
	m.NetConns = append([]collector.NetConn{{Type: "TCP", State: "LAST_ACK", Remote: "10.0.0.2:443"}}, netSummaryConns()...)
	m.usingMockNet = false

	out := renderNetworkView(m, 180, 50)
	if !strings.Contains(out, "TCP 14  ESTABLISHED 9") {
		t.Errorf("F3 is missing the connection summary:\n%s", out)
	}
	if strings.Index(out, "TCP 14") > strings.Index(out, "REMOTE") {
		t.Errorf("the summary should sit above the table header")
	}

	// At no height does the summary take the table's only row: where it shows,
	// the header and a connection show under it.
	var withSummary, withoutSummary int
	for h := minContentHeight; h <= 50; h++ {
		out := renderNetworkView(m, 180, h)
		if !strings.Contains(out, "TCP 14") {
			if strings.Contains(out, "REMOTE") {
				withoutSummary++
			}
			continue
		}
		withSummary++
		if !strings.Contains(out, "REMOTE") || strings.Count(out, "LAST_ACK") != 2 {
			t.Errorf("h=%d: the summary left no room for a connection:\n%s", h, out)
		}
	}
	if withSummary == 0 || withoutSummary == 0 {
		t.Errorf("want heights with and without the summary, got %d with and %d without", withSummary, withoutSummary)
	}
}
