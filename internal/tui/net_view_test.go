package tui

import (
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/lipgloss"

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
	hint := "eBPF"
	if netErrorsUnavailable {
		hint = "macOS" // no probe to turn on
	}
	mock := Model{usingMockNet: true}
	if got := renderNetAnomalies(mock, 40, 5); !strings.Contains(got, hint) {
		t.Errorf("mock source = %q, want the hint of %s", got, hint)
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

func stalledConns() []collector.NetConn {
	open := collector.NetWindows{WindowsRead: true, RecvWindow: 65536, SendWindow: 65536}
	return []collector.NetConn{
		{Type: "TCP", State: "ESTABLISHED", Remote: "10.9.0.1:443", Dir: "→", Origin: collector.ConnOriginConnected, NetWindows: open},
		{Type: "TCP", State: "ESTABLISHED", Remote: "10.9.0.2:5000", Dir: "→", Origin: collector.ConnOriginAccepted,
			NetWindows: collector.NetWindows{WindowsRead: true, SendWindow: 65536, RecvFull: true, RecvFullMs: 1200, UnreadBytes: 64 << 10}},
		{Type: "TCP", State: "ESTABLISHED", Remote: "10.9.0.3:9092", Dir: "→",
			NetWindows: collector.NetWindows{WindowsRead: true, RecvWindow: 65536, SendWaiting: true, SendWaitMs: 2300,
				UnsentBytes: 48 << 10, RwndMeasured: true, RwndLimitedMs: 4100}},
		// Waiting on a window that is not 0: held back, not stalled.
		{Type: "TCP", State: "ESTABLISHED", Remote: "10.9.0.4:80", Dir: "→",
			NetWindows: collector.NetWindows{WindowsRead: true, RecvWindow: 65536, SendWindow: 512, SendWaiting: true, SendWaitMs: 9000}},
	}
}

// Each stall names the side that stopped reading (#229), longest first, and a
// connection that is only slow is not one.
func TestNetStallsNameTheSide(t *testing.T) {
	m := Model{netSource: "eBPF", NetConns: stalledConns()}
	out := renderNetAnomalies(m, 120, 8)
	want := "⚠ peer not reading → 10.9.0.3:9092 for 2.3s, 48.0KB unsent (4.1s in all)\n" +
		"⚠ target not reading ← 10.9.0.2:5000 for 1.2s, 64.0KB unread"
	if out != want {
		t.Errorf("anomalies\n got %q\nwant %q", out, want)
	}

	table := renderNetMini(m.NetConns, 110, 10, true)
	for remote, stalled := range map[string]bool{"10.9.0.1": false, "10.9.0.2": true, "10.9.0.3": true, "10.9.0.4": false} {
		if line := lineWith(table, remote); strings.Contains(line, "ESTABLISHED⚠") != stalled {
			t.Errorf("%s: stall mark = %v, want %v: %q", remote, !stalled, stalled, line)
		}
	}

	// Errors are not hidden by the stalls, nor the stalls that do not fit.
	m.NetErrors = []collector.NetError{{Kind: "refused", Remote: "10.9.0.9:1"}}
	for i := 0; i < 5; i++ {
		m.NetConns = append(m.NetConns, stalledConns()[1])
	}
	out = renderNetAnomalies(m, 120, 5)
	if n := strings.Count(out, "\n") + 1; n > 5 {
		t.Errorf("%d rows in 5:\n%s", n, out)
	}
	for _, w := range []string{"refused → 10.9.0.9:1", "more where a side stopped reading"} {
		if !strings.Contains(out, w) {
			t.Errorf("missing %q:\n%s", w, out)
		}
	}
}

// The windows nobody read are not an all-clear, and some of them read is said.
func TestNetWindowsHonestSource(t *testing.T) {
	read := stalledConns()[0]
	unread := collector.NetConn{Type: "TCP", Remote: "10.9.0.8:80"}
	for _, tc := range []struct {
		conns     []collector.NetConn
		want, not string
	}{
		{[]collector.NetConn{read}, "✓ no side stopped reading", "read)"},
		{[]collector.NetConn{unread}, "windows not read", "✓ no side"},
		{[]collector.NetConn{read, unread}, "(1 of 2 read)", ""},
		{[]collector.NetConn{{Type: "UNIX"}}, "✓ no network errors", "side"},
	} {
		got := renderNetAnomalies(Model{netSource: "eBPF", NetConns: tc.conns}, 80, 4)
		if !strings.Contains(got, tc.want) || (tc.not != "" && strings.Contains(got, tc.not)) {
			t.Errorf("%d conns = %q, want %q and not %q", len(tc.conns), got, tc.want, tc.not)
		}
	}
}

// Who opened a connection is not which way its bytes went (#195).
func TestNetOriginColumn(t *testing.T) {
	table := renderNetMini(stalledConns(), 110, 10, true)
	for remote, want := range map[string]string{"10.9.0.1": "opened", "10.9.0.2": "accepted", "10.9.0.3": "—"} {
		line := lineWith(table, remote)
		if !strings.Contains(line, "→") || !strings.Contains(line, want) {
			t.Errorf("%s = %q, want → and %q", remote, line, want)
		}
	}
	if line := lineWith(table, "10.9.0.3"); strings.Contains(line, "opened") || strings.Contains(line, "accepted") {
		t.Errorf("an unknown origin was guessed: %q", line)
	}
}

func TestNetTableFits(t *testing.T) {
	for w := 31; w <= 140; w++ {
		for _, traffic := range []bool{false, true} {
			for _, l := range strings.Split(renderNetMini(stalledConns(), w, 10, traffic), "\n") {
				if n := lipgloss.Width(l); n > w {
					t.Fatalf("w=%d traffic=%v: %d columns: %q", w, traffic, n, l)
				}
			}
		}
	}
}
