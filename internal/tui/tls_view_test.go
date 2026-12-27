package tui

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/trentas/ptop/pkg/collector"
	"github.com/trentas/ptop/pkg/symbol"
)

func plantedTLS(i int) collector.TLSHandshakes {
	n := uint64(i)
	row := func(count uint64, k collector.TLSHandshakeKey) collector.TLSHandshakeRow {
		return collector.TLSHandshakeRow{TLSHandshakeKey: k, Count: count}
	}
	return collector.TLSHandshakes{Timestamp: sec(i), KernelKnown: true, Handshakes: 100 + n, NotSeen: 2, Pending: 1, Rows: []collector.TLSHandshakeRow{
		row(100+n, collector.TLSHandshakeKey{Remote: "10.0.0.1:443", SNI: "a.example", Outcome: collector.TLSNegotiated, Version: 0x0304, Cipher: 0x1301, Group: 29, ECH: true}),
		row(5, collector.TLSHandshakeKey{LocalPort: 8443, Outcome: collector.TLSNegotiated, Version: 0x0301, Cipher: 0xc013, CertKey: "rsa", CertBits: 2048, DHBits: 1024, Resumed: true}),
		row(2, collector.TLSHandshakeKey{Remote: "10.0.0.2:443", SNI: "b.example", Outcome: collector.TLSAlerted, Alert: 48, AlertSent: true}),
		row(1, collector.TLSHandshakeKey{Remote: "10.0.0.2:443", Outcome: collector.TLSAlerted, Alert: 40}),
		row(1, collector.TLSHandshakeKey{Remote: "10.0.0.3:443", Outcome: collector.TLSUnanswered}),
	}, HTTP: []collector.PlaintextHTTPRow{{Remote: "203.0.113.1:80", Connections: 4}}, HTTPPrivate: 9}
}

func plantedVerify() collector.TLSVerification {
	site := func(fn string, line int) []collector.TLSVerifySite {
		return []collector.TLSVerifySite{{Count: 1, SiteKnown: true, Site: symbol.Frame{Func: fn, File: "/src/x.go", Line: line}}}
	}
	return collector.TLSVerification{Timestamp: heldAt, Go: true, Handshakes: 20, NotRead: 6, Rows: []collector.TLSVerifyRow{
		{TLSVerifyKey: collector.TLSVerifyKey{Remote: "10.0.0.1:443", SNI: "a.example"}, Count: 7, ResultRead: 3, Sites: site("main.lax", 10), OmittedSites: 2},
		{TLSVerifyKey: collector.TLSVerifyKey{Remote: "10.0.0.2:443", CustomCheck: true}, Count: 4, Sites: site("main.pinned", 20)},
		{TLSVerifyKey: collector.TLSVerifyKey{Checked: true, CustomCheck: true}, Count: 2, Sites: []collector.TLSVerifySite{{Count: 2}}},
		{TLSVerifyKey: collector.TLSVerifyKey{Remote: "10.0.0.4:443", Checked: true}, Count: 1},
	}}
}

func tlsModel(n int) Model {
	m := Model{Width: 160, Height: 40, ActiveTab: TabDNS, showTLS: true, tlsMetaSource: "eBPF", tlsVerifySource: "eBPF"}
	m = feed(m, n, func(i int) []interface{} { return []interface{}{plantedTLS(i)} })
	return one(m, plantedVerify())
}

func TestTLSHandshakes(t *testing.T) {
	m := tlsModel(31)
	out := ansiRe.ReplaceAllString(renderTLSHandshakes(m.TLSTrail, 150, 12), "")
	want := []string{
		"130 handshakes · 2 TLS connections older than the capture, not in the list · 1 under way",
		"WITH IN 10s TOTAL OUTCOME, VERSION, NAME, CIPHER, KEY EXCHANGE, CERTIFICATE",
		"10.0.0.2:443 0 2 alert unknown_ca, sent by the target · b.example",
		"10.0.0.2:443 0 1 alert handshake_failure, sent by the peer · no name asked for",
		"10.0.0.3:443 0 1 no answer · no name asked for",
		"on :8443 0 5 TLS 1.0 · no name asked for · TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA · DH 1024 bits · cert rsa 2048 · resumed",
		"10.0.0.1:443 10 130 TLS 1.3 · a.example (may be a cover: ECH) · TLS_AES_128_GCM_SHA256 · x25519",
	}
	for i, l := range strings.Split(out, "\n") {
		if i >= len(want) || squash(l) != want[i] {
			t.Errorf("line %d = %q", i, squash(l))
		}
	}
}

func TestTLSChecks(t *testing.T) {
	out := ansiRe.ReplaceAllString(renderTLSVerify(plantedVerify(), 150, 10), "")
	want := []string{
		"20 handshakes · 6 by a library that is not watched · OpenSSL not measured",
		"Whether the name in the certificate is compared is not known, in any row.",
		"not checked 7 10.0.0.1:443 · begun in main.lax (x.go:10) · a.example · and 2 other places · 3 asked for the verdict",
		"own check alone 4 10.0.0.2:443 · begun in main.pinned (x.go:20) · no name asked for",
		"checked + own check 2 address not known · call site not known · no name asked for",
		"checked 1 10.0.0.4:443 · no name asked for",
	}
	for i, l := range strings.Split(out, "\n") {
		if i >= len(want) || squash(l) != want[i] {
			t.Errorf("line %d = %q", i, squash(l))
		}
	}
	if strings.Contains(strings.ToLower(out), "unsafe") {
		t.Error("a verdict")
	}
}

func TestPlainHTTP(t *testing.T) {
	text := func(v collector.TLSHandshakes) string { return ansiRe.ReplaceAllString(renderPlainHTTP(v, 90, 4), "") }
	if got := text(plantedTLS(1)); got != "203.0.113.1:80  4 connections\n9 connections to private addresses, not listed" {
		t.Errorf("= %q", got)
	}
	if got := text(collector.TLSHandshakes{HTTPPrivate: 1}); got != "none seen to a public address · 1 connection to private addresses, not listed" {
		t.Errorf("private alone = %q", got)
	}
}

func TestTLSSaysWhatItMissed(t *testing.T) {
	if got := tlsLostNote(collector.TLSHandshakes{Untracked: 3, RingLost: 2}); got != "3 not listed: no room · 2 records lost · lost records not measured" {
		t.Errorf("= %q", got)
	}
	// An empty list with connections older than the capture is not "no TLS".
	m := one(Model{}, collector.TLSHandshakes{Timestamp: heldAt, KernelKnown: true, NotSeen: 1})
	if got := ansiRe.ReplaceAllString(renderTLSHandshakes(m.TLSTrail, 100, 5), ""); !strings.Contains(got, "1 TLS connection older than the capture") {
		t.Errorf("= %q", got)
	}
}

func TestTLSNoSource(t *testing.T) {
	fail := func(m Model, n, why string) Model {
		return one(m, collector.ProbeChange{Timestamp: heldAt, Status: collector.ProbeStatus{Name: n, State: collector.ProbeFailed, Detail: why}})
	}
	view := func(m Model) string { return ansiRe.ReplaceAllString(renderTLSView(m, 160, 36), "") }
	noVerify := fail(tlsModel(3), collector.SubsystemTLSVerify, "the binary is static")
	if got := view(noVerify); !strings.Contains(got, "the binary is static") || strings.Contains(got, "not checked") || !strings.Contains(got, "a.example") {
		t.Errorf("verification alone:\n%s", got)
	}
	if got := view(fail(noVerify, collector.SubsystemTLSMeta, "needs CAP_BPF")); !strings.Contains(got, "needs CAP_BPF") || strings.Contains(got, "a.example") {
		t.Errorf("neither:\n%s", got)
	}
	if got := view(Model{tlsMetaSource: "eBPF", tlsVerifySource: "eBPF"}); strings.Count(got, "(measuring…)") != 3 {
		t.Errorf("before a reading:\n%s", got)
	}
}

func TestTLSViewFits(t *testing.T) {
	m := tlsModel(12)
	for i := range m.TLSTrail.vals {
		v := &m.TLSTrail.vals[i]
		for j := 0; j < 40; j++ {
			v.Rows = append(v.Rows, collector.TLSHandshakeRow{TLSHandshakeKey: collector.TLSHandshakeKey{Remote: fmt.Sprintf("[2001:db8:aaaa:bbbb:cccc:dddd:eeee:%x]:44300", j), SNI: strings.Repeat("s", 250),
				Outcome: collector.TLSAlerted, Alert: 48, Version: 0x0303}, Count: 1e9})
			v.HTTP = append(v.HTTP, collector.PlaintextHTTPRow{Remote: strings.Repeat("9", 80), Connections: 1})
		}
		v.RingLost, v.Untracked = 1e6, 1e6
	}
	for j := 0; j < 40; j++ {
		m.TLSVerify.Rows = append(m.TLSVerify.Rows, m.TLSVerify.Rows[j%4])
	}
	for w := minTerminalWidth; w < 220; w += 3 {
		for h := minContentHeight; h < 60; h += 4 {
			out := renderTLSView(m, w, h)
			if lipgloss.Width(out) > w || lipgloss.Height(out) != h {
				t.Fatalf("%dx%d: drawn %dx%d", w, h, lipgloss.Width(out), lipgloss.Height(out))
			}
			if !strings.Contains(out, "more kind") || !strings.Contains(out, "more destination") {
				t.Fatalf("%dx%d does not say what it cut:\n%s", w, h, ansiRe.ReplaceAllString(out, ""))
			}
		}
	}
}

func TestTLSKeyAndExport(t *testing.T) {
	m := NewModel(Config{FPS: 5})
	m.Width, m.Height, m.ActiveTab = 140, 40, TabDNS
	press := func(m Model) Model {
		next, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("c")})
		return next.(Model)
	}
	if out := ansiRe.ReplaceAllString(m.View(), ""); !strings.Contains(out, "QUERIES ON PORT 53 · C TLS") {
		t.Error("F8 does not open on DNS, or the key is not said")
	}
	m = press(m)
	if m.showPeers {
		t.Error("c on F8 switches F3's table")
	}
	m.render.commit = true
	if out := ansiRe.ReplaceAllString(m.View(), ""); !strings.Contains(out, "TLS HANDSHAKES · C DNS") || !strings.Contains(out, "not checked") {
		t.Errorf("no TLS after c:\n%s", out)
	}
	b, err := json.Marshal(buildSnapshot(m).Data)
	if err != nil || !strings.Contains(string(b), `"tls_handshakes":{`) || !strings.Contains(string(b), `"tls_verification":{`) {
		t.Errorf("not in the export: %v", err)
	}
}
