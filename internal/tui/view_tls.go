package tui

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/charmbracelet/lipgloss"

	"github.com/trentas/ptop/pkg/collector"
	"github.com/trentas/ptop/pkg/symbol"
)

// renderTLSView is F8's other half (#332), on the key c: how the target
// negotiates TLS, and whether it verifies the certificate it gets. No payload is
// read for any of it.
//
//	┌── Handshakes ────────────────────────────────────────────────┐
//	│ WITH              IN 10s TOTAL  alert unknown_ca, by the peer │
//	├── Certificate checks, as a client ───────────────────────────┤
//	│ not checked   12  10.0.0.5:443 · api.example.com · at fetch … │
//	├── HTTP in the clear ─────────────────────────────────────────┤
//	└──────────────────────────────────────────────────────────────┘
func renderTLSView(m Model, w, h int) string {
	if w < minTerminalWidth || h < minContentHeight {
		return MutedStyle.Render("(terminal too small)")
	}
	metaWhy, noMeta := m.notRunning(collector.SubsystemTLSMeta, m.tlsMetaSource, "needs eBPF (raw_syscalls, BTF)")
	verifyWhy, noVerify := m.notRunning(collector.SubsystemTLSVerify, m.tlsVerifySource, "needs eBPF (uprobes on libssl or crypto/tls)")
	if noMeta && noVerify {
		return noSourcePanel("TLS · c DNS", metaWhy, w, h)
	}
	body := func(none, waiting bool, why string, w, h int, draw func(w, h int) string) string {
		switch {
		case none:
			return renderNoSource(why, w, h)
		case waiting:
			return MutedStyle.Render("(measuring…)")
		}
		return draw(w, h)
	}
	last := lastOf(m.TLSTrail)
	panels := []func(w, h int) string{
		func(w, h int) string {
			return Panel("TLS handshakes · c DNS", body(noMeta, last == nil, metaWhy, w-2, h-3, func(w, h int) string {
				return renderTLSHandshakes(m.TLSTrail, w, h)
			}), w, h)
		},
		func(w, h int) string {
			return Panel("Certificate checks, as a client", body(noVerify, m.TLSVerify == nil, verifyWhy, w-2, h-3, func(w, h int) string {
				return renderTLSVerify(*m.TLSVerify, w, h)
			}), w, h)
		},
		func(w, h int) string {
			return Panel("HTTP in the clear", body(noMeta, last == nil, metaWhy, w-2, h-3, func(w, h int) string {
				return renderPlainHTTP(*last, w, h)
			}), w, h)
		},
	}
	shares := []float64{1.4, 1, 0.5}
	if h < 20 {
		panels, shares = panels[:2], shares[:2]
	}
	var out []string
	for i, ph := range splitFlex(shares, h) {
		out = append(out, panels[i](w, ph))
	}
	return lipgloss.JoinVertical(lipgloss.Left, out...)
}

func tlsFailed(o collector.TLSOutcome) bool {
	return o == collector.TLSAlerted || o == collector.TLSClosed || o == collector.TLSUnanswered
}

// tlsWith is the other end: the server's address, or the target's own port.
func tlsWith(k collector.TLSHandshakeKey) string {
	switch {
	case k.Remote != "":
		return k.Remote
	case k.LocalPort != 0:
		return fmt.Sprintf("on :%d", k.LocalPort)
	}
	return "?"
}

// tlsNameText is the name asked for. With ECH it can be a cover.
func tlsNameText(sni string, ech bool) string {
	switch {
	case sni == "":
		return "no name asked for"
	case ech:
		return sni + " (may be a cover: ECH)"
	}
	return sni
}

// tlsSegments is a handshake's outcome and then what it agreed on. What the
// handshake did not say in the clear is not there, and is not "none".
func tlsSegments(k collector.TLSHandshakeKey) heldLine {
	var l heldLine
	version := ""
	if k.Version != 0 {
		version = collector.TLSVersionName(k.Version)
	}
	switch k.Outcome {
	case collector.TLSNegotiated:
	case collector.TLSAlerted:
		by := "the peer"
		if k.AlertSent {
			by = "the target"
		}
		l = append(l, RedStyle.Render("alert "+collector.TLSAlertName(k.Alert)+", sent by "+by))
	case collector.TLSClosed:
		l = append(l, RedStyle.Render("closed before the end"))
	case collector.TLSUnanswered:
		l = append(l, RedStyle.Render("no answer"))
	default:
		l = append(l, MutedStyle.Render("could not be followed"))
	}
	if version != "" {
		c := GreenStyle
		if k.Version < 0x0303 { // what RFC 8996 deprecates
			c = AmberStyle
		}
		l = append(l, c.Render(version))
	}
	l = append(l, BrightStyle.Render(tlsNameText(k.SNI, k.ECH)))
	add := func(ok bool, s string) {
		if ok {
			l = append(l, MutedStyle.Render(s))
		}
	}
	add(k.Cipher != 0, collector.TLSCipherName(k.Cipher))
	add(k.Group != 0, collector.TLSGroupName(k.Group))
	add(k.DHBits != 0, fmt.Sprintf("DH %d bits", k.DHBits))
	if k.CertKey != "" {
		s := "cert " + k.CertKey
		if k.CertBits != 0 {
			s += fmt.Sprintf(" %d", k.CertBits)
		}
		add(true, s)
	}
	add(k.Resumed, "resumed")
	return l
}

// renderTLSHandshakes is the failures first, then the lowest version, then the
// most common.
func renderTLSHandshakes(t trail[collector.TLSHandshakes], w, h int) string {
	last := *lastOf(t)
	first, _, span, ok := t.span()
	if !ok {
		first = last
	}
	l := heldLine{BrightStyle.Render(fmtCount(last.Handshakes)) + MutedStyle.Render(" handshake"+plural(int(last.Handshakes)))}
	if last.NotSeen > 0 {
		l = append(l, AmberStyle.Render(fmtCount(last.NotSeen)+" TLS connection"+plural(int(last.NotSeen))+" older than the capture, not in the list"))
	}
	if last.Pending > 0 {
		l = append(l, MutedStyle.Render(fmtCount(last.Pending)+" under way"))
	}
	lines := []string{l.render(w)}
	if note := tlsLostNote(last); note != "" && h >= 4 {
		lines = append(lines, DimStyle.Render(truncate(note, w)))
	}
	if len(last.Rows) == 0 {
		return strings.Join(append(lines, MutedStyle.Render(truncate("(none over since the attach)", w)))[:min(len(lines)+1, max(h, 1))], "\n")
	}
	was := map[collector.TLSHandshakeKey]uint64{}
	for _, r := range first.Rows {
		was[r.TLSHandshakeKey] = r.Count
	}
	rows := append([]collector.TLSHandshakeRow(nil), last.Rows...)
	sort.SliceStable(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		if fa, fb := tlsFailed(a.Outcome), tlsFailed(b.Outcome); fa != fb {
			return fa
		} else if !fa && a.Version != b.Version && a.Version != 0 && b.Version != 0 {
			return a.Version < b.Version
		}
		return a.Count > b.Count
	})
	withW := 8
	for _, r := range rows {
		withW = max(withW, min(lipgloss.Width(tlsWith(r.TLSHandshakeKey)), w/3))
	}
	recent := "RECENT"
	if ok {
		recent = "IN " + fmtSpan(span)
	}
	if h-len(lines) >= 2 {
		lines = append(lines, MutedStyle.Render(truncate(padRight("WITH", withW)+" "+padLeft(recent, 6)+" "+padLeft("TOTAL", 6)+"  OUTCOME, VERSION, NAME, CIPHER, KEY EXCHANGE, CERTIFICATE", w)))
	}
	return strings.Join(append(lines, cutRows(len(rows), len(rows), h-len(lines), w, "kind", func(i int) string {
		r := rows[i]
		head := MutedStyle.Render(padRight(truncate(tlsWith(r.TLSHandshakeKey), withW), withW)+" "+padLeft(fmtCount(over(was[r.TLSHandshakeKey], r.Count)), 6)) +
			BrightStyle.Render(" "+padLeft(fmtCount(r.Count), 6)) + panelSp2
		return head + tlsSegments(r.TLSHandshakeKey).render(w-lipgloss.Width(head))
	})...), "\n")
}

// tlsLostNote is what the handshakes' figures leave out.
func tlsLostNote(t collector.TLSHandshakes) string {
	var parts []string
	if t.Untracked > 0 {
		parts = append(parts, fmtCount(t.Untracked)+" not listed: no room")
	}
	if t.RingLost > 0 {
		parts = append(parts, fmtCount(t.RingLost)+" records lost")
	}
	if !t.KernelKnown {
		parts = append(parts, "lost records not measured")
	}
	return strings.Join(parts, " · ")
}

// tlsCheckText is what the library was told, never whether it is enough: a check
// of the program's own can take more than the library would, or less.
func tlsCheckText(k collector.TLSVerifyKey) (string, lipgloss.Style) {
	switch {
	case k.Checked && k.CustomCheck:
		return "checked + own check", BrightStyle
	case k.Checked:
		return "checked", BrightStyle
	case k.CustomCheck:
		return "own check alone", AmberStyle
	}
	return "not checked", AmberStyle
}

func renderTLSVerify(v collector.TLSVerification, w, h int) string {
	l := heldLine{BrightStyle.Render(fmtCount(v.Handshakes)) + MutedStyle.Render(" handshake"+plural(int(v.Handshakes)))}
	if v.NotRead > 0 {
		l = append(l, AmberStyle.Render(fmtCount(v.NotRead)+" by a library that is not watched"))
	}
	if !v.OpenSSL {
		l = append(l, DimStyle.Render("OpenSSL not measured"))
	}
	if !v.Go {
		l = append(l, DimStyle.Render("Go's crypto/tls not measured"))
	}
	if v.Pending > 0 {
		l = append(l, MutedStyle.Render(fmtCount(v.Pending)+" under way"))
	}
	if v.Untracked > 0 {
		l = append(l, DimStyle.Render(fmtCount(v.Untracked)+" not listed: no room"))
	}
	lines := []string{l.render(w)}
	if len(v.Rows) == 0 {
		return lines[0]
	}
	if h >= 5 {
		lines = append(lines, DimStyle.Render(truncate("Whether the name in the certificate is compared is not known, in any row.", w)))
	}
	const checkW = 19
	rows := v.Rows // the ones that verify nothing first, as published
	return strings.Join(append(lines, cutRows(len(rows), len(rows), h-len(lines), w, "destination", func(i int) string {
		r := rows[i]
		text, style := tlsCheckText(r.TLSVerifyKey)
		head := style.Render(padRight(text, checkW)) + BrightStyle.Render(" "+padLeft(fmtCount(r.Count), 6)) + panelSp2
		remote := r.Remote
		if remote == "" {
			remote = "address not known"
		}
		seg := heldLine{MutedStyle.Render(remote)}
		if len(r.Sites) > 0 {
			seg = append(seg, CyanStyle.Render(tlsSiteText(r.Sites[0])))
		}
		seg = append(seg, BrightStyle.Render(tlsNameText(r.SNI, false)))
		if n := len(r.Sites) + r.OmittedSites - 1; n > 0 {
			seg = append(seg, MutedStyle.Render(fmt.Sprintf("and %d other place%s", n, plural(n))))
		}
		if r.ResultRead > 0 {
			seg = append(seg, MutedStyle.Render(fmtCount(r.ResultRead)+" asked for the verdict"))
		}
		return head + seg.render(w-lipgloss.Width(head))
	})...), "\n")
}

func tlsSiteText(s collector.TLSVerifySite) string {
	if !s.SiteKnown {
		return "call site not known"
	}
	f := s.Site
	return "begun in " + frameLabel(f.Func, f.File, f.Line, f.Module, f.Offset)
}

func renderPlainHTTP(t collector.TLSHandshakes, w, h int) string {
	var tail heldLine
	if t.HTTPPrivate > 0 {
		tail = append(tail, MutedStyle.Render(fmt.Sprintf("%s connection%s to private addresses, not listed", fmtCount(t.HTTPPrivate), plural(int(t.HTTPPrivate)))))
	}
	if t.HTTPUntracked > 0 {
		tail = append(tail, DimStyle.Render(fmtCount(t.HTTPUntracked)+" more with no room for a row"))
	}
	if len(t.HTTP) == 0 {
		return append(heldLine{MutedStyle.Render("none seen to a public address")}, tail...).render(w)
	}
	var lines []string
	if len(tail) > 0 && h >= 2 {
		lines = append(lines, tail.render(w))
	}
	rows := append([]collector.PlaintextHTTPRow(nil), t.HTTP...)
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].Connections > rows[j].Connections })
	return strings.Join(append(cutRows(len(rows), len(rows), h-len(lines), w, "address", func(i int) string {
		return AmberStyle.Render(truncate(fmt.Sprintf("%s  %s connection%s", rows[i].Remote, fmtCount(rows[i].Connections), plural(int(rows[i].Connections))), w))
	}), lines...), "\n")
}

// simTLS adds the demo's reading for at: a peer that verifies and one that does
// not, a failed handshake, and an old client on the target's own port.
func (m *Model) simTLS(at time.Time, up float64) {
	n := uint64(up)
	const api, db = "203.0.113.7:443", "10.0.1.9:8443"
	m.TLSTrail = m.TLSTrail.add(at, collector.TLSHandshakes{Timestamp: at, KernelKnown: true, Handshakes: 7*n + n/20 + n/4, NotSeen: 1, Rows: []collector.TLSHandshakeRow{
		{TLSHandshakeKey: collector.TLSHandshakeKey{Role: collector.TLSClient, Remote: api, SNI: "api.example.com", Outcome: collector.TLSNegotiated, Version: 0x0304, Cipher: 0x1301, Group: 29}, Count: 6 * n},
		{TLSHandshakeKey: collector.TLSHandshakeKey{Role: collector.TLSClient, Remote: db, Outcome: collector.TLSNegotiated, Version: 0x0303, Cipher: 0xc02f, Group: 23, CertKey: "rsa", CertBits: 2048}, Count: n},
		{TLSHandshakeKey: collector.TLSHandshakeKey{Role: collector.TLSClient, Remote: db, Outcome: collector.TLSAlerted, Alert: 48}, Count: n / 20},
		{TLSHandshakeKey: collector.TLSHandshakeKey{Role: collector.TLSServer, LocalPort: 443, SNI: "www.example.com", Outcome: collector.TLSNegotiated, Version: 0x0301, Cipher: 0xc013, Group: 23}, Count: n / 4},
	}, HTTP: []collector.PlaintextHTTPRow{{Remote: "198.51.100.4:80", Connections: 3}}, HTTPPrivate: 12})
	m.TLSVerify = &collector.TLSVerification{Timestamp: at, Go: true, Handshakes: 7*n + n/20, Rows: []collector.TLSVerifyRow{
		{TLSVerifyKey: collector.TLSVerifyKey{Library: collector.TLSLibraryGo, Remote: db}, Count: n + n/20, Copies: n, Sites: []collector.TLSVerifySite{
			{Count: n, SiteKnown: true, Site: symbol.Frame{Func: "main.(*store).dial", File: "store.go", Line: 88}}}},
		{TLSVerifyKey: collector.TLSVerifyKey{Library: collector.TLSLibraryGo, Checked: true, Remote: api, SNI: "api.example.com"}, Count: 6 * n},
	}}
}
