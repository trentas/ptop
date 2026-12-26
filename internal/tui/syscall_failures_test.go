package tui

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/lipgloss"

	"github.com/trentas/ptop/pkg/collector"
)

// failingRows is a busy event loop with two failures that matter in it, and
// one that nobody can judge.
func failingRows() []collector.SyscallEvent {
	at := time.Date(2026, 12, 26, 8, 30, 15, 0, time.Local)
	return []collector.SyscallEvent{
		{Name: "read", Count: 90_000, LatencyNs: 1e9, Errors: 40_000,
			Failures: []collector.SyscallFailure{{ErrnoName: "EAGAIN", Class: "socket", Nonblock: true,
				Verdict: collector.ErrorExpected, Count: 40_000, Last: at}},
			FdClasses: []collector.FdClassStat{
				{Class: "anon", Count: 30_000, LatencyNs: 30_000 * 80_000_000},
				{Class: "socket", Count: 60_000, LatencyNs: 60_000 * 14_000}}},
		{Name: "openat", Count: 20, Errors: 7,
			Failures: []collector.SyscallFailure{
				{ErrnoName: "ENOENT", Class: "volume", Verdict: collector.ErrorUnexpected, Count: 3, Last: at},
				{ErrnoName: "ENOENT", Class: "unclassified", Verdict: collector.ErrorUndetermined, Count: 4, Last: at}}},
		{Name: "connect", Count: 11, Errors: 11,
			Failures: []collector.SyscallFailure{{ErrnoName: "ECONNREFUSED", Class: "socket",
				Verdict: collector.ErrorUnexpected, Count: 11, Last: at, NetworkKind: "refused"}}},
		{Name: "getpid", Count: 5},
	}
}

func modelWithRows(rows []collector.SyscallEvent) Model {
	m := NewModel(Config{PID: 1, FPS: 5, NoEBPF: true})
	m.probes = nil
	next, _ := m.Update(SyscallsMsg(rows))
	return next.(Model)
}

// The failures that matter are not buried under a busy loop's EAGAIN (#242),
// and each keeps its exact count.
func TestSyscallFailuresOrderAndCounts(t *testing.T) {
	out := renderSyscallFailures(failingRows(), 100, 10)
	last := -1
	for _, want := range []string{"ECONNREFUSED", "volume", "unclassified", "EAGAIN"} {
		i := strings.Index(out, want)
		if i <= last {
			t.Fatalf("%q out of order:\n%s", want, out)
		}
		last = i
	}
	for substr, want := range map[string][]string{
		"ECONNREFUSED": {"!", "connect", "socket (F3)", "11", "08:30:15"},
		"volume":       {"!", "openat", "3"},
		"unclassified": {"?", "openat", "4"},
		"EAGAIN":       {"read", "socket nonblock", "40k"},
	} {
		line := lineWith(out, substr)
		for _, w := range want {
			if !strings.Contains(line, w) {
				t.Errorf("row %q = %q, want %q in it", substr, line, w)
			}
		}
	}
	if line := lineWith(out, "EAGAIN"); strings.ContainsAny(line, "!?") {
		t.Errorf("an expected failure is marked: %q", line)
	}
}

// None failed, nobody counted and more than fits are three different things.
func TestSyscallFailuresSayWhatTheyAreShortOf(t *testing.T) {
	if got := renderSyscallFailures([]collector.SyscallEvent{{Name: "read", Count: 5}}, 80, 5); !strings.Contains(got, "✓ no failed syscalls") {
		t.Errorf("measured none = %q", got)
	}
	if got := renderSyscallFailures(nil, 80, 5); strings.Contains(got, "✓") || !strings.Contains(got, "not counted") {
		t.Errorf("no source = %q, an all-clear nobody measured", got)
	}
	rows := failingRows()
	if got := renderSyscallFailures(rows, 80, 4); !strings.Contains(got, "+ 2 more kinds") {
		t.Errorf("cut list does not say so:\n%s", got)
	}
	rows[0].Errors, rows[0].UnkeyedErrors = 40_026, 26
	if got := renderSyscallFailures(rows, 80, 10); !strings.Contains(got, "26 failed calls not classified") {
		t.Errorf("unkeyed failures are not said:\n%s", got)
	}
	only := []collector.SyscallEvent{{Name: "read", Count: 9, Errors: 2, UnkeyedErrors: 2}}
	if got := renderSyscallFailures(only, 80, 3); strings.Contains(got, "✓") || !strings.Contains(got, "2 failed") {
		t.Errorf("only unkeyed failures = %q", got)
	}
}

func TestSyscallTableErrorsAndClasses(t *testing.T) {
	m := modelWithRows(failingRows())
	out := renderSyscallTable(m.SyscallCounts, m.SyscallLatNs, m.SyscallRows, 100, 24)
	if line := lineWith(out, "openat"); !strings.Contains(line, " 7 ") {
		t.Errorf("openat = %q, want its 7 errors", line)
	}
	if line := lineWith(out, "getpid"); strings.Contains(line, "—") && strings.Contains(line, " 0 ") {
		t.Errorf("getpid = %q: none failed is blank", line)
	}
	// The eventfd's 80ms and the socket's 14µs are told apart, and stay
	// under the row they split.
	for class, avg := range map[string]string{"anon": "80.0ms", "socket": "14.0µs"} {
		if line := lineWith(out, "  "+class); !strings.Contains(line, avg) {
			t.Errorf("%s = %q, want %s", class, line, avg)
		}
	}
	if !(strings.Index(out, "read") < strings.Index(out, "  anon") && strings.Index(out, "  anon") < strings.Index(out, "openat")) {
		t.Errorf("the split is not under its row:\n%s", out)
	}

	// A source that counts no failures: a dash, never a 0 or a blank.
	unknown := renderSyscallTable(m.SyscallCounts, m.SyscallLatNs, nil, 100, 24)
	if line := lineWith(unknown, "openat"); strings.Count(line, "—") < 1 {
		t.Errorf("uncounted errors = %q, want —", line)
	}

	if cut := renderSyscallTable(m.SyscallCounts, m.SyscallLatNs, m.SyscallRows, 100, 5); !strings.Contains(cut, "2 more syscalls") {
		t.Errorf("a cut table does not say so:\n%s", cut)
	}
}

// No row of either panel is wider or taller than it was given, at any size: a
// longer one wraps and pushes the rows below it out.
func TestSyscallPanelsFit(t *testing.T) {
	m := modelWithRows(failingRows())
	for w := 31; w <= 130; w++ {
		for name, out := range map[string]string{
			"table":    renderSyscallTable(m.SyscallCounts, m.SyscallLatNs, m.SyscallRows, w, 20),
			"failures": renderSyscallFailures(m.SyscallRows, w, 8),
		} {
			for _, l := range strings.Split(out, "\n") {
				if lipgloss.Width(l) > w {
					t.Fatalf("%s at w=%d: %d columns: %q", name, w, lipgloss.Width(l), l)
				}
			}
		}
	}
	for h := 1; h <= 12; h++ {
		if n := lipgloss.Height(renderSyscallFailures(m.SyscallRows, 80, h)); n > h {
			t.Errorf("failures at h=%d: %d rows", h, n)
		}
	}
	for h := minContentHeight; h <= 50; h++ {
		if got := lipgloss.Height(renderSyscallsView(m, 120, h)); got != h {
			t.Errorf("F2 at h=%d is %d rows", h, got)
		}
	}
}

// A probe that stopped takes its failures with it, and an export keeps "none
// counted" apart from "none failed".
func TestSyscallRowsLifecycle(t *testing.T) {
	m := modelWithRows(failingRows())
	if got := buildSnapshot(m).Data.Syscalls; len(got) != 4 || got[2].Failures[0].Count != 11 {
		t.Errorf("snapshot rows = %+v", got)
	}
	m = m.applyProbeChange(collector.ProbeChange{Status: collector.ProbeStatus{
		Name: collector.SubsystemSyscalls, State: collector.ProbeFailed, Detail: "gone"}})
	if m.SyscallRows != nil {
		t.Errorf("a failed probe left %d rows", len(m.SyscallRows))
	}
	for want, rows := range map[string][]collector.SyscallEvent{`"syscalls":null`: nil, `"syscalls":[]`: {}} {
		m := m
		if rows != nil {
			m = modelWithRows(rows)
		}
		b, err := json.Marshal(buildSnapshot(m))
		if err != nil || !strings.Contains(string(b), want) {
			t.Errorf("want %s in the export (%v)", want, err)
		}
	}
}
