package tui

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/charmbracelet/lipgloss"

	"github.com/trentas/ptop/pkg/collector"
)

func costOf(share float64, known bool) collector.CaptureCost {
	return collector.CaptureCost{Timestamp: heldAt, PtopKnown: true, PtopCPUPct: 3, Probes: []collector.ProbeCost{
		{Probe: "heap", EstimatePct: 2.5, TargetSharePct: share, TargetShareKnown: known}}}
}

func one(m Model, v interface{}) Model {
	return feed(m, 1, func(int) []interface{} { return []interface{}{v} })
}

// liveModel is a real target's model, with every source a test asks a panel of.
func liveModel(w int, cfg Config) Model {
	return Model{Width: w, Height: 40, cfg: cfg, netSource: "eBPF", ioFilesSource: "eBPF", heapSource: "eBPF"}
}

func TestCostInTheStatusBar(t *testing.T) {
	for _, c := range []struct {
		budget, share float64
		known         bool
		want          string
	}{
		{0, 0.6, true, ""},
		{0, 4.25, true, "heap probe ~4.2% of target CPU"},
		{0, 4.25, false, ""}, // not weighed
		{5, 0.9, true, ""},
		{5, 4, true, "heap probe ~4.0% of target CPU (budget 5%)"}, // before the budget acts
		{0.5, 0.3, true, "heap probe ~0.3% of target CPU (budget 0.5%)"},
	} {
		m := one(liveModel(200, Config{OverheadBudgetPct: c.budget}), costOf(c.share, c.known))
		if got := ansiRe.ReplaceAllString(m.costSegment(), ""); got != c.want {
			t.Errorf("%+v: %q", c, got)
		}
		if got := ansiRe.ReplaceAllString(renderStatusBar(m), ""); c.want != "" && !strings.Contains(got, c.want) {
			t.Errorf("%+v: not on the bar: %q", c, got)
		}
	}
	m := one(liveModel(0, Config{OverheadBudgetPct: 5}), costOf(4, true))
	for m.Width = minTerminalWidth; m.Width < 200; m.Width++ {
		if got := lipgloss.Width(renderStatusBar(m)); got > m.Width {
			t.Fatalf("%d columns: the bar is %d wide", m.Width, got)
		}
	}
	// The narrow bar gives up the source label first.
	m.Width = 80
	if got := ansiRe.ReplaceAllString(renderStatusBar(m), ""); !strings.Contains(got, "budget 5%") {
		t.Errorf("at 80 columns: %q", got)
	}
}

func TestCostInTheOverlay(t *testing.T) {
	help := func(m Model) string { return ansiRe.ReplaceAllString(renderHelpOverlayWithStatus(m, 160, 200), "") }
	m := liveModel(160, Config{})
	if got := help(m); strings.Contains(got, "ptop itself") {
		t.Error("a cost before any reading")
	}
	first := collector.CaptureCost{Timestamp: heldAt} // no window yet
	if got := help(one(m, first)); !strings.Contains(got, "ptop itself    not measured") || !strings.Contains(got, "no running probe has an estimate") {
		t.Errorf("the first reading: %s", got)
	}
	v := costOf(4, true)
	v.Trampolines = &collector.TrampolineSyscalls{Count: 3050, LatencyNs: 4e6}
	m = one(one(m, first), v)
	v.PtopCPUPct = 5
	got := help(one(m, v))
	for _, want := range []string{
		"costs ~4.0% of the target's CPU (estimate)",
		"5.0% of a core, 4.0% on average, not the target's",
		"heap; the others are not estimated",
		"3.0k by the target, 4.0ms in all",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in\n%s", want, got)
		}
	}
	if got := help(one(m, costOf(0, false))); !strings.Contains(got, "costs ~2.5% of a core (estimate)") || strings.Contains(got, "of the target's CPU") {
		t.Error("a share that is not known is drawn")
	}
}

func TestLossIsSaidOnItsPanel(t *testing.T) {
	views := map[string]func(Model) string{
		"F1": func(m Model) string { return renderOverviewView(m, 140, 40) },
		"F3": func(m Model) string { return renderNetworkView(m, 140, 40) },
		"F5": func(m Model) string { return renderIOView(m, 140, 40) },
		"F7": func(m Model) string { return renderTimelineView(m, 140, 40) },
	}
	for _, c := range []struct {
		view string
		v    interface{}
		want string
	}{
		{"F5", collector.IOEBPFSnapshot{RingLost: collector.IORingLost{Opens: 12, FirstCalls: 3}}, "15 names lost: up to that many files read fd=N"},
		{"F5", collector.IOEBPFSnapshot{RingLost: collector.IORingLost{FSEvents: 7}}, "7 lost: denials, deletes or renames"},
		{"F1", collector.IOEBPFSnapshot{RingLost: collector.IORingLost{FSEvents: 7}}, "EVENT STREAM · INCOMPLETE"},
		{"F3", collector.NetThroughputSample{DroppedConnections: 1}, "1 connection not recorded: no row, no bytes"},
		{"F3", collector.NetThroughputSample{SkippedRuns: map[string]uint64{"a": 2, "b": 3}}, "5 probe runs skipped by the kernel"},
		{"F1", collector.NetThroughputSample{DroppedConnections: 1}, "NETWORK · INCOMPLETE"},
		{"F7", collector.LifecycleLost{RingLost: 1200, Untracked: 1}, "1.2k fork, exec or exit events lost · 1 task not tracked"},
		{"F1", collector.LifecycleLost{Untracked: 1}, "EVENT STREAM · INCOMPLETE"},
	} {
		if c.view == "F5" && ioFilesUnavailable {
			continue // macOS: no per-file probe to lose anything
		}
		m := liveModel(140, Config{})
		render := func(m Model) string { return ansiRe.ReplaceAllString(views[c.view](m), "") }
		if strings.Contains(render(m), c.want) {
			t.Errorf("%s says %q with nothing lost", c.view, c.want)
		}
		if got := render(one(m, c.v)); !strings.Contains(got, c.want) {
			t.Errorf("%s has no %q:\n%s", c.view, c.want, got)
		}
	}
	// A file's final counts come from the kernel's map: nothing is missing.
	if m := one(liveModel(140, Config{}), collector.IOEBPFSnapshot{RingLost: collector.IORingLost{Closes: 9}}); m.filesLostNote()+m.fsEventsLostNote() != "" {
		t.Error("a lost close is drawn as a loss")
	}
}

func TestLossNotesKeepTheLayout(t *testing.T) {
	m := one(liveModel(0, Config{}), collector.IOEBPFSnapshot{RingLost: collector.IORingLost{Opens: 12, FSEvents: 7}})
	m = one(one(m, collector.NetThroughputSample{DroppedConnections: 9}), collector.LifecycleLost{RingLost: 5})
	for i := 0; i < 80; i++ {
		m.Timeline = append(m.Timeline, collector.TimelineEvent{Category: "io", Message: strings.Repeat("x", 200)})
	}
	for name, view := range map[string]func(Model, int, int) string{
		"F1": renderOverviewView, "F3": renderNetworkView, "F5": renderIOView, "F7": renderTimelineView} {
		for _, s := range [][2]int{{minTerminalWidth, minContentHeight}, {80, 21}, {140, 36}, {200, 60}} {
			quiet := m
			quiet.IOLost, quiet.NetThroughput, quiet.LifecycleLost = collector.IORingLost{}, collector.NetThroughputSample{}, collector.LifecycleLost{}
			out, was := view(m, s[0], s[1]), view(quiet, s[0], s[1])
			if lipgloss.Height(out) != lipgloss.Height(was) || lipgloss.Width(out) != lipgloss.Width(was) {
				t.Errorf("%s at %v: %dx%d, %dx%d without the notes", name, s, lipgloss.Width(out), lipgloss.Height(out), lipgloss.Width(was), lipgloss.Height(was))
			}
		}
	}
}

// What a failed probe lost goes with what it measured.
func TestLossGoesWithItsProbe(t *testing.T) {
	m := one(liveModel(140, Config{}), collector.IOEBPFSnapshot{RingLost: collector.IORingLost{Opens: 12}})
	m = one(m, collector.NetThroughputSample{DroppedConnections: 9})
	for _, p := range []string{collector.SubsystemIO, collector.SubsystemNetwork} {
		m = one(m, collector.ProbeChange{Timestamp: heldAt, Status: collector.ProbeStatus{Name: p, State: collector.ProbeFailed, Detail: "x"}})
	}
	if m.filesLostNote()+m.connsLostNote() != "" {
		t.Errorf("%q %q", m.filesLostNote(), m.connsLostNote())
	}
}

func TestCostAndLossInTheExport(t *testing.T) {
	export := func(m Model) string {
		b, err := json.Marshal(buildSnapshot(m).Data)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	m := liveModel(140, Config{})
	quiet, full := export(m), export(one(one(m, costOf(4, true)), collector.IOEBPFSnapshot{RingLost: collector.IORingLost{Opens: 12}}))
	for _, k := range []string{`"capture_cost"`, `"io_lost"`} {
		if strings.Contains(quiet, k) || !strings.Contains(full, k) {
			t.Errorf("%s: in the empty export %v, in the full one %v", k, strings.Contains(quiet, k), strings.Contains(full, k))
		}
	}
}

// The note takes a row from the body, which is told so, and never the only one.
func TestNoteTakesARow(t *testing.T) {
	for _, c := range []struct{ h, body int }{{5, 4}, {2, 1}, {1, 1}} {
		withNote("lost", 40, c.h, func(h int) string {
			if h != c.body {
				t.Errorf("%d rows: the body was given %d, want %d", c.h, h, c.body)
			}
			return ""
		})
	}
}
