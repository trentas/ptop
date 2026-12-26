package tui

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/lipgloss"

	"github.com/trentas/ptop/pkg/collector"
)

var heldAt = time.Date(2026, 12, 26, 9, 0, 0, 0, time.Local)

func heldText(m Model) string {
	var out []string
	for _, l := range m.heldLines() {
		out = append(out, ansiRe.ReplaceAllString(l.render(200), ""))
	}
	return strings.Join(out, "\n")
}

// feed sends n readings a second apart through Update, as the bus does.
func feed(m Model, n int, at func(i int) []interface{}) Model {
	for i := 0; i < n; i++ {
		for _, v := range at(i) {
			next, _ := m.Update(busMsg(v))
			m = next.(Model)
		}
	}
	return m
}

func sec(i int) time.Time { return heldAt.Add(time.Duration(i) * time.Second) }

// A burner capped at 20%: ten periods a second, each throttled for 80ms.
func capped(i int) collector.HostSample {
	n := uint64(1000 + 10*i)
	return collector.HostSample{Timestamp: sec(i), Limits: collector.CgroupLimits{Cgroup: "/a", CPUMax: "20000 100000"},
		Throttling: &collector.CPUThrottling{NrPeriods: n, NrThrottled: n - 100, ThrottledUsec: n * 80_000}}
}

func TestThrottlingIsTheWindows(t *testing.T) {
	m := feed(Model{}, 30, func(i int) []interface{} { return []interface{}{capped(i)} })
	if got, want := heldText(m), "throttled in 100% of periods, 8.00s in 10s · limit 0.2 CPU"; got != want {
		t.Errorf("capped = %q, want %q", got, want)
	}

	// Lifted: nothing to say at the next reading, not ten seconds later.
	lifted := capped(30)
	lifted.Limits.CPUMax = "max 100000"
	if got := heldText(feed(m, 1, func(int) []interface{} { return []interface{}{lifted} })); got != "" {
		t.Errorf("lifted = %q", got)
	}
	// Raised, the old limit's throttling is not the new one's.
	raised := capped(30)
	raised.Limits.CPUMax = "200000 100000"
	m = feed(m, 1, func(int) []interface{} { return []interface{}{raised} })
	if got := heldText(m); got != "limit 2 CPU" {
		t.Errorf("raised, before a second reading = %q", got)
	}
	raised.Timestamp = sec(31)
	m = feed(m, 1, func(int) []interface{} { return []interface{}{raised} })
	if got := heldText(m); got != "limit 2 CPU · not throttled in 1s" {
		t.Errorf("raised = %q", got)
	}
}

func TestThrottlingNotReadable(t *testing.T) {
	m := feed(Model{}, 3, func(i int) []interface{} {
		s := capped(i)
		s.Throttling = nil
		return []interface{}{s}
	})
	if got := heldText(m); got != "limit 0.2 CPU · throttling not readable" {
		t.Errorf("= %q", got)
	}
	if got := m.hostUnread(); got != "throttling, pressure, pace" {
		t.Errorf("the overlay says %q", got)
	}
}

// With no limit and nothing held, the panel is the one it was.
func TestNothingHeldSaysNothing(t *testing.T) {
	quiet := func(i int) []interface{} {
		return []interface{}{
			collector.HostSample{Timestamp: sec(i), StealKnown: i > 0, StealPct: 0.4, Limits: collector.CgroupLimits{CPUMax: "max 100000"},
				Throttling: &collector.CPUThrottling{}, Pressure: collector.CgroupPressure{CPU: &collector.Pressure{}},
				Pace: &collector.HostPace{LoopNsMedian: 16000 + float64(i%2)*500}},
			collector.RunqLatency{Timestamp: sec(i), Buckets: []uint64{uint64(i), 0}, Count: uint64(i), SumNs: uint64(i) * 1000},
		}
	}
	m := feed(Model{}, 20, quiet)
	if got := heldText(m); got != "" {
		t.Errorf("= %q", got)
	}
	if m.memLimitLine(60) != "" || m.ioPressure() != "" {
		t.Errorf("memory %q, io %q", m.memLimitLine(60), m.ioPressure())
	}
}

func TestHeldFigures(t *testing.T) {
	stall := func(pct float64) *collector.Pressure {
		return &collector.Pressure{Some: collector.PressureStall{Avg10: pct}}
	}
	m := feed(Model{}, 20, func(i int) []interface{} {
		pace := 16000.0
		if i >= 10 {
			pace = 20000
		}
		n := uint64(i) * 100
		return []interface{}{
			collector.HostSample{Timestamp: sec(i), StealKnown: true, StealPct: 7.25, Pace: &collector.HostPace{LoopNsMedian: pace},
				Limits:   collector.CgroupLimits{MemoryMax: "536870912"},
				Pressure: collector.CgroupPressure{CPU: stall(31), Memory: stall(4), IO: stall(9)}},
			collector.RunqLatency{Timestamp: sec(i), Buckets: []uint64{0, 0, n, 0}, Count: n, SumNs: n * 6e6},
		}
	})
	want := "waited for a CPU 6.00s in 10s (1.0k waits, longest 4µs–8µs) · cpu pressure 31%\nhost steal 7.2% · host pace 0.80× of the first reading"
	if got := heldText(m); got != want {
		t.Errorf("= %q\nwant %q", got, want)
	}
	if got := ansiRe.ReplaceAllString(m.memLimitLine(40), ""); !strings.Contains(got, "limit 512.0MB · pressure 4%") {
		t.Errorf("memory = %q", got)
	}
	if got := ansiRe.ReplaceAllString(m.ioPressure(), ""); got != "io pressure 9%" {
		t.Errorf("io = %q", got)
	}
	// The first sample has no steal to say.
	if got := heldText(feed(Model{}, 1, func(int) []interface{} {
		return []interface{}{collector.HostSample{Timestamp: heldAt, StealPct: 50}}
	})); got != "" {
		t.Errorf("a steal nobody knows = %q", got)
	}
}

// goPauses is two collections a second of 100µs a stop, and at 15s one of 200ms.
func goPauses(i int) collector.GoPauses {
	p := collector.GoPauses{Timestamp: sec(i), Count: uint64(4 * i), SumNs: uint64(4*i) * 100_000, Buckets: make([]uint64, 24)}
	p.Buckets[6] = uint64(4 * i)
	if i >= 15 {
		p.Count, p.SumNs = p.Count+1, p.SumNs+200e6
		p.Buckets[17]++
	}
	return p
}

func TestGoPauses(t *testing.T) {
	m := feed(Model{}, 15, func(i int) []interface{} { return []interface{}{goPauses(i)} })
	if got, want := heldText(m), "Go stops 40 in 10s, stopped 4.0ms · longest 64µs–128µs"; got != want {
		t.Errorf("= %q, want %q", got, want)
	}
	if len(m.Timeline) != 0 {
		t.Errorf("a short stop is on the timeline: %v", m.Timeline)
	}
	m = feed(m, 5, func(i int) []interface{} { return []interface{}{goPauses(15 + i)} })
	if got, want := heldText(m), "Go stops 41 in 10s, stopped 204.0ms · longest 131ms–262ms"; got != want {
		t.Errorf("= %q, want %q", got, want)
	}
	if len(m.Timeline) != 1 || m.Timeline[0].Message != "Go stopped every thread for 200.4ms in 1.0s: 5 stops, longest 131ms–262ms" ||
		!m.Timeline[0].Timestamp.Equal(sec(15)) {
		t.Errorf("timeline = %+v", m.Timeline)
	}
	// Ten seconds on, the window has forgotten it.
	m = feed(m, 8, func(i int) []interface{} { return []interface{}{goPauses(20 + i)} })
	if got := heldText(m); !strings.Contains(got, "longest 64µs–128µs") {
		t.Errorf("after it left the window = %q", got)
	}
	idle := feed(Model{}, 5, func(i int) []interface{} {
		return []interface{}{collector.GoPauses{Timestamp: sec(i), Buckets: make([]uint64, 24)}}
	})
	if got := heldText(idle); got != "Go stops none in 4s" {
		t.Errorf("a Go target that did not stop = %q", got)
	}
}

func TestJVMPausesAreTwoFigures(t *testing.T) {
	hist := func(n, ns uint64) *collector.PauseHistogram {
		b := make([]uint64, 24)
		b[12] = n
		return &collector.PauseHistogram{Count: n, SumNs: n * ns, Buckets: b}
	}
	m := feed(Model{}, 11, func(i int) []interface{} {
		return []interface{}{collector.JVMPauses{Timestamp: sec(i), Safepoints: hist(uint64(3*i), 5e6), GC: hist(uint64(i), 4e6)}}
	})
	want := "JVM safepoints 30 in 10s, stopped 150.0ms · longest 4.1ms–8.2ms\nJVM collections among them 10 in 10s, stopped 40.0ms · longest 4.1ms–8.2ms"
	if got := heldText(m); got != want {
		t.Errorf("= %q\nwant %q", got, want)
	}
	m = feed(Model{}, 2, func(i int) []interface{} {
		return []interface{}{collector.JVMPauses{Timestamp: sec(i), GC: hist(uint64(i), 4e6)}}
	})
	if got := heldText(m); got != "JVM safepoints not measured\nJVM collections 1 in 1s, stopped 4.0ms · longest 4.1ms–8.2ms" {
		t.Errorf("one lane = %q", got)
	}
}

// A runtime whose stops could not be measured is not one that never stopped, and
// a target of another kind has no line at all.
func TestPausesNotMeasured(t *testing.T) {
	probe := func(name string, st collector.ProbeState, why string) map[string]collector.ProbeStatus {
		return map[string]collector.ProbeStatus{name: {Name: name, State: st, Detail: why}}
	}
	for _, c := range []struct {
		m    Model
		want string
	}{
		{Model{Runtime: "JVM", probes: probe(collector.SubsystemJVMPause, collector.ProbeFailed, "libjvm.so has no symbols")}, "JVM safepoints not measured: libjvm.so has no symbols"},
		{Model{Runtime: "Go 1.25", probes: probe(collector.SubsystemGoPause, collector.ProbeFailed, "needs CAP_BPF")}, "Go stops not measured: needs CAP_BPF"},
		{Model{Runtime: "Python", probes: probe(collector.SubsystemGoPause, collector.ProbeFailed, "needs CAP_BPF")}, ""},
		{Model{Runtime: "Python", probes: probe(collector.SubsystemGoPause, collector.ProbeUnsupported, "the target is not a Go program")}, ""},
	} {
		if got := heldText(c.m); got != c.want {
			t.Errorf("%s: %q, want %q", c.m.Runtime, got, c.want)
		}
	}
}

// A display that was paused does not show the pause as one second.
func TestTrailStartsAgainAfterAGap(t *testing.T) {
	m := feed(Model{}, 5, func(i int) []interface{} { return []interface{}{goPauses(i)} })
	late := goPauses(15)
	late.Timestamp = sec(60)
	m = feed(m, 1, func(int) []interface{} { return []interface{}{late} })
	if got := heldText(m); got != "Go stops …" || len(m.Timeline) != 0 {
		t.Errorf("= %q, timeline %v", got, m.Timeline)
	}
}

func TestHeldLinesFit(t *testing.T) {
	m := NewModel(Config{FPS: 5}) // the demo has every line but the JVM's
	for w := minTerminalWidth; w <= 200; w += 7 {
		for h := minContentHeight; h <= 60; h += 9 {
			out := renderOverviewView(m, w, h)
			if got := lipgloss.Height(out); got > h {
				t.Errorf("%dx%d: %d rows", w, h, got)
			}
			for _, l := range strings.Split(out, "\n") {
				if got := lipgloss.Width(l); got > w {
					t.Fatalf("%dx%d: a row %d wide", w, h, got)
				}
			}
		}
	}
	for w := 1; w < 120; w++ {
		for _, l := range m.heldLines() {
			if got := l.render(w); lipgloss.Width(got) > w || strings.Contains(got, "\n") {
				t.Fatalf("at %d: %q", w, got)
			}
		}
	}
}

func TestHeldInTheExport(t *testing.T) {
	m := feed(Model{}, 3, func(i int) []interface{} { return []interface{}{capped(i), goPauses(i)} })
	b, err := json.Marshal(buildSnapshot(m).Data)
	if err != nil {
		t.Fatal(err)
	}
	for want, there := range map[string]bool{
		`"host":{`: true, `"CPUMax":"20000 100000"`: true, fmt.Sprintf(`"go_pauses":{"Count":%d`, 8): true,
		`"jvm_safepoints"`: false, `"runq_latency"`: false,
	} {
		if strings.Contains(string(b), want) != there {
			t.Errorf("%s in the export: %v, want %v", want, !there, there)
		}
	}
}

// A box with no room for a body is its title and its border, not the whole body.
func TestPanelIsNeverTallerThanAsked(t *testing.T) {
	for h := 3; h < 8; h++ {
		if got := lipgloss.Height(Panel("T", strings.Repeat("row\n", 20), 30, h)); got != h {
			t.Errorf("%d rows asked, %d drawn", h, got)
		}
	}
}
