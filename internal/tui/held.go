package tui

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/charmbracelet/lipgloss"

	"github.com/trentas/ptop/pkg/collector"
)

// What held the target back (#329, #330): the lines of the CPU panel that say
// why a process with work to do was not running. Each is there only when it has
// something to say, so a target nobody held back keeps the panel it had.

const (
	trailReadings = 11              // ten steps of a second
	trailMaxStep  = 5 * time.Second // a longer one is a paused display, whose time is no recent second's
)

// trail is the last readings of a cumulative value, oldest first: the change
// over the window is the last less the first.
type trail[T any] struct {
	at   []time.Time
	vals []T
}

// add returns the trail with one more reading. The slices are new each time: a
// Model is copied by value.
func (t trail[T]) add(at time.Time, v T) trail[T] {
	if n := len(t.at); n > 0 {
		if step := at.Sub(t.at[n-1]); step <= 0 || step > trailMaxStep {
			t = trail[T]{}
		}
	}
	from := maxInt(0, len(t.at)-trailReadings+1)
	return trail[T]{at: append(slices.Clone(t.at[from:]), at), vals: append(slices.Clone(t.vals[from:]), v)}
}

// span is the window's first and last readings and the time between them; not ok
// with fewer than two, which measure nothing.
func (t trail[T]) span() (first, last T, d time.Duration, ok bool) {
	n := len(t.vals)
	if n < 2 {
		return first, last, 0, false
	}
	return t.vals[0], t.vals[n-1], t.at[n-1].Sub(t.at[0]), true
}

// step is the last reading against the one before it.
func (t trail[T]) step() trail[T] {
	n := maxInt(0, len(t.vals)-2)
	return trail[T]{at: t.at[n:], vals: t.vals[n:]}
}

// waitsOver is a log2 histogram's change over a trail: how many, how long in
// all, and the bucket of the longest.
type waitsOver struct {
	Count, Ns uint64
	longest   int // -1: none
	buckets   int
	span      time.Duration
}

// histogramOver is not ok when nothing was measured: under two readings, or a
// total that went down, which is another histogram.
func histogramOver(t trail[collector.PauseHistogram]) (waitsOver, bool) {
	a, b, d, ok := t.span()
	if !ok || b.Count < a.Count || b.SumNs < a.SumNs || len(a.Buckets) != len(b.Buckets) {
		return waitsOver{}, false
	}
	w := waitsOver{Count: b.Count - a.Count, Ns: b.SumNs - a.SumNs, longest: -1, buckets: len(b.Buckets), span: d}
	for i := range b.Buckets {
		if b.Buckets[i] > a.Buckets[i] {
			w.longest = i
		}
	}
	return w, true
}

// longestText is the longest wait as its bucket bounds it: a range, never a
// figure nobody measured.
func (w waitsOver) longestText() string {
	switch lo := uint64(1000) << max(w.longest, 0); {
	case w.longest < 0:
		return ""
	case w.longest == 0:
		return "under " + fmtNsShort(2*lo)
	case w.longest == w.buckets-1:
		return fmtNsShort(lo) + " or more"
	default:
		return fmtNsShort(lo) + "–" + fmtNsShort(2*lo)
	}
}

// fmtNsShort is a bucket's bound: a power of two of microseconds, which one
// decimal tells apart and a round unit does not need.
func fmtNsShort(ns uint64) string {
	switch {
	case ns >= 1e9:
		return trimZero(float64(ns)/1e9) + "s"
	case ns >= 1e6:
		return trimZero(float64(ns)/1e6) + "ms"
	}
	return trimZero(float64(ns)/1e3) + "µs"
}

func trimZero(v float64) string {
	if v >= 10 {
		return fmt.Sprintf("%.0f", v)
	}
	return strings.TrimSuffix(fmt.Sprintf("%.1f", v), ".0")
}

// cpuLimit is cpu.max's quota in CPUs; not ok for "max", which is no limit, and
// for a file that was not read.
func cpuLimit(cpuMax string) (float64, bool) {
	f := strings.Fields(cpuMax)
	if len(f) != 2 {
		return 0, false
	}
	quota, err1 := strconv.ParseFloat(f[0], 64)
	period, err2 := strconv.ParseFloat(f[1], 64)
	if err1 != nil || err2 != nil || period <= 0 {
		return 0, false
	}
	return quota / period, true
}

// Below these a figure is on every healthy process, and the line would never
// leave the panel. They choose what is worth a row, and judge nothing.
const (
	showPressurePct = 1.0
	showStealPct    = 1.0
	showRunqShare   = 0.05 // of the window, summed over threads
	showPaceShift   = 0.10
	paceReadings    = 5 // the median of these against the first
)

// heldLine is one line of segments, the most important first: those that do not
// fit are dropped whole, from the end.
type heldLine []string

func (l heldLine) render(w int) string {
	out := ""
	for _, s := range l {
		next := s
		if out != "" {
			next = out + DimStyle.Render(" · ") + s
		}
		if lipgloss.Width(next) > w {
			if out == "" {
				return lipgloss.NewStyle().MaxWidth(w).Render(s)
			}
			break
		}
		out = next
	}
	return out
}

func fmtSpan(d time.Duration) string { return fmt.Sprintf("%.0fs", d.Seconds()) }

// heldLines are the CPU panel's lines for this model, the target's first and
// then the host's and the runtime's.
func (m Model) heldLines() []heldLine {
	var out []heldLine
	for _, l := range []heldLine{m.cgroupLine(), m.hostLine()} {
		if len(l) > 0 {
			out = append(out, l)
		}
	}
	return append(out, m.pauseLines()...)
}

func pressureOver(p *collector.Pressure) (float64, bool) {
	if p == nil || p.Some.Avg10 < showPressurePct {
		return 0, false
	}
	return p.Some.Avg10, true
}

// cgroupLine is what kept the target's threads waiting for a CPU: its limit, the
// queue, and the pressure.
func (m Model) cgroupLine() heldLine {
	var l heldLine
	if last, ok := m.lastHost(); ok {
		if cpus, limited := cpuLimit(last.Limits.CPUMax); limited {
			l = append(l, m.throttleSegments(cpus)...)
		}
	}
	if q, ok := histogramOver(m.RunqTrail); ok && float64(q.Ns) >= showRunqShare*float64(q.span) {
		l = append(l, MutedStyle.Render("waited for a CPU ")+AmberStyle.Render(fmtNs(float64(q.Ns)))+
			MutedStyle.Render(fmt.Sprintf(" in %s (%s waits, longest %s)", fmtSpan(q.span), fmtCount(q.Count), q.longestText())))
	}
	if last, ok := m.lastHost(); ok {
		if p, some := pressureOver(last.Pressure.CPU); some {
			l = append(l, MutedStyle.Render("cpu pressure ")+AmberStyle.Render(fmt.Sprintf("%.0f%%", p)))
		}
	}
	return l
}

func (m Model) lastHost() (collector.HostSample, bool) {
	if n := len(m.HostTrail.vals); n > 0 {
		return m.HostTrail.vals[n-1], true
	}
	return collector.HostSample{}, false
}

// throttleSegments is the limit and what it did over the window. A counter that
// was not read is said not to be: beside a limit, silence reads as "never".
func (m Model) throttleSegments(cpus float64) heldLine {
	limit := MutedStyle.Render("limit ") + BrightStyle.Render(strings.TrimSuffix(strings.TrimRight(fmt.Sprintf("%.2f", cpus), "0"), ".")+" CPU")
	a, b, d, ok := m.HostTrail.span()
	switch {
	case b.Throttling == nil && ok:
		return heldLine{limit, DimStyle.Render("throttling not readable")}
	case !ok || a.Throttling == nil || b.Throttling.NrPeriods < a.Throttling.NrPeriods ||
		b.Throttling.NrThrottled < a.Throttling.NrThrottled || b.Throttling.ThrottledUsec < a.Throttling.ThrottledUsec:
		return heldLine{limit}
	}
	periods, throttled := b.Throttling.NrPeriods-a.Throttling.NrPeriods, b.Throttling.NrThrottled-a.Throttling.NrThrottled
	if throttled == 0 {
		return heldLine{limit, MutedStyle.Render("not throttled in " + fmtSpan(d))}
	}
	lost := b.Throttling.ThrottledUsec - a.Throttling.ThrottledUsec
	return heldLine{RedStyle.Render(fmt.Sprintf("throttled in %.0f%% of periods", 100*float64(throttled)/float64(max(periods, throttled)))) +
		MutedStyle.Render(fmt.Sprintf(", %s in %s", fmtNs(float64(lost)*1000), fmtSpan(d))), limit}
}

// hostLine is the machine's own part, labelled as the machine's.
func (m Model) hostLine() heldLine {
	var l heldLine
	if last, ok := m.lastHost(); ok && last.StealKnown && last.StealPct >= showStealPct {
		l = append(l, MutedStyle.Render("host steal ")+AmberStyle.Render(fmt.Sprintf("%.1f%%", last.StealPct)))
	}
	if r, ok := m.paceRatio(); ok && (r >= 1+showPaceShift || r <= 1-showPaceShift) {
		l = append(l, MutedStyle.Render("host pace ")+AmberStyle.Render(fmt.Sprintf("%.2f×", r))+MutedStyle.Render(" of the first reading"))
	}
	return l
}

// paceRatio is how fast the host runs a fixed piece of work, against the first
// reading of the session: 0.80 is a machine a fifth slower. The median of the
// last readings, since one is a CPU's clock at one instant.
func (m Model) paceRatio() (float64, bool) {
	var ns []float64
	for _, v := range m.HostTrail.vals {
		if v.Pace != nil && v.Pace.LoopNsMedian > 0 {
			ns = append(ns, v.Pace.LoopNsMedian)
		}
	}
	if m.PaceFirstNs <= 0 || len(ns) < paceReadings {
		return 0, false
	}
	ns = slices.Clone(ns[len(ns)-paceReadings:])
	slices.Sort(ns)
	return m.PaceFirstNs / ns[len(ns)/2], true
}

// pauseLines are the runtime's stops. A target that is neither Go nor a JVM has
// none, and the overlay says why; one that is, and whose probe failed, has a
// line that says so: with none it reads as a runtime that never stopped.
func (m Model) pauseLines() []heldLine {
	var out []heldLine
	if n := len(m.GoTrail.vals); n > 0 {
		out = append(out, pauseText("Go stops", m.GoTrail))
	} else if why, failed := m.pauseProbeFailed(collector.SubsystemGoPause); failed && strings.HasPrefix(m.Runtime, "Go ") {
		out = append(out, heldLine{MutedStyle.Render("Go stops ") + DimStyle.Render("not measured: "+why)})
	}
	if m.JVMSeen {
		// A collection lies inside a safepoint: two figures, never a sum.
		safe, gc := pauseText("JVM safepoints", m.JVMSafeTrail), pauseText("JVM collections among them", m.JVMGCTrail)
		if m.JVMSafeOff {
			safe = heldLine{MutedStyle.Render("JVM safepoints ") + DimStyle.Render("not measured")}
			gc = pauseText("JVM collections", m.JVMGCTrail)
		}
		if m.JVMGCOff {
			gc = heldLine{MutedStyle.Render("JVM collections ") + DimStyle.Render("not measured")}
		}
		out = append(out, safe, gc)
	} else if why, failed := m.pauseProbeFailed(collector.SubsystemJVMPause); failed && m.Runtime == "JVM" {
		out = append(out, heldLine{MutedStyle.Render("JVM safepoints ") + DimStyle.Render("not measured: "+why)})
	}
	return out
}

func (m Model) pauseProbeFailed(probe string) (string, bool) {
	st, ok := m.probes[probe]
	return st.Detail, ok && st.State == collector.ProbeFailed
}

func pauseText(name string, t trail[collector.PauseHistogram]) heldLine {
	p, ok := histogramOver(t)
	switch {
	case !ok:
		return heldLine{MutedStyle.Render(name + " …")}
	case p.Count == 0:
		return heldLine{MutedStyle.Render(name + " none in " + fmtSpan(p.span))}
	}
	return heldLine{MutedStyle.Render(name+" ") + BrightStyle.Render(fmtCount(p.Count)) + MutedStyle.Render(" in "+fmtSpan(p.span)+", stopped ") +
		AmberStyle.Render(fmtNs(float64(p.Ns))), MutedStyle.Render("longest " + p.longestText())}
}

// pauseEventShare of a step stopped puts the step on the timeline: 50ms of a
// second is a request somebody waited for.
const pauseEventShare = 0.05

// pauseEvent is the timeline's entry for the last step, if it is worth one.
func pauseEvent(name string, t trail[collector.PauseHistogram], at time.Time) (collector.TimelineEvent, bool) {
	p, ok := histogramOver(t.step())
	if !ok || p.Count == 0 || float64(p.Ns) < pauseEventShare*float64(p.span) {
		return collector.TimelineEvent{}, false
	}
	return collector.TimelineEvent{Timestamp: at, Category: "cpu", Message: fmt.Sprintf("%s stopped every thread for %s in %.1fs: %d stop%s, longest %s",
		name, fmtNs(float64(p.Ns)), p.span.Seconds(), p.Count, plural(int(p.Count)), p.longestText())}, true
}

// applyHost takes a host reading. Another cgroup's counters, or a limit that
// changed, start the window again: the old limit's throttling is not the new
// one's.
func (m Model) applyHost(s collector.HostSample) Model {
	if last, ok := m.lastHost(); ok && (last.Limits.Cgroup != s.Limits.Cgroup || last.Limits.CPUMax != s.Limits.CPUMax) {
		m.HostTrail = trail[collector.HostSample]{}
	}
	m.HostTrail = m.HostTrail.add(s.Timestamp, s)
	if m.PaceFirstNs == 0 && s.Pace != nil {
		m.PaceFirstNs = s.Pace.LoopNsMedian
	}
	return m
}

func (m Model) applyGoPauses(p collector.GoPauses) Model {
	m.GoTrail = m.GoTrail.add(p.Timestamp, collector.PauseHistogram{Count: p.Count, SumNs: p.SumNs, Buckets: p.Buckets})
	if ev, ok := pauseEvent("Go", m.GoTrail, p.Timestamp); ok {
		m = m.addTimeline(ev)
	}
	return m
}

func (m Model) applyJVMPauses(p collector.JVMPauses) Model {
	m.JVMSeen, m.JVMSafeOff, m.JVMGCOff = true, p.Safepoints == nil, p.GC == nil
	event := m.JVMSafeTrail
	if p.Safepoints != nil {
		m.JVMSafeTrail = m.JVMSafeTrail.add(p.Timestamp, *p.Safepoints)
		event = m.JVMSafeTrail
	}
	if p.GC != nil {
		m.JVMGCTrail = m.JVMGCTrail.add(p.Timestamp, *p.GC)
		if p.Safepoints == nil {
			event = m.JVMGCTrail
		}
	}
	if ev, ok := pauseEvent("the JVM", event, p.Timestamp); ok {
		m = m.addTimeline(ev)
	}
	return m
}

// memLimitLine is the cgroup's memory limit and pressure, for the Memory panel;
// empty when there is neither. The limit is the cgroup's, not the process's.
func (m Model) memLimitLine(w int) string {
	last, ok := m.lastHost()
	if !ok {
		return ""
	}
	var parts []string
	if n, err := strconv.ParseUint(last.Limits.MemoryMax, 10, 64); err == nil {
		parts = append(parts, "limit "+fmtBytes(n))
	}
	if p, some := pressureOver(last.Pressure.Memory); some {
		parts = append(parts, fmt.Sprintf("pressure %.0f%%", p))
	}
	if len(parts) == 0 {
		return ""
	}
	return kvLine("cgroup", strings.Join(parts, " · "), ColorAmber, w)
}

// ioPressure is the I/O panel's segment, "" when there is none to say.
func (m Model) ioPressure() string {
	if last, ok := m.lastHost(); ok {
		if p, some := pressureOver(last.Pressure.IO); some {
			return MutedStyle.Render("io pressure ") + AmberStyle.Render(fmt.Sprintf("%.0f%%", p))
		}
	}
	return ""
}

// hostUnread names what the host readings could not say, for the overlay.
func (m Model) hostUnread() string {
	last, ok := m.lastHost()
	if !ok {
		return ""
	}
	var out []string
	for _, x := range []struct {
		name string
		none bool
	}{
		{"throttling", last.Throttling == nil},
		{"pressure", last.Pressure.CPU == nil && last.Pressure.Memory == nil && last.Pressure.IO == nil},
		{"pace", last.Pace == nil},
	} {
		if x.none {
			out = append(out, x.name)
		}
	}
	return strings.Join(out, ", ")
}

// pauseSource is a pause probe's source while it runs, "" otherwise.
func (m Model) pauseSource(probe string) string {
	if st, ok := m.probes[probe]; ok && st.State.Running() {
		return st.Source
	}
	return ""
}

// lastOf is the newest reading of a trail, for the export; nil with none.
func lastOf[T any](t trail[T]) *T {
	if n := len(t.vals); n > 0 {
		return &t.vals[n-1]
	}
	return nil
}
