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

var waitsAt = time.Date(2026, 12, 26, 9, 0, 0, 0, time.Local)

// hungWaits is a deadlock, a queue behind a stuck read, an idle pool that has
// waited longer than either, and a connection with no reply.
func hungWaits() collector.Waits {
	at := func(fn string) []collector.WaitFrame {
		return []collector.WaitFrame{{Func: "__lll_lock_wait", Module: "/usr/lib/libc.so.6"}, {Func: fn, File: "/src/db.c", Line: 42, Module: "app"}}
	}
	peer := collector.WaitSocket{Remote: "10.0.0.5:5432", Retransmits: 3}
	return collector.Waits{
		Timestamp: waitsAt, ThresholdNs: 5e9, Threads: 12, BlockedTotal: 6,
		Blocked: []collector.BlockedThread{
			{TID: 30, Name: "pool", WaitedNs: 900e9, SinceAttach: true, Kind: collector.WaitKindCondition, Syscall: "futex", LockID: 4},
			{TID: 10, Name: "a", WaitedNs: 60e9, Kind: collector.WaitKindLock, LockID: 1, Stack: at("take_b")},
			{TID: 11, Name: "b", WaitedNs: 60e9, Kind: collector.WaitKindLock, LockID: 2, Stack: at("take_a")},
			{TID: 20, Name: "holder", WaitedNs: 12e9, Kind: collector.WaitKindSocket, Syscall: "read", Direction: "read", Socket: &peer, Stack: at("query")},
			{TID: 21, Name: "w1", WaitedNs: 11e9, Kind: collector.WaitKindLock, LockID: 3},
			{TID: 22, Name: "w2", WaitedNs: 6e9, Kind: collector.WaitKindFutexUnclassified, LockID: 5},
		},
		Locks: []collector.WaitLock{
			{ID: 1, OwnerTID: 11}, {ID: 2, OwnerTID: 10}, {ID: 3, OwnerTID: 20},
			{ID: 4, Unknown: collector.OwnerNotALock}, {ID: 5, Unknown: collector.OwnerNotRecognized},
		}, LocksTotal: 5,
		Cycles:  []collector.WaitCycle{{Edges: []collector.WaitEdge{{TID: 10, Name: "a", OwnerTID: 11}, {TID: 11, Name: "b", OwnerTID: 10}}}},
		Roots:   []collector.RootWait{{TID: 20, Name: "holder", Kind: collector.WaitKindSocket, Syscall: "read", WaitedNs: 12e9, Behind: 1}},
		Pending: []collector.PendingConnection{{Kind: collector.PendingSentWithoutReply, Acknowledged: true, WaitedNs: 12e9, Socket: peer, Threads: []int{20}}}, PendingTotal: 1,
		Coverage: collector.WaitsCoverage{MemoryReadable: true, SocketsRead: true},
	}
}

func blockedText(v collector.Waits, w, h int) string {
	return ansiRe.ReplaceAllString(renderBlocked(buildBlocked(Model{Waits: &v}, w), w, h), "")
}

func TestBlockedNamesWaitsAndOwners(t *testing.T) {
	out := blockedText(hungWaits(), 110, 20)
	if first := strings.Split(out, "\n")[0]; first != "deadlock: a(10) → b(11) → a(10)" {
		t.Errorf("the deadlock is not first: %q", first)
	}
	for row, want := range map[string]string{
		"6 of 12 threads": "asleep for 5s or more · 09:00:00",
		"behind holder":   "1 thread behind holder(20): socket 12.0s, read 10.0.0.5:5432 · query (db.c:42)",
		"a(10)  ":         "held by b(11) · take_b (db.c:42)",
		"w1(21)":          "held by holder(20)",
		"w2(22)":          "owner unknown: lock not recognized",
		"pool(30)":        "≥15m00s",
		"conn ":           "conn 10.0.0.5:5432: sent, no reply for 12.0s · 3 retransmits · holder(20)",
	} {
		if line := lineWith(out, row); !strings.Contains(line, want) {
			t.Errorf("%q = %q, want %q", row, line, want)
		}
	}
	// The pool waited longest and is the least news. It names no owner: a
	// condition has none, and that is not a fault.
	if strings.Index(out, "pool(30)") < strings.Index(out, "w2(22)") {
		t.Errorf("the idle pool is above the stuck threads:\n%s", out)
	}
	if line := lineWith(out, "pool(30)"); strings.Contains(line, "owner") {
		t.Errorf("a condition reads as a lock: %q", line)
	}
}

// An idle process is not a problem, and what could not be read is not an
// all-clear.
func TestBlockedCoverage(t *testing.T) {
	ok := collector.Waits{Timestamp: waitsAt, ThresholdNs: 5e9, Threads: 3, Coverage: collector.WaitsCoverage{MemoryReadable: true, SocketsRead: true}}
	if out := blockedText(ok, 100, 5); out != "✓ no thread asleep for 5s or more · 09:00:00" {
		t.Errorf("nothing blocked = %q", out)
	}
	blind := hungWaits()
	blind.Cycles = nil
	blind.Coverage = collector.WaitsCoverage{MemoryError: "permission denied", SocketsError: "needs kernel 6.1"}
	out := blockedText(blind, 160, 20)
	for _, want := range []string{"a deadlock would not show: permission denied", "connections not read: needs kernel 6.1"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q:\n%s", want, out)
		}
	}
	m := Model{probes: map[string]collector.ProbeStatus{collector.SubsystemWaits: {Name: collector.SubsystemWaits, State: collector.ProbeFailed, Detail: "needs CAP_BPF"}}}
	if _, panel := blockedPanel(m, 80, 30); !strings.Contains(panel, "needs CAP_BPF") || strings.Contains(panel, "✓") {
		t.Errorf("no source:\n%s", panel)
	}
	m.waitsSource = "eBPF"
	if _, panel := blockedPanel(m, 80, 30); strings.Contains(panel, "✓") || !strings.Contains(panel, "waiting for a reading") {
		t.Errorf("before the first reading:\n%s", panel)
	}
}

// Whatever the room, the deadlock stays, nothing overflows, and every row left
// out is counted.
func TestBlockedCuts(t *testing.T) {
	v := hungWaits()
	v.BlockedTotal, v.PendingTotal = 200, 9 // the collector's own cut
	for h := 1; h <= 20; h++ {
		out := blockedText(v, 90, h)
		if n := strings.Count(out, "\n") + 1; n > h {
			t.Fatalf("h=%d: %d rows", h, n)
		}
		if !strings.Contains(out, "deadlock:") {
			t.Errorf("h=%d: the deadlock is gone:\n%s", h, out)
		}
		if h < 2 {
			continue
		}
		threads := 0
		for _, n := range []string{"pool(30) ", "a(10) ", "b(11) ", "holder(20) ", "w1(21) ", "w2(22) "} {
			for _, l := range strings.Split(out, "\n") {
				if strings.HasPrefix(l, n) {
					threads++
				}
			}
		}
		if want := fmt.Sprintf("%d more threads", 200-threads); !strings.Contains(out, want) {
			t.Errorf("h=%d: want %q:\n%s", h, want, out)
		}
	}
	for w := 31; w <= 140; w++ {
		for _, l := range strings.Split(blockedText(v, w, 20), "\n") {
			if lipgloss.Width(l) > w {
				t.Fatalf("w=%d: %d columns: %q", w, lipgloss.Width(l), l)
			}
		}
	}
}

func offReading(sec int, sleepNs, netNs uint64) collector.OffCPU {
	return collector.OffCPU{
		Timestamp: waitsAt.Add(time.Duration(sec) * time.Second), Threads: 2, TotalSites: 2,
		Reasons: []collector.OffCPUReasonStat{
			{Reason: collector.OffCPUNet, Count: netNs / 1e8, SumNs: netNs},
			{Reason: collector.OffCPUSleep, Count: sleepNs / 1e8, SumNs: sleepNs}},
		Sites: []collector.OffCPUSite{
			{Reason: collector.OffCPUSleep, Syscall: "clock_nanosleep", Func: "pace", File: "/s/a.c", Line: 7, SumNs: sleepNs},
			{Reason: collector.OffCPUNet, Syscall: "read", FDClass: "socket", Func: "fetch", File: "/s/a.c", Line: 9, SumNs: netNs}},
	}
}

func withOffCPU(rs ...collector.OffCPU) Model {
	m := NewModel(Config{PID: 1, FPS: 5, NoEBPF: true})
	m.probes, m.offCPUSource = nil, "eBPF"
	for _, r := range rs {
		next, _ := m.Update(OffCPUMsg(r))
		m = next.(Model)
	}
	return m
}

// The panel is the window's time, in the planted proportion, and not the total
// since the attach.
func TestOffCPUWindowDiffs(t *testing.T) {
	const base = 3600e9
	var rs []collector.OffCPU
	for i := 0; i <= 4; i++ {
		rs = append(rs, offReading(i, base+uint64(i)*750e6, base+uint64(i)*250e6))
	}
	s := withOffCPU(rs...).OffCPUWin.fold()
	if s.Span != 4*time.Second || s.Total != 4e9 {
		t.Fatalf("span %v total %d, want 4s and 4e9", s.Span, s.Total)
	}
	out := ansiRe.ReplaceAllString(renderOffCPU(s, 70, 12), "")
	for row, want := range map[string][]string{
		"asleep in":  {"4.00s asleep in 4s · 2 threads"},
		"sleep  ":    {"3.00s", "75%", "×30"},
		"net  ":      {"1.00s", "25%", "×10"},
		"pace (a.c:": {"clock_nanosleep", "3.00s"},
		"fetch (a.c": {"read socket", "1.00s"},
	} {
		for _, w := range want {
			if line := lineWith(out, row); !strings.Contains(line, w) {
				t.Errorf("%q = %q, want %q", row, line, w)
			}
		}
	}
	// It keeps the last steps only.
	for i := 5; i <= 30; i++ {
		rs = append(rs, offReading(i, base+uint64(i)*750e6, base+uint64(i)*250e6))
	}
	if s := withOffCPU(rs...).OffCPUWin.fold(); s.Span != offCPUWindowSteps*time.Second || s.Total != offCPUWindowSteps*1e9 {
		t.Errorf("after 30 readings: span %v total %d", s.Span, s.Total)
	}
}

// The time that passed while the display was paused is not shown as if it had
// just happened, and one reading is no window.
func TestOffCPUPauseIsNoSpike(t *testing.T) {
	m := withOffCPU(offReading(0, 0, 0), offReading(1, 1e9, 0), offReading(601, 601e9, 0))
	if out := renderOffCPU(m.OffCPUWin.fold(), 60, 8); !strings.Contains(out, "waiting for two readings") {
		t.Errorf("after a pause:\n%s", out)
	}
	next, _ := m.Update(OffCPUMsg(offReading(602, 602e9, 0)))
	if s := next.(Model).OffCPUWin.fold(); s.Total != 1e9 || s.Span != time.Second {
		t.Errorf("after the pause: %d in %v, want 1e9 in 1s", s.Total, s.Span)
	}
}

// A total that dips for one reading does not lose or double time, and a site
// that enters a cut list does not bring its whole past with it.
func TestOffCPUWindowDipsAndCuts(t *testing.T) {
	s := withOffCPU(offReading(0, 10e9, 0), offReading(1, 4e9, 0)).OffCPUWin.fold()
	if s.Total != 0 {
		t.Errorf("at a dip: %d, want 0", s.Total)
	}
	s = withOffCPU(offReading(0, 10e9, 0), offReading(1, 4e9, 0), offReading(2, 12e9, 0)).OffCPUWin.fold()
	if s.Total != 2e9 {
		t.Errorf("across a dip: %d, want 2e9", s.Total)
	}

	cut := func(sec int, sites ...collector.OffCPUSite) collector.OffCPU {
		r := offReading(sec, uint64(100+sec)*1e9, 0)
		r.Sites, r.TotalSites = sites, 9
		return r
	}
	a := collector.OffCPUSite{Reason: collector.OffCPUSleep, Func: "a", SumNs: 50e9}
	b := collector.OffCPUSite{Reason: collector.OffCPUSleep, Func: "b", SumNs: 40e9}
	s = withOffCPU(cut(0, a), cut(1, a, b)).OffCPUWin.fold()
	if len(s.Sites) != 0 || s.Unlisted != 1e9 {
		t.Errorf("sites %+v, unlisted %d: want none, and the 1e9 said to be unlisted", s.Sites, s.Unlisted)
	}
	if out := renderOffCPU(s, 60, 8); !strings.Contains(out, "1.00s in places not listed") {
		t.Errorf("the cut is not said:\n%s", out)
	}
}

func TestOffCPUSaysWhatItCannot(t *testing.T) {
	end := offReading(1, 4e9, 0)
	end.Reasons[1].SinceAttachNs = 1e9
	end.Reasons = append(end.Reasons, collector.OffCPUReasonStat{Reason: collector.OffCPULock, Count: 3, SumNs: 2e9})
	end.StackLostNs, end.Partial = 5e8, true
	out := renderOffCPU(withOffCPU(offReading(0, 0, 0), end).OffCPUWin.fold(), 70, 14)
	for _, want := range []string{"1.00s of it since before the attach: no count, no site", "500.0ms with its stack lost", "lock sites: see the lock graph"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q:\n%s", want, out)
		}
	}
	m := Model{probes: map[string]collector.ProbeStatus{collector.SubsystemOffCPU: {Name: collector.SubsystemOffCPU, State: collector.ProbeDisabled, Detail: "--disable offcpu"}}}
	if _, panel := offCPUPanel(m, 60, 30); !strings.Contains(panel, "--disable offcpu") {
		t.Errorf("no source:\n%s", panel)
	}
}

// F4 fills its box at every size, no row of its panels is wider than it was
// given, and the parts that matter at the smallest one are there.
func TestThreadsViewFits(t *testing.T) {
	v := hungWaits()
	m := withOffCPU(offReading(0, 0, 0), offReading(1, 3e9, 1e9))
	m.Waits, m.threadsSource, m.usingMockThreads = &v, "eBPF", false // macOS lets nobody read process 1
	for i := 0; i < 12; i++ {
		m.Threads = append(m.Threads, collector.ThreadInfo{TID: i, Name: fmt.Sprintf("thread-%02d", i), State: "blocked", Waiting: "futex_wait_queue"})
		m.LockGraph = append(m.LockGraph, collector.LockEntry{UAddr: uint64(i), Func: strings.Repeat("f", 40), WaitDelta: 7})
	}
	for _, w := range []int{50, 60, 80, 100, 160} {
		for h := minContentHeight; h <= 50; h++ {
			out := renderThreadsView(m, w, h)
			if gh, gw := lipgloss.Height(out), lipgloss.Width(out); gh != h || gw != w {
				t.Fatalf("%dx%d rendered %dx%d", w, h, gw, gh)
			}
			for _, want := range []string{"deadlock:", "thread-00"} {
				if !strings.Contains(out, want) {
					t.Fatalf("%dx%d: no %q:\n%s", w, h, want, out)
				}
			}
		}
	}
	s := m.OffCPUWin.fold()
	for w := 15; w <= 120; w++ {
		for h := 1; h <= 14; h++ {
			got := renderOffCPU(s, w, h)
			if lipgloss.Width(got) > w || lipgloss.Height(got) > h {
				t.Fatalf("off-cpu %dx%d rendered %dx%d", w, h, lipgloss.Width(got), lipgloss.Height(got))
			}
		}
	}
	for w := 31; w <= 140; w++ {
		if got := lipgloss.Width(renderThreadTable(m.Threads, true, w, 10)); got > w {
			t.Fatalf("thread table at w=%d is %d wide", w, got)
		}
	}
}

// The reading a live hang gave: lock waits all older than the attach. They are
// in one bucket and not two, so the time no site holds is still said, and
// nobody is sent to a lock graph that saw none of them.
func TestOffCPUOldLockWaits(t *testing.T) {
	end := offReading(1, 4e9, 0)
	end.Sites = end.Sites[:1]
	end.Sites[0].SumNs = 3e9
	end.Reasons = append(end.Reasons, collector.OffCPUReasonStat{Reason: collector.OffCPULock, SumNs: 7e9, SinceAttachNs: 7e9})
	s := withOffCPU(offReading(0, 0, 0), end).OffCPUWin.fold()
	if s.Total != 11e9 || s.SinceNs != 7e9 || s.LockNs != 0 || s.Unlisted != 1e9 {
		t.Errorf("total %d since %d lock %d unlisted %d, want 11e9 7e9 0 1e9", s.Total, s.SinceNs, s.LockNs, s.Unlisted)
	}
	if out := renderOffCPU(s, 60, 14); strings.Contains(out, "lock graph") {
		t.Errorf("points to the lock graph:\n%s", out)
	}

	if locksUnavailable {
		return
	}
	v := hungWaits()
	m := Model{locksSource: "eBPF", Waits: &v}
	if out := renderLockGraph(m, 80, 3); strings.Contains(out, "no contention") || !strings.Contains(out, "Blocked Now") {
		t.Errorf("a deadlock beside:\n%s", out)
	}
	if m.Waits = nil; !strings.Contains(renderLockGraph(m, 80, 3), "no contention detected") {
		t.Error("an empty lock graph no longer says so")
	}
}

func TestBlockedAndOffCPULifecycle(t *testing.T) {
	m := withOffCPU(offReading(0, 0, 0), offReading(1, 1e9, 0))
	next, _ := m.Update(busMsg(hungWaits()))
	m = next.(Model)
	b, err := json.Marshal(buildSnapshot(m))
	if err != nil || !strings.Contains(string(b), `"waits":{`) || !strings.Contains(string(b), `"off_cpu":{`) {
		t.Errorf("the export lacks a reading (%v)", err)
	}
	for _, name := range []string{collector.SubsystemWaits, collector.SubsystemOffCPU} {
		m = m.applyProbeChange(collector.ProbeChange{Status: collector.ProbeStatus{Name: name, State: collector.ProbeFailed, Detail: "gone"}})
	}
	if m.Waits != nil || m.OffCPU != nil || len(m.OffCPUWin.steps) != 0 {
		t.Error("a failed probe left its readings on screen")
	}
}
