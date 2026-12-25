package node

import (
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/trentas/ptop/internal/bpf"
	pb "github.com/trentas/ptop/pkg/streampb"
)

const (
	soft = pb.NodeShedReason_NODE_SHED_REASON_BUDGET
	hard = pb.NodeShedReason_NODE_SHED_REASON_HARD_STOP
)

// drive runs a governor for a time, a reading a second, against a load that
// says what each level would cost at each second.
type move struct {
	at, level int
	why       pb.NodeShedReason
}

func drive(g *governor, seconds int, load func(sec, level int) float64) (moves []move, spent float64) {
	start := time.Unix(0, 0)
	for s := 1; s <= seconds; s++ {
		pct := load(s, g.level)
		spent += pct
		was := g.level
		if level, why := g.observe(start.Add(time.Duration(s)*time.Second), pct, time.Second); level != was {
			moves = append(moves, move{s, level, why})
		}
	}
	return moves, spent / float64(seconds)
}

func testGovernor() *governor {
	return newGovernor(Budget{MaxCPUPct: 5}.withDefaults(), 3, 2, time.Unix(0, 0))
}

func TestUnderTheBudgetNothingIsShed(t *testing.T) {
	burst := func(s, _ int) float64 { // two seconds of eight times the budget, a minute
		if s%60 < 2 {
			return 20
		}
		return 2
	}
	if moves, _ := drive(testGovernor(), 3600, burst); len(moves) != 0 {
		t.Errorf("%v", moves)
	}
}

func TestOverTheBudgetUnitsGoInOrder(t *testing.T) {
	// 8% whatever is shed: over the budget, under the hard stop.
	moves, _ := drive(testGovernor(), 60, func(int, int) float64 { return 8 })
	want := []move{{17, 1, soft}, {34, 2, soft}, {51, 3, soft}}
	if len(moves) != len(want) {
		t.Fatalf("%v, want %v", moves, want)
	}
	for i := range want {
		if moves[i] != want[i] {
			t.Errorf("%v, want %v", moves, want)
		}
	}
}

func TestHardStopKeepsTheExecsAndRecovers(t *testing.T) {
	// A minute at over twice the budget, which shedding connections ends.
	moves, _ := drive(testGovernor(), 600, func(s, level int) float64 {
		if s <= 60 && level < 1 {
			return 12
		}
		return 1
	})
	if len(moves) != 3 || moves[0] != (move{3, 2, hard}) || moves[2].level != 0 {
		t.Fatalf("%v: want everything but the execs off at 3s, and back one at a time", moves)
	}
	if moves[1].at < 33 {
		t.Errorf("back after %ds, before the cooldown", moves[1].at-3)
	}
}

func TestHardStopTakesTheExecsWhenTheyAreTheCost(t *testing.T) {
	moves, _ := drive(testGovernor(), 10, func(_, level int) float64 {
		if level < 3 {
			return 12
		}
		return 0.1
	})
	if len(moves) != 2 || moves[1] != (move{6, 3, hard}) {
		t.Errorf("%v", moves)
	}
}

// One reading past the whole burst sheds the first unit at once, and no more.
func TestAFloodShedsOneUnitAtOnce(t *testing.T) {
	moves, _ := drive(testGovernor(), 30, func(_, level int) float64 {
		if level == 0 {
			return 300
		}
		return 1
	})
	if len(moves) != 1 || moves[0] != (move{1, 1, soft}) {
		t.Errorf("%v", moves)
	}
}

// A load that never stops is met again each time a unit comes back. The
// average still has to hold, and the units must not flap.
func TestAHostileLoadStaysWithinTheBudgetAndDoesNotFlap(t *testing.T) {
	for name, load := range map[string]func(s, level int) float64{
		"a flood that never ends": func(_, level int) float64 {
			if level == 0 {
				return 60
			}
			return 0.5
		},
		"one that swings about the limit every 20s": func(s, level int) float64 {
			if level > 0 || s/20%2 == 0 {
				return 1
			}
			return 9
		},
		"one that comes as soon as it is watched for": func(s, level int) float64 {
			if level == 0 && s%7 < 4 {
				return 25
			}
			return 1
		},
	} {
		moves, avg := drive(testGovernor(), 3600, load)
		if avg > 5 {
			t.Errorf("%s: %.1f%% over the hour, budget 5%%", name, avg)
		}
		if len(moves) == 0 || len(moves) > 40 {
			t.Errorf("%s: %d moves in an hour", name, len(moves))
		}
	}
}

func TestAUnitThatStaysOnForgetsItsBackoff(t *testing.T) {
	g := testGovernor()
	flood := func(s, level int) float64 {
		if level == 0 && (s < 200 || s > 3000) {
			return 60
		}
		return 0.5
	}
	drive(g, 3010, flood)
	if g.off != g.Cooldown {
		t.Errorf("off for %v after half an hour of quiet, want %v", g.off, g.Cooldown)
	}
}

func TestSmallerRing(t *testing.T) {
	const mb = 1 << 20
	for _, c := range []struct {
		ring         int
		used, budget uint64
		want         int
	}{
		{64 * mb, 100 * mb, 160 * mb, 64 * mb},
		{64 * mb, 170 * mb, 160 * mb, 56 * mb},
		{64 * mb, 900 * mb, 160 * mb, 48 * mb},
		{MinRingBytes, 900 * mb, 160 * mb, MinRingBytes},
	} {
		if got := smallerRing(c.ring, c.used, c.budget); got != c.want {
			t.Errorf("%d MiB at %d of %d: %d, want %d", c.ring/mb, c.used/mb, c.budget/mb, got, c.want)
		}
	}
	r := ring{maxBytes: 1 * mb, maxAge: time.Hour}
	for i := range 5000 {
		r.add(time.Unix(int64(i), 0), make([]byte, 200))
	}
	r.resize(mb / 4)
	at, _ := held(&r)
	if r.bytes > mb/4 || len(at) == 0 || !at[0].Equal(r.since.Add(time.Second)) {
		t.Errorf("%d bytes, %d held, covering from %v", r.bytes, len(at), r.since)
	}
}

// What was not watched is on every dump whose window overlaps it, and on no
// other.
func TestDumpSaysWhatWasShedAndWhen(t *testing.T) {
	r, f := testRecorder(t, Options{Budget: Budget{MaxCPUPct: 50, Every: 10 * time.Millisecond, Cooldown: 50 * time.Millisecond}})
	f.recs <- record(bpf.NodeExec, 9)
	before := time.Now()
	if h, _ := dump(t, r, &pb.DumpRequest{}); !h.Complete || len(h.Sheds) != 0 {
		t.Fatalf("idle: complete %v, %v", h.Complete, h.Sheds)
	}
	f.load(130) // over twice the budget
	waitFor(t, func() bool { return !f.Attached(bpf.NodeHookTCP) && !f.Attached(bpf.NodeHookCred) })
	if !f.Attached(bpf.NodeHookExec) {
		t.Error("the execs went with the connections")
	}
	h, _ := dump(t, r, &pb.DumpRequest{})
	if h.Complete || len(h.Sheds) != 4 || h.Sheds[0].To != nil || h.Sheds[0].Reason != hard ||
		h.Probe.State != pb.ProbeState_PROBE_STATE_PARTIAL || !strings.Contains(h.Probe.Detail, "DNS, failures, connections, credential changes") {
		t.Errorf("shed: complete %v, %v, probe %v", h.Complete, h.Sheds, h.Probe)
	}
	if h, _ = dump(t, r, &pb.DumpRequest{Kinds: []pb.NodeEventKind{pb.NodeEventKind_NODE_EVENT_KIND_EXEC}}); !h.Complete || len(h.Sheds) != 4 {
		t.Errorf("the execs alone, which were watched: complete %v, %v", h.Complete, h.Sheds)
	}
	f.load(0)
	waitFor(t, func() bool {
		return f.Attached(bpf.NodeHookDNS) && f.Attached(bpf.NodeHookOOM) && f.Attached(bpf.NodeHookTCP) && f.Attached(bpf.NodeHookCred)
	})
	time.Sleep(5 * time.Millisecond)
	after := time.Now()
	h, _ = dump(t, r, &pb.DumpRequest{})
	if h.Complete || h.Sheds[0].To == nil || h.Sheds[1].To == nil || h.Sheds[1].To.AsTime().After(after) || h.Sheds[1].From.AsTime().Before(before) {
		t.Errorf("back: complete %v, %v", h.Complete, h.Sheds)
	}
	// But for DNS, whose queries of then have failed up to 5 seconds later.
	if h, _ = dump(t, r, &pb.DumpRequest{From: timestamppb.New(after)}); !h.Complete || len(h.Sheds) != 1 || !slices.Equal(h.Sheds[0].Kinds, []pb.NodeEventKind{kDNS}) {
		t.Errorf("a window after it: complete %v, %v, probe %v", h.Complete, h.Sheds, h.Probe.State)
	}
}

func TestAHookThatDoesNotComeBackStaysShed(t *testing.T) {
	r, f := testRecorder(t, Options{Budget: Budget{MaxCPUPct: 50, Every: 10 * time.Millisecond, Cooldown: 50 * time.Millisecond}})
	f.load(130)
	waitFor(t, func() bool { return !f.Attached(bpf.NodeHookTCP) && !f.Attached(bpf.NodeHookCred) })
	f.mu.Lock()
	f.stay, f.cost = true, 0
	f.mu.Unlock()
	time.Sleep(400 * time.Millisecond)
	if h, _ := dump(t, r, &pb.DumpRequest{}); h.Complete || len(h.Sheds) != 4 || h.Sheds[0].To != nil || h.Sheds[3].To != nil {
		t.Errorf("complete %v, %v", h.Complete, h.Sheds)
	}
}

// A client that never stops asking must not switch the budget off.
func TestTheBudgetHoldsUnderConstantDumps(t *testing.T) {
	r, f := testRecorder(t, Options{Budget: Budget{MaxCPUPct: 50, Every: 10 * time.Millisecond, Cooldown: 50 * time.Millisecond}})
	f.load(130)
	waitFor(t, func() bool { dump(t, r, &pb.DumpRequest{}); return !f.Attached(bpf.NodeHookTCP) })
	f.load(0)
	waitFor(t, func() bool { dump(t, r, &pb.DumpRequest{}); return f.Attached(bpf.NodeHookTCP) })
}

func waitFor(t *testing.T, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); !ok(); time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("it did not happen in 10s")
		}
	}
}
