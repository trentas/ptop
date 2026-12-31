package node

import (
	"slices"
	"strings"
	"sync"
	"sync/atomic"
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

// A load that swings about the hard stop spends the burst first: one unit goes,
// and the rest once it holds. CI's hosts did this to the selftest.
func TestALoadAboutTheHardStopGoesOneThenTheRest(t *testing.T) {
	moves, _ := drive(testGovernor(), 15, func(s, level int) float64 {
		switch {
		case level == 0 && s%2 == 0:
			return 9.5
		case level < 2:
			return 12
		}
		return 1
	})
	want := []move{{9, 1, soft}, {11, 2, hard}}
	if !slices.Equal(moves, want) {
		t.Errorf("%v, want %v", moves, want)
	}
}

// A connection storm is nine times the budget, and spends the burst in two readings.
// The hard stop still comes at the third: the unit that went first did not end it.
func TestAStormMeetsTheHardStop(t *testing.T) {
	g := newGovernor(Budget{MaxCPUPct: 5}.withDefaults(), 6, 5, time.Unix(0, 0))
	moves, avg := drive(g, 60, func(_, level int) float64 {
		if level < 5 {
			return 47
		}
		return 1
	})
	// The connections come back once the excess is paid for, and meet it again.
	if want := []move{{2, 1, soft}, {3, 5, hard}, {35, 4, 0}, {37, 5, soft}}; !slices.Equal(moves, want) {
		t.Errorf("%v, want %v", moves, want)
	}
	if avg > 5 {
		t.Errorf("%.1f%% over the minute, budget 5%%", avg)
	}
}

// One unit that is known to be the cost goes alone: the rest is no hard stop.
func TestAHardStopTakesOnlyWhatIsKnownToBeTheCost(t *testing.T) {
	for name, c := range map[string]struct {
		own  []float64 // of the first two units
		rest float64
		want move
	}{
		"the first":                      {[]float64{13, 0}, 1, move{3, 1, hard}},
		"the second, and what is before": {[]float64{0.5, 13}, 1, move{3, 2, hard}},
		"both":                           {[]float64{12, 12}, 1, move{3, 2, hard}},
		"neither":                        {[]float64{1, 1}, 12, move{3, 5, hard}},
		"one, and the rest is too much":  {[]float64{6, 0}, 11, move{3, 5, hard}},
		"not told":                       {nil, 14, move{3, 5, hard}},
	} {
		g := newGovernor(Budget{MaxCPUPct: 5}.withDefaults(), 6, 5, time.Unix(0, 0))
		moves, _ := drive(g, 10, func(_, level int) float64 {
			g.own = make([]float64, 6)
			sum := c.rest
			for i, own := range c.own {
				if i >= level {
					g.own[i] = own
					sum += own
				}
			}
			if level >= 5 {
				return 1
			}
			return sum
		})
		if len(moves) != 1 || moves[0] != c.want {
			t.Errorf("%s: %v, want %v", name, moves, c.want)
		}
	}
}

func TestOwnCostIsOfTheUnitsHooks(t *testing.T) {
	units := []shedUnit{{hooks: []bpf.NodeHook{bpf.NodeHookDisk}}, {hooks: []bpf.NodeHook{bpf.NodeHookTCP}}}
	got := ownCost(units, map[bpf.NodeHook]float64{bpf.NodeHookDisk: 3e8, bpf.NodeHookSyscalls: 9e8}, map[bpf.NodeHook]float64{bpf.NodeHookDisk: 1e8}, 2*time.Second)
	if want := []float64{10, 0}; !slices.Equal(got, want) {
		t.Errorf("%v, want %v", got, want)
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

// What was recorded before a shed is owed, and sheds nothing (#339); once it is
// read, what is still on is judged as before.
func TestAReadingThatSettlesIsOwedAndMovesNothing(t *testing.T) {
	g := testGovernor()
	drive(g, 3, func(int, int) float64 { return 12 })
	if g.level != 2 {
		t.Fatalf("level %d after the hard stop", g.level)
	}
	owed := g.debt
	g.settling = true
	if moves, _ := drive(g, 9, func(int, int) float64 { return 300 }); len(moves) != 0 {
		t.Errorf("settling: %v", moves)
	}
	if want := owed + 9*295; g.debt != want {
		t.Errorf("debt %v, want %v", g.debt, want)
	}
	g.settling = false
	if moves, _ := drive(g, 10, func(int, int) float64 { return 12 }); len(moves) != 1 || moves[0] != (move{3, 3, hard}) {
		t.Errorf("the execs are the cost: %v", moves)
	}
}

// backlog is a kernel whose ring fills while the hooks are on, and is read, at
// three seconds of CPU a second, only once the connections are off.
type backlog struct {
	*fake
	gate  chan struct{}
	open  sync.Once
	spent atomic.Int64
}

func (b *backlog) release() { b.open.Do(func() { close(b.gate) }) }

func (b *backlog) Detach(h bpf.NodeHook) {
	b.fake.Detach(h)
	if h == bpf.NodeHookTCP {
		b.release()
	}
}

func (b *backlog) Next() (bpf.NodeRecord, error) {
	<-b.gate
	rec, err := b.fake.Next()
	if err == nil {
		at := time.Now()
		time.Sleep(time.Millisecond)
		b.spent.Add(3 * int64(time.Since(at)))
	}
	return rec, err
}

func TestTheRingLeftByAFloodDoesNotShedTheExecs(t *testing.T) {
	const every = 20 * time.Millisecond
	b := &backlog{fake: newFake(), gate: make(chan struct{})}
	for range 100 { // 0.1s of reading, 5 readings of the budget
		b.recs <- record(bpf.NodeConnect, 9)
	}
	own, _ := testOwners(t)
	own.now = time.Now
	own.walk()
	r := start(b, own, nil, nil, Options{
		Budget:  Budget{MaxCPUPct: 50, Every: every, Cooldown: time.Minute},
		openLog: (&fakeLog{}).open, links: (&fakeLinks{}).open,
		self: func() (time.Duration, uint64, bool) { return time.Duration(b.spent.Load()), 0, true },
	})
	t.Cleanup(func() { b.release(); _ = r.Close() })
	b.load(130)
	waitFor(t, func() bool { return !b.Attached(bpf.NodeHookTCP) })
	waitFor(t, func() bool { return len(b.recs) == 0 })
	time.Sleep(5 * every)
	if !b.Attached(bpf.NodeHookExec) {
		t.Error("the execs went for what the connections left in the ring")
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
	if h.Complete || len(h.Sheds) != 9 || h.Sheds[0].To != nil || h.Sheds[0].Reason != hard ||
		h.Probe.State != pb.ProbeState_PROBE_STATE_PARTIAL || !strings.Contains(h.Probe.Detail, "disk writes, refused writes, packet drops, DNS, replaced volumes, refused descriptors, failures, connections, credential changes") {
		t.Errorf("shed: complete %v, %v, probe %v", h.Complete, h.Sheds, h.Probe)
	}
	if h, _ = dump(t, r, &pb.DumpRequest{Kinds: []pb.NodeEventKind{pb.NodeEventKind_NODE_EVENT_KIND_EXEC}}); !h.Complete || len(h.Sheds) != 9 {
		t.Errorf("the execs alone, which were watched: complete %v, %v", h.Complete, h.Sheds)
	}
	f.load(0)
	waitFor(t, func() bool {
		return f.Attached(bpf.NodeHookDisk) && f.Attached(bpf.NodeHookDNS) && f.Attached(bpf.NodeHookOOM) && f.Attached(bpf.NodeHookTCP) && f.Attached(bpf.NodeHookCred)
	})
	time.Sleep(5 * time.Millisecond)
	after := time.Now()
	h, _ = dump(t, r, &pb.DumpRequest{})
	if h.Complete || h.Sheds[0].To == nil || h.Sheds[1].To == nil || h.Sheds[4].To == nil || h.Sheds[4].To.AsTime().After(after) || h.Sheds[4].From.AsTime().Before(before) {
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
	if h, _ := dump(t, r, &pb.DumpRequest{}); h.Complete || len(h.Sheds) != 9 || h.Sheds[0].To != nil || h.Sheds[8].To != nil {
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

// What has no unit of its own is asked for although there is none to shed: with --events
// startups, it is all that is on.
func TestSpareWithNoUnits(t *testing.T) {
	now := time.Unix(0, 0)
	g := newGovernor(Budget{MaxCPUPct: 5, Every: time.Second, Cooldown: time.Minute}, 0, 0, now)
	asked := 0
	g.spare = func() bool { asked++; return asked == 1 }
	for range 3 * hardReadings {
		now = now.Add(time.Second)
		if level, why := g.observe(now, 50, time.Second); level != 0 || why != 0 {
			t.Fatalf("level %d, %v", level, why)
		}
	}
	if asked < 2 {
		t.Errorf("asked %d times", asked)
	}
}
