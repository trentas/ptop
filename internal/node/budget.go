package node

import (
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/trentas/ptop/internal/bpf"
	pb "github.com/trentas/ptop/pkg/streampb"
)

// Budget is what node mode may cost the machine (#220). Zero is the default.
type Budget struct {
	// MaxCPUPct is of one core: the programs, on the threads that trip them,
	// and ptop's own process.
	MaxCPUPct float64
	// MaxMemoryBytes is ptop's resident memory and the kernel's maps.
	MaxMemoryBytes uint64

	// Tests run the clock faster.
	Every    time.Duration // between readings
	Cooldown time.Duration // the shortest time a shed hook stays off
	// Reading, if set, is told each reading the budget was held to, in % of a
	// core, and how many units are off after it.
	Reading func(pct float64, off int)
}

const (
	DefaultMaxCPUPct      = 5
	DefaultMaxMemoryBytes = 160 << 20
	defaultEvery          = time.Second
	defaultCooldown       = 30 * time.Second

	// burstReadings of the whole budget is the excess let through.
	burstReadings = 10
	// hardTimes over the budget for hardReadings in a row is the hard stop.
	hardTimes    = 2
	hardReadings = 3
	// maxBackoff is how far the time off doubles, in cooldowns: 16 minutes.
	maxBackoff = 32
	// steadyCooldowns without shedding is a load that has gone.
	steadyCooldowns = 10

	// ringOverhead and ringSpare are what a full ring takes beyond its bytes:
	// the collector's headroom over it (GOGC 20), and ptop itself.
	ringOverhead = 1.25
	ringSpare    = 48 << 20
)

func (b Budget) withDefaults() Budget {
	if b.MaxCPUPct <= 0 {
		b.MaxCPUPct = DefaultMaxCPUPct
	}
	if b.MaxMemoryBytes == 0 {
		b.MaxMemoryBytes = DefaultMaxMemoryBytes
	}
	if b.Every <= 0 {
		b.Every = defaultEvery
	}
	if b.Cooldown <= 0 {
		b.Cooldown = defaultCooldown
	}
	return b
}

// CheckMemory refuses rings that would not fit the budget once full.
func CheckMemory(ringBytes int, budget uint64) error {
	if need := uint64(float64(ringBytes)*ringOverhead) + ringSpare; need > budget {
		return fmt.Errorf("%d MiB of rings take about %d MiB of memory once full, over the budget of %d MiB",
			ringBytes>>20, need>>20, budget>>20)
	}
	return nil
}

// shedUnit is what the budget sheds at once.
type shedUnit struct {
	name  string
	hooks []bpf.NodeHook
	kinds []pb.NodeEventKind // the hooks'
}

// shedOrder is the order they go in. The failed syscalls' program, where it is on,
// runs on every syscall, the disk writes' on every page that turns dirty, and the refused
// writes' on every write and open: a program that does nothing else is to cost those alone.
// So is a flood from outside, whose packets the kernel drops.
// The failure class goes before the security core, and in it the DNS lane first: it runs on
// every UDP datagram of the machine. The replaced volumes' runs on every rename, and the
// refused descriptors' on every one given.
// Within the core, the first costs the most, by its
// rate, and says the least of each event. A cgroup's creation is never shed: it fires once a
// container, and names everything else. Nor are the machine's own events: a
// failure makes them, and a machine in trouble is when they are wanted.
var shedOrder = []shedUnit{
	{name: "syscall errors", hooks: []bpf.NodeHook{bpf.NodeHookSyscalls}},
	{name: "disk writes", hooks: []bpf.NodeHook{bpf.NodeHookDisk}},
	{name: "refused writes", hooks: []bpf.NodeHook{bpf.NodeHookWriteRefused}},
	{name: "packet drops", hooks: []bpf.NodeHook{bpf.NodeHookDrops}},
	{name: "DNS", hooks: []bpf.NodeHook{bpf.NodeHookDNS}},
	{name: "replaced volumes", hooks: []bpf.NodeHook{bpf.NodeHookConfig}},
	{name: "refused descriptors", hooks: []bpf.NodeHook{bpf.NodeHookFDRefused}},
	{name: "failures", hooks: []bpf.NodeHook{bpf.NodeHookExit, bpf.NodeHookSignal, bpf.NodeHookOOM, bpf.NodeHookTCPFailures, bpf.NodeHookOverflow, bpf.NodeHookSynack, bpf.NodeHookNoListener,
		bpf.NodeHookConntrackFull, bpf.NodeHookForkRefused}},
	{name: "connections", hooks: []bpf.NodeHook{bpf.NodeHookTCP}},
	{name: "credential changes", hooks: []bpf.NodeHook{bpf.NodeHookCred}},
	{name: "execs", hooks: []bpf.NodeHook{bpf.NodeHookExec}},
}

func shedNames() []string {
	var names []string
	for _, u := range shedOrder {
		names = append(names, u.name)
	}
	return names
}

const costMethod = "programs: every run counted, one in 64 timed; ptop: getrusage and VmRSS; maps: the kernel's memlock figure"

// Describe says what the budget is, how it is measured and what goes first.
// ringBytes is every ring's together.
func (b Budget) Describe(ringBytes int, ringAge time.Duration) string {
	b = b.withDefaults()
	var s strings.Builder
	fmt.Fprintf(&s, "node mode's budget\n")
	fmt.Fprintf(&s, "  CPU      %g%% of one core, with room for a burst of %v of it\n", b.MaxCPUPct, burstReadings*b.Every)
	fmt.Fprintf(&s, "  memory   %d MiB, of which the rings at most %d MiB and %v\n", b.MaxMemoryBytes>>20, ringBytes>>20, ringAge)
	fmt.Fprintf(&s, "  measured %s\n", costMethod)
	fmt.Fprintf(&s, "  DNS      every query up to %d a second on the machine, and a part of them past it\n", bpf.NodeDNSLimit)
	fmt.Fprintf(&s, "over the CPU budget, one at a time, in this order:\n")
	fmt.Fprintf(&s, "  first, where they are on: a trigger's capture, the latency a trigger waits for, containers' starts, who runs while others wait for a CPU, softirqs' time, the disks' requests, those waits, who fetches cloud credentials\n")
	for i, u := range shedOrder {
		fmt.Fprintf(&s, "  %d. %s\n", i+1, u.name)
	}
	fmt.Fprintf(&s, "  never: the creation of cgroups, which names the rest, and the machine's own events, which only a failure makes\n")
	fmt.Fprintf(&s, "over %d times it for %v: at once, as far as the refused descriptors if those before are the cost, or else everything but execs\n",
		hardTimes, hardReadings*b.Every)
	fmt.Fprintf(&s, "each comes back once the excess is paid for, after %v at least; shed again soon, it waits twice as long, up to %v\n",
		b.Cooldown, maxBackoff*b.Cooldown)
	fmt.Fprintf(&s, "over the memory budget: the rings shrink, and cover less time\n")
	return s.String()
}

// governor decides how many of shedOrder's units are off. It holds no clock
// and touches nothing.
//
// It keeps one account: the debt is what was spent past the budget and not yet
// earned back by spending less. A burst the account absorbs sheds nothing. A
// unit comes back only once the debt is paid, which holds the average since
// the start to the budget, whatever the load does. A moving average did
// neither: a two-second burst a minute, half the budget on average, had the
// connections off half the time.
type governor struct {
	Budget
	units int // that can be shed: 1 to len(shedOrder)
	hard  int // off after a hard stop: all but the execs
	// own is what each unit is known to have cost in the reading, in % of a core; 0
	// where it is not told from the rest.
	own []float64

	level   int
	debt    float64   // % of a core × seconds
	mark    float64   // the debt the last shed left: the next one takes as much again
	over    int       // readings in a row over hardTimes the budget
	recent  []float64 // readings since the level last changed
	off     time.Duration
	changed time.Time // when the level last changed
	raised  time.Time // when a unit last came back

	// settling is a reading that may hold the cost of what was recorded before
	// the last shed, and of the shed itself (#339). It is owed like any other,
	// and says nothing of what is still on.
	settling bool

	// spare, if set, gives up something else instead of a unit, once: it
	// reports whether there was anything (#235: a trigger's capture).
	spare func() bool
}

func newGovernor(b Budget, units, hard int, now time.Time) *governor {
	return &governor{Budget: b, units: units, hard: hard, off: b.Cooldown, changed: now}
}

// observe takes a reading, % of one core over the dt before now, and returns
// the level that should hold after it.
func (g *governor) observe(now time.Time, pct float64, dt time.Duration) (level int, reason pb.NodeShedReason) {
	g.debt = max(0, g.debt+(pct-g.MaxCPUPct)*dt.Seconds())
	if g.settling {
		g.mark = g.debt
		return g.level, pb.NodeShedReason_NODE_SHED_REASON_UNSPECIFIED
	}
	g.mark = min(g.mark, g.debt)
	g.recent = append(g.recent, pct)
	if len(g.recent) > burstReadings {
		g.recent = g.recent[1:]
	}
	if pct > hardTimes*g.MaxCPUPct {
		g.over++
	} else {
		g.over = 0
	}
	switch burst := g.MaxCPUPct * (burstReadings * g.Every).Seconds(); {
	case (g.over >= hardReadings || g.debt > g.mark+burst) && g.spare != nil && g.spare():
		// Asked with no unit left to shed too: it may be all that is watched.
		// What it leaves behind is not the recording's.
		g.mark, g.over = g.debt, 0
	case g.over >= hardReadings && g.level < g.units:
		g.shed(now, g.hardLevel(pct))
		return g.level, pb.NodeShedReason_NODE_SHED_REASON_HARD_STOP
	case g.debt > g.mark+burst && g.level < g.units:
		over := g.over
		g.shed(now, g.level+1)
		g.over = over // or a load that spends the burst in two readings never meets the hard stop
		return g.level, pb.NodeShedReason_NODE_SHED_REASON_BUDGET
	case g.level > 0 && g.debt == 0 && now.Sub(g.changed) >= g.off && g.quiet():
		g.move(now, g.level-1)
		g.raised = now
	}
	return g.level, pb.NodeShedReason_NODE_SHED_REASON_UNSPECIFIED
}

// hardLevel is how far a hard stop goes: up to the units that are known to be the cost,
// if what is left without them is no hard stop, and else all but the execs. A pod that
// does nothing but write to a disk would have the connections off, and the changes of
// credentials (#240).
func (g *governor) hardLevel(pct float64) int {
	for i := g.level; i < min(len(g.own), g.units); i++ {
		if pct -= g.own[i]; pct <= hardTimes*g.MaxCPUPct {
			return i + 1
		}
	}
	return max(g.hard, g.level+1)
}

// quiet reports whether what is still on leaves half the budget: what a unit
// would cost now is not known without it.
func (g *governor) quiet() bool {
	sum := 0.0
	for _, p := range g.recent {
		sum += p
	}
	return len(g.recent) >= burstReadings && sum/float64(len(g.recent)) <= g.MaxCPUPct/2
}

// free is how much more than the budget can be spent before a unit is shed, in
// % of a core × seconds, and what the last readings averaged.
func (g *governor) free() (free, pct float64) {
	for _, p := range g.recent {
		pct += p / float64(len(g.recent))
	}
	return max(0, g.mark+g.MaxCPUPct*(burstReadings*g.Every).Seconds()-g.debt), pct
}

// shed moves to level. One shed soon after a unit came back is the load
// coming back too, and each time it does the units stay off twice as long.
func (g *governor) shed(now time.Time, level int) {
	if soon := max(g.off, steadyCooldowns*g.Cooldown); !g.raised.IsZero() && now.Sub(g.raised) < soon {
		g.off = min(2*g.off, maxBackoff*g.Cooldown)
	} else if g.level == 0 {
		g.off = g.Cooldown
	}
	g.mark = g.debt
	g.move(now, level)
}

func (g *governor) move(now time.Time, level int) {
	g.level, g.changed, g.recent, g.over = level, now, nil, 0
}

// smallerRing is the ring's next bound when memory is over the budget: down
// by the excess, a quarter at most at a time, since what is freed takes a
// collection to show.
func smallerRing(maxBytes int, used, budget uint64) int {
	if used <= budget {
		return maxBytes
	}
	cut := math.Min(float64(used-budget)/ringOverhead, float64(maxBytes)/4)
	return max(maxBytes-int(cut), MinRingBytes)
}
