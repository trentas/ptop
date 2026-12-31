package collector

import (
	"errors"
	"fmt"
	"math"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

// ─── cpudemand: the CPU a cgroup wants, per enforcement period (#223) ───────
//
// A CPU quota is enforced period by period, 100ms by default. An average over a
// minute, or a peak over a second, does not say how many periods would run out under
// another limit; the CPU used in each period does.

// CPUDemand is the target cgroup's CPU per enforcement period, cumulative within an
// Epoch: a consumer takes the difference of two readings of one epoch.
type CPUDemand struct {
	Timestamp time.Time

	// Cgroup is the level measured: of the target's own cgroup and the ones above it,
	// the one with the tightest quota, or its own when none has one. LevelsUp is how far
	// above the target's own it is. What is measured is the cgroup's, other processes in
	// it included.
	Cgroup   string
	LevelsUp int
	// AncestorsHidden: ptop is in a cgroup namespace, and a level above its root can
	// have a quota that nothing here can read.
	AncestorsHidden bool
	// Epoch moves when the level or its limits change, and every count then begins at
	// zero: periods under two limits are not one distribution.
	Epoch uint32

	// Period is cpu.max's where the level has a quota. PeriodAssumed: it has none, and
	// this is the kernel's default.
	Period        time.Duration
	PeriodAssumed bool
	// QuotaCores is the quota in cores, 0 without one. BurstCores is what cpu.max.burst
	// lets a period use past it.
	QuotaCores float64
	BurstCores float64
	// Aligned: each period read is one of the kernel's own, from its first activity on.
	// Never set without a quota, where the kernel has none.
	Aligned bool

	// Periods are the ones in Buckets. Censored are those in which a quota held the
	// cgroup back, so that what it used is the quota and not what it wanted: they are in
	// no bucket. CensoredElsewhere is the part of them held back by another level's
	// quota alone. Missed passed without a reading at each end.
	Periods           uint64
	Censored          uint64
	CensoredElsewhere uint64
	Missed            uint64
	// Buckets is Periods by the CPU used in one, over its length. PeakCores is the most
	// in one of them. UsageUsec is the CPU used in Periods and Censored.
	Buckets   []CPUDemandBucket
	PeakCores float64
	UsageUsec uint64

	// Runnable is how many threads wanted a CPU at once. Nil: not counted, and
	// RunnableOff says why.
	Runnable    *RunnableThreads
	RunnableOff string
}

// CPUDemandBucket counts periods that used more than the bucket before it and at most
// LeCores. 16 buckets double the bound, so each is 4.4% wide.
type CPUDemandBucket struct {
	LeCores float64
	Count   uint64
}

// RunnableThreads is the cgroup's runnable threads, running or waiting for a CPU, at
// Readings moments a random 5 to 15ms apart. The most of them is a lower bound on the
// peak. Held readings came while a quota held the cgroup back, and are in no bucket.
type RunnableThreads struct {
	Readings uint64
	Held     uint64
	Buckets  []RunnableBucket
}

// RunnableBucket counts readings of more threads than the bucket before it and at most
// LeThreads: exact up to 64, 16 buckets a doubling past it.
type RunnableBucket struct {
	LeThreads uint32
	Count     uint64
}

const (
	// cpuDemandDefaultPeriod is the kernel's default_cfs_period.
	cpuDemandDefaultPeriod = 100 * time.Millisecond
	// cpuDemandMinPeriod: a shorter one is not read, since a reading is not on time to
	// within cpuDemandLate of it.
	cpuDemandMinPeriod = 10 * time.Millisecond
	// cpuDemandLate is how far, as a part of a period, two readings may be from one
	// period apart and still be of that period.
	cpuDemandLate = 0.05

	cpuDemandPerDouble = 16
	cpuDemandFirst     = 1.0 / 64 // the first bucket's bound, in cores
	runnableExact      = 64
)

// cpuDemandBucketOf is the index of the bucket that holds v, whose first bound is first.
func cpuDemandBucketOf(v, first float64) int {
	if v <= first {
		return 0
	}
	// The tolerance keeps a bound itself in its own bucket.
	return int(math.Ceil(cpuDemandPerDouble*math.Log2(v/first) - 1e-9))
}

func cpuDemandBound(i int, first float64) float64 {
	return first * math.Exp2(float64(i)/cpuDemandPerDouble)
}

func runnableBucketOf(n uint32) uint32 {
	if n <= runnableExact {
		return n
	}
	return uint32(math.Floor(cpuDemandBound(cpuDemandBucketOf(float64(n), runnableExact), runnableExact)))
}

// cpuQuota is a level's cpu.max.
type cpuQuota struct {
	period time.Duration
	quota  time.Duration // 0: max
	burst  time.Duration
}

func (q cpuQuota) cores() float64 {
	if q.quota == 0 || q.period == 0 {
		return 0
	}
	return float64(q.quota) / float64(q.period)
}

// parseCPUMax reads cpu.max: "max 100000", or a quota and a period in µs.
func parseCPUMax(s string) (cpuQuota, bool) {
	f := strings.Fields(s)
	if len(f) != 2 {
		return cpuQuota{}, false
	}
	p, err := strconv.ParseUint(f[1], 10, 32)
	if err != nil || p == 0 {
		return cpuQuota{}, false
	}
	q := cpuQuota{period: time.Duration(p) * time.Microsecond}
	if f[0] != "max" {
		n, err := strconv.ParseUint(f[0], 10, 53)
		if err != nil {
			return cpuQuota{}, false
		}
		q.quota = time.Duration(n) * time.Microsecond
	}
	return q, true
}

// cpuDemandLevel is a cgroup on the target's path, its own first.
type cpuDemandLevel struct {
	cgroup string
	up     int
	cpuQuota
}

// cpuDemandLevels reads the target's cgroup and each above it but the root, which has no
// quota. read returns a file's content, "" when it has none.
func cpuDemandLevels(cgroup string, read func(cgroup, file string) string) []cpuDemandLevel {
	var out []cpuDemandLevel
	for up := 0; cgroup != "/" && cgroup != "." && cgroup != ""; cgroup, up = filepath.Dir(cgroup), up+1 {
		l := cpuDemandLevel{cgroup: cgroup, up: up}
		if q, ok := parseCPUMax(read(cgroup, "cpu.max")); ok && q.quota > 0 {
			l.cpuQuota = q
			if n, err := strconv.ParseUint(read(cgroup, "cpu.max.burst"), 10, 53); err == nil {
				l.burst = time.Duration(n) * time.Microsecond
			}
		}
		out = append(out, l)
	}
	return out
}

// tightest is the index of the level with the smallest quota, the nearest of equals, and
// 0 when none has one.
func tightest(levels []cpuDemandLevel) int {
	best := 0
	for i, l := range levels {
		if c := l.cores(); c > 0 && (levels[best].quota == 0 || c < levels[best].cores()) {
			best = i
		}
	}
	return best
}

// errCPUDemandUnsupported is a target whose CPU per period cannot be read, and never
// will be: the probe is unsupported and not failed.
type errCPUDemandUnsupported string

func (e errCPUDemandUnsupported) Error() string { return string(e) }

// cpuDemandCgroup is the cgroup v2 path in /proc/<pid>/cgroup, for a cgroup whose CPU
// is its own.
func cpuDemandCgroup(procCgroup string) (string, error) {
	path := ""
	for _, line := range strings.Split(procCgroup, "\n") {
		id, rest, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		controllers, p, _ := strings.Cut(rest, ":")
		if id == "0" && controllers == "" {
			path = p
		} else if slices.Contains(strings.Split(controllers, ","), "cpu") {
			return "", errCPUDemandUnsupported("the CPU quota is cgroup v1's here, which this probe does not read")
		}
	}
	switch path {
	case "":
		return "", errors.New("no cgroup v2 path in /proc/<pid>/cgroup")
	case "/":
		return "", errCPUDemandUnsupported("the target is in the root cgroup, which has no CPU usage of its own to read")
	}
	return path, nil
}

// cpuStat is what one reading of a level's cpu.stat gives.
type cpuStat struct {
	usageUsec, periods, throttled uint64
}

func parseDemandStat(text string) (cpuStat, bool) {
	var s cpuStat
	found := false
	for line := range strings.SplitSeq(text, "\n") {
		name, v, ok := strings.Cut(line, " ")
		if !ok {
			continue
		}
		n, err := strconv.ParseUint(v, 10, 64)
		if err != nil {
			continue
		}
		switch name {
		case "usage_usec":
			s.usageUsec, found = n, true
		case "nr_periods":
			s.periods = n
		case "nr_throttled":
			s.throttled = n
		}
	}
	return s, found
}

// cpuDemandReading is the state of the levels at one moment.
type cpuDemandReading struct {
	at        time.Duration // CLOCK_MONOTONIC
	stat      cpuStat       // the measured level's
	elsewhere uint64        // the throttled periods of the other levels, summed
}

// cpuDemandAgg turns readings, one at the end of each period, into the distribution.
type cpuDemandAgg struct {
	d       CPUDemand
	buckets map[int]uint64
	threads map[uint32]uint64
	prev    cpuDemandReading
	have    bool
}

// restart begins an epoch at a level.
func (a *cpuDemandAgg) restart(l cpuDemandLevel, epoch uint32) {
	*a = cpuDemandAgg{buckets: map[int]uint64{}, threads: map[uint32]uint64{}, d: CPUDemand{
		Cgroup: l.cgroup, LevelsUp: l.up, Epoch: epoch, QuotaCores: l.cores(), Period: l.period}}
	if l.quota == 0 {
		a.d.Period, a.d.PeriodAssumed = cpuDemandDefaultPeriod, true
	} else {
		a.d.BurstCores = float64(l.burst) / float64(l.period)
	}
}

// add takes the reading at a period's end.
func (a *cpuDemandAgg) add(r cpuDemandReading) {
	prev, have := a.prev, a.have
	a.prev, a.have = r, true
	if !have {
		return
	}
	took := r.at - prev.at
	if math.Abs(float64(took-a.d.Period)) > cpuDemandLate*float64(a.d.Period) {
		a.d.Missed += uint64(max(1, math.Round(float64(took)/float64(a.d.Period))))
		return
	}
	used := r.stat.usageUsec - min(r.stat.usageUsec, prev.stat.usageUsec)
	a.d.UsageUsec += used
	own, other := r.stat.throttled != prev.stat.throttled, r.elsewhere != prev.elsewhere
	if own || other {
		a.d.Censored++
		if !own {
			a.d.CensoredElsewhere++
		}
		return
	}
	cores := float64(used) * float64(time.Microsecond) / float64(took)
	a.d.Periods++
	a.d.PeakCores = max(a.d.PeakCores, cores)
	a.buckets[cpuDemandBucketOf(cores, cpuDemandFirst)]++
}

// gap forgets the last reading, the periods until the next being missed.
func (a *cpuDemandAgg) gap(periods uint64) {
	a.have = false
	a.d.Missed += periods
}

// addRunnable takes a count of the runnable threads.
func (a *cpuDemandAgg) addRunnable(threads uint32, held bool) {
	if a.d.Runnable == nil {
		a.d.Runnable = &RunnableThreads{}
	}
	a.d.Runnable.Readings++
	if held {
		a.d.Runnable.Held++
		return
	}
	a.threads[runnableBucketOf(threads)]++
}

// snapshot is the distribution so far.
func (a *cpuDemandAgg) snapshot(now time.Time) CPUDemand {
	d := a.d
	d.Timestamp = now
	for i, n := range a.buckets {
		d.Buckets = append(d.Buckets, CPUDemandBucket{cpuDemandBound(i, cpuDemandFirst), n})
	}
	slices.SortFunc(d.Buckets, func(a, b CPUDemandBucket) int { return cmpFloat(a.LeCores, b.LeCores) })
	if a.d.Runnable != nil {
		r := *a.d.Runnable
		for n, c := range a.threads {
			r.Buckets = append(r.Buckets, RunnableBucket{n, c})
		}
		slices.SortFunc(r.Buckets, func(a, b RunnableBucket) int { return int(a.LeThreads) - int(b.LeThreads) })
		d.Runnable = &r
	}
	return d
}

func cmpFloat(a, b float64) int {
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}

// nextPeriodEnd is the first moment after now that is phase past a multiple of period.
func nextPeriodEnd(now, phase, period time.Duration) time.Duration {
	return now + period - ((now-phase)%period+period)%period
}

func cpuDemandShortPeriod(p time.Duration) string {
	return fmt.Sprintf("the quota's period is %v, and one under %v is not read on time", p, cpuDemandMinPeriod)
}
