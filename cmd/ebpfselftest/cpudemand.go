//go:build linux && ebpf

package main

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/trentas/ptop/internal/bpf"
	"github.com/trentas/ptop/pkg/collector"
)

// ─── cpudemand: the CPU used in each enforcement period (#223) ─────────────
//
// A process in a cgroup inside another burns CPU in bursts of a known size, placed in
// the kernel's own periods. It finds those itself: under a quota it burns without end,
// and the end of each stop is the start of a period. Four sets of limits, one after the
// other:
//
//   - the outer cgroup has half a core, and the burn wants a whole one: every period
//     runs out, and none of them is in the histogram;
//   - 8 cores, which hold nothing back: three threads of 20ms each, in every other
//     period, are 0.6 of a core in half of them and nothing in the rest;
//   - the outer has half a core, the inner 0.6 in periods of 20ms: a burst of 30ms is
//     within the outer's quota, and the inner's holds it back;
//   - none: the period is assumed, the level is the process's own.
const (
	demandPeer   = "cpudemand"
	demandPeriod = 100 * time.Millisecond
	demandBursts = 10 // a stage: every other period
)

func demandNow() time.Duration {
	var ts unix.Timespec
	_ = unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts)
	return time.Duration(ts.Nano())
}

func demandUntil(at time.Duration) {
	ts := unix.NsecToTimespec(int64(at))
	for unix.ClockNanosleep(unix.CLOCK_MONOTONIC, unix.TIMER_ABSTIME, &ts, nil) == unix.EINTR {
	}
}

// runDemandPeer is the process in the cgroup. It answers each line it reads:
//
//	burn <ms>                 burns on one thread; answers the phase of the period, in ns
//	burst <threads> <ms>      demandBursts bursts, 30ms into every other period
func runDemandPeer(spec string) {
	if spec != demandPeer {
		return
	}
	runtime.LockOSThread()
	var phase time.Duration
	in := bufio.NewScanner(os.Stdin)
	for in.Scan() {
		f := strings.Fields(in.Text())
		n, _ := strconv.Atoi(f[1])
		switch f[0] {
		case "burn":
			var ends []time.Duration
			last := demandNow()
			for end := last + time.Duration(n)*time.Millisecond; last < end; {
				now := demandNow()
				if now-last > 10*time.Millisecond { // half a period without the CPU
					ends = append(ends, now%demandPeriod)
				}
				last = now
			}
			if len(ends) > 0 {
				slices.Sort(ends)
				phase = ends[len(ends)/2]
			}
			fmt.Println(int64(phase), len(ends))
		case "burst":
			ms, _ := strconv.Atoi(f[2])
			begin := (demandNow()/demandPeriod+3)*demandPeriod + phase
			var wg sync.WaitGroup
			for range n {
				wg.Add(1)
				go func() {
					defer wg.Done()
					runtime.LockOSThread()
					cpu := func() time.Duration {
						var ts unix.Timespec
						_ = unix.ClockGettime(unix.CLOCK_THREAD_CPUTIME_ID, &ts)
						return time.Duration(ts.Nano())
					}
					for k := range time.Duration(demandBursts) {
						demandUntil(begin + 2*k*demandPeriod + 30*time.Millisecond)
						for from := cpu(); cpu()-from < time.Duration(ms)*time.Millisecond; {
						}
					}
				}()
			}
			wg.Wait()
			demandUntil(begin + 2*demandBursts*demandPeriod)
			fmt.Println("done")
		}
	}
	os.Exit(0)
}

func checkCPUDemand(g *grader, _ int) {
	ctrl, err := os.ReadFile("/sys/fs/cgroup/cgroup.subtree_control")
	if err != nil || !hasField(string(ctrl), "cpu") {
		g.skip("cpudemand", "a cgroup with a CPU limit", "the cpu controller is not handed to /sys/fs/cgroup's children")
		return
	}
	broken := func(what string, err error) bool {
		if err != nil {
			g.broken("cpudemand", what, err)
		}
		return err != nil
	}
	outer := fmt.Sprintf("/ptop-selftest-demand-%d", os.Getpid())
	inner := outer + "/inner"
	at := func(cg, file string) string { return filepath.Join("/sys/fs/cgroup", cg, file) }
	if broken("create a cgroup", os.Mkdir(at(outer, ""), 0o755)) {
		return
	}
	defer os.Remove(at(outer, ""))
	if broken("hand down the cpu controller", os.WriteFile(at(outer, "cgroup.subtree_control"), []byte("+cpu"), 0)) ||
		broken("create a cgroup", os.Mkdir(at(inner, ""), 0o755)) {
		return
	}
	defer os.Remove(at(inner, ""))
	limits := func(out, in string) bool {
		return broken("set the limits", os.WriteFile(at(outer, "cpu.max"), []byte(out), 0)) ||
			broken("set the limits", os.WriteFile(at(inner, "cpu.max"), []byte(in), 0))
	}
	throttled := func(cg string) uint64 {
		b, _ := os.ReadFile(at(cg, "cpu.stat"))
		for l := range strings.SplitSeq(string(b), "\n") {
			if v, ok := strings.CutPrefix(l, "nr_throttled "); ok {
				n, _ := strconv.ParseUint(v, 10, 64)
				return n
			}
		}
		return 0
	}

	peer := peerCmd(demandPeer)
	in, err := peer.StdinPipe()
	if broken("start the process", err) {
		return
	}
	out, err := peer.StdoutPipe()
	if broken("start the process", err) || broken("start the process", peer.Start()) {
		return
	}
	defer func() { _ = in.Close(); _ = peer.Process.Kill(); _ = peer.Wait() }()
	answers := bufio.NewReader(out)
	ask := func(format string, a ...any) (string, bool) {
		if _, err := fmt.Fprintf(in, format+"\n", a...); broken("the process's answer", err) {
			return "", false
		}
		s, err := answers.ReadString('\n')
		return strings.TrimSpace(s), !broken("the process's answer", err)
	}
	if broken("move the process", os.WriteFile(at(inner, "cgroup.procs"), []byte(strconv.Itoa(peer.Process.Pid)), 0)) ||
		limits("50000 100000", "max 100000") {
		return
	}

	c := collector.NewCPUDemandCollector()
	if broken("start the probe", c.Start(peer.Process.Pid)) {
		return
	}
	defer c.Stop()
	if st := bpf.GetCapStatus(); st.KernelMajor > 6 || st.KernelMajor == 6 && st.KernelMinor >= 1 {
		g.check("cpudemand", "the runnable threads are counted, from 6.1", c.Caveat() == "", "no caveat", strconv.Quote(c.Caveat()))
	}
	// next is the first reading taken after now that is of the limits wanted.
	next := func(want func(collector.CPUDemand) bool) (collector.CPUDemand, bool) {
		from, end := time.Now(), time.After(5*time.Second)
		var last any
		for {
			select {
			case v := <-c.Subscribe():
				last = v
				if d, ok := v.(collector.CPUDemand); ok && d.Timestamp.After(from) && want(d) {
					return d, true
				}
			case <-end:
				g.broken("cpudemand", "a reading under the limits set", fmt.Errorf("none in 5s; the last: %+v", last))
				return collector.CPUDemand{}, false
			}
		}
	}
	stage := func(want func(collector.CPUDemand) bool, format string, a ...any) (demandDiff, bool) {
		before, ok := next(want)
		if !ok {
			return demandDiff{}, false
		}
		outerWas, innerWas := throttled(outer), throttled(inner)
		if _, ok := ask(format, a...); !ok {
			return demandDiff{}, false
		}
		outerN, innerN := throttled(outer)-outerWas, throttled(inner)-innerWas
		after, ok := next(want)
		return demandDiff{before: before, CPUDemand: after, outer: outerN, inner: innerN}, ok
	}

	// Half a core on the level above, and a burn that wants a whole one.
	d, ok := stage(func(d collector.CPUDemand) bool { return d.QuotaCores == 0.5 }, "burn 2000")
	if !ok {
		return
	}
	g.check("cpudemand", "the tightest quota is a level above: read there, its period its own",
		d.Cgroup == outer && d.LevelsUp == 1 && d.Period == demandPeriod && !d.PeriodAssumed && d.Aligned,
		fmt.Sprintf("%s, 1 up, 100ms of cpu.max, aligned", outer), fmt.Sprintf("%s, %d up, %v, assumed %v, aligned %v", d.Cgroup, d.LevelsUp, d.Period, d.PeriodAssumed, d.Aligned))
	cens, missed := d.Censored-d.before.Censored, d.Missed-d.before.Missed
	g.check("cpudemand", "each period that ran out is counted apart, as the kernel counts it, but for the ones the phase was sought in",
		d.outer >= 15 && cens <= d.outer && cens+missed >= d.outer && missed <= 3, fmt.Sprintf("%d, 3 of them missed at most", d.outer), fmt.Sprintf("%d, %d missed", cens, missed))
	g.check("cpudemand", "and none of them is in the histogram", d.within(0.45, 100) <= 1, "at most the burn's last", fmt.Sprint(d.within(0.45, 100), ": ", d.show()))

	if d.Runnable != nil {
		var was collector.RunnableThreads
		if d.before.Runnable != nil {
			was = *d.before.Runnable
		}
		held, n := d.Runnable.Held-was.Held, d.Runnable.Readings-was.Readings
		g.check("cpudemand", "the readings of the threads while the quota held them back are apart: half of the burn's time",
			held >= n/5 && held <= n*3/4 && n > 0, "20% to 75%, the wait for the reading included", fmt.Sprintf("%d of %d", held, n))
	}

	// Room for all of it.
	if limits("800000 100000", "max 100000") {
		return
	}
	d, ok = stage(func(d collector.CPUDemand) bool { return d.QuotaCores == 8 }, "burst 3 20")
	if !ok {
		return
	}
	missed = d.Missed - d.before.Missed
	n := d.within(0.57, 0.67)
	g.check("cpudemand", "bursts of 60ms in every other period: 0.6 of a core in each of them, and nothing between",
		d.Epoch != 1 && d.Aligned && n <= demandBursts && n+missed >= demandBursts && d.within(0.05, 100) == n,
		fmt.Sprintf("%d at 0.6, less those missed; none other over 0.05", demandBursts), fmt.Sprintf("%d, %d missed: %s", n, missed, d.show()))
	if d.Runnable != nil {
		threes, all, most := d.threads()
		g.check("cpudemand", "the runnable threads: three at once a tenth of the time, by the readings",
			all >= 100 && float64(threes) >= 0.04*float64(all) && float64(threes) <= 0.2*float64(all) && most <= 6,
			"3 in 4% to 20% of 100 readings or more, never over 6", fmt.Sprintf("%d of %d, at most %d", threes, all, most))
	}

	// The process's own level holds it back, and the tightest does not.
	if limits("50000 100000", "12000 20000") {
		return
	}
	d, ok = stage(func(d collector.CPUDemand) bool { return d.QuotaCores == 0.5 && d.Epoch > 2 }, "burst 1 30")
	if !ok {
		return
	}
	cens, missed = d.Censored-d.before.Censored, d.Missed-d.before.Missed
	other := d.CensoredElsewhere - d.before.CensoredElsewhere
	g.check("cpudemand", "a period another level's quota held back is no measurement either, and said to be that level's",
		d.outer == 0 && d.inner >= demandBursts && other == cens && cens >= demandBursts-min(missed, demandBursts) && cens <= demandBursts+2 && d.Cgroup == outer,
		fmt.Sprintf("%d of %s, all another level's (the kernel's: 0 there, %d or more below)", demandBursts, outer, demandBursts),
		fmt.Sprintf("%d of %s, %d another level's, %d missed (the kernel's: %d and %d)", cens, d.Cgroup, other, missed, d.outer, d.inner))

	// No quota.
	if limits("max 100000", "max 100000") {
		return
	}
	d, ok = stage(func(d collector.CPUDemand) bool { return d.QuotaCores == 0 }, "burst 1 30")
	if !ok {
		return
	}
	g.check("cpudemand", "with no quota the period is assumed, and the level the process's own",
		d.PeriodAssumed && d.Period == demandPeriod && d.Cgroup == inner && d.LevelsUp == 0 && !d.Aligned && d.Censored == 0,
		inner+", 100ms assumed", fmt.Sprintf("%s, %v, assumed %v, aligned %v, %d censored", d.Cgroup, d.Period, d.PeriodAssumed, d.Aligned, d.Censored))
	used, burnt := time.Duration(d.UsageUsec-d.before.UsageUsec)*time.Microsecond, demandBursts*30*time.Millisecond
	missed = d.Missed - d.before.Missed
	g.check("cpudemand", "the CPU of the periods is what was burnt",
		used <= burnt*110/100 && used+time.Duration(missed)*30*time.Millisecond >= burnt*97/100, burnt.String(), fmt.Sprintf("%v, %d missed", used, missed))
	span := d.Timestamp.Sub(d.before.Timestamp)
	periods := d.Periods - d.before.Periods + missed
	g.check("cpudemand", "every period is counted, or said to be missed", missed <= 3 && periods+2 >= uint64(span/demandPeriod) && periods <= uint64(span/demandPeriod)+2,
		fmt.Sprintf("%d, 3 missed at most", span/demandPeriod), fmt.Sprintf("%d, %d missed", periods, missed))
}

// demandDiff is a reading, the one before the stage, and what the kernel counted in it.
type demandDiff struct {
	collector.CPUDemand
	before       collector.CPUDemand
	outer, inner uint64
}

// within counts the stage's periods of more than lo cores and at most hi.
func (d demandDiff) within(lo, hi float64) uint64 {
	n := uint64(0)
	count := func(bs []collector.CPUDemandBucket) (n uint64) {
		for _, b := range bs {
			if b.LeCores > lo && b.LeCores <= hi {
				n += b.Count
			}
		}
		return n
	}
	n = count(d.Buckets)
	if d.before.Epoch == d.Epoch {
		n -= count(d.before.Buckets)
	}
	return n
}

func (d demandDiff) show() string {
	var s []string
	for _, b := range d.Buckets {
		s = append(s, fmt.Sprintf("≤%.3f×%d", b.LeCores, b.Count))
	}
	return strings.Join(s, " ")
}

// threads is the stage's readings of three threads or more, all of them, and the most.
func (d demandDiff) threads() (threes, all uint64, most uint32) {
	was := map[uint32]uint64{}
	if d.before.Runnable != nil {
		for _, b := range d.before.Runnable.Buckets {
			was[b.LeThreads] = b.Count
		}
	}
	for _, b := range d.Runnable.Buckets {
		n := b.Count - was[b.LeThreads]
		all += n
		if n > 0 {
			most = max(most, b.LeThreads)
		}
		if b.LeThreads >= 3 {
			threes += n
		}
	}
	return threes, all, most
}
