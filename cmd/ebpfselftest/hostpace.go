//go:build linux && ebpf

package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/trentas/ptop/internal/bpf"
	"github.com/trentas/ptop/pkg/collector"
)

// ─── hostpace: a slower machine is not a slower process (#273) ──────────────
//
// The host collector times a fixed dependent sequence on each CPU the target
// may run on and keeps the fastest of a few rounds. The case pins a sleeping
// target to one CPU and plants two answers on that CPU:
//
//   - a CPU-bound thread beside the target on every other sample, and beside
//     both, the same work 64 of the collector's rounds long, timed by the
//     thread's CPU clock, which the hog cannot touch. The pace must be that
//     work's time per step, within 10%: a pace that counted the hog's turns
//     would read up to twice it. A 20ms run of the work beside the hog must take 1.5x its
//     CPU time in wall time, which shows the hog shared the CPU, and what a
//     reading over a long span would have called it.
//   - where the CPU has cpufreq, its minimum and then its base frequency (its
//     maximum where the kernel names no base): the pace must move by the
//     frequency ratio, within 10%.
//
// The issue asked for the pace beside a hog within 10% of the idle pace. That
// holds only where a CPU's speed does not follow its load. On the arm64
// Parallels guest a busy vCPU read 11.6us a round, steady, and an idle one,
// woken by the pacer, read a median of 17 to 42us: the host runs a busy vCPU
// on a fast core and an idle one wherever. The pace is right both times,
// since a target's burst finds the CPU the same way, so the idle samples are
// reported, not graded. The reference is timed beside the hog, where the CPU
// stays in one state for both readings.

const (
	paceCaseEvery   = 100 * time.Millisecond
	paceCaseSamples = 80        // alternating idle and hog
	paceRefSteps    = 64 * 8192 // the planted reference: 64 of the collector's rounds
	paceTolerance   = 0.10
)

func checkHostPace(g *grader, _ int) {
	method := collector.ReadHostInfo().PaceMethod
	if method == nil {
		g.broken("hostpace", "the handshake names the method", errors.New("no pace method on Linux"))
		return
	}
	g.check("hostpace", "the handshake names the method", method.Steps > 0 && method.Rounds > 0,
		"steps and rounds", fmt.Sprintf("%+v", *method))

	var self unix.CPUSet
	if err := unix.SchedGetaffinity(0, &self); err != nil {
		g.broken("hostpace", "read the selftest's CPUs", err)
		return
	}
	cpu := -1
	for i := 0; i < len(self)*64; i++ {
		if self.IsSet(i) {
			cpu = i
		}
	}
	child := exec.Command("sleep", "600")
	if err := child.Start(); err != nil {
		g.broken("hostpace", "start the target", err)
		return
	}
	defer func() { _ = child.Process.Kill(); _ = child.Wait() }()
	var one unix.CPUSet
	one.Set(cpu)
	if err := unix.SchedSetaffinity(child.Process.Pid, &one); err != nil {
		g.broken("hostpace", "pin the target", err)
		return
	}
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(runtime.NumCPU() + 4))
	// A sample every 100ms: on a host whose pace changes from one round to
	// the next, a median of 8 samples moved by 10% from run to run, and 40
	// hold.
	defer collector.HostIntervalForSelftest(paceCaseEvery)()

	s := collector.NewSet(collector.SetConfig{PID: child.Process.Pid, NoEBPF: true, Disable: onlySubsystems()})
	defer s.Stop()
	if s.Host == nil {
		g.broken("hostpace", "start the host collector", errors.New("not started"))
		return
	}
	samples := s.Host.Subscribe()
	next := func() (*collector.HostPace, error) {
		select {
		case v := <-samples:
			if p := v.(collector.HostSample).Pace; p != nil {
				return p, nil
			}
			return nil, errors.New("a sample without a pace")
		case <-time.After(3 * time.Second):
			return nil, errors.New("no host sample in 3s")
		}
	}
	drain := func() {
		for {
			select {
			case <-samples:
			default:
				return
			}
		}
	}

	first, err := next()
	if !g.check("hostpace", "the first sample carries the pace", err == nil, "a pace", fmt.Sprint(err)) {
		return
	}
	g.check("hostpace", "it measures the CPUs the target may run on", first.CPUsEligible == 1 && first.CPUsMeasured == 1,
		"1 of 1", fmt.Sprintf("%d of %d", first.CPUsMeasured, first.CPUsEligible))

	var idle, hogged, ref []float64
	var stretch float64
	var hog *paceHog
	defer func() {
		if hog != nil {
			hog.stop()
		}
	}()
	for i := 0; i < paceCaseSamples; i++ {
		p, err := next()
		if err != nil {
			g.broken("hostpace", "read the samples", err)
			return
		}
		if hog == nil {
			idle = append(idle, p.LoopNsMedian)
			if hog, err = startPaceHog(cpu); err != nil {
				g.broken("hostpace", "start the hog", err)
				return
			}
			drain() // a sample queued now was measured before the hog
			if stretch == 0 {
				if stretch, err = wallStretch(cpu); err != nil {
					g.broken("hostpace", "time a long run beside the hog", err)
					return
				}
				// A collection beside the hog, on purpose: the hog's loop has to
				// be stoppable for it (see paceHog), and a heap this small would
				// otherwise collect beside it only by chance.
				runtime.GC()
			}
			continue
		}
		hogged = append(hogged, p.LoopNsMedian)
		r, err := pacedReference(cpu)
		if err != nil {
			g.broken("hostpace", "time the planted reference", err)
			return
		}
		ref = append(ref, r/(p.LoopNsMedian/float64(method.Steps)))
		hog.stop()
		hog = nil
		drain() // a sample queued now was measured beside the hog
	}
	mr := medianOf(ref)
	g.note("hostpace", "CPU %d: idle %.0f ns a round (fastest %.0f), beside a hog %.0f (fastest %.0f); a 20ms run beside the hog took %.2fx its CPU time",
		cpu, medianOf(idle), slices.Min(idle), medianOf(hogged), slices.Min(hogged), stretch)
	if stretch < 1.5 {
		g.broken("hostpace", "the hog shares the target's CPU",
			fmt.Errorf("a 20ms run beside it took %.2fx its CPU time, want >= 1.5", stretch))
		return
	}
	g.check("hostpace", fmt.Sprintf("contention is not pace: beside a hog, the pace is the work's CPU time (median of %d)", len(ref)),
		within(mr, 1, paceTolerance), "1.00 ±10%", fmt.Sprintf("%.3f", mr))

	paceFrequency(g, cpu, next, drain)
}

// paceFrequency forces the core of the target's CPU to its lowest frequency and
// then its highest without turbo, where the kernel names it, and grades the pace against the ratio. It restores each
// thread's limits on the way out. A CPU without cpufreq (most VMs) is a condition of
// the host.
func paceFrequency(g *grader, cpu int, next func() (*collector.HostPace, error), drain func()) {
	const claim = "the pace moves by the frequency ratio"
	read := func(cpu int, name string) (int, error) {
		b, err := os.ReadFile(cpufreqFile(cpu, name))
		if err != nil {
			return 0, err
		}
		return strconv.Atoi(strings.TrimSpace(string(b)))
	}
	write := func(cpu int, name string, khz int) error {
		return os.WriteFile(cpufreqFile(cpu, name), []byte(strconv.Itoa(khz)), 0)
	}
	lo, errLo := read(cpu, "cpuinfo_min_freq")
	hi, errHi := read(cpu, "cpuinfo_max_freq")
	if err := errors.Join(errLo, errHi); err != nil {
		g.skip("hostpace", claim, fmt.Sprintf("no cpufreq on CPU %d (%v)", cpu, err))
		return
	}
	// Past the base frequency the clock is what the other cores leave of the
	// turbo: an i7-11800H held at 4.6 GHz ran at 4.48 alone and at 4.18 beside
	// seven busy cores, and the pacer and the counter do not run at one time.
	if base, err := read(cpu, "base_frequency"); err == nil && base > lo && base < hi {
		hi = base
	}
	if lo >= hi {
		g.skip("hostpace", claim, fmt.Sprintf("CPU %d runs at one frequency, %d kHz", cpu, lo))
		return
	}
	// A core has one clock, and it runs at the most any of its threads asks for.
	threads, err := coreThreads(cpu)
	if err != nil {
		g.broken("hostpace", claim, err)
		return
	}
	type limits struct{ min, max int }
	orig := map[int]limits{}
	for _, c := range threads {
		origMin, errMin := read(c, "scaling_min_freq")
		origMax, errMax := read(c, "scaling_max_freq")
		if err := errors.Join(errMin, errMax); err != nil {
			g.broken("hostpace", claim, fmt.Errorf("CPU %d's frequency limits: %w", c, err))
			return
		}
		orig[c] = limits{origMin, origMax}
	}
	// Each write keeps scaling_min_freq <= scaling_max_freq: widen, then narrow.
	set := func(c, minKHz, maxKHz int) error {
		return errors.Join(write(c, "scaling_min_freq", lo), write(c, "scaling_max_freq", maxKHz), write(c, "scaling_min_freq", minKHz))
	}
	defer func() {
		for c, l := range orig {
			if err := set(c, l.min, l.max); err != nil {
				fmt.Fprintf(os.Stderr, "hostpace: restoring CPU %d's frequency limits: %v\n", c, err)
			}
		}
	}()
	by := "the cycle counter"
	at := func(khz int) (pace, cur float64, err error) {
		for _, c := range threads {
			if err := set(c, khz, khz); err != nil {
				return 0, 0, err
			}
		}
		time.Sleep(300 * time.Millisecond)
		drain() // samples measured before the write
		var paces, curs []float64
		for k := 0; k < 20; k++ {
			p, err := next()
			if err != nil {
				return 0, 0, err
			}
			paces = append(paces, p.LoopNsMedian)
			if c, noCounter := coreClockKHz(cpu); noCounter == nil {
				curs = append(curs, c)
			} else if c, err := read(cpu, "scaling_cur_freq"); err == nil {
				by = fmt.Sprintf("scaling_cur_freq: %v", noCounter)
				curs = append(curs, float64(c))
			}
		}
		cur = float64(khz)
		if len(curs) > 0 {
			cur = medianOf(curs)
		}
		return medianOf(paces), cur, nil
	}
	slowPace, slowKHz, err := at(lo)
	if err == nil {
		var fastPace, fastKHz float64
		if fastPace, fastKHz, err = at(hi); err == nil {
			want, got := fastKHz/slowKHz, slowPace/fastPace
			why := ""
			if cpuinfo, _ := os.ReadFile("/proc/cpuinfo"); underHypervisor(string(cpuinfo)) {
				why = "a guest's cpufreq files do not set the clock"
			} else if !clockFollowed(slowKHz, fastKHz) {
				why = fmt.Sprintf("CPU %d's clock did not follow its limits", cpu)
			}
			if why != "" {
				g.skip("hostpace", claim, fmt.Sprintf(
					"%s: %.0f MHz at the minimum, %.0f at the maximum, %d and %d asked; the pace read %.2f (%.0f / %.0f ns)",
					why, slowKHz/1000, fastKHz/1000, lo/1000, hi/1000, got, slowPace, fastPace))
				return
			}
			g.check("hostpace", claim, within(got/want, 1, paceTolerance),
				fmt.Sprintf("%.2f (%.0f / %.0f MHz, by %s)", want, fastKHz/1000, slowKHz/1000, by),
				fmt.Sprintf("%.2f (%.0f / %.0f ns)", got, slowPace, fastPace))
			return
		}
	}
	g.broken("hostpace", claim, err)
}

// coreClockKHz is the clock cpu ran at, from the cycles it took: the median of
// 64 rounds of the collector's length. A CPU just moved to is still raising its
// clock: an i7-11800H's first round ran at 1.1 to 1.6 GHz and the rest at 4.53
// (#277). scaling_cur_freq is no reading of it on a CPU that is
// mostly idle: held at 4.6 GHz, with one pace throughout, an i7-11800H's read
// 4600, 2954 and 3301 MHz in three runs (#277).
func coreClockKHz(cpu int) (float64, error) {
	var khz float64
	var err error
	if e := onCPU(cpu, func() {
		attr := unix.PerfEventAttr{Type: unix.PERF_TYPE_HARDWARE, Config: unix.PERF_COUNT_HW_CPU_CYCLES,
			Read_format: unix.PERF_FORMAT_TOTAL_TIME_ENABLED | unix.PERF_FORMAT_TOTAL_TIME_RUNNING}
		attr.Size = uint32(unsafe.Sizeof(attr))
		var fd int
		if fd, err = unix.PerfEventOpen(&attr, 0, -1, -1, unix.PERF_FLAG_FD_CLOEXEC); err != nil {
			return
		}
		defer unix.Close(fd)
		read := func() (cycles, ns uint64) {
			var b [24]byte // the count, the time enabled, the time counted
			if n, e := unix.Read(fd, b[:]); e != nil || n != len(b) {
				err = fmt.Errorf("read the cycle counter: %d bytes, %v", n, e)
			}
			return binary.NativeEndian.Uint64(b[:]), binary.NativeEndian.Uint64(b[16:])
		}
		var rounds []float64
		c0, t0 := read()
		for range paceRefSteps / 8192 {
			paceCaseSink ^= paceChain(c0|1, 8192)
			c1, t1 := read()
			if err == nil && (t1 <= t0 || c1 <= c0) {
				err = errors.New("the cycle counter did not count")
			}
			if err != nil {
				return
			}
			rounds = append(rounds, float64(c1-c0)/float64(t1-t0)*1e6)
			c0, t0 = c1, t1
		}
		khz = medianOf(rounds)
	}); e != nil {
		return 0, e
	}
	return khz, err
}

func cpufreqFile(cpu int, name string) string {
	return fmt.Sprintf("/sys/devices/system/cpu/cpu%d/cpufreq/%s", cpu, name)
}

// coreThreads are the CPUs that share cpu's core, itself included. Limited
// alone, CPU 15 of an i7-11800H said 800 MHz and ran at its idle sibling's
// 4.6 GHz: the pace moved 1.05x (#277).
func coreThreads(cpu int) ([]int, error) {
	b, err := os.ReadFile(fmt.Sprintf("/sys/devices/system/cpu/cpu%d/topology/thread_siblings_list", cpu))
	if err != nil {
		return nil, err
	}
	return bpf.ParseCPUList(strings.TrimSpace(string(b)))
}

func within(v, want, tol float64) bool { return v >= want*(1-tol) && v <= want*(1+tol) }

// clockFollowed says the CPU's observed frequency rose by more than the
// grade's tolerance from its minimum limit to its maximum. Otherwise the
// grade has nothing to divide by: a governor that ignores the limits (#277).
func clockFollowed(slowKHz, fastKHz float64) bool {
	return slowKHz > 0 && fastKHz/slowKHz > 1+paceTolerance
}

// underHypervisor reads x86's own answer, a CPU flag the hypervisor sets. In a
// guest the cpufreq files are the hypervisor's, and what they say is no evidence
// of the clock (#277). Two Azure runners: 3902 MHz at the minimum and 3544 at
// the maximum, with a pace of 11756 and 11749 ns; then 800 and 2993 MHz, with
// 16450 and 16448. arm64 has no such flag: clockFollowed is all there is.
func underHypervisor(cpuinfo string) bool {
	for line := range strings.Lines(cpuinfo) {
		if name, flags, ok := strings.Cut(line, ":"); ok && strings.TrimSpace(name) == "flags" {
			return slices.Contains(strings.Fields(flags), "hypervisor")
		}
	}
	return false
}

func medianOf(v []float64) float64 {
	s := append([]float64(nil), v...)
	sort.Float64s(s)
	if n := len(s); n%2 == 0 {
		return (s[n/2-1] + s[n/2]) / 2
	}
	return s[len(s)/2]
}

var paceCaseSink uint64

// paceChain is the collector's sequence: n dependent xorshift64 steps.
//
//go:noinline
func paceChain(x uint64, n int) uint64 {
	for i := 0; i < n; i++ {
		x ^= x << 13
		x ^= x >> 7
		x ^= x << 17
	}
	return x
}

// pacedReference is the CPU time of one step of the sequence on cpu, from a
// run paceRefSteps long: the fastest of three. Beside a hog it is still the
// work's own time, since the thread's clock stops while it waits.
func pacedReference(cpu int) (float64, error) {
	best := time.Duration(1 << 62)
	err := onCPU(cpu, func() {
		for r := 0; r < 3; r++ {
			t0 := threadCPU()
			paceCaseSink ^= paceChain(uint64(t0)|1, paceRefSteps)
			best = min(best, threadCPU()-t0)
		}
	})
	return float64(best.Nanoseconds()) / paceRefSteps, err
}

// wallStretch is a 20ms run of the sequence on cpu, wall time over CPU time.
func wallStretch(cpu int) (float64, error) {
	var stretch float64
	err := onCPU(cpu, func() {
		w0, c0 := time.Now(), threadCPU()
		for threadCPU()-c0 < 20*time.Millisecond {
			paceCaseSink ^= paceChain(uint64(w0.UnixNano())|1, 8192)
		}
		stretch = float64(time.Since(w0)) / float64(threadCPU()-c0)
	})
	return stretch, err
}

// paceHog is a CPU-bound thread pinned beside the target. It is not a
// quietThread: paceChain is a leaf the compiler gives no preemption check, so
// with signals blocked the hog's loop cannot be stopped for a GC, and the
// stop-the-world waits for it forever while the case waits for the GC. The
// full suite hung that way, the hog the one thread running. Its thread is
// never handed back, so its affinity ends with it.
type paceHog struct {
	quit atomic.Bool
	done chan error
}

func startPaceHog(cpu int) (*paceHog, error) {
	h := &paceHog{done: make(chan error, 1)}
	started := make(chan struct{})
	go func() {
		runtime.LockOSThread() // never unlocked
		var set unix.CPUSet
		set.Set(cpu)
		if err := unix.SchedSetaffinity(0, &set); err != nil {
			h.done <- err
			return
		}
		close(started)
		x := uint64(1)
		for !h.quit.Load() {
			x = paceChain(x, 1000)
		}
		paceCaseSink ^= x
		h.done <- nil
	}()
	select {
	case <-started:
		return h, nil
	case err := <-h.done:
		return nil, err
	}
}

func (h *paceHog) stop() {
	h.quit.Store(true)
	<-h.done
}
