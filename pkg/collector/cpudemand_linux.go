//go:build linux

package collector

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/trentas/ptop/internal/bpf"
)

// CPUDemandCollector reads the CPU a cgroup used in each enforcement period (#223).
//
// The kernel counts it: cpu.stat's usage_usec, read at the end of each period. Its
// bandwidth timer keeps one phase on CLOCK_MONOTONIC for as long as the period is not
// changed, through idle time and a new quota, and nr_periods moves when it fires. So the
// phase is found once, and each reading is of one of the kernel's periods: read at any
// other phase, a period could show up to twice the quota. No program runs in the target.
type CPUDemandCollector struct {
	pid    int
	cgroup string // fixed in cgroup mode
	ch     chan interface{}
	stop   chan struct{}
	once   sync.Once
	done   sync.WaitGroup

	hidden bool

	mu     sync.Mutex // the aggregate, and what the threads are counted of
	agg    cpuDemandAgg
	watch  string // the directory of the level measured
	reader *bpf.RunnableReader
	off    string // why the threads are not counted

	// The reading loop's own.
	levels []cpuDemandLevel
	at     int        // the level measured
	files  []*os.File // each level's cpu.stat, nil where it has no quota and is not measured
	epoch  uint32
	phase  time.Duration
	found  bool // the kernel's phase
}

func NewCPUDemandCollector() *CPUDemandCollector {
	return &CPUDemandCollector{ch: make(chan interface{}, 4), stop: make(chan struct{})}
}

func (c *CPUDemandCollector) Start(pid int) error {
	c.pid = pid
	return c.start()
}

// StartCgroup measures the cgroup of spec, a path or a container id, or a level above.
func (c *CPUDemandCollector) StartCgroup(spec string) error {
	path, _, err := bpf.ResolveCgroupSpec(spec)
	if err != nil {
		return err
	}
	if c.cgroup = CgroupBelowRoot(path); c.cgroup == "" {
		return fmt.Errorf("cgroup %s is outside %s", path, cgroupRoot)
	}
	return c.start()
}

func (c *CPUDemandCollector) start() error {
	// The first cgroup namespace has a fixed inode (PROC_CGROUP_INIT_INO).
	ns, err := os.Readlink("/proc/self/ns/cgroup")
	c.hidden = err == nil && ns != "cgroup:[4026531835]"
	if err := c.resolve(); err != nil {
		return err
	}
	if p := c.agg.d.Period; p < cpuDemandMinPeriod {
		c.closeFiles()
		return errCPUDemandUnsupported(cpuDemandShortPeriod(p))
	}
	if c.reader, err = bpf.OpenRunnableReader(); err != nil {
		c.off = err.Error()
	} else if err := c.reader.Watch(c.watch); err != nil {
		c.off = err.Error()
	} else {
		c.done.Add(1)
		go c.countThreads()
	}
	c.done.Add(1)
	go c.loop()
	return nil
}

func (c *CPUDemandCollector) Stop() {
	c.once.Do(func() {
		close(c.stop)
		c.done.Wait()
		c.closeFiles()
		if c.reader != nil {
			_ = c.reader.Close()
		}
	})
}

func (c *CPUDemandCollector) Subscribe() <-chan interface{} { return c.ch }

// Caveat says what of the reading there is none of.
func (c *CPUDemandCollector) Caveat() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.off != "" {
		return "runnable threads not counted: " + c.off
	}
	return ""
}

func (c *CPUDemandCollector) closeFiles() {
	for _, f := range c.files {
		if f != nil {
			_ = f.Close()
		}
	}
	c.files = nil
}

// resolve finds the level to measure, and begins an epoch when it, or a limit on the
// target's path, is another than before.
func (c *CPUDemandCollector) resolve() error {
	cg := c.cgroup
	if cg == "" {
		b, err := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", c.pid))
		if err != nil {
			return err
		}
		if cg, err = cpuDemandCgroup(string(b)); err != nil {
			return err
		}
	}
	// Its tasks are in no fair run queue, and nothing says how many wait.
	if readTrim("/sys/kernel/sched_ext/state") == "enabled" {
		c.mu.Lock()
		c.off = "a sched_ext scheduler runs the tasks"
		c.mu.Unlock()
	}
	levels := cpuDemandLevels(cg, func(cgroup, file string) string { return readTrim(filepath.Join(cgroupRoot, cgroup, file)) })
	if len(levels) == 0 {
		return errCPUDemandUnsupported("the root cgroup has no CPU usage of its own to read")
	}
	same := len(levels) == len(c.levels)
	for i := range levels {
		same = same && levels[i] == c.levels[i]
	}
	if same && c.files != nil {
		return nil
	}
	c.closeFiles()
	at := tightest(levels)
	files := make([]*os.File, len(levels))
	for i, l := range levels {
		if i != at && l.quota == 0 {
			continue
		}
		f, err := os.Open(filepath.Join(cgroupRoot, l.cgroup, "cpu.stat"))
		if err != nil {
			c.files = files
			c.closeFiles()
			c.levels = nil
			return err
		}
		files[i] = f
	}
	// The phase is the timer's, which a new quota does not move.
	keep := c.found && c.levels != nil && c.levels[c.at].cgroup == levels[at].cgroup && c.levels[c.at].period == levels[at].period
	c.levels, c.at, c.files, c.found = levels, at, files, keep
	c.epoch++
	c.mu.Lock()
	c.agg.restart(levels[at], c.epoch)
	c.agg.d.AncestorsHidden, c.agg.d.Aligned = c.hidden, keep
	if !keep {
		c.phase = rand.N(c.agg.d.Period)
	}
	dir := filepath.Join(cgroupRoot, levels[at].cgroup)
	moved := dir != c.watch
	c.watch = dir
	if moved && c.reader != nil {
		c.off = ""
		if err := c.reader.Watch(dir); err != nil {
			c.off = err.Error()
		}
	}
	c.mu.Unlock()
	return nil
}

func monoNow() time.Duration {
	var ts unix.Timespec
	_ = unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts)
	return time.Duration(ts.Nano())
}

// sleepUntil sleeps to a moment of CLOCK_MONOTONIC. A Go timer is late by up to 1ms,
// which is 1% of a period.
func sleepUntil(at time.Duration) {
	ts := unix.NsecToTimespec(int64(at))
	for unix.ClockNanosleep(unix.CLOCK_MONOTONIC, unix.TIMER_ABSTIME, &ts, nil) == unix.EINTR {
	}
}

func (c *CPUDemandCollector) read() (cpuDemandReading, error) {
	var r cpuDemandReading
	if c.files == nil {
		return r, errors.New("no cgroup")
	}
	var buf [4096]byte
	stat := func(f *os.File) (cpuStat, error) {
		n, err := unix.Pread(int(f.Fd()), buf[:], 0)
		if err != nil {
			return cpuStat{}, err
		}
		s, ok := parseDemandStat(string(buf[:n]))
		if !ok {
			return s, errors.New("cpu.stat has no usage_usec")
		}
		return s, nil
	}
	var err error
	before := monoNow()
	if r.stat, err = stat(c.files[c.at]); err != nil {
		return r, err
	}
	r.at = before + (monoNow()-before)/2
	for i, f := range c.files {
		if f == nil || i == c.at {
			continue
		}
		s, err := stat(f)
		if err != nil {
			return r, err
		}
		r.elsewhere += s.throttled
	}
	return r, nil
}

const (
	// cpuDemandMargin is how long after a period's end it is read: the kernel counts a
	// throttled period as its timer fires.
	cpuDemandMargin = 300 * time.Microsecond
	cpuDemandProbe  = 500 * time.Microsecond
)

// findPhase watches nr_periods until it moves: the kernel's timer has just fired. The
// reading that saw it is the first at a period's end.
func (c *CPUDemandCollector) findPhase(period time.Duration) (cpuDemandReading, bool) {
	first, err := c.read()
	if err != nil {
		return first, false
	}
	for end := first.at + period + period/10; ; {
		sleepUntil(monoNow() + cpuDemandProbe)
		r, err := c.read()
		if err != nil || r.at > end {
			return r, false
		}
		if r.stat.periods != first.stat.periods {
			c.phase, c.found = r.at%period, true
			return r, true
		}
	}
}

func (c *CPUDemandCollector) loop() {
	defer c.done.Done()
	resolved, published := monoNow(), monoNow()
	var last cpuDemandReading
	var have bool
	for {
		select {
		case <-c.stop:
			return
		default:
		}
		now := monoNow()
		if now-resolved >= time.Second {
			resolved = now
			epoch := c.epoch
			if err := c.resolve(); err != nil {
				c.closeFiles()
				c.levels = nil
			}
			if c.epoch != epoch {
				have = false
			}
		}
		c.mu.Lock()
		period, quota := c.agg.d.Period, c.agg.d.QuotaCores > 0
		c.mu.Unlock()
		if c.files == nil || period < cpuDemandMinPeriod {
			sleepUntil(now + 200*time.Millisecond)
			have = false
		} else {
			margin := time.Duration(0)
			if c.found {
				margin = cpuDemandMargin
			}
			sleepUntil(nextPeriodEnd(now-margin, c.phase, period) + margin)
			r, err := c.read()
			// The kernel's timer can be late on a busy host. With CPU used in the
			// period it is due.
			for i := 0; err == nil && c.found && have && i < 3 && r.stat.usageUsec != last.stat.usageUsec && r.stat.periods == last.stat.periods; i++ {
				sleepUntil(monoNow() + cpuDemandMargin)
				r, err = c.read()
			}
			switch {
			case err != nil:
				c.mu.Lock()
				c.agg.gap(1)
				c.mu.Unlock()
				have = false
			case quota && !c.found && have && r.stat.periods != last.stat.periods:
				// The first activity under a quota: from here the kernel's phase is known.
				r, found := c.findPhase(period)
				c.mu.Lock()
				c.agg.gap(uint64((monoNow()-last.at)/period) + 1)
				if found {
					c.agg.d.Aligned = true
					c.agg.add(r)
				}
				c.mu.Unlock()
				last, have = r, found
			default:
				c.mu.Lock()
				c.agg.add(r)
				c.mu.Unlock()
				last, have = r, true
			}
		}
		if now := monoNow(); now-published >= time.Second {
			published = now
			c.mu.Lock()
			d := c.agg.snapshot(time.Now())
			d.RunnableOff = c.off
			c.mu.Unlock()
			if d.RunnableOff != "" {
				d.Runnable = nil
			}
			publish(c.ch, d)
		}
	}
}

// countThreads reads the runnable threads at random moments: a fixed interval could keep
// step with what the target does.
func (c *CPUDemandCollector) countThreads() {
	defer c.done.Done()
	for {
		select {
		case <-c.stop:
			return
		case <-time.After(5*time.Millisecond + rand.N(10*time.Millisecond)):
		}
		c.mu.Lock()
		if c.off == "" {
			switch r, err := c.reader.Read(); {
			case err != nil:
				c.off = err.Error()
			case r.HasGroup == 0:
				c.off = "the cpu controller is not enabled for " + c.agg.d.Cgroup
			default:
				c.agg.addRunnable(r.Threads, r.HeldCPUs > 0)
			}
		}
		c.mu.Unlock()
	}
}
