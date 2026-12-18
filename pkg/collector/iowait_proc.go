//go:build linux

package collector

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// IOWaitCollector publishes the time the process's threads spent blocked on
// synchronous block I/O, as a percentage of wall time, from each thread's
// delayacct_blkio_ticks (field 42 of /proc/<pid>/task/<tid>/stat).
//
// The global `iowait` of top/vmstat is idle CPU time and names no process.
// This is per task, and exact, when the kernel accounts it at all (#204):
//
//   - Delay accounting has been off by default since 5.14
//     (kernel.task_delayacct). Off, every thread's field reads 0, and Start
//     fails rather than publish a zero nobody measured.
//   - The kernel gives a thread its accounting record when it is created, and
//     only if accounting is on then. Turning the sysctl on later leaves every
//     older thread without one, reading 0 for life. That is a caveat, since no
//     /proc file says which threads have a record.
//   - /proc/<pid>/stat prints the field for the thread-group leader alone. It
//     sums faults and guest time over the threads, and this one it does not.
//     A program whose I/O runs on any other thread read 0. So every thread is
//     read, and the figure is summed over them like CPU: two threads blocked
//     the whole window read 200.
//
// A thread that exits between two readings takes its last part-window with
// it: /proc keeps no total for the threads that are gone.
type IOWaitCollector struct {
	pid    int
	caveat string
	ch     chan interface{}
	stop   chan struct{}
	mu     sync.Mutex

	last     map[int]threadBlkio // tid → the thread at the last reading
	lastBoot uint64              // the last reading, in clock ticks since boot
	lastAt   time.Time
}

// threadBlkio is one thread at one reading: when it started (field 22, clock
// ticks since boot), which tells a tid's lives apart, its blkio ticks, and
// when it was read, in the same ticks.
type threadBlkio struct {
	start, blkio, seen uint64
}

func NewIOWaitCollector() *IOWaitCollector {
	return &IOWaitCollector{
		ch:   make(chan interface{}, 16),
		stop: make(chan struct{}),
	}
}

func (c *IOWaitCollector) Start(pid int) error {
	c.pid = pid
	// The first read is the baseline: without one the first published sample
	// is a structural zero, which reads as an idle process (#156).
	if _, err := c.sample(); err != nil {
		return fmt.Errorf("process %d not found: %w", pid, err)
	}
	caveat, err := delayAccounting(os.ReadFile, kernelRelease())
	if err != nil {
		return err
	}
	c.caveat = caveat
	go c.loop()
	return nil
}

func (c *IOWaitCollector) Stop()                         { close(c.stop) }
func (c *IOWaitCollector) Subscribe() <-chan interface{} { return c.ch }

// Caveat is what the lane cannot see although it runs.
func (c *IOWaitCollector) Caveat() string { return c.caveat }

func (c *IOWaitCollector) loop() {
	t := time.NewTicker(500 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-c.stop:
			return
		case <-t.C:
			if s, err := c.sample(); err == nil {
				publish(c.ch, s)
			}
		}
	}
}

func (c *IOWaitCollector) sample() (IOWaitSample, error) {
	// The clock first: a thread that starts after it is read is still one
	// that started after this reading began.
	boot, err := bootTicks()
	if err != nil {
		return IOWaitSample{}, err
	}
	threads, err := threadBlkioTicks(c.pid)
	if err != nil {
		return IOWaitSample{}, err
	}

	for tid, t := range threads {
		t.seen = boot
		threads[tid] = t
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	now := time.Now()
	var pct float64
	if !c.lastAt.IsZero() {
		if elapsed := now.Sub(c.lastAt).Seconds(); elapsed > 0 {
			pct = float64(blkioGrowth(c.last, threads, c.lastBoot)) / clkTck / elapsed * 100
		}
		keepMissed(c.last, threads, func(tid int) bool { return threadAlive(c.pid, tid) })
	}
	c.last, c.lastBoot, c.lastAt = threads, boot, now

	return IOWaitSample{Pct: pct, Timestamp: now}, nil
}

// blkioGrowth is the wait the threads accumulated between two readings, the
// first taken at prevBoot (clock ticks since boot).
//
// A thread in both readings, in the same life, adds what it gained. One that
// is not (a tid the first reading did not have, or one reused since) adds all
// its wait only if it started after the first reading: then all of it was
// accumulated in between. One that started before was missed by the first
// reading, and its wait to date is a baseline, not growth. Counted, a thread
// with a minute of past wait would read thousands of percent in one window.
// The tick of slack covers starttime's rounding down to the tick.
//
// No thread adds more than the time between its two readings: one thread
// cannot wait longer than that, and the kernel's count sometimes does. On
// 7.3, a thread's first accounted wait was measured adding the scheduler
// clock since boot (17h47m in one 500ms window: the wait's end was stamped
// with no start), and a later window added 86 ticks in 50.
func blkioGrowth(prev, cur map[int]threadBlkio, prevBoot uint64) uint64 {
	var d uint64
	for tid, t := range cur {
		if p, ok := prev[tid]; ok && p.start == t.start {
			if t.blkio > p.blkio {
				d += min(t.blkio-p.blkio, ticksBetween(p.seen, t.seen))
			}
			continue
		}
		if t.start+1 >= prevBoot {
			d += min(t.blkio, ticksBetween(t.start, t.seen))
		}
	}
	return d
}

// ticksBetween is the span from a to b, in ticks, with one of slack for the
// rounding of each to the tick.
func ticksBetween(a, b uint64) uint64 {
	if b < a {
		return 1
	}
	return b - a + 1
}

// keepMissed carries into cur each thread of prev that cur lacks and that is
// alive: one the listing or its read missed this time. It keeps its last
// reading, so its wait is counted when it is seen again rather than lost with
// it (#253). A thread that exited is dropped.
func keepMissed(prev, cur map[int]threadBlkio, alive func(tid int) bool) {
	for tid, t := range prev {
		if _, seen := cur[tid]; !seen && alive(tid) {
			cur[tid] = t
		}
	}
}

// bootTicks is the time since boot in clock ticks, the unit and the clock of
// starttime: the kernel derives that from the task's boot-time start.
func bootTicks() (uint64, error) {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts); err != nil {
		return 0, err
	}
	return uint64(float64(ts.Nano()) / 1e9 * clkTck), nil
}

// threadAlive reports whether tid is still a thread of pid.
func threadAlive(pid, tid int) bool {
	_, err := os.Stat(fmt.Sprintf("/proc/%d/task/%d", pid, tid))
	return err == nil
}

// threadBlkioTicks reads field 42 of every thread of pid, with the thread's
// start. A thread that exits between the listing and its read is skipped.
func threadBlkioTicks(pid int) (map[int]threadBlkio, error) {
	dir := fmt.Sprintf("/proc/%d/task", pid)
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	out := make(map[int]threadBlkio, len(ents))
	for _, e := range ents {
		tid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		data, err := os.ReadFile(dir + "/" + e.Name() + "/stat")
		if err != nil {
			continue
		}
		_, _, _, _, blkio, err := parseProcStatTimes(data)
		if err != nil {
			continue
		}
		start, ok := parseProcStartTicks(string(data))
		if !ok {
			continue
		}
		out[tid] = threadBlkio{start: start, blkio: blkio}
	}
	return out, nil
}

// delayAccounting says whether the kernel accounts the target's block-I/O
// wait: an error when it cannot, and a caveat when it may miss some threads.
// read is os.ReadFile outside tests; release is uname -r.
func delayAccounting(read func(string) ([]byte, error), release string) (string, error) {
	b, err := read("/proc/sys/kernel/task_delayacct")
	switch {
	case err == nil:
	case errors.Is(err, fs.ErrNotExist):
		// Before 5.14 there was no sysctl: accounting was on unless the
		// kernel booted with nodelayacct. From 5.14 the sysctl exists
		// wherever the option is built in.
		if !kernelAtLeast(release, 5, 14) {
			if bootParam(read, "nodelayacct") {
				return "", errors.New("delay accounting is off: the kernel booted with nodelayacct")
			}
			return "", nil
		}
		return "", errors.New("this kernel has no delay accounting: kernel.task_delayacct does not exist (built without CONFIG_TASK_DELAY_ACCT)")
	default:
		return fmt.Sprintf("could not read kernel.task_delayacct (%v): a thread reads 0 when delay accounting is off", err), nil
	}
	if strings.TrimSpace(string(b)) == "0" {
		return "", errors.New("delay accounting is off (kernel.task_delayacct=0): sysctl -w kernel.task_delayacct=1, then restart the target, since a thread created while it is off is never accounted")
	}
	if bootParam(read, "delayacct") {
		return "", nil
	}
	return "kernel.task_delayacct was turned on after boot, and a thread created before then is never accounted: it reads 0 (boot with delayacct to account every thread)", nil
}

// bootParam reports whether the kernel command line carries a parameter the
// kernel matches as name. Like the kernel's __setup, a prefix is enough.
func bootParam(read func(string) ([]byte, error), name string) bool {
	b, err := read("/proc/cmdline")
	if err != nil {
		return false
	}
	for _, p := range strings.Fields(string(b)) {
		if strings.HasPrefix(p, name) {
			return true
		}
	}
	return false
}

func kernelRelease() string {
	var u unix.Utsname
	if unix.Uname(&u) != nil {
		return ""
	}
	return unix.ByteSliceToString(u.Release[:])
}

// kernelAtLeast compares the major.minor of a uname release. One it cannot
// parse counts as recent: that is every kernel ptop supports.
func kernelAtLeast(release string, major, minor int) bool {
	var ma, mi int
	if n, _ := fmt.Sscanf(release, "%d.%d", &ma, &mi); n < 2 {
		return true
	}
	return ma > major || ma == major && mi >= minor
}
