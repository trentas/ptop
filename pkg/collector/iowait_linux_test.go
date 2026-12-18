//go:build linux

package collector

import (
	"fmt"
	"io/fs"
	"os"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// fakeProc answers reads of the two files delayAccounting consults.
func fakeProc(sysctl, cmdline string) func(string) ([]byte, error) {
	return func(path string) ([]byte, error) {
		switch path {
		case "/proc/sys/kernel/task_delayacct":
			if sysctl == "" {
				return nil, fs.ErrNotExist
			}
			return []byte(sysctl + "\n"), nil
		case "/proc/cmdline":
			return []byte(cmdline + "\n"), nil
		}
		return nil, fs.ErrNotExist
	}
}

// #204: with delay accounting off every thread reads 0, and that zero must
// not reach anyone as a measurement.
func TestDelayAccounting(t *testing.T) {
	const boot = "BOOT_IMAGE=/vmlinuz root=/dev/sda1 quiet"
	for _, tc := range []struct {
		name, sysctl, cmdline, release string
		fails                          bool
		caveat                         bool
		says                           string
	}{
		{name: "off", sysctl: "0", cmdline: boot, release: "7.0.0", fails: true, says: "kernel.task_delayacct=0"},
		{name: "off, and the fix says restart", sysctl: "0", cmdline: boot, release: "7.0.0", fails: true, says: "restart the target"},
		{name: "on from boot", sysctl: "1", cmdline: boot + " delayacct", release: "7.0.0"},
		{name: "on after boot", sysctl: "1", cmdline: boot, release: "7.0.0", caveat: true, says: "turned on after boot"},
		{name: "no sysctl on 5.14+: compiled out", release: "6.8.0-45-generic", cmdline: boot, fails: true, says: "CONFIG_TASK_DELAY_ACCT"},
		{name: "no sysctl before 5.14: on by default", release: "5.10.0", cmdline: boot},
		{name: "no sysctl before 5.14, nodelayacct", release: "5.13.0", cmdline: boot + " nodelayacct", fails: true, says: "nodelayacct"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			caveat, err := delayAccounting(fakeProc(tc.sysctl, tc.cmdline), tc.release)
			if (err != nil) != tc.fails {
				t.Fatalf("err = %v, want failure %v", err, tc.fails)
			}
			if (caveat != "") != tc.caveat {
				t.Errorf("caveat = %q, want one: %v", caveat, tc.caveat)
			}
			got := caveat
			if err != nil {
				got = err.Error()
			}
			if !strings.Contains(got, tc.says) {
				t.Errorf("%q does not say %q", got, tc.says)
			}
		})
	}
}

// "nodelayacct" turns accounting off, so it must not read as the
// parameter that turns it on.
func TestBootParamIsNotASubstring(t *testing.T) {
	if bootParam(fakeProc("1", "quiet nodelayacct"), "delayacct") {
		t.Error("nodelayacct read as delayacct")
	}
	if !bootParam(fakeProc("1", "quiet delayacct splash"), "delayacct") {
		t.Error("delayacct not found")
	}
}

func TestKernelAtLeast(t *testing.T) {
	for release, want := range map[string]bool{
		"5.13.19": false, "5.14.0": true, "5.15.0-91-generic": true, "6.1.0": true,
		"4.19.0": false, "7.3.6-47-omarchy": true, "": true,
	} {
		if got := kernelAtLeast(release, 5, 14); got != want {
			t.Errorf("kernelAtLeast(%q, 5.14) = %v, want %v", release, got, want)
		}
	}
}

// The wait is summed over the threads: field 42 of /proc/<pid>/stat is the
// leader's alone, so a process whose I/O ran on any other thread read 0.
func TestBlkioGrowthSumsThreads(t *testing.T) {
	const prevBoot, boot = 10_000, 10_050 // the two readings, in ticks since boot
	prev := map[int]threadBlkio{
		100: {start: 5, blkio: 50, seen: prevBoot},
		101: {start: 900, blkio: 10, seen: prevBoot},
		102: {start: 900, blkio: 7, seen: prevBoot},
		104: {start: 900, blkio: 40, seen: prevBoot},
	}
	cur := map[int]threadBlkio{
		100: {start: 5, blkio: 55, seen: boot},   // leader: +5
		101: {start: 900, blkio: 30, seen: boot}, // a worker: +20
		// 102 exited: its last part-window is gone, nothing to add
		103: {start: prevBoot + 20, blkio: 4, seen: boot}, // created since: all of it is new
		104: {start: prevBoot + 30, blkio: 3, seen: boot}, // a new thread on a reused tid
	}
	if got, want := blkioGrowth(prev, cur, prevBoot), uint64(5+20+4+3); got != want {
		t.Errorf("growth = %d, want %d", got, want)
	}
}

// No thread adds more than the span between its readings. The kernel's count
// was measured adding the scheduler clock since boot on a thread's first wait,
// and 86 ticks in a 50-tick window later on.
func TestBlkioGrowthIsBoundedByTheWindow(t *testing.T) {
	const prevBoot, boot = 10_000, 10_050
	prev := map[int]threadBlkio{
		100: {start: 5, blkio: 0, seen: prevBoot},
		101: {start: 5, blkio: 98, seen: prevBoot},
	}
	cur := map[int]threadBlkio{
		100: {start: 5, blkio: 6_400_020, seen: boot},       // the first wait, stamped from 0
		101: {start: 5, blkio: 184, seen: boot},             // 86 in 50
		102: {start: prevBoot + 40, blkio: 900, seen: boot}, // new: no more than its 10 ticks of life
	}
	if got, want := blkioGrowth(prev, cur, prevBoot), uint64(51+51+11); got != want {
		t.Errorf("growth = %d, want %d: each thread at most its span, plus a tick", got, want)
	}
}

// A thread the first reading missed is a baseline, not growth: counting its
// past wait in one window read thousands of percent (#253). So is a thread on
// a reused tid that started before the first reading, even reading higher.
func TestBlkioGrowthMissedThreadIsABaseline(t *testing.T) {
	const prevBoot, boot = 10_000, 10_050
	prev := map[int]threadBlkio{100: {start: 5, blkio: 50, seen: prevBoot}, 104: {start: 900, blkio: 40, seen: prevBoot}}
	cur := map[int]threadBlkio{
		100: {start: 5, blkio: 52, seen: boot},           // +2
		101: {start: 900, blkio: 4000, seen: boot},       // 40s of past wait, missed last time
		104: {start: 9000, blkio: 900, seen: boot},       // reused before the first reading: missed too
		105: {start: prevBoot - 1, blkio: 1, seen: boot}, // started within a tick of it: new
	}
	if got, want := blkioGrowth(prev, cur, prevBoot), uint64(2+1); got != want {
		t.Errorf("growth = %d, want %d", got, want)
	}
}

// A thread a reading misses keeps its last value while it lives, so its wait
// is counted when it is seen again, once; one that exited is dropped.
func TestKeepMissedThreads(t *testing.T) {
	prev := map[int]threadBlkio{
		100: {start: 5, blkio: 50, seen: 10_000},
		101: {start: 900, blkio: 10, seen: 10_000},
		102: {start: 900, blkio: 7, seen: 10_000},
	}
	cur := map[int]threadBlkio{100: {start: 5, blkio: 52, seen: 10_050}}
	keepMissed(prev, cur, func(tid int) bool { return tid == 101 })
	if got := cur[101]; got != prev[101] {
		t.Errorf("missed and alive: %+v, want its last reading %+v", got, prev[101])
	}
	if _, ok := cur[102]; ok {
		t.Error("an exited thread was kept")
	}
	if cur[100].blkio != 52 {
		t.Error("a thread read this time was overwritten by its last reading")
	}
	// Seen again with 80 more ticks over the two windows since it was last
	// read, it adds those 80: the bound is its own span, not the last window.
	next := map[int]threadBlkio{100: {start: 5, blkio: 52, seen: 10_100}, 101: {start: 900, blkio: 90, seen: 10_100}}
	if got := blkioGrowth(cur, next, 10_050); got != 80 {
		t.Errorf("growth = %d, want the 80 the missed thread gained", got)
	}
	if !threadAlive(os.Getpid(), os.Getpid()) || threadAlive(os.Getpid(), 1<<30) {
		t.Error("threadAlive does not tell a thread of the process from none")
	}
}

// Every thread is read, not only the leader.
func TestThreadBlkioTicksReadsEveryThread(t *testing.T) {
	const extra = 4
	var ready, release sync.WaitGroup
	ready.Add(extra)
	release.Add(1)
	tids := make(chan int, extra)
	for i := 0; i < extra; i++ {
		go func() {
			runtime.LockOSThread() // never unlocked: the thread exits with the goroutine
			tids <- unix.Gettid()
			ready.Done()
			release.Wait()
		}()
	}
	ready.Wait()
	close(tids)
	t.Cleanup(func() {
		for tid := range tids {
			waitThreadGone(t, tid)
		}
	})
	defer release.Done()

	ticks, err := threadBlkioTicks(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	if len(ticks) <= extra {
		t.Errorf("read %d threads, want more than the %d locked ones", len(ticks), extra)
	}
	if _, ok := ticks[os.Getpid()]; !ok {
		t.Error("the leader is missing")
	}
}

// The io probe says why its iowait lane is missing, or what it cannot see.
func TestIOWaitNoteReachesTheIOProbe(t *testing.T) {
	s := &Set{IOThroughput: &IOThroughputCollector{}, ioWaitOff: "delay accounting is off"}
	s.probes.active(SubsystemIO, SourceProc)
	if note := s.ioWaitNote(); note != "" {
		s.probes.caveat(SubsystemIO, note)
	}
	st := statusMap(t, s.Probes())[SubsystemIO]
	if st.State != ProbeActive || st.Detail != "no iowait: delay accounting is off" {
		t.Errorf("io = %+v, want active with the reason iowait has no source", st)
	}

	s = &Set{IOWait: &IOWaitCollector{caveat: "turned on after boot"}}
	if got := s.ioWaitNote(); got != "iowait: turned on after boot" {
		t.Errorf("note = %q, want the running lane's caveat", got)
	}
	if got := (&Set{IOWait: &IOWaitCollector{}}).ioWaitNote(); got != "" {
		t.Errorf("note = %q on a lane with nothing to qualify", got)
	}
}

// With no io lane at all, the probe's record says why the /proc lanes did not
// run too, after the eBPF lane's own reason. A target whose /proc/<pid>/io is
// another user's had iowait before #204, and has nothing with accounting off.
func TestIOWithNoLaneSaysWhy(t *testing.T) {
	s := &Set{ioWaitOff: "delay accounting is off", ioThroughputOff: "could not read /proc/1/io: permission denied"}
	s.probes.disabled(SubsystemIO, "--no-ebpf")
	s.probes.note(SubsystemIO, s.ioProcOff())
	st := statusMap(t, s.Probes())[SubsystemIO]
	want := "--no-ebpf; no iowait: delay accounting is off; no throughput: could not read /proc/1/io: permission denied"
	if st.State != ProbeDisabled || st.Detail != want {
		t.Errorf("io = %+v, want disabled with %q", st, want)
	}

	var l probeLog
	l.note(SubsystemIO, "no iowait: off")
	if st, _ := l.get(SubsystemIO); st.State != ProbeFailed || st.Detail != "no iowait: off" {
		t.Errorf("with no record: %+v, want failed with the note", st)
	}
	l.active(SubsystemCPU, SourceProc)
	l.note(SubsystemCPU, "ignored")
	if st, _ := l.get(SubsystemCPU); st.Detail != "" {
		t.Errorf("a note changed an active probe: %+v", st)
	}
}

// A second caveat on an active probe is added to the first, not put in its
// place: io's eBPF lane and its iowait lane each have their own.
func TestCaveatsAccumulate(t *testing.T) {
	var l probeLog
	l.active(SubsystemIO, "eBPF")
	l.caveat(SubsystemIO, "first")
	l.caveat(SubsystemIO, "second")
	if st, _ := l.get(SubsystemIO); st.Detail != "first; second" {
		t.Errorf("detail = %q", st.Detail)
	}
}

// When the filter check withdraws the eBPF lane, io names the /proc lanes it
// still has, and keeps what it said about iowait.
func TestFailFilterNamesTheLanesLeft(t *testing.T) {
	s := &Set{IOThroughput: &IOThroughputCollector{}, ioWaitOff: "delay accounting is off"}
	s.probes.active(SubsystemIO, "eBPF")
	s.failFilter(FilterBlindPrefix + ": test")
	st, _ := s.probes.get(SubsystemIO)
	if !strings.HasPrefix(st.Detail, "throughput only, from /proc") {
		t.Errorf("detail = %q, want it to name throughput alone", st.Detail)
	}
	if !strings.Contains(st.Detail, "no iowait: delay accounting is off") {
		t.Errorf("detail = %q lost the iowait reason", st.Detail)
	}
}

// A thread's starttime and bootTicks are one clock in one unit: a thread
// started between two readings of bootTicks has a start between them. The
// new-or-missed rule in blkioGrowth rests on it.
func TestBootTicksIsStarttimesClock(t *testing.T) {
	before, err := bootTicks()
	if err != nil {
		t.Fatal(err)
	}
	tidc := make(chan int)
	done := make(chan struct{})
	go func() {
		runtime.LockOSThread() // never unlocked: the thread exits with the goroutine
		tidc <- unix.Gettid()
		<-done
	}()
	tid := <-tidc
	t.Cleanup(func() { waitThreadGone(t, tid) })
	defer close(done)
	after, err := bootTicks()
	if err != nil {
		t.Fatal(err)
	}
	threads, err := threadBlkioTicks(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	th, ok := threads[tid]
	if !ok {
		t.Fatalf("thread %d not read", tid)
	}
	// LockOSThread may reuse an idle thread; only a new one dates the clock.
	if th.start+1 < before {
		t.Skipf("the goroutine got a thread started earlier (start %d, before %d)", th.start, before)
	}
	if th.start > after {
		t.Errorf("start %d after the second reading %d: not one clock", th.start, after)
	}
}

// waitThreadGone returns once a thread a test locked and let go has exited.
// The exit is asynchronous, and it unmaps the thread's stack: left to run
// into the next test, it took 8 MiB or more out of the data segment that
// TestProcMemNamesWhatItMeasures was measuring. A locked goroutine that exits
// on the main thread wedges it instead, and that thread stays.
func waitThreadGone(t *testing.T, tid int) {
	t.Helper()
	if tid == os.Getpid() {
		return
	}
	task := fmt.Sprintf("/proc/self/task/%d", tid)
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := os.Stat(task); err != nil {
			return
		}
		if time.Now().After(deadline) {
			t.Logf("thread %d still alive 5s after its goroutine ended", tid)
			return
		}
		time.Sleep(time.Millisecond)
	}
}
