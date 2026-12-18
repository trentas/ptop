//go:build linux

package collector

import (
	"io/fs"
	"os"
	"runtime"
	"strings"
	"sync"
	"testing"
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
	prev := map[int]uint64{100: 50, 101: 10, 102: 7, 104: 40}
	cur := map[int]uint64{
		100: 55, // leader: +5
		101: 30, // a worker: +20
		// 102 exited: its last part-window is gone, nothing to add
		103: 4, // created since: all of it is new
		104: 3, // reads lower: a new thread on a reused tid
	}
	if got, want := blkioGrowth(prev, cur), uint64(5+20+4+3); got != want {
		t.Errorf("growth = %d, want %d", got, want)
	}
}

// Every thread is read, not only the leader.
func TestThreadBlkioTicksReadsEveryThread(t *testing.T) {
	const extra = 4
	var ready, release sync.WaitGroup
	ready.Add(extra)
	release.Add(1)
	for i := 0; i < extra; i++ {
		go func() {
			runtime.LockOSThread() // never unlocked: the thread exits with the goroutine
			ready.Done()
			release.Wait()
		}()
	}
	ready.Wait()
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
