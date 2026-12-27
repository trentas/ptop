//go:build linux

package collector

import (
	"os"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// The pacer measures each CPU it can pin to, serves a reading to every
// collector while it is fresh, and stops with the last one.
func TestPacer(t *testing.T) {
	cpus := paceCPUs(os.Getpid(), "")
	if len(cpus) == 0 {
		t.Skip("no CPU list")
	}
	if got := paceFor(cpus); got != nil {
		t.Fatalf("no collector holds the pacer, yet it measured %v", got)
	}
	acquirePacer()
	acquirePacer()
	first := paceFor(cpus)
	at := pacing.last[cpus[0]].at
	if len(first) != len(cpus) {
		t.Fatalf("%d readings for %d CPUs", len(first), len(cpus))
	}
	for i, r := range first {
		if r.loop <= 0 || r.syscall <= 0 {
			t.Errorf("CPU %d: %+v", cpus[i], r)
		}
	}
	if again := paceFor(cpus); again[0] != first[0] {
		t.Errorf("a fresh reading was taken again: %+v, then %+v", first[0], again[0])
	}
	// A CPU no thread may run on has no reading: absent, not zero.
	if got := paceFor([]int{cpus[len(cpus)-1] + 512}); len(got) != 0 {
		t.Errorf("a CPU past the online ones read %+v", got)
	}
	releasePacer()
	time.Sleep(paceFresh())
	if got := paceFor(cpus[:1]); len(got) != 1 || !pacing.last[cpus[0]].at.After(at) { // two rounds can read the same
		t.Errorf("a stale reading was served: %+v", got)
	}
	releasePacer()
	if got := paceFor(cpus); got != nil {
		t.Errorf("the pacer outlived its last collector: %v", got)
	}
}

// The first sample carries the pace, over the CPUs the target may run on.
func TestHostCollectorPace(t *testing.T) {
	cmd, err := os.StartProcess("/bin/sleep", []string{"sleep", "30"}, &os.ProcAttr{})
	if err != nil {
		t.Skip(err)
	}
	defer func() { cmd.Signal(syscall.SIGKILL); cmd.Wait() }()
	all := paceCPUs(os.Getpid(), "")
	var one unix.CPUSet
	one.Set(all[len(all)-1])
	if err := unix.SchedSetaffinity(cmd.Pid, &one); err != nil {
		t.Skip(err)
	}
	c := NewHostCollector()
	if err := c.Start(cmd.Pid); err != nil {
		t.Skip(err)
	}
	defer c.Stop()
	p := (<-c.Subscribe()).(HostSample).Pace
	if p == nil || p.CPUsEligible != 1 || p.CPUsMeasured != 1 || p.LoopNsMedian <= 0 || p.LoopNsMedian != p.LoopNsMax {
		t.Errorf("pace of a target on one CPU = %+v", p)
	}
	if ReadHostInfo().PaceMethod == nil {
		t.Error("the handshake does not name the method")
	}
}

// BenchmarkPaceSample is what one sample costs ptop on every online CPU: the
// pacer's CPU time, which is time those CPUs did not run the target.
func BenchmarkPaceSample(b *testing.B) {
	cpus := paceCPUs(os.Getpid(), "")
	acquirePacer()
	defer releasePacer()
	var r0, r1 unix.Rusage
	unix.Getrusage(unix.RUSAGE_SELF, &r0)
	t0 := time.Now()
	for i := 0; i < b.N; i++ {
		pacing.mu.Lock()
		pacing.req <- cpus
		<-pacing.resp
		pacing.mu.Unlock()
	}
	wall := time.Since(t0)
	unix.Getrusage(unix.RUSAGE_SELF, &r1)
	cpu := time.Duration(r1.Utime.Nano()+r1.Stime.Nano()-r0.Utime.Nano()-r0.Stime.Nano()) / time.Duration(b.N)
	b.ReportMetric(float64(cpu.Microseconds()), "cpu-us/sample")
	b.ReportMetric(float64(cpu.Microseconds())/float64(len(cpus)), "cpu-us/cpu")
	b.ReportMetric(float64((wall / time.Duration(b.N)).Microseconds()), "wall-us/sample")
}
