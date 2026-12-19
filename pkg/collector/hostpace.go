package collector

import (
	"sort"
	"time"
)

// The host's pace (#273): how fast the CPUs the target may run on execute a
// fixed piece of work, so that a consumer comparing two captures can tell a
// slower machine from a slower process. A guest whose host moves its vCPUs
// between core types or frequencies sees every speed number move together,
// with steal at 0: on an arm64 Parallels guest a fixed dependent loop went
// from 1.47 to 2.5-3.1 ns an iteration, and every syscall's latency doubled
// with it.
//
// A thread pinned in turn to each of those CPUs times the work and keeps the
// fastest of a few rounds. The fastest round is the CPU's pace with
// preemption and contention filtered out: waiting for a CPU is the run
// queue's reading (#151), not this one.

const (
	paceSequence  = "xorshift64"
	paceLoopSteps = 8192 // dependent steps a round: 12-25us on the arm64 guest
	paceSyscall   = "getpid"
	paceSyscalls  = 32 // calls a round
	paceRounds    = 4  // rounds per CPU per sample; the fastest counts
	paceMaxCPUs   = 8  // CPUs a sample measures at most; more rotate
)

// PaceMethod is how the pace is measured. It rides the handshake: two paces
// compare only under one method.
type PaceMethod struct {
	Sequence         string // each step depends on the last
	Steps            int    // steps a round
	Syscall          string // the syscall timed; empty when none is
	SyscallsPerRound int
	Rounds           int // rounds per CPU per sample; the fastest counts
	MaxCPUs          int // CPUs a sample measures at most; more rotate
}

// HostPace is one sample's pace. Each CPU's figure is its fastest round; the
// median and the maximum are over the CPUs measured.
type HostPace struct {
	LoopNsMedian, LoopNsMax float64 // a round of the sequence
	// One call, averaged over a round's calls. It includes what every probe
	// on raw_syscalls adds to each syscall on the host, ptop's own included,
	// so it compares between captures with one probe set.
	SyscallNsMedian, SyscallNsMax float64
	CPUsMeasured                  int // CPUs measured in this sample
	CPUsEligible                  int // CPUs the target may run on
}

// paceRound is one CPU's fastest round of each kind.
type paceRound struct {
	loop, syscall time.Duration
}

// paceOf folds the CPUs' fastest rounds into a HostPace; nil when none was
// measured: absent, never zero.
func paceOf(rounds []paceRound, eligible int) *HostPace {
	if len(rounds) == 0 {
		return nil
	}
	loops := make([]float64, len(rounds))
	calls := make([]float64, len(rounds))
	for i, r := range rounds {
		loops[i] = float64(r.loop.Nanoseconds())
		calls[i] = float64(r.syscall.Nanoseconds()) / paceSyscalls
	}
	p := &HostPace{CPUsMeasured: len(rounds), CPUsEligible: eligible}
	p.LoopNsMedian, p.LoopNsMax = medianMax(loops)
	p.SyscallNsMedian, p.SyscallNsMax = medianMax(calls)
	return p
}

func medianMax(v []float64) (median, maximum float64) {
	s := append([]float64(nil), v...)
	sort.Float64s(s)
	n := len(s)
	if n%2 == 1 {
		median = s[n/2]
	} else {
		median = (s[n/2-1] + s[n/2]) / 2
	}
	return median, s[n-1]
}

// paceWindow is the CPUs a sample measures: all of them when they fit in
// paceMaxCPUs, else every stride-th from off, so that each sample spans the
// whole list (P cores and E cores alike) and every CPU is measured once in
// stride samples. after is the next sample's off.
func paceWindow(cpus []int, off int) (window []int, after int) {
	n := len(cpus)
	if n <= paceMaxCPUs {
		return cpus, 0
	}
	stride := (n + paceMaxCPUs - 1) / paceMaxCPUs
	off %= stride
	for i := off; i < n && len(window) < paceMaxCPUs; i += stride {
		window = append(window, cpus[i])
	}
	return window, (off + 1) % stride
}
