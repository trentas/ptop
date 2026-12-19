//go:build linux

package collector

import (
	"math"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/trentas/ptop/internal/bpf"
)

// Linux measures the pace; the handshake names how.
var hostPaceMethod = &PaceMethod{
	Sequence: paceSequence, Steps: paceLoopSteps, Syscall: paceSyscall,
	SyscallsPerRound: paceSyscalls, Rounds: paceRounds, MaxCPUs: paceMaxCPUs,
}

// paceFresh is how long a CPU's reading serves every HostCollector: the pace
// is the host's, so targets on one CPU share its reading rather than each
// pinning a thread there every second.
func paceFresh() time.Duration { return hostTick() / 2 }

// pacing is the process's one pacer, started with the first HostCollector and
// stopped with the last.
var pacing struct {
	mu   sync.Mutex
	refs int
	req  chan []int
	resp chan []paceReading
	last map[int]paceReading
}

type paceReading struct {
	cpu int
	at  time.Time
	r   paceRound
}

func acquirePacer() {
	pacing.mu.Lock()
	defer pacing.mu.Unlock()
	if pacing.refs++; pacing.refs > 1 {
		return
	}
	pacing.req, pacing.resp = make(chan []int), make(chan []paceReading)
	pacing.last = make(map[int]paceReading)
	go pacerLoop(pacing.req, pacing.resp)
}

func releasePacer() {
	pacing.mu.Lock()
	defer pacing.mu.Unlock()
	if pacing.refs--; pacing.refs == 0 {
		close(pacing.req)
	}
}

// pacerLoop runs on a thread of its own. It pins itself to each CPU in turn,
// so it stays locked to the thread and never hands it back: when the loop
// ends, the thread ends with it, and no other Go code ever runs with its
// affinity.
func pacerLoop(req <-chan []int, resp chan<- []paceReading) {
	runtime.LockOSThread() // never unlocked
	for cpus := range req {
		resp <- measurePace(cpus)
	}
}

// paceFor returns a fresh reading for each CPU it could pin to: one taken in
// the last paceFresh, or one it takes now.
func paceFor(cpus []int) []paceRound {
	pacing.mu.Lock()
	defer pacing.mu.Unlock()
	if pacing.refs == 0 {
		return nil
	}
	now := time.Now()
	var stale []int
	for _, cpu := range cpus {
		if r, ok := pacing.last[cpu]; !ok || now.Sub(r.at) >= paceFresh() {
			stale = append(stale, cpu)
		}
	}
	if len(stale) > 0 {
		pacing.req <- stale
		for _, r := range <-pacing.resp {
			pacing.last[r.cpu] = r
		}
	}
	var out []paceRound
	for _, cpu := range cpus {
		if r, ok := pacing.last[cpu]; ok && now.Sub(r.at) < paceFresh() {
			out = append(out, r.r)
		}
	}
	return out
}

// measurePace runs on the pacer's thread. A CPU it cannot pin to (outside
// ptop's own cpuset, or offline since) has no reading.
func measurePace(cpus []int) []paceReading {
	var out []paceReading
	for _, cpu := range cpus {
		var set unix.CPUSet
		set.Set(cpu)
		if err := unix.SchedSetaffinity(0, &set); err != nil {
			continue
		}
		best := paceRound{loop: math.MaxInt64, syscall: math.MaxInt64}
		for r := 0; r < paceRounds; r++ {
			t0 := time.Now()
			paceSink ^= xorshiftChain(uint64(t0.UnixNano())|1, paceLoopSteps)
			t1 := time.Now()
			for i := 0; i < paceSyscalls; i++ {
				unix.Getpid()
			}
			t2 := time.Now()
			best.loop = min(best.loop, t1.Sub(t0))
			best.syscall = min(best.syscall, t2.Sub(t1))
		}
		out = append(out, paceReading{cpu: cpu, at: time.Now(), r: best})
	}
	return out
}

// paceSink keeps each chain's result live, so it cannot be dropped.
var paceSink uint64

// xorshiftChain runs n dependent xorshift64 steps. Each step needs the last
// one's result, so no core can overlap them and no compiler can skip them.
//
//go:noinline
func xorshiftChain(x uint64, n int) uint64 {
	for i := 0; i < n; i++ {
		x ^= x << 13
		x ^= x >> 7
		x ^= x << 17
	}
	return x
}

// paceCPUs is the CPUs the target may run on: the pid's affinity, which a
// cpuset already narrows, or the cgroup's effective cpuset; else every online
// CPU.
func paceCPUs(pid int, cgroup string) []int {
	if pid > 0 {
		var set unix.CPUSet
		if err := unix.SchedGetaffinity(pid, &set); err == nil {
			var cpus []int
			for i := 0; i < len(set)*64; i++ {
				if set.IsSet(i) {
					cpus = append(cpus, i)
				}
			}
			if len(cpus) > 0 {
				return cpus
			}
		}
	}
	if cgroup != "" {
		if b, err := os.ReadFile(filepath.Join(cgroupRoot, cgroup, "cpuset.cpus.effective")); err == nil {
			if cpus, err := bpf.ParseCPUList(string(b)); err == nil && len(cpus) > 0 {
				return cpus
			}
		}
	}
	if b, err := os.ReadFile("/sys/devices/system/cpu/online"); err == nil {
		if cpus, err := bpf.ParseCPUList(string(b)); err == nil {
			return cpus
		}
	}
	return nil
}
