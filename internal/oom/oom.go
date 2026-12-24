// Package oom decides whose memory limit an OOM kill enforced (#241), from the
// cgroup files alone. The lifecycle collector and node mode (#234) both ask it.
package oom

import (
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
)

// Scope is whose memory limit an OOM kill enforced.
type Scope string

const (
	Unknown  Scope = ""
	Cgroup   Scope = "cgroup"   // the victim's own cgroup's
	Ancestor Scope = "ancestor" // an ancestor cgroup's
	Global   Scope = "global"   // no cgroup limit was reached: the machine ran out
)

// Verdict is what the cgroup files say of a kill.
type Verdict struct {
	Scope       Scope
	LimitCgroup string // "" for Global and Unknown
	LimitBytes  uint64 // its memory.max; 0 when there is none, or it was not read
	GroupKill   bool   // memory.oom.group: every process of the cgroup was killed
	Memory      *Memory
}

// Memory is a cgroup's memory.stat, in bytes: the limit's cgroup, or else the
// victim's.
type Memory struct {
	Cgroup                           string
	AnonBytes, FileBytes, ShmemBytes uint64
}

// Judge keeps the readings a verdict compares with. The root of the hierarchy
// is a parameter, so the tests plant one in a temporary directory. It is not
// safe for concurrent use.
//
// The kernel counts in memory.events.local, under "oom", every time a
// cgroup's own limit was reached and an allocation was about to fail, and it
// counts it before it chooses a victim (mem_cgroup_oom). So the cgroup of the
// victim's chain whose counter rose since the last reading is the one whose
// limit it was. A global OOM raises none of them.
//
// Global is a verdict from absence, so it needs every counter of the chain read
// before the kill, and the chain to be the victim's (#265). A reading taken when
// the collector processed a fork or exec can come after the OOM of the very
// process the record is about, and a victim reaped before its record was read
// has no /proc entry left to name its cgroup. Either way the answer is unknown,
// never global.
//
// Kills come close together too: two processes past one limit, or every process
// of a cgroup with memory.oom.group. The first one's judgement reads the
// counters after all of them, so the others find nothing risen. So a reading
// carries when it was taken, and what it showed that no kill has accounted for.
type Judge struct {
	root  string
	base  map[string]reading // cgroup → its "oom" count at the last reading
	tasks map[int32]string   // pid → its cgroup, read at its fork or exec
	now   func() uint64
}

// reading is one cgroup's "oom" count.
type reading struct {
	n  uint64
	at uint64 // when it had been read
	// rose is how many OOMs the last rise showed that no kill has been given,
	// and roseAt when it was read: a kill after that is none of them.
	rose, roseAt uint64
	// group: that rise killed every process below, so it is every kill's
	// before roseAt.
	group bool
}

// clears reports that no OOM behind a kill at ts can be in the reading, so
// that a count still the same clears the cgroup. A count of 0 has none in it.
func (r reading) clears(ts uint64) bool { return r.n == 0 || ts > r.at }

// tasksMax bounds the pids remembered at once. A pid is forgotten at its
// exit; past the bound a new one is not remembered, and an OOM kill of it whose
// /proc entry is gone is judged unknown.
const tasksMax = 1 << 16

// New is a judge of the hierarchy at root. now is CLOCK_MONOTONIC, or whichever
// clock the kills are stamped with.
func New(root string, now func() uint64) *Judge {
	return &Judge{root: root, now: now, base: map[string]reading{}, tasks: map[int32]string{}}
}

// cgroupChain is a cgroup and its ancestors, nearest first, without the root:
// the root cgroup has no memory limit.
func cgroupChain(cg string) []string {
	cg = path.Clean("/" + cg)
	var out []string
	for cg != "/" {
		out = append(out, cg)
		cg = path.Dir(cg)
	}
	return out
}

// readKeyed reads one "key value" field of a cgroup file.
func readKeyed(file, key string) (uint64, bool) {
	b, err := os.ReadFile(file)
	if err != nil {
		return 0, false
	}
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) == 2 && f[0] == key {
			n, err := strconv.ParseUint(f[1], 10, 64)
			return n, err == nil
		}
	}
	return 0, false
}

func (j *Judge) count(cg string) (uint64, bool) {
	return readKeyed(filepath.Join(j.root, cg, "memory.events.local"), "oom")
}

// Baseline records the counters of the cgroups of cg's chain not read before:
// when the capture starts, and when the collector processes a fork or exec into
// it. A cgroup already read keeps its reading: moving it on could pass over the
// rise of an OOM whose record has not been read yet.
//
// At a fork or exec the reading is taken late, and the process the record is
// about may have hit its limit by then: a fresh cgroup's first process
// allocates at once (#265).
func (j *Judge) Baseline(cg string) {
	for _, c := range cgroupChain(cg) {
		if _, had := j.base[c]; had {
			continue
		}
		if n, ok := j.count(c); ok {
			j.base[c] = reading{n: n, at: j.now()}
		}
	}
}

// Fresh records that cg has just been made, so that its count is 0: no reading
// has to be taken, and a kill in it at once is still a rise.
func (j *Judge) Fresh(cg string) { j.base[path.Clean("/"+cg)] = reading{} }

// Forget drops a cgroup that is gone.
func (j *Judge) Forget(cg string) { delete(j.base, path.Clean("/"+cg)) }

// SawTask records the cgroup a fork or exec record's process was in when the
// record was processed, and baselines its chain.
func (j *Judge) SawTask(pid int32, cg string) {
	if _, ok := j.tasks[pid]; ok || len(j.tasks) < tasksMax {
		j.tasks[pid] = cg
	}
	j.Baseline(cg)
}

// ForgetTask drops a pid at its exit. Its OOM record, if any, came before.
func (j *Judge) ForgetTask(pid int32) { delete(j.tasks, pid) }

// VictimCgroup names the victim's cgroup: its /proc entry when there is one
// (firstHand), else the cgroup remembered from its fork or exec. A process
// moved since then is in another, so that chain can show a rise but cannot
// clear one. ok is false when neither is known.
func (j *Judge) VictimCgroup(pid int32, live func(int) (string, error)) (cg string, firstHand, ok bool) {
	if cg, err := live(int(pid)); err == nil {
		return cg, true, true
	}
	cg, ok = j.tasks[pid]
	return cg, false, ok
}

// Judge reads the chain of the victim's cgroup against the last readings, then
// makes the reading the new baseline. ts is when the victim was killed. A
// cgroup with a counter and no reading, or one whose reading can hold this very
// kill, makes a verdict of global impossible: its limit may be the one. So does
// a chain that is not first-hand.
func (j *Judge) Judge(victimCgroup string, firstHand bool, ts uint64) Verdict {
	chain := cgroupChain(victimCgroup)
	k := Verdict{Scope: Global}
	at := -1
	unknown := !firstHand
	for i, c := range chain {
		n, ok := j.count(c)
		if !ok {
			continue // no memory controller here, so no limit
		}
		b, had := j.base[c]
		r := reading{n: n, at: j.now()}
		if had && n >= b.n && ts <= b.roseAt { // still about the last rise
			r.rose, r.roseAt, r.group = b.rose, b.roseAt, b.group
		}
		switch {
		case !had, n < b.n: // never read, or a new cgroup at the same path
			unknown = true
		case n > b.n:
			r.rose, r.roseAt, r.group = r.rose+n-b.n, r.at, false
		case !b.clears(ts):
			unknown = true
		}
		if at < 0 && (r.rose > 0 || r.group) {
			at = i
			r.rose -= min(r.rose, 1)
		}
		j.base[c] = r
	}
	switch {
	case at == 0:
		k.Scope = Cgroup
	case at > 0:
		k.Scope = Ancestor
	case unknown:
		k.Scope = Unknown
	}
	// The kernel kills the whole cgroup when memory.oom.group is set on any
	// cgroup from the victim's up to the OOM's domain: the limit's cgroup,
	// or the root for a global OOM.
	upto := len(chain) - 1
	if at >= 0 {
		upto = at
		k.LimitCgroup = chain[at]
		if b, err := os.ReadFile(filepath.Join(j.root, chain[at], "memory.max")); err == nil {
			if n, err := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64); err == nil {
				k.LimitBytes = n
			}
		}
	}
	for i := 0; i <= upto && i < len(chain); i++ {
		if b, err := os.ReadFile(filepath.Join(j.root, chain[i], "memory.oom.group")); err == nil && strings.TrimSpace(string(b)) == "1" {
			k.GroupKill = true
		}
	}
	if at >= 0 && k.GroupKill {
		r := j.base[chain[at]]
		r.group = true
		j.base[chain[at]] = r
	}
	statOf := k.LimitCgroup
	if statOf == "" && len(chain) > 0 {
		statOf = chain[0]
	}
	if statOf != "" {
		stat := filepath.Join(j.root, statOf, "memory.stat")
		anon, ok := readKeyed(stat, "anon")
		if ok {
			file, _ := readKeyed(stat, "file")
			shmem, _ := readKeyed(stat, "shmem")
			k.Memory = &Memory{Cgroup: statOf, AnonBytes: anon, FileBytes: file, ShmemBytes: shmem}
		}
	}
	return k
}
