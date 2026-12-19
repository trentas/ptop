package collector

import (
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
)

// oomJudge decides whose limit an OOM kill enforced (#241), from the cgroup
// files alone. Build-tag-free: the root is a parameter, so the tests plant a
// hierarchy in a temporary directory.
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
type oomJudge struct {
	root  string
	base  map[string]oomReading // cgroup → its "oom" count at the last reading
	tasks map[int32]string      // pid → its cgroup, read at its fork or exec
}

// oomReading is one cgroup's "oom" count. vouched: no OOM it is compared with
// could already be in it.
type oomReading struct {
	n       uint64
	vouched bool
}

// oomTasksMax bounds the pids remembered at once. A pid is forgotten at its
// exit; past the bound a new one is not remembered, and an OOM kill of it whose
// /proc entry is gone is judged unknown.
const oomTasksMax = 1 << 16

func newOOMJudge(root string) *oomJudge {
	return &oomJudge{root: root, base: map[string]oomReading{}, tasks: map[int32]string{}}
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

func (j *oomJudge) oomCount(cg string) (uint64, bool) {
	return readKeyed(filepath.Join(j.root, cg, "memory.events.local"), "oom")
}

// baseline records the counters of cg's chain, when the capture starts. They
// are vouched for: only an OOM in flight at that instant could be in them.
func (j *oomJudge) baseline(cg string) {
	for _, c := range cgroupChain(cg) {
		if n, ok := j.oomCount(c); ok {
			j.base[c] = oomReading{n: n, vouched: true}
		}
	}
}

// baselineNew records the counters of the cgroups of cg's chain not read
// before, when the collector processes a fork or exec into it. A cgroup already
// read keeps its reading: moving it on could pass over the rise of an OOM whose
// record has not been read yet.
//
// The reading is taken late, and the process the record is about may have hit
// its limit by then: a fresh cgroup's first process allocates at once. So a
// reading vouches only when it is 0, which no OOM has raised (#265).
func (j *oomJudge) baselineNew(cg string) {
	for _, c := range cgroupChain(cg) {
		if _, had := j.base[c]; had {
			continue
		}
		if n, ok := j.oomCount(c); ok {
			j.base[c] = oomReading{n: n, vouched: n == 0}
		}
	}
}

// sawTask records the cgroup a fork or exec record's process was in when the
// record was processed, and baselines its chain.
func (j *oomJudge) sawTask(pid int32, cg string) {
	if _, ok := j.tasks[pid]; ok || len(j.tasks) < oomTasksMax {
		j.tasks[pid] = cg
	}
	j.baselineNew(cg)
}

// forgetTask drops a pid at its exit. Its OOM record, if any, came before.
func (j *oomJudge) forgetTask(pid int32) { delete(j.tasks, pid) }

// victimCgroup names the victim's cgroup: its /proc entry when there is one
// (firstHand), else the cgroup remembered from its fork or exec. A process
// moved since then is in another, so that chain can show a rise but cannot
// clear one. ok is false when neither is known.
func (j *oomJudge) victimCgroup(pid int32, live func(int) (string, error)) (cg string, firstHand, ok bool) {
	if cg, err := live(int(pid)); err == nil {
		return cg, true, true
	}
	cg, ok = j.tasks[pid]
	return cg, false, ok
}

// judge reads the chain of the victim's cgroup against the baseline, then
// makes the reading the new baseline. A cgroup with a counter and no
// baseline, or one that does not vouch, makes a verdict of global impossible:
// its limit may be the one. So does a chain that is not first-hand.
func (j *oomJudge) judge(victimCgroup string, firstHand bool) OOMKill {
	chain := cgroupChain(victimCgroup)
	k := OOMKill{Scope: OOMScopeGlobal}
	at := -1
	unknown := !firstHand
	for i, c := range chain {
		n, ok := j.oomCount(c)
		if !ok {
			continue // no memory controller here, so no limit
		}
		b, had := j.base[c]
		j.base[c] = oomReading{n: n, vouched: true}
		switch {
		case !had, n < b.n: // never read, or a new cgroup at the same path
			unknown = true
		case n > b.n && at < 0:
			at = i
		case n == b.n && !b.vouched:
			unknown = true
		}
	}
	switch {
	case at == 0:
		k.Scope = OOMScopeCgroup
	case at > 0:
		k.Scope = OOMScopeAncestor
	case unknown:
		k.Scope = OOMScopeUnknown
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
			k.Cgroup = &OOMCgroupMemory{Cgroup: statOf, AnonBytes: anon, FileBytes: file, ShmemBytes: shmem}
		}
	}
	return k
}
