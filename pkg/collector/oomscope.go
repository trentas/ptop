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
type oomJudge struct {
	root string
	base map[string]uint64 // cgroup → its "oom" count at the last reading
}

func newOOMJudge(root string) *oomJudge {
	return &oomJudge{root: root, base: map[string]uint64{}}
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

// baseline records the counters of cg's chain.
func (j *oomJudge) baseline(cg string) {
	for _, c := range cgroupChain(cg) {
		if n, ok := j.oomCount(c); ok {
			j.base[c] = n
		}
	}
}

// baselineNew records the counters of the cgroups of cg's chain not read
// before. A cgroup already read keeps its reading: moving it on could pass
// over the rise of an OOM whose record has not been read yet.
func (j *oomJudge) baselineNew(cg string) {
	for _, c := range cgroupChain(cg) {
		if _, had := j.base[c]; had {
			continue
		}
		if n, ok := j.oomCount(c); ok {
			j.base[c] = n
		}
	}
}

// judge reads the chain of the victim's cgroup against the baseline, then
// makes the reading the new baseline. A cgroup with a counter and no
// baseline makes a verdict of global impossible: its limit may be the one.
func (j *oomJudge) judge(victimCgroup string) OOMKill {
	chain := cgroupChain(victimCgroup)
	k := OOMKill{Scope: OOMScopeGlobal}
	at := -1
	unknown := false
	for i, c := range chain {
		n, ok := j.oomCount(c)
		if !ok {
			continue // no memory controller here, so no limit
		}
		b, had := j.base[c]
		j.base[c] = n
		switch {
		case !had:
			unknown = true
		case n > b && at < 0:
			at = i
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
