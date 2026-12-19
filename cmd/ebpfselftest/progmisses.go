//go:build linux && ebpf

package main

import (
	"github.com/cilium/ebpf"
)

// lastProgramID is the highest id of a BPF program loaded now. The kernel
// hands out ids in increasing order, so the programs a case loads after this
// reading have higher ones.
func lastProgramID() ebpf.ProgramID {
	var id ebpf.ProgramID
	for {
		next, err := ebpf.ProgramGetNextID(id)
		if err != nil {
			return id
		}
		id = next
	}
}

// recursionMisses sums, per program name, the runs the kernel skipped because
// the program was already running on that CPU (#261), over the programs
// loaded after id since: those named, or with no names every one. A name
// matches whole, as cilium/ebpf reads it from the program's BTF, or cut to the
// kernel's 15 characters where there is none. A name with no program loaded
// since has no key.
func recursionMisses(since ebpf.ProgramID, names ...string) (map[string]uint64, error) {
	byName := make(map[string]string, 2*len(names))
	for _, n := range names {
		byName[n[:min(len(n), 15)]] = n
		byName[n] = n
	}
	misses := map[string]uint64{}
	id := since
	for {
		next, gerr := ebpf.ProgramGetNextID(id)
		if gerr != nil {
			return misses, nil
		}
		id = next
		p, perr := ebpf.NewProgramFromID(id)
		if perr != nil {
			continue // unloaded since the walk found it
		}
		info, ierr := p.Info()
		if ierr == nil {
			name, ok := byName[info.Name]
			if len(names) == 0 {
				name, ok = info.Name, true
			}
			if ok {
				st, serr := p.Stats()
				if serr != nil {
					p.Close()
					return nil, serr
				}
				misses[name] += st.RecursionMisses
			}
		}
		p.Close()
	}
}
