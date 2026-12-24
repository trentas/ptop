package collector

import (
	"cmp"
	"slices"
	"time"

	"github.com/trentas/ptop/pkg/symbol"
)

// maxModules bounds the inventory. A process that loads a library from a new
// temporary file each time (JNA does) would grow it for as long as it ran.
const maxModules = 4096

// maxExecMaps and execMapKeep bound the exec-map calls remembered until the
// reading that shows the mapping each one made.
const (
	maxExecMaps = 1024
	execMapKeep = time.Minute
)

// execMap is one mmap(PROT_EXEC) of a file, as the security probe saw it.
type execMap struct {
	at   time.Time
	addr uint64
}

// moduleFacts is what is read once about a file when it is first seen.
type moduleFacts struct {
	buildID      string
	buildIDKnown bool
	pkg          *ModulePackage
}

// moduleTable is the inventory across readings (#290): what each reading of the
// target's mappings changes in it. It reads nothing itself.
type moduleTable struct {
	live    []moduleEntry
	gone    []LoadedModule // unmapped since, oldest first
	evicted uint32         // dropped from gone for room
	execs   []execMap
	readAt  time.Time // when the last reading began; zero before the first
}

type moduleEntry struct {
	file symbol.MappedFile
	mod  LoadedModule
	// exact is set once the module's time is that of the call that mapped it.
	exact bool
}

// unseen returns the files of a reading the table does not hold, as mapped now.
func (t *moduleTable) unseen(files []symbol.MappedFile) []symbol.MappedFile {
	var out []symbol.MappedFile
	for _, f := range files {
		if t.find(f) < 0 {
			out = append(out, f)
		}
	}
	return out
}

func (t *moduleTable) find(f symbol.MappedFile) int {
	return slices.IndexFunc(t.live, func(e moduleEntry) bool { return e.file.SameMapping(f) })
}

// apply folds in one reading, which began at began and ended at ended. facts
// gives what was read about a file the table did not hold. It reports whether
// the inventory changed.
//
// An empty reading is no reading: a process that is exiting has no mappings
// left, and its libraries were loaded to the end.
func (t *moduleTable) apply(files []symbol.MappedFile, began, ended time.Time, facts func(symbol.MappedFile) moduleFacts) bool {
	if len(files) == 0 {
		return false
	}
	first := t.readAt.IsZero()
	changed := first
	next := make([]moduleEntry, 0, len(files))
	kept := make([]bool, len(t.live))
	for _, f := range files {
		if i := t.find(f); i >= 0 && !kept[i] {
			kept[i] = true
			e := t.live[i]
			if e.mod.Path != f.Path || e.mod.Deleted != f.Deleted {
				e.mod.Path, e.mod.Deleted = f.Path, f.Deleted
				changed = true
			}
			e.file = f
			next = append(next, e)
			continue
		}
		fc := facts(f)
		m := LoadedModule{
			Path: f.Path, Deleted: f.Deleted,
			BuildID: fc.buildID, BuildIDKnown: fc.buildIDKnown, Package: fc.pkg,
			AtAttach: first,
		}
		if !first {
			m.MappedAfter, m.MappedBy = t.readAt, ended
		}
		next = append(next, moduleEntry{file: f, mod: m})
		changed = true
	}
	for i, e := range t.live {
		if !kept[i] {
			e.mod.UnmappedBy = ended
			t.gone = append(t.gone, e.mod)
			changed = true
		}
	}
	t.live = next
	t.readAt = began
	if t.placeExecs(ended) {
		changed = true
	}
	// A file mapped again is loaded, and not also gone.
	t.gone = slices.DeleteFunc(t.gone, func(g LoadedModule) bool {
		return slices.ContainsFunc(t.live, func(e moduleEntry) bool {
			return e.mod.Path == g.Path && e.mod.BuildID == g.BuildID && e.mod.BuildIDKnown == g.BuildIDKnown
		})
	})
	if over := len(t.live) + len(t.gone) - maxModules; over > 0 {
		n := min(over, len(t.gone))
		t.gone = slices.Delete(t.gone, 0, n)
		t.evicted += uint32(n)
	}
	return changed
}

// noteExec remembers a call that mapped a file executable.
func (t *moduleTable) noteExec(x execMap) {
	if len(t.execs) >= maxExecMaps {
		t.execs = slices.Delete(t.execs, 0, 1)
	}
	t.execs = append(t.execs, x)
}

// placeExecs gives a module mapped during the capture the time of the call that
// mapped it, where a call named the address: a loader maps a library's code at
// an address it chose. The last call at that address made the mapping there now.
func (t *moduleTable) placeExecs(now time.Time) bool {
	changed := false
	for i := range t.live {
		e := &t.live[i]
		if e.mod.AtAttach || e.exact {
			continue
		}
		var at time.Time
		for _, x := range t.execs {
			if x.at.Before(e.mod.MappedAfter) {
				continue
			}
			if slices.ContainsFunc(e.file.Exec, func(r symbol.AddrRange) bool { return r.Start == x.addr }) {
				at = x.at
			}
		}
		if !at.IsZero() {
			e.mod.MappedAfter, e.mod.MappedBy, e.exact = at, at, true
			changed = true
		}
	}
	t.execs = slices.DeleteFunc(t.execs, func(x execMap) bool { return now.Sub(x.at) > execMapKeep })
	return changed
}

// snapshot is the inventory now, by path: what is mapped first, then what was.
func (t *moduleTable) snapshot() LoadedModules {
	mods := make([]LoadedModule, 0, len(t.live)+len(t.gone))
	for _, e := range t.live {
		mods = append(mods, e.mod)
	}
	mods = append(mods, t.gone...)
	slices.SortStableFunc(mods, func(a, b LoadedModule) int {
		if a.UnmappedBy.IsZero() != b.UnmappedBy.IsZero() {
			if a.UnmappedBy.IsZero() {
				return -1
			}
			return 1
		}
		return cmp.Compare(a.Path, b.Path)
	})
	out := LoadedModules{Modules: mods, Omitted: t.evicted}
	if len(mods) > maxModules {
		out.Omitted += uint32(len(mods) - maxModules)
		out.Modules = mods[:maxModules]
	}
	return out
}
