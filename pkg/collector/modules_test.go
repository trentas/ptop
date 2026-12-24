package collector

import (
	"fmt"
	"testing"
	"time"

	"github.com/trentas/ptop/pkg/symbol"
)

func mapped(path string, ino, at uint64) symbol.MappedFile {
	return symbol.MappedFile{Path: path, Dev: "00:21", Ino: ino, Exec: []symbol.AddrRange{{Start: at, End: at + 0x1000}}}
}

func byPath(m LoadedModules) map[string]LoadedModule {
	out := map[string]LoadedModule{}
	for _, x := range m.Modules {
		out[x.Path] = x
	}
	return out
}

// factsOf gives each file a build-id naming its inode and a package at version
// v, as a database read at that moment would.
func factsOf(v string) func(symbol.MappedFile) moduleFacts {
	return func(f symbol.MappedFile) moduleFacts {
		return moduleFacts{buildID: fmt.Sprintf("id%d", f.Ino), buildIDKnown: true, pkg: &ModulePackage{Name: "p", Version: v}}
	}
}

func TestModuleTableAcrossReadings(t *testing.T) {
	t0 := time.Unix(1000, 0)
	at := func(s float64) time.Time { return t0.Add(time.Duration(s * float64(time.Second))) }
	var tb moduleTable
	exe, ssl := mapped("/bin/app", 1, 0x1000), mapped("/lib/libssl.so", 2, 0x10000)
	if !tb.apply([]symbol.MappedFile{exe, ssl}, at(0), at(0.1), factsOf("1")) {
		t.Error("the first reading changed nothing")
	}
	for p, m := range byPath(tb.snapshot()) {
		if !m.AtAttach || !m.MappedBy.IsZero() || !m.UnmappedBy.IsZero() {
			t.Errorf("%s at attach: %+v", p, m)
		}
	}
	if tb.apply([]symbol.MappedFile{exe, ssl}, at(10), at(10.1), factsOf("1")) {
		t.Error("an unchanged reading reads as a change")
	}

	// A library is replaced on disk, and one is loaded. The database now
	// describes the replacement, and the old library keeps what it had.
	gone := ssl
	gone.Deleted = true
	plug := mapped("/opt/plug.so", 3, 0x20000)
	if !tb.apply([]symbol.MappedFile{exe, gone, plug}, at(20), at(20.1), factsOf("2")) {
		t.Error("a replaced and a loaded library changed nothing")
	}
	m := byPath(tb.snapshot())
	if x := m["/lib/libssl.so"]; !x.Deleted || !x.AtAttach || x.Package.Version != "1" || x.BuildID != "id2" {
		t.Errorf("replaced library: %+v package %+v", x, x.Package)
	}
	if x := m["/opt/plug.so"]; x.AtAttach || !x.MappedAfter.Equal(at(10)) || !x.MappedBy.Equal(at(20.1)) {
		t.Errorf("loaded library: %+v, want mapped between 10 and 20.1", x)
	}

	// The call that mapped it is read after the reading that found it.
	tb.noteExec(execMap{at: at(9), addr: 0x20000})  // before the last reading without it
	tb.noteExec(execMap{at: at(15), addr: 0x20000}) // the one
	tb.noteExec(execMap{at: at(16), addr: 0x99000}) // another mapping
	if !tb.apply([]symbol.MappedFile{exe, gone, plug}, at(21), at(21.1), nil) {
		t.Error("placing the call changed nothing")
	}
	if x := byPath(tb.snapshot())["/opt/plug.so"]; !x.MappedAfter.Equal(at(15)) || !x.MappedBy.Equal(at(15)) {
		t.Errorf("placed: %+v, want 15 exactly", x)
	}
	// A later call at the same address does not move it.
	tb.noteExec(execMap{at: at(30), addr: 0x20000})
	if tb.apply([]symbol.MappedFile{exe, gone, plug}, at(31), at(31.1), nil) {
		t.Error("a module already placed moved")
	}

	if !tb.apply([]symbol.MappedFile{exe, gone}, at(40), at(40.1), nil) {
		t.Error("an unmapped library changed nothing")
	}
	s := tb.snapshot()
	if x := s.Modules[len(s.Modules)-1]; x.Path != "/opt/plug.so" || !x.UnmappedBy.Equal(at(40.1)) {
		t.Errorf("last module %+v, want plug.so unmapped by 40.1", x)
	}
	// Loaded again, elsewhere: one entry, mapped.
	tb.apply([]symbol.MappedFile{exe, gone, mapped("/opt/plug.so", 3, 0x50000)}, at(50), at(50.1), factsOf("2"))
	s = tb.snapshot()
	if x := byPath(s)["/opt/plug.so"]; len(s.Modules) != 3 || !x.UnmappedBy.IsZero() || !x.MappedAfter.Equal(at(40)) {
		t.Errorf("mapped again: %d modules, %+v", len(s.Modules), x)
	}

	// An exiting process has no mappings, and unloaded nothing.
	if tb.apply(nil, at(60), at(60.1), nil) || len(byPath(tb.snapshot())) != 3 || !byPath(tb.snapshot())["/bin/app"].UnmappedBy.IsZero() {
		t.Error("an empty reading changed the inventory")
	}
}

// An inode number is reused as soon as its file is gone: a new library at
// another address is not the old one.
func TestModuleTableInodeReused(t *testing.T) {
	t0 := time.Unix(1000, 0)
	var tb moduleTable
	exe := mapped("/bin/app", 1, 0x1000)
	tb.apply([]symbol.MappedFile{exe, mapped("/tmp/a.so", 7, 0x10000)}, t0, t0, factsOf("1"))
	b := mapped("/tmp/b.so", 7, 0x30000)
	if n := len(tb.unseen([]symbol.MappedFile{exe, b})); n != 1 {
		t.Fatalf("%d unseen files, want the new library", n)
	}
	tb.apply([]symbol.MappedFile{exe, b}, t0.Add(time.Second), t0.Add(time.Second), func(symbol.MappedFile) moduleFacts {
		return moduleFacts{buildID: "new", buildIDKnown: true}
	})
	m := byPath(tb.snapshot())
	if m["/tmp/b.so"].BuildID != "new" || m["/tmp/a.so"].UnmappedBy.IsZero() {
		t.Errorf("b.so %+v, a.so %+v", m["/tmp/b.so"], m["/tmp/a.so"])
	}
}

func TestModuleTableIsBounded(t *testing.T) {
	t0 := time.Unix(1000, 0)
	var tb moduleTable
	exe := mapped("/bin/app", 1, 0x1000)
	tb.apply([]symbol.MappedFile{exe}, t0, t0, factsOf("1"))
	const n = maxModules + 10
	for i := range uint64(n) {
		at := t0.Add(time.Duration(i+1) * time.Second)
		lib := mapped(fmt.Sprintf("/tmp/jna%d.so", i), 100+i, 0x100000+i*0x1000)
		tb.apply([]symbol.MappedFile{exe, lib}, at, at, factsOf("1"))
	}
	s := tb.snapshot()
	// exe and every library: what is not listed is counted.
	if len(s.Modules) != maxModules || int(s.Omitted)+len(s.Modules) != n+1 {
		t.Errorf("%d listed + %d omitted, want %d in all, %d listed", len(s.Modules), s.Omitted, n+1, maxModules)
	}
	if m := byPath(s); m["/bin/app"].Path == "" || m[fmt.Sprintf("/tmp/jna%d.so", n-1)].Path == "" {
		t.Error("a mapped file was left out for one that is not")
	}
	for range 2 * maxExecMaps {
		tb.noteExec(execMap{at: t0})
	}
	if len(tb.execs) > maxExecMaps {
		t.Errorf("%d calls remembered", len(tb.execs))
	}
}
