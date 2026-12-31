//go:build linux

package bpf

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
)

func TestHelperName(t *testing.T) {
	for fn, want := range map[asm.BuiltinFunc]string{
		asm.FnProbeReadUserStr:    "bpf_probe_read_user_str",
		asm.FnGetNsCurrentPidTgid: "bpf_get_ns_current_pid_tgid",
		asm.FnGetPrandomU32:       "bpf_get_prandom_u32",
		asm.FnKtimeGetNs:          "bpf_ktime_get_ns",
		asm.FnGetStackid:          "bpf_get_stackid",
		asm.FnProbeWriteUser:      "bpf_probe_write_user",
		asm.FnSendSignalThread:    "bpf_send_signal_thread",
	} {
		if got := HelperName(fn); got != want {
			t.Errorf("HelperName(%v) = %q, want %q", fn, got, want)
		}
	}
}

func readAllowlist(t *testing.T) HelperAllowlist {
	t.Helper()
	f, err := os.Open("helpers.allow")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	allow, err := ParseHelperAllowlist(f)
	if err != nil {
		t.Fatal(err)
	}
	return allow
}

// Every program has an entry, and no entry names a program that is gone, so
// the guard can never skip an object for want of a line.
func TestHelperAllowlistCoversEveryProgram(t *testing.T) {
	allow := readAllowlist(t)
	sources, err := filepath.Glob("programs/*.bpf.c")
	if err != nil || len(sources) == 0 {
		t.Fatalf("no .bpf.c sources: %v", err)
	}
	want := map[string]bool{}
	for _, s := range sources {
		obj := strings.TrimSuffix(filepath.Base(s), ".c") + ".o"
		want[obj] = true
		if _, ok := allow[obj]; !ok {
			t.Errorf("%s has no entry in helpers.allow", obj)
		}
	}
	for obj := range allow {
		if !want[obj] {
			t.Errorf("helpers.allow lists %s, which has no source", obj)
		}
	}
	// The user-memory reads are allowed in these, and nowhere else. The last
	// four copy the stacks of a sample of their events (#221).
	readers := map[string]bool{
		"cpuprof.bpf.o": true, "dbclient.bpf.o": true, "dns.bpf.o": true, "resolver.bpf.o": true, "nodedns.bpf.o": true, "nodecred.bpf.o": true, "io.bpf.o": true, "startup.bpf.o": true, "syscalls.bpf.o": true, "tls.bpf.o": true, "tlsmeta.bpf.o": true, "tlsverify.bpf.o": true,
		"futex.bpf.o": true, "heap.bpf.o": true, "offcpu.bpf.o": true, "security.bpf.o": true,
	}
	for obj, hs := range allow {
		for h := range hs {
			if strings.HasPrefix(h, "bpf_probe_read_user") && !readers[obj] {
				t.Errorf("helpers.allow lets %s call %s", obj, h)
			}
			for fn := range forbiddenHelpers {
				if h == HelperName(fn) {
					t.Errorf("helpers.allow lists %s for %s: it is refused whatever the list says", h, obj)
				}
			}
		}
	}
}

// The guard on the guard: a real object that calls bpf_probe_write_user. An
// allowlist that names it does not let it through.
func TestHelperGuardRefusesAForbiddenObject(t *testing.T) {
	spec, err := ebpf.LoadCollectionSpec("testdata/forbidden.bpf.o")
	if err != nil {
		t.Fatal(err)
	}
	allow := HelperAllowlist{"forbidden.bpf.o": {"bpf_probe_write_user": true}}
	v := HelperViolations("forbidden.bpf.o", spec, allow)
	if len(v) != 1 || !strings.Contains(v[0], "bpf_probe_write_user") || !strings.Contains(v[0], "never allowed") {
		t.Errorf("violations %q, want bpf_probe_write_user refused", v)
	}
}

func prog(insns ...asm.Instruction) *ebpf.ProgramSpec {
	return &ebpf.ProgramSpec{Type: ebpf.Kprobe, Instructions: insns, License: "GPL"}
}

var exit = []asm.Instruction{asm.Mov.Imm(asm.R0, 0).WithSymbol("out"), asm.Return()}

func TestHelperGuardRefusesAnUnlistedHelper(t *testing.T) {
	spec := &ebpf.CollectionSpec{Programs: map[string]*ebpf.ProgramSpec{
		"p": prog(append([]asm.Instruction{asm.FnGetPrandomU32.Call()}, exit...)...),
	}}
	if v := HelperViolations("x.bpf.o", spec, HelperAllowlist{"x.bpf.o": {}}); len(v) != 1 || !strings.Contains(v[0], "bpf_get_prandom_u32") {
		t.Errorf("unlisted: violations %q", v)
	}
	if v := HelperViolations("x.bpf.o", spec, HelperAllowlist{"x.bpf.o": {"bpf_get_prandom_u32": true}}); len(v) != 0 {
		t.Errorf("listed: violations %q", v)
	}
	if v := HelperViolations("x.bpf.o", spec, HelperAllowlist{}); len(v) == 0 {
		t.Error("an object the list does not name passed")
	}
	kfunc := asm.Instruction{OpCode: asm.OpCode(asm.JumpClass).SetJumpOp(asm.Call), Src: asm.PseudoKfuncCall}.WithReference("bpf_task_acquire")
	spec.Programs["p"] = prog(append([]asm.Instruction{kfunc}, exit...)...)
	if v := HelperViolations("x.bpf.o", spec, HelperAllowlist{"x.bpf.o": {}}); len(v) != 1 || !strings.Contains(v[0], "kfunc") {
		t.Errorf("kfunc: violations %q", v)
	}
}

// The pieces of a hand-built program.
var (
	filter    = asm.FnGetNsCurrentPidTgid.Call()
	cgroup    = asm.FnCurrentTaskUnderCgroup.Call()
	readUser  = asm.FnProbeReadUser.Call()
	ifMissed  = asm.JNE.Imm(asm.R0, 0, "out") // the filter said no
	loadStash = asm.LoadMapPtr(asm.R1, 0).WithReference("stash")
	loadTree  = asm.LoadMapPtr(asm.R1, 0).WithReference(treeMapName)
	update    = asm.FnMapUpdateElem.Call()
	lookup    = asm.FnMapLookupElem.Call()
)

func seq(parts ...any) asm.Instructions {
	var out asm.Instructions
	for _, p := range parts {
		switch v := p.(type) {
		case asm.Instruction:
			out = append(out, v)
		case []asm.Instruction:
			out = append(out, v...)
		}
	}
	return out
}

// Each way the proof can be wrong, and each shape it has to accept.
func TestUserReadProof(t *testing.T) {
	loadPorts := asm.LoadMapPtr(asm.R1, 0).WithReference(portFilterName)
	loadAddrs := asm.LoadMapPtr(asm.R1, 0).WithReference(addrFilterName)
	loadNew := asm.LoadMapPtr(asm.R1, 0).WithReference(containerFilterName)
	hash := &ebpf.MapSpec{Type: ebpf.Hash, KeySize: 8, ValueSize: 8, MaxEntries: 1}
	array := &ebpf.MapSpec{Type: ebpf.Array, KeySize: 4, ValueSize: 8, MaxEntries: 1}
	filteredWrite := seq(filter, ifMissed, loadStash, update, exit)
	stashedRead := seq(loadStash, lookup, asm.JEq.Imm(asm.R0, 0, "out"), readUser, exit)

	for _, c := range []struct {
		name     string
		progs    map[string]asm.Instructions
		stash    *ebpf.MapSpec
		filtered bool
	}{
		{"no filter", map[string]asm.Instructions{"r": seq(readUser, exit)}, nil, false},
		{"filter first", map[string]asm.Instructions{"r": seq(filter, ifMissed, readUser, exit)}, nil, true},
		{"cgroup filter first", map[string]asm.Instructions{"r": seq(cgroup, ifMissed, readUser, exit)}, nil, true},
		{"a branch around the filter", map[string]asm.Instructions{
			"r": seq(asm.JEq.Imm(asm.R1, 0, "read"), filter, ifMissed, readUser.WithSymbol("read"), exit),
		}, nil, false},
		{"through a stash a filtered path wrote", map[string]asm.Instructions{"w": filteredWrite, "r": stashedRead}, hash, true},
		{"through a stash anyone writes", map[string]asm.Instructions{
			"w": filteredWrite, "w2": seq(loadStash, update, exit), "r": stashedRead,
		}, hash, false},
		{"through an array, where every key exists", map[string]asm.Instructions{"w": filteredWrite, "r": stashedRead}, array, false},
		{"on the stash's miss", map[string]asm.Instructions{
			"w": filteredWrite, "r": seq(loadStash, lookup, asm.JNE.Imm(asm.R0, 0, "out"), readUser, exit),
		}, hash, false},
		{"the hit checked through a copy", map[string]asm.Instructions{
			"w": filteredWrite, "r": seq(loadStash, lookup, asm.Mov.Reg(asm.R6, asm.R0), asm.JEq.Imm(asm.R6, 0, "out"), readUser, exit),
		}, hash, true},
		{"a copy overwritten before the check", map[string]asm.Instructions{
			"w": filteredWrite, "r": seq(loadStash, lookup, asm.Mov.Reg(asm.R6, asm.R0), asm.Mov.Imm(asm.R6, 1), asm.JEq.Imm(asm.R6, 0, "out"), readUser, exit),
		}, hash, false},
		// TREE mode's filter is a lookup in the tree's members (#226).
		// clang 18 on arm64 folds the modes' answers into one value before
		// it branches, so the lookup's own branch does not guard the read.
		{"the tree's lookup first, its answer folded", map[string]asm.Instructions{"r": seq(
			loadTree, lookup, asm.Mov.Imm(asm.R1, 1), asm.JNE.Imm(asm.R0, 0, "merge"), asm.Mov.Imm(asm.R1, 0),
			asm.JEq.Imm(asm.R1, 0, "out").WithSymbol("merge"), readUser, exit)}, nil, true},
		{"a branch around the tree's lookup", map[string]asm.Instructions{"r": seq(
			asm.JEq.Imm(asm.R2, 0, "read"), loadTree, lookup, asm.JEq.Imm(asm.R0, 0, "out"), readUser.WithSymbol("read"), exit)}, nil, false},
		{"another map's lookup, its answer folded", map[string]asm.Instructions{"r": seq(
			loadStash, lookup, asm.Mov.Imm(asm.R1, 1), asm.JNE.Imm(asm.R0, 0, "merge"), asm.Mov.Imm(asm.R1, 0),
			asm.JEq.Imm(asm.R1, 0, "out").WithSymbol("merge"), readUser, exit)}, hash, false},
		// Node mode has no target: its filter is the map of ports the Go loader
		// fills (#237), as long as no program writes it.
		{"a hit in the ports", map[string]asm.Instructions{"r": seq(
			loadPorts, lookup, asm.JEq.Imm(asm.R0, 0, "out"), readUser, exit)}, nil, true},
		{"a miss in the ports", map[string]asm.Instructions{"r": seq(
			loadPorts, lookup, asm.JNE.Imm(asm.R0, 0, "out"), readUser, exit)}, nil, false},
		{"ports a program writes", map[string]asm.Instructions{
			"w": seq(loadPorts, update, exit),
			"r": seq(loadPorts, lookup, asm.JEq.Imm(asm.R0, 0, "out"), readUser, exit),
		}, nil, false},
		// ...or the metadata addresses, the same (#225).
		{"a hit in the addresses", map[string]asm.Instructions{"r": seq(
			loadAddrs, lookup, asm.JEq.Imm(asm.R0, 0, "out"), readUser, exit)}, nil, true},
		{"addresses a program writes", map[string]asm.Instructions{
			"w": seq(loadAddrs, update, exit),
			"r": seq(loadAddrs, lookup, asm.JEq.Imm(asm.R0, 0, "out"), readUser, exit),
		}, nil, false},
		// ...or the map of the containers with no exec yet, which one program fills (#243).
		{"a hit in the new containers", map[string]asm.Instructions{
			containerFilterWriter: seq(loadNew, update, exit),
			"r":                   seq(loadNew, lookup, asm.JEq.Imm(asm.R0, 0, "out"), readUser, exit),
		}, nil, true},
		{"new containers another program writes", map[string]asm.Instructions{
			containerFilterWriter: seq(loadNew, update, exit), "w": seq(loadNew, update, exit),
			"r": seq(loadNew, lookup, asm.JEq.Imm(asm.R0, 0, "out"), readUser, exit),
		}, nil, false},
		{"a stash that a hit in itself adds to", map[string]asm.Instructions{
			"w": filteredWrite, "w2": seq(loadStash, lookup, asm.JEq.Imm(asm.R0, 0, "out"), loadStash, update, exit), "r": stashedRead,
		}, hash, true},
		{"one that a miss in itself adds to", map[string]asm.Instructions{
			"w": filteredWrite, "w2": seq(loadStash, lookup, asm.JNE.Imm(asm.R0, 0, "out"), loadStash, update, exit), "r": stashedRead,
		}, hash, false},
		{"a stash of a stash", map[string]asm.Instructions{
			"w":  filteredWrite,
			"w2": seq(loadStash, lookup, asm.JEq.Imm(asm.R0, 0, "out"), asm.LoadMapPtr(asm.R1, 0).WithReference("second"), update, exit),
			"r":  seq(asm.LoadMapPtr(asm.R1, 0).WithReference("second"), lookup, asm.JEq.Imm(asm.R0, 0, "out"), readUser, exit),
		}, hash, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			spec := &ebpf.CollectionSpec{Maps: map[string]*ebpf.MapSpec{}, Programs: map[string]*ebpf.ProgramSpec{}}
			if c.stash != nil {
				spec.Maps["stash"] = c.stash
				spec.Maps["second"] = hash
			}
			spec.Maps[treeMapName], spec.Maps[portFilterName], spec.Maps[addrFilterName], spec.Maps[containerFilterName] = hash, hash, hash, hash
			for n, insns := range c.progs {
				spec.Programs[n] = prog(insns...)
			}
			reads, unfiltered, err := UserReads(spec)
			if err != nil {
				t.Fatal(err)
			}
			if len(reads) != 1 {
				t.Fatalf("found %d reads, want 1", len(reads))
			}
			if got := len(unfiltered) == 0; got != c.filtered {
				t.Errorf("filtered = %v, want %v", got, c.filtered)
			}
		})
	}
}

// One call the compiler shares between paths that load different maps names
// both: a filtered write to one of them must not vouch for an unfiltered
// write to the other.
func TestUserReadProofFollowsASharedCall(t *testing.T) {
	hash := &ebpf.MapSpec{Type: ebpf.Hash, KeySize: 8, ValueSize: 8, MaxEntries: 1}
	spec := &ebpf.CollectionSpec{
		Maps: map[string]*ebpf.MapSpec{"a": hash, "b": hash},
		Programs: map[string]*ebpf.ProgramSpec{
			// a when R1 (the context) is zero, b otherwise, and b's path
			// skips the filter.
			"w": prog(seq(
				asm.JEq.Imm(asm.R1, 0, "a"),
				asm.LoadMapPtr(asm.R1, 0).WithReference("b"),
				asm.Ja.Label("call"),
				filter.WithSymbol("a"), ifMissed,
				asm.LoadMapPtr(asm.R1, 0).WithReference("a"),
				update.WithSymbol("call"),
				exit)...),
			"r": prog(seq(asm.LoadMapPtr(asm.R1, 0).WithReference("b"), lookup, asm.JEq.Imm(asm.R0, 0, "out"), readUser, exit)...),
		},
	}
	_, unfiltered, err := UserReads(spec)
	if err != nil {
		t.Fatal(err)
	}
	if len(unfiltered) != 1 {
		t.Errorf("a read through b passed: b is written without the filter")
	}
}

func TestUserReadProofRefusesBPFToBPFCalls(t *testing.T) {
	spec := &ebpf.CollectionSpec{Programs: map[string]*ebpf.ProgramSpec{
		"r": prog(seq(asm.Call.Label("fn"), filter, ifMissed, readUser, exit,
			asm.Mov.Imm(asm.R0, 0).WithSymbol("fn"), asm.Return())...),
	}}
	if _, _, err := UserReads(spec); err == nil {
		t.Error("a reading program with a bpf-to-bpf call was proven")
	}
}

func sortedReadPrograms(reads []HelperCall) []string {
	seen := map[string]bool{}
	var out []string
	for _, r := range reads {
		if !seen[r.Program] {
			seen[r.Program] = true
			out = append(out, r.Program)
		}
	}
	sort.Strings(out)
	return out
}
