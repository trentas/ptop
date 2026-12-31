//go:build linux

package bpf

// The helper guard (#211): what ptop's compiled programs may call, checked in
// the bytecode rather than read in the C, since comments, macros and
// conditional compilation make a source grep unreliable.
//
// "Cross Container Attacks: The Bewildered eBPF on Clouds" (USENIX
// Security'23) turns a tracing program into a container escape through four
// helpers. Three are never called here and the guard refuses them whatever the
// allowlist says: writing a process's memory, overriding a kernel function's
// return, and signalling the current task. The fourth, reading a process's
// memory, is how the io and tls probes read paths and plaintext. It is allowed
// there only, and every call has to be reached through the target filter.

import (
	"bufio"
	"fmt"
	"io"
	"maps"
	"slices"
	"sort"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
)

// forbiddenHelpers are refused in every program, allowlisted or not.
var forbiddenHelpers = map[asm.BuiltinFunc]string{
	asm.FnProbeWriteUser:   "writes into any process's memory",
	asm.FnOverrideReturn:   "changes a kernel function's return value",
	asm.FnSendSignal:       "signals the current task, whoever it is",
	asm.FnSendSignalThread: "signals the current thread, whoever it is",
}

// userReadHelpers read a process's user memory. The legacy probe_read pair
// can read user memory too, so it counts as one.
var userReadHelpers = map[asm.BuiltinFunc]bool{
	asm.FnProbeReadUser:    true,
	asm.FnProbeReadUserStr: true,
	asm.FnProbeRead:        true,
	asm.FnProbeReadStr:     true,
}

// treeMapName is target.bpf.h's map of a tree's members (#226), named here
// in a file every build compiles.
const treeMapName = "ptop_tree"

// portFilterName is nodedns.bpf.c's map of the ports whose messages it reads
// (#237), which the Go loader fills with 53 alone. Node mode has no target, so
// this is the filter there: a read of user memory must be behind a hit in it.
const portFilterName = "node_dns_ports"

// addrFilterName is nodecred.bpf.c's map of the addresses a request to which it reads the
// path of (#225). The Go loader fills it with the metadata addresses, as the ports.
const addrFilterName = "cred_addrs"

// containerFilterName is startup.bpf.c's map of the containers with no exec yet (#243),
// node mode's filter there: what is followed descends from the first exec in one.
// containerFilterWriter alone puts them in.
const (
	containerFilterName   = "su_new"
	containerFilterWriter = "startup_container"
)

// filterHelpers are the calls pid_is_target makes: one per mode
// (target.bpf.h) but TREE, whose filter is a lookup in treeMapName. A path
// that calls one of them, or makes that lookup, has consulted the filter.
var filterHelpers = map[asm.BuiltinFunc]bool{
	asm.FnGetNsCurrentPidTgid:    true,
	asm.FnCurrentTaskUnderCgroup: true,
}

// HelperName is the kernel's name for a helper: FnProbeReadUserStr is
// bpf_probe_read_user_str.
func HelperName(fn asm.BuiltinFunc) string {
	s, ok := strings.CutPrefix(fn.String(), "Fn")
	if !ok {
		return fmt.Sprintf("helper#%d", int64(fn))
	}
	var b strings.Builder
	b.WriteString("bpf")
	lowerBefore := true // so the name starts with an underscore
	for _, r := range s {
		upper := r >= 'A' && r <= 'Z'
		if upper && lowerBefore {
			b.WriteByte('_')
		}
		if upper {
			r += 'a' - 'A'
		}
		b.WriteRune(r)
		lowerBefore = !upper
	}
	return b.String()
}

// HelperAllowlist is the helpers each object may call, by object file name.
type HelperAllowlist map[string]map[string]bool

// ParseHelperAllowlist reads helpers.allow: "<object> <helper>" per line,
// "<object>" alone for an object that calls none, # for comments.
func ParseHelperAllowlist(r io.Reader) (HelperAllowlist, error) {
	out := HelperAllowlist{}
	sc := bufio.NewScanner(r)
	for n := 1; sc.Scan(); n++ {
		line := sc.Text()
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		f := strings.Fields(line)
		switch len(f) {
		case 0:
			continue
		case 1, 2:
		default:
			return nil, fmt.Errorf("line %d: want <object> [helper], got %q", n, sc.Text())
		}
		if out[f[0]] == nil {
			out[f[0]] = map[string]bool{}
		}
		if len(f) == 2 {
			out[f[0]][f[1]] = true
		}
	}
	return out, sc.Err()
}

// HelperCall is one call instruction in one program.
type HelperCall struct {
	Program string
	Index   int    // the instruction's index in the program
	Helper  string // the kernel's name, or kfunc:<name>
}

// HelperViolations checks one compiled object: a forbidden helper, a helper
// the allowlist does not list for this object, or a kfunc (none is listed)
// each make one line.
func HelperViolations(object string, spec *ebpf.CollectionSpec, allow HelperAllowlist) []string {
	allowed, known := allow[object]
	var out []string
	if !known {
		out = append(out, fmt.Sprintf("%s: not in the allowlist", object))
	}
	for _, name := range sortedPrograms(spec) {
		for i, ins := range spec.Programs[name].Instructions {
			switch {
			case ins.IsBuiltinCall():
				fn := asm.BuiltinFunc(ins.Constant)
				h := HelperName(fn)
				if why, bad := forbiddenHelpers[fn]; bad {
					out = append(out, fmt.Sprintf("%s: %s calls %s, which %s: never allowed", object, name, h, why))
				} else if !allowed[h] {
					out = append(out, fmt.Sprintf("%s: %s calls %s, which the allowlist does not list for it", object, name, h))
				}
			case ins.IsKfuncCall():
				out = append(out, fmt.Sprintf("%s: %s calls kfunc %s at %d: no kfunc is allowlisted", object, name, ins.Reference(), i))
			}
		}
	}
	return out
}

func sortedPrograms(spec *ebpf.CollectionSpec) []string {
	names := make([]string, 0, len(spec.Programs))
	for n := range spec.Programs {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// UserReads lists every call that reads a process's memory, and those of them
// some path reaches without consulting the target filter.
//
// A read is filtered when every path from the program's entry to it either
// calls the filter (pid_is_target's helpers, or TREE mode's lookup in the
// tree's members, #226) or takes the non-null branch of a lookup in a stash
// map. A stash map is one this object's programs write only after the
// filter, or after a lookup in another stash map, so a hit in
// it means a filtered path wrote it first: the io exits and the TLS return
// probe read through stashes their entries made. Stashes are found from the
// bytecode, never declared, but for three of node mode's: the maps of ports and of
// addresses (portFilterName, addrFilterName), which no program may write, and the containers with no exec yet
// (containerFilterName), which one program alone may.
//
// What this proves is that the filter runs before the read, not that its
// answer is obeyed: the selftest's filter cases grade that. A map that Go code
// writes is outside what it can see, and a program with bpf-to-bpf calls is
// refused rather than followed.
func UserReads(spec *ebpf.CollectionSpec) (reads, unfiltered []HelperCall, err error) {
	graphs := map[string]*flowGraph{}
	for _, name := range sortedPrograms(spec) {
		g, err := newFlowGraph(spec.Programs[name].Instructions)
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %w", name, err)
		}
		graphs[name] = g
	}

	// The stash maps, to a fixed point: a map joins once every write to it
	// is guarded by the filter or by a map that already joined. Only a hash
	// can be one: every key of an array exists, so a hit proves no write. A
	// write whose map the block does not name could be to any of them, and
	// then none is.
	stashes := map[string]bool{}
	unnamed, elsewhere := false, false
	written := map[string]bool{}
	for _, name := range sortedPrograms(spec) {
		g := graphs[name]
		for i, ins := range g.insns {
			if ins.IsBuiltinCall() && asm.BuiltinFunc(ins.Constant) == asm.FnMapUpdateElem {
				if _, ok := g.mapArgs(i); !ok {
					unnamed = true
				}
				ms, _ := g.mapArgs(i)
				for _, m := range ms {
					written[m] = true
				}
				elsewhere = elsewhere || name != containerFilterWriter && slices.Contains(ms, containerFilterName)
			}
		}
	}
	for _, name := range []string{portFilterName, addrFilterName} {
		if spec.Maps[name] != nil && !written[name] && !unnamed {
			stashes[name] = true
		}
	}
	if spec.Maps[containerFilterName] != nil && !elsewhere && !unnamed {
		stashes[containerFilterName] = true
	}
	for changed := !unnamed; changed; {
		changed = false
		updates := map[string][]bool{} // map -> guarded, per update site
		for _, name := range sortedPrograms(spec) {
			g := graphs[name]
			for i, ins := range g.insns {
				if !ins.IsBuiltinCall() || asm.BuiltinFunc(ins.Constant) != asm.FnMapUpdateElem {
					continue
				}
				ms, _ := g.mapArgs(i)
				guarded := !g.reachableUnguarded(i, stashes)
				for _, m := range ms {
					if s := spec.Maps[m]; s != nil && isHash(s.Type) {
						// A write behind a hit in the map itself follows from an
						// earlier one: a child is taken in as its parent was.
						with := maps.Clone(stashes)
						with[m] = true
						updates[m] = append(updates[m], guarded || !g.reachableUnguarded(i, with))
					}
				}
			}
		}
		for m, sites := range updates {
			if stashes[m] {
				continue
			}
			all := len(sites) > 0
			for _, ok := range sites {
				all = all && ok
			}
			if all {
				stashes[m] = true
				changed = true
			}
		}
	}

	for _, name := range sortedPrograms(spec) {
		g := graphs[name]
		for i, ins := range g.insns {
			if !ins.IsBuiltinCall() || !userReadHelpers[asm.BuiltinFunc(ins.Constant)] {
				continue
			}
			c := HelperCall{Program: name, Index: i, Helper: HelperName(asm.BuiltinFunc(ins.Constant))}
			reads = append(reads, c)
			if g.hasCalls {
				return nil, nil, fmt.Errorf("%s: reads user memory and makes bpf-to-bpf calls, which the proof does not follow", name)
			}
			if g.reachableUnguarded(i, stashes) {
				unfiltered = append(unfiltered, c)
			}
		}
	}
	return reads, unfiltered, nil
}

func isHash(t ebpf.MapType) bool {
	switch t {
	case ebpf.Hash, ebpf.LRUHash, ebpf.PerCPUHash, ebpf.LRUCPUHash:
		return true
	}
	return false
}

// flowGraph is one program's control flow, by instruction index.
type flowGraph struct {
	insns    asm.Instructions
	succ     [][]int
	pred     [][]int
	leader   []bool // the first instruction of a basic block
	hasCalls bool   // bpf-to-bpf calls, which the walk does not follow
}

func newFlowGraph(insns asm.Instructions) (*flowGraph, error) {
	g := &flowGraph{insns: insns, succ: make([][]int, len(insns)), leader: make([]bool, len(insns))}
	byRaw := map[asm.RawInstructionOffset]int{}
	bySym := map[string]int{}
	iter := insns.Iterate()
	for iter.Next() {
		byRaw[iter.Offset] = iter.Index
		if s := iter.Ins.Symbol(); s != "" {
			bySym[s] = iter.Index
		}
	}
	if len(insns) > 0 {
		g.leader[0] = true
	}
	iter = insns.Iterate()
	for iter.Next() {
		i, ins := iter.Index, iter.Ins
		next := []int{}
		if i+1 < len(insns) {
			next = append(next, i+1)
		}
		cls := ins.OpCode.Class()
		if !cls.IsJump() {
			g.succ[i] = next
			continue
		}
		op := ins.OpCode.JumpOp()
		switch op {
		case asm.Exit:
			g.succ[i] = nil
			continue
		case asm.Call:
			if ins.IsFunctionCall() {
				g.hasCalls = true
			}
			g.succ[i] = next
			continue
		}
		var target int
		if ref := ins.Reference(); ref != "" {
			t, ok := bySym[ref]
			if !ok {
				return nil, fmt.Errorf("jump at %d to unknown label %q", i, ref)
			}
			target = t
		} else {
			off := int64(ins.Offset)
			if op == asm.Ja && cls == asm.Jump32Class {
				off = ins.Constant
			}
			t, ok := byRaw[asm.RawInstructionOffset(int64(iter.Offset)+1+off)]
			if !ok {
				return nil, fmt.Errorf("jump at %d lands on no instruction", i)
			}
			target = t
		}
		g.leader[target] = true
		if i+1 < len(insns) {
			g.leader[i+1] = true
		}
		if op == asm.Ja {
			g.succ[i] = []int{target}
		} else {
			g.succ[i] = append(next, target)
		}
	}
	g.pred = make([][]int, len(insns))
	for i, ss := range g.succ {
		for _, t := range ss {
			g.pred[t] = append(g.pred[t], i)
		}
	}
	return g, nil
}

// mapArgs is every map a helper call at i can be passing in R1: each path
// into the call is followed back to the instruction that last wrote R1. The
// compiler shares one call between paths that load different maps, so it can
// be several. ok is false when some path writes R1 with anything but a map,
// or reaches the entry or a call (which clobbers R1) first.
func (g *flowGraph) mapArgs(call int) (maps []string, ok bool) {
	seen := map[string]bool{}
	visited := make([]bool, len(g.insns))
	ok = true
	stack := append([]int(nil), g.pred[call]...)
	if len(stack) == 0 {
		return nil, false
	}
	for len(stack) > 0 {
		j := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if visited[j] {
			continue
		}
		visited[j] = true
		ins := g.insns[j]
		switch {
		case ins.OpCode.Class().IsJump() && ins.OpCode.JumpOp() == asm.Call:
			ok = false
			continue
		case ins.Dst == asm.R1 && writesDst(ins):
			if ins.IsLoadFromMap() && ins.Reference() != "" {
				if !seen[ins.Reference()] {
					seen[ins.Reference()] = true
					maps = append(maps, ins.Reference())
				}
			} else {
				ok = false
			}
			continue
		}
		if len(g.pred[j]) == 0 {
			ok = false
		}
		stack = append(stack, g.pred[j]...)
	}
	sort.Strings(maps)
	return maps, ok && len(maps) > 0
}

// writesDst reports whether an instruction overwrites its destination
// register: an ALU operation or a load. A store writes memory, a jump nothing.
func writesDst(ins asm.Instruction) bool {
	cls := ins.OpCode.Class()
	return cls.IsALU() || cls == asm.LdClass || cls == asm.LdXClass
}

// nullCheck finds the jump that tests a lookup's result against zero in the
// lookup's own block, following copies of R0, and returns it with its
// non-null successor; -1 when there is none.
func (g *flowGraph) nullCheck(call int) (jump, nonNull int) {
	alias := map[asm.Register]bool{asm.R0: true}
	for j := call + 1; j < len(g.insns); j++ {
		if j > call+1 && g.leader[j] {
			return -1, -1
		}
		ins := g.insns[j]
		cls := ins.OpCode.Class()
		if cls.IsJump() {
			op := ins.OpCode.JumpOp()
			if (op == asm.JEq || op == asm.JNE) && ins.OpCode.Source() == asm.ImmSource && ins.Constant == 0 && alias[ins.Dst] && len(g.succ[j]) == 2 {
				fall, taken := g.succ[j][0], g.succ[j][1]
				if op == asm.JEq {
					return j, fall
				}
				return j, taken
			}
			return -1, -1
		}
		if !writesDst(ins) {
			continue
		}
		if cls.IsALU() && ins.OpCode.ALUOp() == asm.Mov && ins.OpCode.Source() == asm.RegSource && alias[ins.Src] {
			alias[ins.Dst] = true
		} else {
			delete(alias, ins.Dst)
		}
	}
	return -1, -1
}

// reachableUnguarded reports whether some path from the entry reaches the
// instruction at target without calling the filter and without taking the
// non-null branch of a lookup in a stash map.
//
// TREE mode's lookup is the filter's call, like the other modes' helpers, so
// the call itself guards, not its non-null branch. The compiler may fold the
// three modes' answers into one value before it branches on it (clang 18 on
// arm64 does), and a walk that does not follow values would see the miss
// reach the read.
func (g *flowGraph) reachableUnguarded(target int, stashes map[string]bool) bool {
	blocked := map[[2]int]bool{} // edges into a stash hit
	filters := map[int]bool{}    // lookups in the tree's members
	for i, ins := range g.insns {
		if !ins.IsBuiltinCall() || asm.BuiltinFunc(ins.Constant) != asm.FnMapLookupElem {
			continue
		}
		ms, ok := g.mapArgs(i)
		all, tree := ok, ok
		for _, m := range ms {
			all = all && stashes[m]
			tree = tree && m == treeMapName
		}
		if tree {
			filters[i] = true
			continue
		}
		if !all {
			continue
		}
		if j, nonNull := g.nullCheck(i); j >= 0 {
			blocked[[2]int{j, nonNull}] = true
		}
	}
	seen := make([]bool, len(g.insns))
	stack := []int{0}
	for len(stack) > 0 {
		n := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if seen[n] {
			continue
		}
		seen[n] = true
		if n == target {
			return true
		}
		if ins := g.insns[n]; filters[n] || ins.IsBuiltinCall() && filterHelpers[asm.BuiltinFunc(ins.Constant)] {
			continue
		}
		for _, s := range g.succ[n] {
			if !blocked[[2]int{n, s}] {
				stack = append(stack, s)
			}
		}
	}
	return false
}
