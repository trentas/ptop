//go:build linux && ebpf

package bpf

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
)

// tracepointPrograms is every tracepoint program the build embeds, by
// object, in a stable order.
func tracepointPrograms(t *testing.T) (out []struct {
	object string
	prog   *ebpf.ProgramSpec
}) {
	t.Helper()
	for _, name := range slices.Sorted(maps.Keys(compiledObjects)) {
		obj := compiledObjects[name]
		if len(obj) == 0 {
			continue
		}
		spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(obj))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for _, pn := range slices.Sorted(maps.Keys(spec.Programs)) {
			if _, _, ok := tracepointEvent(spec.Programs[pn].SectionName); ok {
				out = append(out, struct {
					object string
					prog   *ebpf.ProgramSpec
				}{name, spec.Programs[pn]})
			}
		}
	}
	if len(out) == 0 {
		t.Fatal("no tracepoint program in the embedded objects")
	}
	return out
}

// The layout check compares the members of each program's context struct
// with the kernel's. That covers what the program reads only if every read
// from the context lands in a member it checks, or carries a CO-RE
// relocation the loader resolves against the kernel. A read through a cast,
// a raw offset, or a member named as padding would go unchecked: the same
// silent wrong answer, one step removed. So the reads come from the
// bytecode, never from a declaration.
func TestTracepointReadsAreChecked(t *testing.T) {
	for _, tp := range tracepointPrograms(t) {
		bad, err := uncheckedCtxReads(tp.prog)
		if err != nil {
			t.Errorf("%s/%s: %v", tp.object, tp.prog.Name, err)
		}
		for _, b := range bad {
			t.Errorf("%s/%s: %s", tp.object, tp.prog.Name, b)
		}
	}
}

// uncheckedCtxReads says every read from a program's context that the
// layout check does not cover.
func uncheckedCtxReads(p *ebpf.ProgramSpec) ([]string, error) {
	s, err := ctxStruct(p)
	if err != nil {
		return nil, err
	}
	_, relocated := relocatedStruct(s)
	reads, err := ctxReads(p)
	if err != nil {
		return nil, err
	}
	if len(reads) == 0 {
		return nil, errors.New("no read from the context found: the walk lost it, and nothing here is checked")
	}
	var bad []string
	for _, r := range reads {
		switch {
		case r.relocated:
		case relocated:
			bad = append(bad, fmt.Sprintf("instruction %d reads offset %d of %s with no CO-RE relocation", r.at, r.off, s.Name))
		case r.dynamic && r.off == 0:
			// The record plus an offset read from it: a __data_loc area,
			// located by a field that is itself a read here.
		default:
			if _, ok := namedMember(s, r.off, r.size); !ok {
				bad = append(bad, fmt.Sprintf("instruction %d reads %d bytes at offset %d of the record, which no checked member of %s covers",
					r.at, r.size, r.off, s.Name))
			}
		}
	}
	return bad, nil
}

// ctxRead is one read a program makes from its record: a load, or a pointer
// into it handed to a helper, which reads from there.
type ctxRead struct {
	off, size uint32
	relocated bool // the load carries a CO-RE relocation
	dynamic   bool // at off plus an offset computed at run time
	at        int  // instruction, counted as the disassembler counts it
	index     int  // the instruction's index in the program
}

// takesNoArgument is the helpers that read none of R1 to R5. What a register
// holds at such a call is whatever the compiler left there: on amd64, clang 18
// tests a switch on the syscall's number in R1 on one path only. One missing
// here fails the walk, and never passes a read.
var takesNoArgument = map[asm.BuiltinFunc]bool{
	asm.FnKtimeGetNs:         true,
	asm.FnGetSmpProcessorId:  true,
	asm.FnGetPrandomU32:      true,
	asm.FnGetCurrentPidTgid:  true,
	asm.FnGetCurrentUidGid:   true,
	asm.FnGetCurrentTask:     true,
	asm.FnGetCurrentTaskBtf:  true,
	asm.FnGetCurrentCgroupId: true,
	asm.FnJiffies64:          true,
}

// ctxVal is what the walk knows a register or a stack slot holds: not the
// context; the context plus a known offset; the context plus a known offset
// and one computed at run time (a __data_loc area, an array element); or the
// context on one path and something else on another (top).
type ctxVal struct {
	kind uint8
	off  int64
}

const (
	valNone uint8 = iota
	valCtx
	valDyn
	valTop
)

func (v ctxVal) isCtx() bool { return v.kind != valNone }

func joinVal(a, b ctxVal) ctxVal {
	switch {
	case a == b:
		return a
	case a.kind == valNone || b.kind == valNone || a.kind == valTop || b.kind == valTop:
		return ctxVal{kind: valTop}
	case a.off == b.off: // the context at one offset, once known and once not
		return ctxVal{kind: valDyn, off: a.off}
	}
	return ctxVal{kind: valTop}
}

// ctxState is the walk's knowledge at one instruction: each register, and
// each 8-byte slot below the frame pointer that holds the context.
type ctxState struct {
	regs  [asm.R10 + 1]ctxVal
	stack map[int16]ctxVal
}

func (s ctxState) clone() ctxState {
	return ctxState{regs: s.regs, stack: maps.Clone(s.stack)}
}

// join merges b into s, and says whether s changed.
func (s *ctxState) join(b ctxState) bool {
	changed := false
	for r := range s.regs {
		if v := joinVal(s.regs[r], b.regs[r]); v != s.regs[r] {
			s.regs[r], changed = v, true
		}
	}
	for off := range b.stack {
		if _, ok := s.stack[off]; !ok {
			s.stack[off] = ctxVal{}
		}
	}
	for off, v := range s.stack {
		if j := joinVal(v, b.stack[off]); j != v {
			s.stack[off], changed = j, true
		}
	}
	return changed
}

// clearStack forgets every slot a store of size bytes at off overlaps.
func (s *ctxState) clearStack(off int16, size int) {
	for o := range s.stack {
		if int(o) < int(off)+size && int(off) < int(o)+8 {
			delete(s.stack, o)
		}
	}
}

// ctxReads follows the context pointer through a program, from R1 at entry,
// along every path, and returns every read made from the record: each load,
// and each pointer into it past the start handed to a helper (the context
// itself, handed to bpf_get_stackid or a tail call, is a handle, not a read).
// It follows moves, constant and computed additions, and spills to and fills
// from the stack. Where two paths meet, a register the context reaches on
// only one of them is top, and a read through one is an error: the walk
// cannot say what it reads. So is a bpf-to-bpf call, and a store of the
// context anywhere but the stack.
func ctxReads(p *ebpf.ProgramSpec) ([]ctxRead, error) {
	insns := p.Instructions
	raw := make([]asm.RawInstructionOffset, len(insns))
	index := map[asm.RawInstructionOffset]int{}
	symbol := map[string]int{}
	for it := insns.Iterate(); it.Next(); {
		raw[it.Index] = it.Offset
		index[it.Offset] = it.Index
		if sym := it.Ins.Symbol(); sym != "" {
			symbol[sym] = it.Index
		}
	}
	in := make([]*ctxState, len(insns))
	entry := ctxState{stack: map[int16]ctxVal{}}
	entry.regs[asm.R1] = ctxVal{kind: valCtx}
	in[0] = &entry
	work := []int{0}
	seen := map[ctxRead]bool{}
	var out []ctxRead
	record := func(r ctxRead) {
		if !seen[r] {
			seen[r] = true
			out = append(out, r)
		}
	}
	flow := func(to int, st ctxState) error {
		if to < 0 || to >= len(insns) {
			return fmt.Errorf("a jump to instruction %d, outside the program", to)
		}
		if in[to] == nil {
			c := st.clone()
			in[to] = &c
			work = append(work, to)
		} else if in[to].join(st) {
			work = append(work, to)
		}
		return nil
	}
	for steps := 0; len(work) > 0; steps++ {
		if steps > 1_000_000 {
			return nil, errors.New("the walk did not settle")
		}
		i := work[len(work)-1]
		work = work[:len(work)-1]
		ins := insns[i]
		if i > 0 && btf.FuncMetadata(&ins) != nil {
			return nil, fmt.Errorf("instruction %d starts a bpf-to-bpf function, which this walk does not follow", raw[i])
		}
		st := in[i].clone()
		op := ins.OpCode
		next := []int{i + 1}
		switch class := op.Class(); {
		case ins.IsFunctionCall():
			return nil, fmt.Errorf("instruction %d is a bpf-to-bpf call, which this walk does not follow", raw[i])

		case class.IsJump():
			switch op.JumpOp() {
			case asm.Exit:
				next = nil
			case asm.Call:
				for r := asm.R1; r <= asm.R5 && !takesNoArgument[asm.BuiltinFunc(ins.Constant)]; r++ {
					switch v := st.regs[r]; v.kind {
					case valTop:
						return nil, fmt.Errorf("instruction %d hands a helper R%d, which holds the context on one path and not on another", raw[i], r)
					case valCtx:
						if v.off != 0 {
							record(ctxRead{off: uint32(v.off), size: 1, at: int(raw[i]), index: i})
						}
					case valDyn:
						record(ctxRead{off: uint32(v.off), size: 1, dynamic: true, at: int(raw[i]), index: i})
					}
				}
				for r := asm.R0; r <= asm.R5; r++ {
					st.regs[r] = ctxVal{}
				}
			default:
				off := int64(ins.Offset)
				if class == asm.Jump32Class && op.JumpOp() == asm.Ja {
					off = ins.Constant
				}
				target, ok := index[asm.RawInstructionOffset(int64(raw[i])+1+off)]
				if ref := ins.Reference(); ref != "" && off == -1 {
					target, ok = symbol[ref] // a jump to a label, not yet encoded
				}
				if !ok {
					return nil, fmt.Errorf("instruction %d jumps into the middle of an instruction", raw[i])
				}
				if op.JumpOp() == asm.Ja {
					next = []int{target}
				} else {
					next = append(next, target)
				}
			}

		case class == asm.LdXClass:
			v := st.regs[ins.Src]
			switch v.kind {
			case valTop:
				return nil, fmt.Errorf("instruction %d loads through R%d, which holds the context on one path and not on another", raw[i], ins.Src)
			case valCtx, valDyn:
				record(ctxRead{off: uint32(v.off + int64(ins.Offset)), size: uint32(op.Size().Sizeof()),
					relocated: btf.CORERelocationMetadata(&ins) != nil, dynamic: v.kind == valDyn, at: int(raw[i]), index: i})
			}
			st.regs[ins.Dst] = ctxVal{}
			if ins.Src == asm.RFP && op.Size() == asm.DWord {
				st.regs[ins.Dst] = st.stack[ins.Offset]
			}

		case class == asm.StClass:
			if ins.Dst == asm.RFP {
				st.clearStack(ins.Offset, op.Size().Sizeof())
			}

		case class == asm.StXClass:
			v := st.regs[ins.Src]
			switch {
			case ins.Dst == asm.RFP && op.Mode() == asm.MemMode:
				st.clearStack(ins.Offset, op.Size().Sizeof())
				if v.isCtx() && op.Size() == asm.DWord {
					st.stack[ins.Offset] = v
				}
			case v.isCtx():
				return nil, fmt.Errorf("instruction %d stores the context where this walk does not follow it", raw[i])
			}

		case class.IsALU():
			dst, src := st.regs[ins.Dst], ctxVal{}
			if op.Source() == asm.RegSource {
				src = st.regs[ins.Src]
			}
			switch {
			case class == asm.ALUClass:
				// A 32-bit result is no pointer: the verifier refuses 32-bit
				// arithmetic on one.
				st.regs[ins.Dst] = ctxVal{}
			case op.ALUOp() == asm.Mov:
				st.regs[ins.Dst] = src
			case !dst.isCtx() && !src.isCtx():
				st.regs[ins.Dst] = ctxVal{}
			case op.Source() == asm.ImmSource && dst.kind != valTop &&
				(op.ALUOp() == asm.Add || op.ALUOp() == asm.Sub):
				d := ins.Constant
				if op.ALUOp() == asm.Sub {
					d = -d
				}
				st.regs[ins.Dst] = ctxVal{kind: dst.kind, off: dst.off + d}
			case op.Source() == asm.RegSource && op.ALUOp() == asm.Add &&
				dst.isCtx() != src.isCtx() && dst.kind != valTop && src.kind != valTop:
				base := dst
				if src.isCtx() {
					base = src
				}
				st.regs[ins.Dst] = ctxVal{kind: valDyn, off: base.off}
			default:
				st.regs[ins.Dst] = ctxVal{kind: valTop}
			}

		default: // a 64-bit immediate load, and anything else that only writes Dst
			st.regs[ins.Dst] = ctxVal{}
		}
		for _, n := range next {
			if err := flow(n, st); err != nil {
				return nil, fmt.Errorf("instruction %d: %w", raw[i], err)
			}
		}
	}
	slices.SortFunc(out, func(a, b ctxRead) int { return a.at - b.at })
	return out, nil
}

// namedMember is the named member of s a read at off falls in, if any.
func namedMember(s *btf.Struct, off, size uint32) (string, bool) {
	for _, m := range s.Members {
		msize, err := btf.Sizeof(m.Type)
		if err != nil || m.Name == "" || strings.HasPrefix(m.Name, "_") {
			continue
		}
		start := m.Offset.Bytes()
		if off >= start && off+size <= start+uint32(msize) {
			return m.Name, true
		}
	}
	return "", false
}

// The other half of the rule: a member named in a context struct is one the
// object reads. A member declared and never read would be compared all the
// same, and refuse a program on a kernel that moved only that field:
// sched_wakeup's target_cpu sat at 36 before 5.14, and threads reads only
// pid. Unread, it is named as padding.
func TestEveryNamedMemberIsRead(t *testing.T) {
	type key struct{ object, ctx string }
	structs := map[key]*btf.Struct{}
	read := map[key]map[string]bool{}
	for _, tp := range tracepointPrograms(t) {
		s, err := ctxStruct(tp.prog)
		if err != nil {
			t.Fatalf("%s/%s: %v", tp.object, tp.prog.Name, err)
		}
		if _, relocated := relocatedStruct(s); relocated {
			continue // the loader relocates what it reads, and nothing else
		}
		k := key{tp.object, s.Name}
		structs[k] = s
		if read[k] == nil {
			read[k] = map[string]bool{}
		}
		reads, err := ctxReads(tp.prog)
		if err != nil {
			t.Fatalf("%s/%s: %v", tp.object, tp.prog.Name, err)
		}
		for _, r := range reads {
			if name, ok := namedMember(s, r.off, r.size); ok && !r.relocated {
				read[k][name] = true
			}
		}
	}
	for k, s := range structs {
		for _, m := range s.Members {
			if m.Name != "" && !strings.HasPrefix(m.Name, "_") && !read[k][m.Name] {
				t.Errorf("%s: %s.%s is named and never read: name it _%s, so a kernel that moved it does not refuse the program",
					k.object, s.Name, m.Name, strings.TrimSuffix(m.Name, "_"))
			}
		}
	}
}

// The walk catches what the check would miss: a read of the common header,
// named as padding, and one through a context spilled to the stack and
// filled into another register.
func TestUncheckedCtxReads(t *testing.T) {
	s := &btf.Struct{Name: "sched_switch_args", Size: 64, Members: []btf.Member{
		member("_pad", cU64, 0), member("prev_pid", cInt, 24),
	}}
	meta := &btf.Func{Name: "prog", Type: &btf.FuncProto{Return: cInt,
		Params: []btf.FuncParam{{Name: "ctx", Type: &btf.Pointer{Target: s}}}}}
	p := &ebpf.ProgramSpec{Name: "prog", SectionName: "tracepoint/sched/sched_switch", Instructions: asm.Instructions{
		btf.WithFuncMetadata(asm.Mov.Reg(asm.R6, asm.R1), meta),
		asm.LoadMem(asm.R0, asm.R6, 24, asm.Word), // prev_pid: checked
		asm.LoadMem(asm.R0, asm.R6, 4, asm.Word),  // common_pid: padding here
		asm.StoreMem(asm.RFP, -8, asm.R6, asm.DWord),
		asm.Mov.Imm(asm.R6, 0),
		asm.LoadMem(asm.R7, asm.RFP, -8, asm.DWord),
		asm.Add.Imm(asm.R7, 56),
		asm.LoadMem(asm.R0, asm.R7, 4, asm.Word), // next_prio, at 60: not a member
		asm.Return(),
	}}
	bad, err := uncheckedCtxReads(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(bad) != 2 || !strings.Contains(bad[0], "4 bytes at offset 4") || !strings.Contains(bad[1], "4 bytes at offset 60") {
		t.Errorf("unchecked reads: %v", bad)
	}

	// The shape network.bpf.c compiles to: R1 overwritten on the path laid
	// out first, and still the context at the jump target. A walk that does
	// not follow the jump never sees the second read.
	p.Instructions = asm.Instructions{
		btf.WithFuncMetadata(asm.LoadMem(asm.R2, asm.R1, 24, asm.Word), meta),
		asm.JEq.Imm(asm.R2, 10, "v6"),
		asm.LoadMem(asm.R1, asm.R1, 24, asm.Word),
		asm.Return(),
		asm.LoadMem(asm.R0, asm.R1, 40, asm.Word).WithSymbol("v6"),
		asm.Return(),
	}
	reads, err := ctxReads(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(reads) != 3 || reads[2].off != 40 {
		t.Errorf("reads past a jump: %+v", reads)
	}

	// The context in R6 on one path and not on the other: a load through R6
	// where they meet is not one the walk can place.
	p.Instructions = asm.Instructions{
		btf.WithFuncMetadata(asm.Mov.Imm(asm.R6, 0), meta),
		asm.JEq.Imm(asm.R1, 0, "join"),
		asm.Mov.Reg(asm.R6, asm.R1),
		asm.LoadMem(asm.R0, asm.R6, 24, asm.Word).WithSymbol("join"),
		asm.Return(),
	}
	if _, err := ctxReads(p); err == nil || !strings.Contains(err.Error(), "on one path and not on another") {
		t.Errorf("a load through a register the context reaches on one path: %v", err)
	}

	// The same in R1 at a call: nothing to a helper that takes no argument, and
	// refused at one that does.
	for fn, refused := range map[asm.BuiltinFunc]bool{asm.FnGetCurrentPidTgid: false, asm.FnMapLookupElem: true} {
		p.Instructions = asm.Instructions{
			btf.WithFuncMetadata(asm.LoadMem(asm.R2, asm.R1, 24, asm.Word), meta),
			asm.JEq.Imm(asm.R2, 10, "join"),
			asm.Mov.Imm(asm.R1, 0),
			fn.Call().WithSymbol("join"),
			asm.Return(),
		}
		if _, err := ctxReads(p); (err != nil) != refused {
			t.Errorf("%v called with the context in R1 on one path: %v, want refused %v", fn, err, refused)
		}
	}
}

// formatsFromObjects is the layout every embedded program reads, as format
// files would give it: the identity the check must accept. Two programs on
// one event must read it the same way.
func formatsFromObjects(t *testing.T) map[string]map[string]tpField {
	t.Helper()
	out := map[string]map[string]tpField{}
	from := map[string]string{}
	for _, tp := range tracepointPrograms(t) {
		g, e, _ := tracepointEvent(tp.prog.SectionName)
		s, err := ctxStruct(tp.prog)
		if err != nil {
			t.Fatal(err)
		}
		key := g + "/" + e
		if _, ok := relocatedStruct(s); ok {
			if out[key] == nil { // the event is there, and nothing of it is compared
				out[key], from[key] = map[string]tpField{}, tp.object+"/"+tp.prog.Name
			}
			continue
		}
		if out[key] == nil {
			out[key], from[key] = map[string]tpField{}, tp.object+"/"+tp.prog.Name
		}
		for _, m := range s.Members {
			if m.Name == "" || strings.HasPrefix(m.Name, "_") {
				continue
			}
			size, _ := btf.Sizeof(m.Type)
			name := strings.TrimSuffix(m.Name, "_")
			f := tpField{m.Offset.Bytes(), uint32(size)}
			if have, ok := out[key][name]; ok && have != f {
				t.Errorf("%s reads %s:%s's %s at %+v, and %s at %+v", tp.object+"/"+tp.prog.Name, g, e, name, f, from[key], have)
			}
			out[key][name] = f
		}
	}
	return out
}

func formatFunc(formats map[string]map[string]tpField) func(group, event string) (map[string]tpField, error) {
	return func(group, event string) (map[string]tpField, error) {
		f, ok := formats[group+"/"+event]
		if !ok {
			return nil, fs.ErrNotExist
		}
		return f, nil
	}
}

// --caps against the objects themselves: the layout they read is accepted,
// one field moved refuses every program that reads it, and the fork program
// is relocated, not compared.
func TestMeasureTracepointsAgainstTheObjects(t *testing.T) {
	formats := formatsFromObjects(t)
	kernel := forkKernelBTF(t, "child_pid")
	got, errText := measureTracepoints(tracepointObjects(), kernel, formatFunc(formats))
	if errText != "" {
		t.Fatal(errText)
	}
	n := 0
	for _, v := range got {
		if v.Refused != "" || v.Absent {
			t.Errorf("%s %s: refused %q, absent %v, against its own layout", v.Collector, v.Point(), v.Refused, v.Absent)
		}
		if v.Point() == "sched:sched_process_fork" && !v.Relocated {
			t.Error("the fork program is not read through CO-RE")
		}
		n++
	}
	if want := len(tracepointPrograms(t)); n != want {
		t.Errorf("%d verdicts for %d tracepoint programs", n, want)
	}

	// sched_switch's prev_pid moved: cpu, threads and startup each refused, and
	// each says where. offcpu reads prev_state alone, and runs.
	moved := maps.Clone(formats)
	moved["sched/sched_switch"] = maps.Clone(formats["sched/sched_switch"])
	moved["sched/sched_switch"]["prev_pid"] = tpField{28, 4}
	got, _ = measureTracepoints(tracepointObjects(), kernel, formatFunc(moved))
	refused := map[string]bool{}
	for _, v := range got {
		if v.Refused != "" {
			refused[v.Collector+" "+v.Point()] = true
			if !strings.Contains(v.Refused, "reads prev_pid at offset 24 (4 bytes), and this kernel has it at offset 28 (4 bytes)") {
				t.Errorf("%s: %q", v.Collector, v.Refused)
			}
			if !v.Required {
				t.Errorf("%s: sched_switch is not optional", v.Collector)
			}
		}
	}
	if !refused["cpu sched:sched_switch"] || !refused["threads sched:sched_switch"] || !refused["startup sched:sched_switch"] || !refused["db sched:sched_switch"] || len(refused) != 4 {
		t.Errorf("refused: %v", refused)
	}

	// prev_state moved: offcpu reads it, so offcpu is refused too.
	moved["sched/sched_switch"] = maps.Clone(formats["sched/sched_switch"])
	moved["sched/sched_switch"]["prev_state"] = tpField{40, 8}
	got, _ = measureTracepoints(tracepointObjects(), kernel, formatFunc(moved))
	clear(refused)
	for _, v := range got {
		if v.Refused != "" {
			refused[v.Collector] = true
		}
	}
	if !refused["offcpu"] {
		t.Errorf("prev_state moved, refused: %v", refused)
	}

	// A member declared and never read is not compared. Before 5.14
	// sched_wakeup's target_cpu sat at 36, and threads, which reads only pid,
	// runs there.
	moved["sched/sched_switch"] = formats["sched/sched_switch"]
	moved["sched/sched_wakeup"] = maps.Clone(formats["sched/sched_wakeup"])
	moved["sched/sched_wakeup"]["target_cpu"] = tpField{36, 4}
	got, _ = measureTracepoints(tracepointObjects(), kernel, formatFunc(moved))
	for _, v := range got {
		if v.Refused != "" {
			t.Errorf("target_cpu at 36: %s %s refused: %q", v.Collector, v.Point(), v.Refused)
		}
	}

	// The fork program's member missing from the kernel's BTF: refused.
	got, _ = measureTracepoints(tracepointObjects(), forkKernelBTF(t, "pid"), formatFunc(formats))
	for _, v := range got {
		if v.Point() == "sched:sched_process_fork" && !strings.Contains(v.Refused, "reads child_pid from trace_event_raw_sched_process_fork") {
			t.Errorf("fork against a BTF without child_pid: %q", v.Refused)
		}
	}

	// No SELinux, no 6.4 byte tracepoints: not used, not refused. No
	// sched_switch: refused, since cpu cannot run without it.
	// Nor the events a kernel before 5.18, one without ext4 and one of arm64
	// are without (#239).
	absent := maps.Clone(formats)
	for _, ev := range []string{"block/block_rq_error", "ext4/ext4_error", "mce/mce_record", "avc/selinux_audited", "sock/sock_send_length", "sock/sock_recv_length", "sched/sched_switch"} {
		delete(absent, ev)
	}
	got, _ = measureTracepoints(tracepointObjects(), kernel, formatFunc(absent))
	for _, v := range got {
		switch v.Point() {
		case "avc:selinux_audited", "sock:sock_send_length", "sock:sock_recv_length",
			"block:block_rq_error", "ext4:ext4_error", "mce:mce_record":
			if !v.Absent || v.Refused != "" {
				t.Errorf("%s: absent %v, refused %q", v.Point(), v.Absent, v.Refused)
			}
		case "sched:sched_switch":
			if v.Refused != "this kernel has no such event" {
				t.Errorf("%s %s: %q", v.Collector, v.Point(), v.Refused)
			}
		}
	}

	_, errText = measureTracepoints(tracepointObjects(), kernel, func(string, string) (map[string]tpField, error) {
		return nil, fmt.Errorf("open: %w", fs.ErrPermission)
	})
	if !strings.Contains(errText, "tracefs could not be read") {
		t.Errorf("tracefs unreadable: %q", errText)
	}
}

// forkKernelBTF is a kernel BTF with the records the programs read through it:
// sched_process_fork's holding the named member, and the others whole.
func forkKernelBTF(t *testing.T, member string) *btf.Spec {
	t.Helper()
	record := func(name string, members ...string) btf.Type {
		s := &btf.Struct{Name: "trace_event_raw_" + name, Size: 48}
		for _, m := range members {
			s.Members = append(s.Members, btf.Member{Name: m, Type: cInt, Offset: btf.Bits(44 * 8)})
		}
		return s
	}
	b, err := btf.NewBuilder([]btf.Type{record("sched_process_fork", member),
		record("block_rq_completion", "dev", "error", "rwbs"), record("mce_record", "status", "cpu", "bank")}, nil)
	if err != nil {
		t.Fatal(err)
	}
	spec, err := b.Spec()
	if err != nil {
		t.Fatal(err)
	}
	return spec
}

// The fork program reads child_pid through CO-RE: at 44 before 6.16, at 20
// from it. A fixed read is the bug #210 found.
func TestForkReadsChildPidThroughCORE(t *testing.T) {
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(procBPFObj))
	if err != nil {
		t.Fatal(err)
	}
	p := spec.Programs["handle_fork"]
	if p == nil {
		t.Fatal("no handle_fork")
	}
	reads, err := ctxReads(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(reads) == 0 {
		t.Fatal("handle_fork reads nothing from its context")
	}
	for _, r := range reads {
		if !r.relocated {
			t.Errorf("instruction %d reads offset %d with no CO-RE relocation", r.at, r.off)
			continue
		}
		relo := btf.CORERelocationMetadata(&p.Instructions[r.index]).String()
		if !strings.Contains(relo, "trace_event_raw_sched_process_fork___ptop") {
			t.Errorf("instruction %d: %s", r.at, relo)
		}
	}
}

// tracepointObjects lists every object with a tracepoint program, under the
// collector the capability table names, and tracepointRoles names programs
// that exist.
func TestTracepointObjectsCoverEveryProgram(t *testing.T) {
	listed := map[string]string{}
	for _, o := range tracepointObjects() {
		for name, obj := range compiledObjects {
			if len(obj) > 0 && len(o.Obj) > 0 && &obj[0] == &o.Obj[0] {
				listed[name] = o.Collector
			}
		}
	}
	programs := map[string]bool{}
	for _, tp := range tracepointPrograms(t) {
		src := strings.TrimSuffix(tp.object, ".o") + ".c"
		collector, ok := listed[tp.object]
		switch {
		case !ok:
			t.Errorf("%s has tracepoint program %s and is not in tracepointObjects", tp.object, tp.prog.Name)
		case collector != programToCollector[src]:
			t.Errorf("%s is listed under %q, and feeds %q", tp.object, collector, programToCollector[src])
		}
		programs[collector+"/"+tp.prog.Name] = true
	}
	for key := range tracepointRoles {
		if !programs[key] {
			t.Errorf("tracepointRoles names %s, which is no tracepoint program", key)
		}
	}
}

// The loaders' side: a required program refused fails the load naming the
// field; an optional one comes out of the spec with why.
func TestLoadCollectionSpecRefuses(t *testing.T) {
	formats := formatsFromObjects(t)
	files := map[string]string{}
	for ev, fields := range formats {
		var b strings.Builder
		b.WriteString("format:\n")
		for _, name := range slices.Sorted(maps.Keys(fields)) {
			f := fields[name]
			fmt.Fprintf(&b, "\tfield:int %s;\toffset:%d;\tsize:%d;\tsigned:1;\n", name, f.Offset, f.Size)
		}
		files[ev] = b.String()
	}
	fakeTracefs(t, files)

	for name, obj := range compiledObjects {
		if _, _, err := loadCollectionSpec(obj, name); err != nil {
			t.Errorf("%s against its own layout: %v", name, err)
		}
	}

	restore := MislayTracepointForSelftest("sched", "sched_switch", "prev_pid", 28)
	_, _, err := loadCollectionSpec(cpuBPFObj, "cpu")
	restore()
	if err == nil || !strings.Contains(err.Error(), "tracepoint sched:sched_switch refused: the program reads prev_pid at offset 24 (4 bytes), and this kernel has it at offset 28 (4 bytes)") {
		t.Errorf("cpu with prev_pid moved: %v", err)
	}

	restore = MislayTracepointForSelftest("sock", "sock_send_length", "ret", 24)
	spec, refused, err := loadCollectionSpec(networkBPFObj, "net", "handle_send_length", "handle_recv_length")
	restore()
	if err != nil {
		t.Fatal(err)
	}
	if spec.Programs["handle_send_length"] != nil || spec.Programs["handle_recv_length"] == nil {
		t.Error("the refused program must come out of the spec, and only it")
	}
	if !strings.Contains(refused["handle_send_length"], "the program reads ret at offset 20") || len(refused) != 1 {
		t.Errorf("refused: %v", refused)
	}
	if _, _, err := loadCollectionSpec(networkBPFObj, "net"); err != nil {
		t.Errorf("restored: %v", err)
	}
}
