//go:build linux

package symbol

import "runtime"

// Unwinder walks copied stacks of the Symbolizer's process (#221). It keeps
// each address's step, so a hot loop's frames are looked up once. One
// goroutine at a time: the CPU sampler's reader is its only caller.
type Unwinder struct {
	s     *Symbolizer
	arch  unwindArch
	ok    bool
	rules map[uint64]stepRule // by runtime address
	funcs map[uint64]funcKey  // the same: the function there
	// fpOnly makes every step a frame-pointer step: the walk the kernel's
	// bpf_get_stackid makes, kept for the selftest's control.
	fpOnly bool
}

// unwindRuleCap bounds the step cache. Past it the cache starts over: a
// process whose hot code outgrows it pays a lookup per frame.
const unwindRuleCap = 1 << 16

// NewUnwinder is an Unwinder over s's mappings, for the architecture ptop
// runs on: its eBPF objects are built per architecture, so the target's is
// the same.
func (s *Symbolizer) NewUnwinder() *Unwinder {
	a, ok := archFor(runtime.GOARCH)
	return &Unwinder{s: s, arch: a, ok: ok, rules: make(map[uint64]stepRule), funcs: make(map[uint64]funcKey)}
}

// FramePointersOnly makes the walk follow frame pointers alone, as the
// kernel's own stack walk does. The selftest's control.
func (u *Unwinder) FramePointersOnly() { u.fpOnly = true }

// Unwind walks mem from r, leaf first, appending to out, and says how the
// walk ended. Addresses after the leaf are return addresses.
func (u *Unwinder) Unwind(r Regs, mem StackMemory, out []uint64) ([]uint64, StackEnd) {
	if !u.ok {
		if r.PC == 0 {
			return out, StackLost
		}
		return append(out, r.PC), StackLost
	}
	return unwind(u.arch, u.rule, u.inCode, u.leftOf, r, mem, MaxUnwindFrames, out)
}

// rule is the step over the frame at addr. A module with .eh_frame steps by
// it. A module without one (a Go binary linked internally), an address its
// .eh_frame does not cover (a PLT stub, assembly with no CFI, Go code in a
// binary linked with C) and code in no file (JIT, the vDSO) step by frame
// pointer: the chain is what such code keeps, and each step is checked.
func (u *Unwinder) rule(addr uint64) stepRule {
	if u.fpOnly {
		return stepRule{kind: stepFramePointer}
	}
	if r, ok := u.rules[addr]; ok {
		return r
	}
	r := u.lookup(addr)
	if len(u.rules) >= unwindRuleCap {
		clear(u.rules)
	}
	u.rules[addr] = r
	return r
}

func (u *Unwinder) lookup(addr uint64) stepRule {
	seg, ok := u.s.segFor(addr)
	if !ok {
		return stepRule{kind: stepFramePointer}
	}
	m := u.s.module(seg.path)
	if m != nil && m.machine != u.arch.machine {
		return stepRule{kind: stepNone} // a 32-bit process: the leaf, and no step
	}
	if m == nil || !m.HasCFI() {
		return stepRule{kind: stepFramePointer}
	}
	v, ok := fileVaddr(addr, seg.start, seg.fileOff, m.loads)
	if !ok {
		return stepRule{kind: stepNone}
	}
	switch fr, c := m.frameRuleAt(v); c {
	case cfiRule:
		return stepRule{kind: stepCFI, rule: fr}
	case cfiOpaque:
		// The module lays this frame out by a rule the unwinder does not
		// compute. A frame-pointer step there would be a guess, and a wrong
		// caller reads as an answer.
		return stepRule{kind: stepNone}
	}
	// No FDE: code the compiler left without CFI, such as a Go function in a
	// binary linked with a C toolchain. Go keeps frame pointers.
	return stepRule{kind: stepFramePointer}
}

// funcKey names a function: its module and its name. No name: not known.
type funcKey struct{ module, name string }

func (u *Unwinder) funcAt(addr uint64) funcKey {
	k, ok := u.funcs[addr]
	if !ok {
		f := u.s.Symbolize(addr)
		k = funcKey{f.Module, f.Func}
		if len(u.funcs) >= unwindRuleCap {
			clear(u.funcs)
		}
		u.funcs[addr] = k
	}
	return k
}

// leftOf says whether pc and lr are known to be in two functions: in two
// modules, or under two names. The kernel's walk, which the selftest's control
// repeats, does not look at the link register.
func (u *Unwinder) leftOf(pc, lr uint64) bool {
	if u.fpOnly {
		return false
	}
	a, b := u.funcAt(pc), u.funcAt(lr)
	return a.module != b.module || a.name != "" && b.name != "" && a.name != b.name
}

// inCode says whether addr is in the process's code: a file-backed
// executable mapping, or a function a JIT's perf map names.
func (u *Unwinder) inCode(addr uint64) bool {
	if _, ok := u.s.segFor(addr); ok {
		return true
	}
	_, hit := u.s.perfMapFor().lookup(addr)
	return hit
}
