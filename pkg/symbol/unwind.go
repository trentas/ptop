package symbol

import (
	"debug/elf"
	"encoding/binary"
)

// Unwinding a copied stack (#221).
//
// A stack walked by frame pointers ends where a function keeps none: most
// optimised C, C++ and Rust, and many distribution libraries. The CPU
// sampler therefore copies the top of the target's user stack and its
// registers at each sample, and this walks the copy in user space with each
// module's .eh_frame: the method `perf record --call-graph dwarf` has used
// since Linux 3.7. docs/unwinding.md records why it is this and not tables
// in the kernel or another profiler's unwinder.
//
// Every step is checked, and a walk that cannot go on says why (StackEnd):
// a stack cut short is never presented as a short stack.

// Regs are the user registers a stack is unwound from: the ones the sample
// interrupted, or the ones the task saved entering the kernel.
type Regs struct {
	PC, SP, FP uint64
	// LR is arm64's link register, the return address of a function that
	// has not saved it yet. Only the first frame has it.
	LR uint64
}

// StackMemory is a copy of the target's stack: Bytes are its memory from
// Base up.
type StackMemory struct {
	Base  uint64
	Bytes []byte
}

// word is the 8 bytes at addr, false when they are not in the copy.
func (m StackMemory) word(addr uint64) (uint64, bool) {
	if addr < m.Base || addr-m.Base > uint64(len(m.Bytes)) || uint64(len(m.Bytes))-(addr-m.Base) < 8 {
		return 0, false
	}
	return binary.LittleEndian.Uint64(m.Bytes[addr-m.Base:]), true
}

// StackEnd is how an unwound stack ended.
type StackEnd uint8

const (
	// StackComplete: the walk reached the outermost frame, whose return
	// address .eh_frame marks undefined or which the frame-pointer chain
	// ends at (0).
	StackComplete StackEnd = iota + 1
	// StackDepth: cut at the frame limit.
	StackDepth
	// StackCopy: the next step needed memory past the copy.
	StackCopy
	// StackLost: no rule to follow, or a step that did not move up the
	// stack or did not land in code.
	StackLost
	// StackFramePointers: not unwound here. The kernel walked the frame
	// pointers, where it could not hand over the registers to unwind from,
	// and where that walk ended is not known.
	StackFramePointers
)

// String names the end as the wire does, lower-case.
func (e StackEnd) String() string {
	switch e {
	case StackComplete:
		return "complete"
	case StackDepth:
		return "depth"
	case StackCopy:
		return "copy"
	case StackLost:
		return "lost"
	case StackFramePointers:
		return "frame_pointers"
	}
	return "unknown"
}

// MaxUnwindFrames is the deepest stack an unwind returns.
const MaxUnwindFrames = 128

// stepKind is how one frame is stepped over.
type stepKind uint8

const (
	stepNone         stepKind = iota // nothing to go on
	stepCFI                          // the module's .eh_frame rule
	stepFramePointer                 // the frame-pointer chain: a module with no .eh_frame, or code in none
)

// unwindArch is what differs between the two architectures ptop runs on.
type unwindArch struct {
	// machine is the ELF machine whose code this unwinds. A module of any
	// other (a 32-bit process's) is not stepped: its words, registers and
	// rules are not these.
	machine elf.Machine
	sp, fp  int // DWARF register numbers
	// lr: the first frame's return address may still be in the link
	// register (arm64).
	lr bool
	// exactFPStep: a frame-pointer step knows the caller's stack pointer
	// exactly. On x86-64 it is the frame pointer plus 16 (push rbp; mov
	// rbp, rsp). On arm64 the frame record sits wherever the function put
	// it, so a CFI rule based on the stack pointer cannot follow one.
	exactFPStep bool
	// fpBelow is how far under the stack pointer a function can keep its frame
	// record. Go on arm64 saves the frame pointer in the word below sp, and
	// points it there.
	fpBelow uint64
	// addrMask strips what a return address carries above the user address
	// space: arm64's pointer authentication code.
	addrMask uint64
}

var (
	archAMD64 = unwindArch{machine: elf.EM_X86_64, sp: 7, fp: 6, exactFPStep: true, addrMask: ^uint64(0)}
	archARM64 = unwindArch{machine: elf.EM_AARCH64, sp: 31, fp: 29, lr: true, fpBelow: 8, addrMask: 1<<48 - 1}
)

// archFor is the unwinding description of a GOARCH, false for one ptop does
// not unwind on.
func archFor(goarch string) (unwindArch, bool) {
	switch goarch {
	case "amd64":
		return archAMD64, true
	case "arm64":
		return archARM64, true
	}
	return unwindArch{}, false
}

// stepRule is what the walk knows about one address.
type stepRule struct {
	kind stepKind
	rule FrameRule // when kind is stepCFI
}

// unwind walks mem from r, appending each frame's address to out, leaf
// first: the leaf's pc, then each return address. rule says how to step
// over the frame at an address (a return address less one, so a call at the
// end of a function finds that function); inCode says whether an address is
// in code, which a frame-pointer step must land in. leftOf says whether two
// addresses are known to be in different functions.
func unwind(a unwindArch, rule func(pc uint64) stepRule, inCode func(pc uint64) bool, leftOf func(pc, lr uint64) bool, r Regs, mem StackMemory, max int, out []uint64) ([]uint64, StackEnd) {
	pc, sp, fp, lr := r.PC, r.SP, r.FP, r.LR
	lrLive, spExact := a.lr, true
	for i := 0; ; i++ {
		if pc == 0 {
			return out, StackComplete
		}
		if len(out) >= max {
			return out, StackDepth
		}
		out = append(out, pc)
		lookup := pc
		if i > 0 {
			lookup--
		}
		var cfa, ra, nfp uint64
		var ok, fromLR bool
		switch s := rule(lookup); s.kind {
		case stepCFI:
			fr := s.rule
			var base uint64
			switch {
			case fr.CFAReg == a.sp && spExact:
				base = sp
			case fr.CFAReg == a.fp:
				base = fp
			default:
				return out, StackLost
			}
			cfa = base + uint64(fr.CFAOff)
			switch fr.RA {
			case SavedUndefined:
				return out, StackComplete
			case SavedAtCFA:
				if ra, ok = mem.word(cfa + uint64(fr.RAOff)); !ok {
					return out, StackCopy
				}
			case SavedSame:
				if !lrLive {
					return out, StackLost
				}
				ra, fromLR = lr, true
			default:
				return out, StackLost
			}
			switch fr.FP {
			case SavedAtCFA:
				if nfp, ok = mem.word(cfa + uint64(fr.FPOff)); !ok {
					return out, StackCopy
				}
			case SavedSame:
				nfp = fp
			default:
				return out, StackLost
			}
			spExact = true
		case stepFramePointer:
			if fp == 0 {
				return out, StackComplete
			}
			// The frame pointer is still the caller's in a function that keeps no
			// frame, or is about to make one: the chain would skip the caller,
			// which the link register names. After a call the register holds an
			// address of the function's own.
			if l := lr & a.addrMask; lrLive && l != 0 && inCode(l) && leftOf(pc, l) {
				if own, ok := mem.word(fp + 8); !ok || own&a.addrMask != l {
					ra, nfp, cfa, fromLR = l, fp, sp, true
					break
				}
			}
			if spExact && fp+a.fpBelow < sp {
				return out, StackLost
			}
			if nfp, ok = mem.word(fp); !ok {
				return out, StackCopy
			}
			if ra, ok = mem.word(fp + 8); !ok {
				return out, StackCopy
			}
			ra &= a.addrMask
			if ra != 0 && !inCode(ra) {
				return out, StackLost
			}
			if nfp != 0 && nfp <= fp {
				return out, StackLost
			}
			cfa = fp + 16
			spExact = a.exactFPStep
		default:
			return out, StackLost
		}
		// Each step moves up the stack, or the walk could go round forever.
		// A leaf that has not touched the stack is the one exception: its
		// caller's stack pointer is its own, and its return address the
		// link register's, which only the first frame has.
		if cfa < sp || cfa == sp && !fromLR {
			return out, StackLost
		}
		pc, sp, fp = ra&a.addrMask, cfa, nfp
		lrLive = false
	}
}
