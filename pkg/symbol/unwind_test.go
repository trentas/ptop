package symbol

import (
	"encoding/binary"
	"slices"
	"testing"
)

// fakeStack is a stack copy built word by word, from base up.
type fakeStack struct {
	base  uint64
	words map[uint64]uint64
	size  uint64
}

func newStack(base, size uint64) *fakeStack {
	return &fakeStack{base: base, size: size, words: map[uint64]uint64{}}
}

func (f *fakeStack) put(addr, v uint64) *fakeStack { f.words[addr] = v; return f }

func (f *fakeStack) mem() StackMemory {
	b := make([]byte, f.size)
	for a, v := range f.words {
		binary.LittleEndian.PutUint64(b[a-f.base:], v)
	}
	return StackMemory{Base: f.base, Bytes: b}
}

// rules maps code addresses (by range start) to their step.
type rules map[uint64]stepRule

func (r rules) at(pc uint64) stepRule {
	for start, s := range r {
		if pc >= start && pc < start+0x100 {
			return s
		}
	}
	return stepRule{kind: stepFramePointer}
}

func code(pc uint64) bool { return pc >= 0x1000 && pc < 0x9000 }

func cfi(cfaReg int, cfaOff int64, ra SavedAt, raOff int64, fp SavedAt, fpOff int64) stepRule {
	return stepRule{kind: stepCFI, rule: FrameRule{CFAReg: cfaReg, CFAOff: cfaOff, RA: ra, RAOff: raOff, FP: fp, FPOff: fpOff}}
}

// Each shape of stack the walk meets, and how it must end.
func TestUnwind(t *testing.T) {
	const sp = 0x7000_0000
	for _, c := range []struct {
		name  string
		arch  unwindArch
		rules rules
		regs  Regs
		stack *fakeStack
		max   int
		want  []uint64
		end   StackEnd
	}{
		{
			// Three functions that keep no frame pointer, the outermost
			// marking its return address undefined, as _start does.
			name: "x86-64 by .eh_frame alone",
			arch: archAMD64,
			rules: rules{
				0x1000: cfi(7, 8, SavedAtCFA, -8, SavedSame, 0),     // leaf at its entry
				0x2000: cfi(7, 40, SavedAtCFA, -8, SavedSame, 0),    // a 32-byte frame
				0x3000: cfi(7, 16, SavedUndefined, 0, SavedSame, 0), // outermost
			},
			regs:  Regs{PC: 0x1010, SP: sp, FP: 0xdead},
			stack: newStack(sp, 4096).put(sp, 0x2020).put(sp+8+32, 0x3030),
			max:   MaxUnwindFrames,
			want:  []uint64{0x1010, 0x2020, 0x3030},
			end:   StackComplete,
		},
		{
			// rbp saved by a caller's prologue and restored for the next.
			name: "x86-64 restores the frame pointer a frame saved",
			arch: archAMD64,
			rules: rules{
				0x1000: cfi(7, 16, SavedAtCFA, -8, SavedAtCFA, -16), // push rbp
				0x2000: cfi(6, 16, SavedAtCFA, -8, SavedAtCFA, -16), // CFA from rbp
				0x3000: cfi(7, 8, SavedUndefined, 0, SavedSame, 0),
			},
			regs: Regs{PC: 0x1010, SP: sp, FP: 0xdead},
			stack: newStack(sp, 4096).
				put(sp, sp+0x100).put(sp+8, 0x2020). // the leaf's saved rbp and return
				put(sp+0x100, 0).put(sp+0x108, 0x3030),
			max:  MaxUnwindFrames,
			want: []uint64{0x1010, 0x2020, 0x3030},
			end:  StackComplete,
		},
		{
			// A leaf that saved nothing: its return address is still in x30.
			name: "arm64 leaf by its link register",
			arch: archARM64,
			rules: rules{
				0x1000: cfi(31, 0, SavedSame, 0, SavedSame, 0),
				0x2000: cfi(31, 16, SavedUndefined, 0, SavedSame, 0),
			},
			regs:  Regs{PC: 0x1010, SP: sp, LR: 0x2020},
			stack: newStack(sp, 4096),
			max:   MaxUnwindFrames,
			want:  []uint64{0x1010, 0x2020},
			end:   StackComplete,
		},
		{
			name: "arm64 link register past the first frame is gone",
			arch: archARM64,
			rules: rules{
				0x1000: cfi(31, 16, SavedAtCFA, -8, SavedAtCFA, -16),
				0x2000: cfi(31, 16, SavedSame, 0, SavedSame, 0),
			},
			regs:  Regs{PC: 0x1010, SP: sp, LR: 0x9999},
			stack: newStack(sp, 4096).put(sp+8, 0x2020),
			max:   MaxUnwindFrames,
			want:  []uint64{0x1010, 0x2020},
			end:   StackLost,
		},
		{
			// A return address signed with pointer authentication.
			name: "arm64 strips the authentication code",
			arch: archARM64,
			rules: rules{
				0x1000: cfi(31, 16, SavedAtCFA, -8, SavedSame, 0),
				0x2000: cfi(31, 16, SavedUndefined, 0, SavedSame, 0),
			},
			regs:  Regs{PC: 0x1010, SP: sp},
			stack: newStack(sp, 4096).put(sp+8, 0x003a_0000_0000_2020),
			max:   MaxUnwindFrames,
			want:  []uint64{0x1010, 0x2020},
			end:   StackComplete,
		},
		{
			name:  "the copy ends before the return address",
			arch:  archAMD64,
			rules: rules{0x1000: cfi(7, 8, SavedAtCFA, -8, SavedSame, 0), 0x2000: cfi(7, 64, SavedAtCFA, -8, SavedSame, 0)},
			regs:  Regs{PC: 0x1010, SP: sp},
			stack: newStack(sp, 32).put(sp, 0x2020),
			max:   MaxUnwindFrames,
			want:  []uint64{0x1010, 0x2020},
			end:   StackCopy,
		},
		{
			// Go: no .eh_frame, a frame-pointer chain ending at 0.
			name: "a frame-pointer chain to its end",
			arch: archAMD64,
			regs: Regs{PC: 0x1010, SP: sp, FP: sp + 0x20},
			stack: newStack(sp, 4096).
				put(sp+0x20, sp+0x60).put(sp+0x28, 0x2020).
				put(sp+0x60, 0).put(sp+0x68, 0x3030),
			max:  MaxUnwindFrames,
			want: []uint64{0x1010, 0x2020, 0x3030},
			end:  StackComplete,
		},
		{
			// rbp holding data, as in code built without frame pointers.
			name:  "a frame pointer that leads out of code",
			arch:  archAMD64,
			regs:  Regs{PC: 0x1010, SP: sp, FP: sp + 0x20},
			stack: newStack(sp, 4096).put(sp+0x20, sp+0x60).put(sp+0x28, 0x4141_4141),
			max:   MaxUnwindFrames,
			want:  []uint64{0x1010},
			end:   StackLost,
		},
		{
			name:  "a frame pointer that goes back down",
			arch:  archAMD64,
			regs:  Regs{PC: 0x1010, SP: sp, FP: sp + 0x60},
			stack: newStack(sp, 4096).put(sp+0x60, sp+0x20).put(sp+0x68, 0x2020),
			max:   MaxUnwindFrames,
			want:  []uint64{0x1010},
			end:   StackLost,
		},
		{
			name:  "a rule that does not move up the stack",
			arch:  archAMD64,
			rules: rules{0x1000: cfi(7, 0, SavedAtCFA, 0, SavedSame, 0)},
			regs:  Regs{PC: 0x1010, SP: sp},
			stack: newStack(sp, 4096).put(sp, 0x2020),
			max:   MaxUnwindFrames,
			want:  []uint64{0x1010},
			end:   StackLost,
		},
		{
			// On arm64 a frame record is wherever the function put it, so
			// after a frame-pointer step the stack pointer is not known.
			name: "arm64 stack-pointer rule after a frame-pointer step",
			arch: archARM64,
			rules: rules{
				0x2000: cfi(31, 32, SavedAtCFA, -8, SavedSame, 0),
			},
			regs:  Regs{PC: 0x1010, SP: sp, FP: sp + 0x20},
			stack: newStack(sp, 4096).put(sp+0x20, sp+0x60).put(sp+0x28, 0x2020),
			max:   MaxUnwindFrames,
			want:  []uint64{0x1010, 0x2020},
			end:   StackLost,
		},
		{
			name:  "cut at the frame limit",
			arch:  archAMD64,
			rules: rules{0x1000: cfi(7, 16, SavedAtCFA, -8, SavedSame, 0)},
			regs:  Regs{PC: 0x1010, SP: sp},
			stack: newStack(sp, 4096).put(sp+8, 0x1020).put(sp+24, 0x1030).put(sp+40, 0x1040),
			max:   3,
			want:  []uint64{0x1010, 0x1020, 0x1030},
			end:   StackDepth,
		},
		{
			// A call as a function's last instruction returns past its end:
			// the step looks up the return address less one.
			name: "a return address past its function's end",
			arch: archAMD64,
			rules: rules{
				0x1000: cfi(7, 8, SavedAtCFA, -8, SavedSame, 0),
				0x2000: cfi(7, 16, SavedUndefined, 0, SavedSame, 0),
				0x2100: cfi(7, 0, SavedAtCFA, 0, SavedSame, 0), // the next function: would not move
			},
			regs:  Regs{PC: 0x1010, SP: sp},
			stack: newStack(sp, 4096).put(sp, 0x2100),
			max:   MaxUnwindFrames,
			want:  []uint64{0x1010, 0x2100},
			end:   StackComplete,
		},
		{
			// Go on arm64: each record is the word below sp and the one at it.
			name:  "arm64: Go's frame record, under the stack pointer",
			arch:  archARM64,
			regs:  Regs{PC: 0x1010, SP: sp, FP: sp - 8, LR: 0x1008}, // it has called
			stack: newStack(sp-4096, 8192).put(sp-8, sp+0x38).put(sp, 0x2020).put(sp+0x38, sp+0x78).put(sp+0x40, 0x3030).put(sp+0x78, 0),
			max:   MaxUnwindFrames,
			want:  []uint64{0x1010, 0x2020, 0x3030},
			end:   StackComplete,
		},
		{
			name:  "arm64: Go's record before the function's first call",
			arch:  archARM64,
			regs:  Regs{PC: 0x1010, SP: sp, FP: sp - 8, LR: 0x2020},
			stack: newStack(sp-4096, 8192).put(sp-8, sp+0x38).put(sp, 0x2020).put(sp+0x38, 0),
			max:   MaxUnwindFrames,
			want:  []uint64{0x1010, 0x2020},
			end:   StackComplete,
		},
		{
			name:  "arm64: a leaf that keeps no frame, its caller in the link register",
			arch:  archARM64,
			regs:  Regs{PC: 0x1010, SP: sp, FP: sp - 8, LR: 0x2020},
			stack: newStack(sp-4096, 8192).put(sp-8, sp+0x38).put(sp, 0x3030).put(sp+0x38, 0),
			max:   MaxUnwindFrames,
			want:  []uint64{0x1010, 0x2020, 0x3030},
			end:   StackComplete,
		},
		{
			name:  "arm64: a frame pointer further under the stack is another's",
			arch:  archARM64,
			regs:  Regs{PC: 0x1010, SP: sp, FP: sp - 16, LR: 0x1008},
			stack: newStack(sp-4096, 8192).put(sp-16, sp+0x38).put(sp-8, 0x2020),
			max:   MaxUnwindFrames,
			want:  []uint64{0x1010},
			end:   StackLost,
		},
		{
			name:  "amd64: a frame pointer under the stack pointer is lost",
			arch:  archAMD64,
			regs:  Regs{PC: 0x1010, SP: sp, FP: sp - 8},
			stack: newStack(sp-4096, 8192).put(sp-8, sp+0x38).put(sp, 0x2020),
			max:   MaxUnwindFrames,
			want:  []uint64{0x1010},
			end:   StackLost,
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			rule := c.rules.at
			if c.rules == nil {
				rule = func(uint64) stepRule { return stepRule{kind: stepFramePointer} }
			}
			got, end := unwind(c.arch, rule, code, func(pc, lr uint64) bool { return pc>>8 != lr>>8 }, c.regs, c.stack.mem(), c.max, nil)
			if !slices.Equal(got, c.want) || end != c.end {
				t.Errorf("got %#x, %v; want %#x, %v", got, end, c.want, c.end)
			}
		})
	}
}

func TestStackMemoryBounds(t *testing.T) {
	m := StackMemory{Base: 0x1000, Bytes: make([]byte, 16)}
	for _, c := range []struct {
		addr uint64
		ok   bool
	}{{0x1000, true}, {0x1008, true}, {0x1009, false}, {0x1010, false}, {0xff8, false}, {^uint64(0) - 3, false}} {
		if _, ok := m.word(c.addr); ok != c.ok {
			t.Errorf("word(%#x) ok = %v, want %v", c.addr, ok, c.ok)
		}
	}
}
