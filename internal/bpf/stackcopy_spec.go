package bpf

import (
	"encoding/binary"
	"fmt"
)

// The stack-copy record (#221), build-tag-free so its parser tests on every
// platform. The layout mirrors struct stack_copy in programs/stackcopy.bpf.h.
const (
	stackCopyPage   = 4096
	stackCopyPages  = 3
	stackCopyHeader = 72
	stackCopySize   = stackCopyHeader + stackCopyPages*stackCopyPage

	stackCopyPOne = 1 << 24 // a probability of 1
)

// StackCopy is one event whose user stack was copied: the registers and the
// top of the stack, for ptop to unwind.
type StackCopy struct {
	ID      uint64 // never 0, never reused in a capture
	Aux     uint64 // what the event was about: a futex word, a class, a size
	FPStack int32  // the frame-pointer stack the kernel counted the event under
	// Weight is how many events this one stands for: 1 over the probability
	// it was taken with. 1 where every event was copied.
	Weight         float64
	PC, SP, FP, LR uint64
	Base           uint64
	// Stack aliases the reader's buffer: valid until the callback returns.
	Stack []byte
}

// parseStackCopy reads a record laid out as struct stack_copy.
func parseStackCopy(b []byte, out *StackCopy) error {
	if len(b) < stackCopySize {
		return fmt.Errorf("stack copy: a record of %d bytes, want %d", len(b), stackCopySize)
	}
	le := binary.LittleEndian
	p := le.Uint32(b[20:])
	if p == 0 || p > stackCopyPOne {
		return fmt.Errorf("stack copy: probability %d of %d", p, stackCopyPOne)
	}
	copied := le.Uint32(b[24:])
	if copied > stackCopyPages*stackCopyPage {
		return fmt.Errorf("stack copy: %d bytes copied of %d", copied, stackCopyPages*stackCopyPage)
	}
	*out = StackCopy{
		ID:      le.Uint64(b[0:]),
		Aux:     le.Uint64(b[8:]),
		FPStack: int32(le.Uint32(b[16:])),
		Weight:  float64(stackCopyPOne) / float64(p),
		PC:      le.Uint64(b[32:]),
		SP:      le.Uint64(b[40:]),
		FP:      le.Uint64(b[48:]),
		LR:      le.Uint64(b[56:]),
		Base:    le.Uint64(b[64:]),
		Stack:   b[stackCopyHeader : stackCopyHeader+int(copied)],
	}
	return nil
}

// stackCopyBudget is each CPU's copies per 100ms window: 100 across the host,
// so 1,000 a second whatever its size, but at least 5 and at most 25 a CPU. A
// copy on a cold cache costs the target 5 to 10us, so a lane at its budget
// costs at most about 0.25% of a CPU.
func stackCopyBudget(ncpu int) uint32 {
	if ncpu < 1 {
		ncpu = 1
	}
	return uint32(min(25, max(5, 100/ncpu)))
}

// stackCopyRingBytes holds three windows of every CPU's budget. ptop drains it
// every 50ms, so in a steady state it is a sixth full; the rest is for a
// burst's first window, which takes up to ten times the budget on its CPU.
// 1 MiB to 16 MiB, a power of two.
func stackCopyRingBytes(ncpu int) uint32 {
	want := 3 * uint64(max(ncpu, 1)) * uint64(stackCopyBudget(ncpu)) * stackCopySize
	size := uint64(1 << 20)
	for size < want && size < 16<<20 {
		size <<= 1
	}
	return uint32(size)
}

// CopiedAlloc mirrors struct copied_alloc: an allocation whose stack was
// copied (#221), and how long it lived once it was freed.
type CopiedAlloc struct {
	Size       uint64
	LifetimeNs uint64 // 0 while it is live
}
