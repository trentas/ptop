//go:build linux && ebpf

package collector

import (
	"sync"
	"time"

	"github.com/trentas/ptop/internal/bpf"
	"github.com/trentas/ptop/pkg/symbol"
)

// stackCopyPoll is how often a lane drains its copies. The programs wake
// nobody for one.
const stackCopyPoll = 50 * time.Millisecond

// copiedStacks is one lane's stacks: the kernel's frame-pointer ones, read
// from its stack map, and the full ones, unwound here from the copies its
// programs took (#221). Ids from fullStackBase up are the full ones.
type copiedStacks struct {
	src *bpf.StackCopies
	fp  func(int32) ([]uint64, error) // the kernel's stack of an id
	unw *symbol.Unwinder              // drain's alone

	buf   []uint64
	fpLen map[int32]int

	mu  sync.Mutex // tab: drain writes it, a gRPC handler resolves from it
	tab *stackTable
}

// newCopiedStacks serves a lane's stacks. With no symbolizer there are no
// mappings to unwind against, and every event keeps its frame-pointer stack.
func newCopiedStacks(src *bpf.StackCopies, sym *symbol.Symbolizer, fp func(int32) ([]uint64, error)) *copiedStacks {
	s := &copiedStacks{src: src, fp: fp, fpLen: map[int32]int{}, tab: newStackTable()}
	if sym != nil {
		s.unw = sym.NewUnwinder()
		if framePointersOnlyForSelftest {
			s.unw.FramePointersOnly()
		}
	}
	return s
}

// drain unwinds every copy in the ring and hands each to fn with the stack it
// showed: a full stack's id, or the frame-pointer stack's own where the
// unwind gave no more than it.
func (s *copiedStacks) drain(fn func(c *bpf.StackCopy, stack int32) bool) {
	if s == nil {
		return
	}
	_ = s.src.Drain(func(c *bpf.StackCopy) bool { return fn(c, s.unwind(c)) })
}

func (s *copiedStacks) unwind(c *bpf.StackCopy) int32 {
	if s.unw == nil {
		return c.FPStack
	}
	var end symbol.StackEnd
	s.buf, end = s.unw.Unwind(symbol.Regs{PC: c.PC, SP: c.SP, FP: c.FP, LR: c.LR},
		symbol.StackMemory{Base: c.Base, Bytes: c.Stack}, s.buf[:0])
	if len(s.buf) == 0 {
		return c.FPStack
	}
	// An unwind that lost its way before the kernel's walk ended says less
	// than the walk.
	if end == symbol.StackLost && len(s.buf) < s.walked(c.FPStack) {
		return c.FPStack
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if id, ok := s.tab.intern(s.buf, end); ok {
		return id
	}
	return c.FPStack
}

// walked is how many frames the kernel's walk of a stack has.
func (s *copiedStacks) walked(id int32) int {
	if n, ok := s.fpLen[id]; ok || id < 0 {
		return n
	}
	addrs, err := s.fp(id)
	if err != nil {
		return 0
	}
	s.fpLen[id] = len(addrs)
	return len(addrs)
}

// stack is the addresses of a stack, leaf first, and how it ended. The
// kernel's own walks end FRAME_POINTERS: where they stopped is not known.
func (s *copiedStacks) stack(id int32) ([]uint64, symbol.StackEnd) {
	if s == nil || id < 0 {
		return nil, 0
	}
	if id >= fullStackBase {
		s.mu.Lock()
		defer s.mu.Unlock()
		st, _ := s.tab.stack(id)
		return st.addrs, st.end
	}
	addrs, err := s.fp(id)
	if err != nil || len(addrs) == 0 {
		return nil, 0
	}
	return addrs, symbol.StackFramePointers
}

// siteFrames is a stack's addresses for the rules that pick the frame naming
// a site: a full stack without the C++ runtime's frames.
func (s *copiedStacks) siteFrames(id int32, resolve func(uint64) symbol.Frame) ([]uint64, symbol.StackEnd) {
	addrs, end := s.stack(id)
	if id >= fullStackBase {
		addrs = withoutCxxRuntime(addrs, resolve)
	}
	return addrs, end
}
