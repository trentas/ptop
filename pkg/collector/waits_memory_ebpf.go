//go:build linux && ebpf

package collector

import (
	"encoding/binary"
	"fmt"
	"os"
	"runtime"
	"strings"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/trentas/ptop/internal/bpf"
	"github.com/trentas/ptop/pkg/symbol"
)

// libcStackDepth is how far a stack is followed through libc alone.
const libcStackDepth = 8

// waitsMemory reads what a sleeping thread waits on from its process: the
// stack and the futex word through /proc/<pid>/mem, the fd by its link.
type waitsMemory struct {
	pid    int
	mem    *os.File
	memErr string
	sym    *symbol.Symbolizer
	symErr error
	// libcOnly ends a stack where it leaves libc, and reads no other file's
	// symbols: a large Go binary's take more memory than node mode has.
	libcOnly bool

	// stacks holds each thread's last walked stack, by the registers it was
	// walked from: one entry a thread, so a thread that waits somewhere new
	// replaces its entry rather than adding one.
	mu     sync.Mutex
	stacks map[uint32]waitsStack
}

type waitsStack struct {
	key    waitsStackKey
	frames []WaitFrame
}

func (m *waitsMemory) open(pid int, opts ...symbol.Option) {
	m.pid, m.stacks = pid, map[uint32]waitsStack{}
	if f, err := os.Open(fmt.Sprintf("/proc/%d/mem", pid)); err == nil {
		m.mem = f
	} else {
		m.memErr = err.Error()
	}
	m.sym, m.symErr = symbol.NewSymbolizer(pid, opts...)
}

func (m *waitsMemory) close() {
	if m.mem != nil {
		m.mem.Close()
	}
	if m.sym != nil {
		_ = m.sym.Close()
	}
}

func (m *waitsMemory) inLibc(addr uint64) bool {
	return m.sym != nil && libcModule(m.sym.MappedPath(addr)) != libcUnknown
}

// keep forgets the stacks of the threads that are gone.
func (m *waitsMemory) keep(live map[uint32]bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for tid := range m.stacks {
		if !live[tid] {
			delete(m.stacks, tid)
		}
	}
}

// stack walks a sleeping thread's frame pointers through the target's memory
// and symbolizes each frame, once per wait.
func (m *waitsMemory) stack(t bpf.WaitsTask) []WaitFrame {
	key := stackKeyOf(t)
	m.mu.Lock()
	defer m.mu.Unlock()
	if s, ok := m.stacks[t.TID]; ok && s.key == key {
		return s.frames
	}
	if m.libcOnly && !m.inLibc(t.PC) {
		return nil
	}
	read := func(uint64) (uint64, uint64, bool) { return 0, 0, false }
	if m.mem != nil {
		read = func(fp uint64) (uint64, uint64, bool) {
			var b [16]byte
			if n, err := m.mem.ReadAt(b[:], int64(fp)); err != nil || n != 16 {
				return 0, 0, false
			}
			return binary.NativeEndian.Uint64(b[:8]), binary.NativeEndian.Uint64(b[8:]), true
		}
	}
	depth := waitsStackDepth
	if m.libcOnly {
		depth = libcStackDepth
	}
	addrs := unwindFrames(t.PC, t.FP, m.returnAddress(t), read, depth)
	frames := make([]WaitFrame, 0, len(addrs))
	for i, a := range addrs {
		f := WaitFrame{Addr: a}
		if m.libcOnly && !m.inLibc(a) {
			break
		}
		if m.sym != nil {
			s := m.sym.Symbolize(a)
			f.Func, f.File, f.Line, f.Module, f.Offset, f.BuildID = s.Func, s.File, s.Line, s.Module, s.Offset, s.BuildID
		}
		// arm64's link register holds the caller only in a function that
		// has called nothing yet; otherwise it points into the function
		// itself, which the pc already names.
		if i == 1 && t.LR != 0 && a == t.LR && f.Func != "" && f.Func == frames[0].Func && f.Module == frames[0].Module {
			continue
		}
		frames = append(frames, f)
	}
	m.stacks[t.TID] = waitsStack{key: key, frames: frames}
	return frames
}

// dwarfSP is the stack pointer's DWARF register number, by architecture.
var dwarfSP = map[string]int{"amd64": 7, "arm64": 31}[runtime.GOARCH]

// returnAddress is where the thread's innermost function returns to, which a
// frame-pointer walk cannot give when that function keeps no frame. arm64
// has it in the link register. x86 has it on the stack, where the function's
// .eh_frame says (CFAAt): glibc's __lll_lock_wait keeps no frame on x86-64,
// and without this its caller, pthread_mutex_lock, is not on the stack.
// 0 when neither says.
func (m *waitsMemory) returnAddress(t bpf.WaitsTask) uint64 {
	if t.LR != 0 || m.sym == nil || m.mem == nil {
		return t.LR
	}
	cfa, ok := m.sym.CFAAt(t.PC)
	if !ok || !cfa.RAKnown || cfa.Reg != dwarfSP {
		return 0 // a frame-pointer-based CFA: the walk has it already
	}
	var b [8]byte
	at := int64(t.SP) + cfa.Off + cfa.RAOff
	if n, err := m.mem.ReadAt(b[:], at); err != nil || n != 8 {
		return 0
	}
	return binary.NativeEndian.Uint64(b[:])
}

// readU32 reads one word of the target's memory.
func (m *waitsMemory) readU32(addr uint64) (uint32, bool) {
	if m.mem == nil {
		return 0, false
	}
	var b [4]byte
	if n, err := m.mem.ReadAt(b[:], int64(addr)); err != nil || n != 4 {
		return 0, false
	}
	return binary.NativeEndian.Uint32(b[:]), true
}

// fd classifies one of the target's fds by its link, and names a file's
// device.
func (m *waitsMemory) fd(fd int) (uint32, string) {
	p := fmt.Sprintf("/proc/%d/fd/%d", m.pid, fd)
	link, err := os.Readlink(p)
	if err != nil {
		return 0, ""
	}
	var st syscall.Stat_t
	mode := uint32(0)
	statted := !strings.Contains(link, ":") && syscall.Stat(p, &st) == nil
	if statted {
		mode = st.Mode
	}
	cls := fdClassOfLink(link, mode)
	dev := ""
	if statted && cls == bpf.FdClassFile {
		dev = fmt.Sprintf("%d:%d", unix.Major(st.Dev), unix.Minor(st.Dev))
	}
	return cls, dev
}
