package symbol

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"os"
	"testing"
)

// ehFrameBuilder assembles a .eh_frame the way GCC lays one out for x86-64:
// a "zR" CIE with pc-relative 4-byte FDE pointers, data alignment -8, the
// return address in column 16.
type ehFrameBuilder struct {
	addr uint64 // where the section is loaded
	buf  bytes.Buffer
}

func (e *ehFrameBuilder) entry(body []byte) int {
	off := e.buf.Len()
	var l [4]byte
	binary.LittleEndian.PutUint32(l[:], uint32(len(body)))
	e.buf.Write(l[:])
	e.buf.Write(body)
	return off
}

func (e *ehFrameBuilder) cie(initial ...byte) int {
	body := []byte{0, 0, 0, 0, 1, 'z', 'R', 0, 1, 0x78 /* -8 */, 16, 1, 0x1b}
	return e.entry(append(body, initial...))
}

func (e *ehFrameBuilder) fde(cie int, begin, size uint32, instr ...byte) {
	start := e.buf.Len() + 4
	var b [12]byte
	binary.LittleEndian.PutUint32(b[0:], uint32(start-cie))
	// pc-relative: from the field's own address, start+4.
	binary.LittleEndian.PutUint32(b[4:], uint32(int64(begin)-int64(e.addr)-int64(start+4)))
	binary.LittleEndian.PutUint32(b[8:], size)
	e.entry(append(append(b[:], 0 /* augmentation length */), instr...))
}

func (e *ehFrameBuilder) module() *Module {
	return &Module{name: "synthetic", image: &image{ehFrame: e.buf.Bytes(), ehFrameAddr: e.addr, byteOrder: binary.LittleEndian}}
}

// Each instruction moves the rule from the address it advances to, and not
// before: the row at a pc is the last one at or below it.
func TestCFAAtFollowsTheInstructions(t *testing.T) {
	e := &ehFrameBuilder{addr: 0x5000}
	// def_cfa rsp+8; offset r16 at cfa-8: the rule at a function's entry.
	c := e.cie(0x0c, 7, 8, 0x80|16, 1)
	e.fde(c, 0x1000, 0x40,
		0x41,     // advance 1: push rbp
		0x0e, 16, // def_cfa_offset 16
		0x86, 2, // rbp at cfa-16
		0x43,    // advance 3: mov rbp, rsp
		0x0d, 6, // def_cfa_register rbp
		0x0a,       // remember_state
		0x48,       // advance 8
		0x0c, 7, 8, // def_cfa rsp+8 (the epilogue)
		0x41, // advance 1
		0x0b, // restore_state
	)
	// A second function with no frame pointer that pushes two registers.
	e.fde(c, 0x2000, 0x20,
		0x42, 0x0e, 16,
		0x42, 0x0e, 24,
	)
	m := e.module()
	for _, tc := range []struct {
		pc       uint64
		reg      int
		off      int64
		ok       bool
		describe string
	}{
		{0x1000, 7, 8, true, "entry: rsp+8"},
		{0x1001, 7, 16, true, "after push rbp"},
		{0x1003, 7, 16, true, "still, before the advance lands"},
		{0x1004, 6, 16, true, "rbp-based once rbp is the frame pointer"},
		{0x100c, 7, 8, true, "the epilogue"},
		{0x100d, 6, 16, true, "restore_state brings the body's rule back"},
		{0x103f, 6, 16, true, "the last byte"},
		{0x1040, 0, 0, false, "past the function"},
		{0x0fff, 0, 0, false, "before it"},
		{0x2003, 7, 16, true, "frameless: one push"},
		{0x2004, 7, 24, true, "frameless: two pushes"},
	} {
		got, ok := m.CFAAt(tc.pc)
		if ok != tc.ok || (ok && (got.Reg != tc.reg || got.Off != tc.off || !got.RAKnown || got.RAOff != -8)) {
			t.Errorf("%#x (%s): %+v %v, want reg %d off %d, ra at -8", tc.pc, tc.describe, got, ok, tc.reg, tc.off)
		}
	}
}

// A CFA this does not compute is refused, not guessed.
func TestCFAAtRefusesAnExpression(t *testing.T) {
	e := &ehFrameBuilder{addr: 0}
	c := e.cie(0x0c, 7, 8, 0x80|16, 1)
	e.fde(c, 0x100, 0x10, 0x41, 0x0f, 2, 0x77, 0x08) // def_cfa_expression
	m := e.module()
	if _, ok := m.CFAAt(0x100); !ok {
		t.Error("the entry, before the expression, should resolve")
	}
	if got, ok := m.CFAAt(0x101); ok {
		t.Errorf("an expression CFA resolved to %+v", got)
	}
	// The unwinder tells the expression apart from an address no FDE covers:
	// it ends the stack at the one and steps by the frame pointer past the
	// other (#221).
	if _, c := m.frameRuleAt(0x101); c != cfiOpaque {
		t.Errorf("the expression's cover = %d, want opaque", c)
	}
	if _, c := m.frameRuleAt(0x110); c != cfiNone {
		t.Errorf("past the FDE's end the cover = %d, want none", c)
	}
}

// A C function with cleanups has a "zPLR" CIE: a personality routine, whose
// pointer is indirect, then the LSDA's encoding and the FDEs'. The pointer
// is skipped by its format. Refused as indirect, the 'R' after it was lost,
// and every FDE of the CIE was read as an 8-byte absolute pointer: glibc's
// qsort_r had no rule (#221).
func TestCFAAtReadsACIEWithAPersonality(t *testing.T) {
	e := &ehFrameBuilder{addr: 0x1000}
	body := []byte{0, 0, 0, 0, 1, 'z', 'P', 'L', 'R', 0, 1, 0x78 /* -8 */, 16,
		7,                // augmentation data: 1 + 4 + 1 + 1 bytes
		0x9b, 0, 0, 0, 0, // indirect | pcrel | sdata4
		0x1b, // the LSDA's
		0x1b, // the FDEs'
		0x0c, 7, 8, 0x80 | 16, 1}
	c := e.entry(body)
	start := e.buf.Len() + 4
	var b [16]byte
	binary.LittleEndian.PutUint32(b[0:], uint32(start-c))
	binary.LittleEndian.PutUint32(b[4:], uint32(int64(0x2000)-int64(e.addr)-int64(start+4)))
	binary.LittleEndian.PutUint32(b[8:], 0x40)
	b[12] = 4 // augmentation length: the LSDA pointer
	e.entry(append(append(b[:13], 0, 0, 0, 0), 0x41, 0x0e, 16))
	m := e.module()
	if got, ok := m.CFAAt(0x2001); !ok || got != (CFA{Reg: 7, Off: 16, RAOff: -8, RAKnown: true}) {
		t.Errorf("CFAAt = %+v, %v; want rsp+16, the return address at -8", got, ok)
	}
}

// The host's own libc: at every exported function's first instruction
// nothing has been pushed, so the CFA is the stack pointer plus the return
// address the call pushed (x86-64), or the stack pointer itself with the
// return address still in x30 (arm64). Every function .eh_frame covers is
// checked, so a misread encoding or instruction shows wherever it occurs.
func TestCFAAtOnTheHostLibc(t *testing.T) {
	var path string
	for _, p := range []string{"/usr/lib/libc.so.6", "/lib/x86_64-linux-gnu/libc.so.6", "/lib/aarch64-linux-gnu/libc.so.6", "/usr/lib64/libc.so.6"} {
		if _, err := os.Stat(p); err == nil {
			path = p
			break
		}
	}
	if path == "" {
		t.Skip("no glibc on this host")
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	ef, err := elf.NewFile(f)
	if err != nil {
		t.Fatal(err)
	}
	want := map[elf.Machine]CFA{
		elf.EM_X86_64:  {Reg: 7, Off: 8, RAOff: -8, RAKnown: true},
		elf.EM_AARCH64: {Reg: 31, Off: 0},
	}[ef.Machine]
	if want.Reg == 0 {
		t.Skipf("no expectation for %s", ef.Machine)
	}
	m, err := OpenModule(f, path)
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, fn := range m.funcs {
		got, ok := m.CFAAt(fn.value)
		if !ok {
			continue // not covered: a stub with no CFI
		}
		checked++
		if got != want {
			t.Errorf("%s at its entry %#x: %+v, want %+v", fn.name, fn.value, got, want)
		}
	}
	if checked < len(m.funcs)/2 {
		t.Errorf("%d of %d functions resolved: .eh_frame was mostly not read", checked, len(m.funcs))
	}
}
