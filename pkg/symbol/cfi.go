package symbol

import (
	"debug/elf"
	"runtime/debug"
	"sort"
)

// CFA is a function's frame rule at one instruction, from the module's
// .eh_frame: the canonical frame address is register Reg plus Off, and when
// RAKnown the return address is saved at CFA+RAOff.
//
// It is what places the return address of a function that keeps no frame
// pointer (#244). At a syscall inside glibc's __lll_lock_wait on x86-64, the
// frame-pointer walk starts at the caller's caller: the caller,
// pthread_mutex_lock, is only on the stack as the return address CFI says
// where to find.
type CFA struct {
	Reg     int // DWARF register number: 7 is rsp on x86-64, 31 sp on arm64
	Off     int64
	RAOff   int64
	RAKnown bool
}

// FrameRule is a function's frame at one instruction, from the module's
// .eh_frame: the canonical frame address (the caller's stack pointer) is
// register CFAReg plus CFAOff, and RA and FP say where the return address
// and the caller's frame pointer are (#221).
type FrameRule struct {
	CFAReg int // DWARF register number: 7 rsp and 6 rbp on x86-64, 31 sp and 29 fp on arm64
	CFAOff int64
	RA     SavedAt
	RAOff  int64 // from the CFA, where RA is SavedAtCFA
	FP     SavedAt
	FPOff  int64 // from the CFA, where FP is SavedAtCFA
}

// SavedAt is where a frame keeps one of its caller's registers.
type SavedAt uint8

const (
	// SavedSame: still in its register, untouched.
	SavedSame SavedAt = iota
	// SavedAtCFA: on the stack, at the CFA plus an offset.
	SavedAtCFA
	// SavedUndefined: nowhere. For the return address, the outermost frame.
	SavedUndefined
	// SavedElsewhere: in another register, or by an expression this does
	// not evaluate.
	SavedElsewhere
)

// cfiFDE is one function's entry: the addresses it covers (file vaddrs), its
// CIE and its instructions, as offsets into .eh_frame.
type cfiFDE struct {
	begin, end      uint64
	cie             int
	instr, instrEnd int
}

type cfiCIE struct {
	codeAlign       uint64
	dataAlign       int64
	raReg           uint64
	fdeEnc          byte
	z               bool // each FDE carries an augmentation length
	instr, instrEnd int
}

// The pointer encodings .eh_frame uses (DW_EH_PE_*).
const (
	peAbsptr  = 0x00
	peUleb128 = 0x01
	peUdata2  = 0x02
	peUdata4  = 0x03
	peUdata8  = 0x04
	peSleb128 = 0x09
	peSdata2  = 0x0a
	peSdata4  = 0x0b
	peSdata8  = 0x0c
	pePcrel   = 0x10
	peOmit    = 0xff
)

// CFAAt is the frame rule at fileVaddr. ok is false where .eh_frame covers
// no function at the address, or uses what this does not read (an
// expression for the CFA, an encoding other than absolute or pc-relative).
//
// The section may be a slice of the mapped file, so this runs under the
// fault guard like every other reader of the mapping (image.go).
func (m *Module) CFAAt(fileVaddr uint64) (c CFA, ok bool) {
	r, ok := m.FrameRuleAt(fileVaddr)
	if !ok {
		return CFA{}, false
	}
	return CFA{Reg: r.CFAReg, Off: r.CFAOff, RAOff: r.RAOff, RAKnown: r.RA == SavedAtCFA}, true
}

// HasCFI says whether the module has an .eh_frame to unwind with. A Go
// binary linked internally has none: it keeps frame pointers instead.
func (m *Module) HasCFI() bool { return len(m.ehFrame) > 0 }

// FrameRuleAt is the frame rule at fileVaddr: CFAAt's, with the frame
// pointer's column too, and the return address's whatever its kind. ok is
// false where .eh_frame covers no function at the address, or computes the
// CFA by an expression.
func (m *Module) FrameRuleAt(fileVaddr uint64) (r FrameRule, ok bool) {
	r, c := m.frameRuleAt(fileVaddr)
	return r, c == cfiRule
}

// cfiCover is what .eh_frame says at an address.
type cfiCover uint8

const (
	cfiNone   cfiCover = iota // no FDE covers it
	cfiRule                   // a rule FrameRule holds
	cfiOpaque                 // an FDE covers it, by a rule this does not compute
)

// frameRuleAt is FrameRuleAt, telling an address no FDE covers from one an
// FDE covers by a rule this does not compute (a CFA by an expression, as in
// x86-64's PLT or a signal trampoline). The unwinder guesses by the frame
// pointer only in the first: in the second the module says how the frame is
// laid out, and it is not the frame pointer's way.
func (m *Module) frameRuleAt(fileVaddr uint64) (r FrameRule, c cfiCover) {
	if len(m.ehFrame) == 0 {
		return FrameRule{}, cfiNone
	}
	if m.mapping != nil {
		defer m.endFaultGuard(m.name, debug.SetPanicOnFault(true))
	}
	m.cfiOnce.Do(m.indexCFI)
	i := sort.Search(len(m.fdes), func(i int) bool { return m.fdes[i].end > fileVaddr })
	if i == len(m.fdes) || m.fdes[i].begin > fileVaddr {
		return FrameRule{}, cfiNone
	}
	fde := m.fdes[i]
	cie, ok := m.cies[fde.cie]
	if !ok {
		return FrameRule{}, cfiOpaque
	}
	if r, ok = m.runCFI(cie, fde, fileVaddr); !ok {
		return FrameRule{}, cfiOpaque
	}
	return r, cfiRule
}

// fpRegister is the DWARF number of the frame pointer on the module's
// machine: rbp on x86-64, x29 on arm64. Any other machine has no column
// followed (^0).
func (m *image) fpRegister() uint64 {
	switch m.machine {
	case elf.EM_X86_64:
		return 6
	case elf.EM_AARCH64:
		return 29
	}
	return ^uint64(0)
}

// indexCFI reads every CIE and FDE in .eh_frame once.
func (m *image) indexCFI() {
	b := m.ehFrame
	bo := m.byteOrder
	m.cies = map[int]cfiCIE{}
	for off := 0; off+4 <= len(b); {
		length := uint64(bo.Uint32(b[off:]))
		hdr := 4
		if length == 0 {
			break // the terminator
		}
		if length == 0xffffffff {
			if off+12 > len(b) {
				break
			}
			length, hdr = bo.Uint64(b[off+4:]), 12
		}
		start := off + hdr
		if length > uint64(len(b)-start) || length < 4 {
			break
		}
		end := start + int(length)
		id := bo.Uint32(b[start:])
		if id == 0 {
			if c, ok := m.parseCIE(start+4, end); ok {
				m.cies[off] = c
			}
		} else if cieOff := start - int(id); cieOff >= 0 {
			if c, ok := m.cies[cieOff]; ok {
				if f, ok := m.parseFDE(c, cieOff, start+4, end); ok && f.end > f.begin {
					m.fdes = append(m.fdes, f)
				}
			}
		}
		off = end
	}
	sort.Slice(m.fdes, func(i, j int) bool { return m.fdes[i].begin < m.fdes[j].begin })
}

func (m *image) parseCIE(p, end int) (cfiCIE, bool) {
	b := m.ehFrame[:end]
	if p >= end {
		return cfiCIE{}, false
	}
	version := b[p]
	p++
	augStart := p
	for p < end && b[p] != 0 {
		p++
	}
	if p >= end {
		return cfiCIE{}, false
	}
	aug := string(b[augStart:p])
	p++
	if len(aug) >= 2 && aug[:2] == "eh" {
		p += 8 // an old GCC's eh_data pointer
	}
	c := cfiCIE{fdeEnc: peAbsptr}
	var ok bool
	if c.codeAlign, ok = uleb(b, &p); !ok {
		return cfiCIE{}, false
	}
	if c.dataAlign, ok = sleb(b, &p); !ok {
		return cfiCIE{}, false
	}
	if version == 1 {
		if p >= end {
			return cfiCIE{}, false
		}
		c.raReg = uint64(b[p])
		p++
	} else if c.raReg, ok = uleb(b, &p); !ok {
		return cfiCIE{}, false
	}
	if len(aug) > 0 && aug[0] == 'z' {
		c.z = true
		n, ok := uleb(b, &p)
		if !ok || n > uint64(end-p) {
			return cfiCIE{}, false
		}
		augEnd := p + int(n)
	data:
		for _, ch := range aug[1:] {
			switch ch {
			case 'R':
				c.fdeEnc = b[p]
				p++
			case 'P':
				// The personality routine's pointer is not needed, only
				// skipped, so it is read by its format alone: it is usually
				// indirect (DW_EH_PE_indirect), which encoded refuses, and
				// refusing it here lost the 'R' after it. Every FDE of a
				// "zPLR" CIE, a C function with cleanups such as glibc's
				// qsort_r, was then read with the wrong encoding (#221).
				enc := b[p]
				p++
				if _, ok := m.encoded(b, &p, enc&0x0f); !ok {
					break data
				}
			case 'L':
				p++
			case 'S', 'B', 'G':
			default:
				break data
			}
		}
		p = augEnd
	} else if aug != "" && aug != "eh" {
		return cfiCIE{}, false // an augmentation that cannot be skipped
	}
	c.instr, c.instrEnd = p, end
	return c, true
}

func (m *image) parseFDE(c cfiCIE, cieOff, p, end int) (cfiFDE, bool) {
	b := m.ehFrame[:end]
	begin, ok := m.encoded(b, &p, c.fdeEnc)
	if !ok {
		return cfiFDE{}, false
	}
	size, ok := m.encoded(b, &p, c.fdeEnc&0x0f) // the range is never relative
	if !ok {
		return cfiFDE{}, false
	}
	if c.z {
		n, ok := uleb(b, &p)
		if !ok || n > uint64(end-p) {
			return cfiFDE{}, false
		}
		p += int(n)
	}
	return cfiFDE{begin: begin, end: begin + size, cie: cieOff, instr: p, instrEnd: end}, true
}

// encoded reads one pointer in encoding enc. pc-relative is relative to the
// field's own address; the other applications .eh_frame allows (text-,
// data-, function-relative, indirect) are not read.
func (m *image) encoded(b []byte, p *int, enc byte) (uint64, bool) {
	if enc == peOmit {
		return 0, true
	}
	at := m.ehFrameAddr + uint64(*p)
	var v uint64
	switch enc & 0x0f {
	case peAbsptr, peUdata8, peSdata8:
		if *p+8 > len(b) {
			return 0, false
		}
		v = m.byteOrder.Uint64(b[*p:])
		*p += 8
	case peUdata4:
		if *p+4 > len(b) {
			return 0, false
		}
		v = uint64(m.byteOrder.Uint32(b[*p:]))
		*p += 4
	case peSdata4:
		if *p+4 > len(b) {
			return 0, false
		}
		v = uint64(int64(int32(m.byteOrder.Uint32(b[*p:]))))
		*p += 4
	case peUdata2:
		if *p+2 > len(b) {
			return 0, false
		}
		v = uint64(m.byteOrder.Uint16(b[*p:]))
		*p += 2
	case peSdata2:
		if *p+2 > len(b) {
			return 0, false
		}
		v = uint64(int64(int16(m.byteOrder.Uint16(b[*p:]))))
		*p += 2
	case peUleb128:
		u, ok := uleb(b, p)
		if !ok {
			return 0, false
		}
		v = u
	case peSleb128:
		s, ok := sleb(b, p)
		if !ok {
			return 0, false
		}
		v = uint64(s)
	default:
		return 0, false
	}
	switch enc & 0x70 {
	case 0:
	case pePcrel:
		v += at
	default:
		return 0, false
	}
	if enc&0x80 != 0 {
		return 0, false // indirect
	}
	return v, true
}

// cfiRow is the state the instructions build: the CFA rule, the return
// address column's and the frame pointer's.
type cfiRow struct {
	cfaReg   uint64
	cfaOff   int64
	cfaValid bool
	raKind   uint8 // raUndefined, raSame, raOffset, raOther
	raOff    int64
	fpKind   uint8
	fpOff    int64
}

const (
	raUndefined = iota
	raSame
	raOffset
	raOther
)

// runCFI runs the CIE's initial instructions, then the FDE's up to pc.
func (m *image) runCFI(c cfiCIE, f cfiFDE, pc uint64) (FrameRule, bool) {
	var row cfiRow
	row.raKind, row.fpKind = raSame, raSame
	if !m.cfiOps(c, c.instr, c.instrEnd, &row, cfiRow{raKind: raSame, fpKind: raSame}, nil, ^uint64(0)) {
		return FrameRule{}, false
	}
	initial := row
	loc := f.begin
	if !m.cfiOps(c, f.instr, f.instrEnd, &row, initial, &loc, pc) {
		return FrameRule{}, false
	}
	if !row.cfaValid {
		return FrameRule{}, false
	}
	return FrameRule{
		CFAReg: int(row.cfaReg), CFAOff: row.cfaOff,
		RA: savedAt(row.raKind), RAOff: row.raOff,
		FP: savedAt(row.fpKind), FPOff: row.fpOff,
	}, true
}

func savedAt(kind uint8) SavedAt {
	switch kind {
	case raSame:
		return SavedSame
	case raOffset:
		return SavedAtCFA
	case raUndefined:
		return SavedUndefined
	}
	return SavedElsewhere
}

// cfiOps executes instructions [p, end) into row, stopping where an advance
// would pass pc. loc is nil for a CIE's initial instructions, which do not
// advance.
func (m *image) cfiOps(c cfiCIE, p, end int, row *cfiRow, initial cfiRow, loc *uint64, pc uint64) bool {
	b := m.ehFrame[:end]
	var stack []cfiRow
	advance := func(delta uint64) bool { // false: past pc, stop
		if loc == nil {
			return true
		}
		next := *loc + delta*c.codeAlign
		if next > pc {
			return false
		}
		*loc = next
		return true
	}
	fpReg := m.fpRegister()
	ra := func(reg uint64, kind uint8, off int64) {
		if reg == c.raReg {
			row.raKind, row.raOff = kind, off
		}
		if reg == fpReg {
			row.fpKind, row.fpOff = kind, off
		}
	}
	restore := func(reg uint64) {
		if reg == c.raReg {
			row.raKind, row.raOff = initial.raKind, initial.raOff
		}
		if reg == fpReg {
			row.fpKind, row.fpOff = initial.fpKind, initial.fpOff
		}
	}
	for p < end {
		op := b[p]
		p++
		var ok bool
		switch op >> 6 {
		case 1: // DW_CFA_advance_loc
			if !advance(uint64(op & 0x3f)) {
				return true
			}
			continue
		case 2: // DW_CFA_offset
			var n uint64
			if n, ok = uleb(b, &p); !ok {
				return false
			}
			ra(uint64(op&0x3f), raOffset, int64(n)*c.dataAlign)
			continue
		case 3: // DW_CFA_restore
			restore(uint64(op & 0x3f))
			continue
		}
		var reg, n uint64
		var s int64
		switch op {
		case 0x00: // nop
		case 0x01: // set_loc
			var to uint64
			if to, ok = m.encoded(b, &p, c.fdeEnc); !ok {
				return false
			}
			if loc != nil {
				if to > pc {
					return true
				}
				*loc = to
			}
		case 0x02, 0x03, 0x04: // advance_loc1, 2, 4
			size := 1 << (op - 0x02)
			if p+size > end {
				return false
			}
			var d uint64
			switch size {
			case 1:
				d = uint64(b[p])
			case 2:
				d = uint64(m.byteOrder.Uint16(b[p:]))
			default:
				d = uint64(m.byteOrder.Uint32(b[p:]))
			}
			p += size
			if !advance(d) {
				return true
			}
		case 0x05: // offset_extended
			if reg, ok = uleb(b, &p); !ok {
				return false
			}
			if n, ok = uleb(b, &p); !ok {
				return false
			}
			ra(reg, raOffset, int64(n)*c.dataAlign)
		case 0x06: // restore_extended
			if reg, ok = uleb(b, &p); !ok {
				return false
			}
			restore(reg)
		case 0x07: // undefined
			if reg, ok = uleb(b, &p); !ok {
				return false
			}
			ra(reg, raUndefined, 0)
		case 0x08: // same_value
			if reg, ok = uleb(b, &p); !ok {
				return false
			}
			ra(reg, raSame, 0)
		case 0x09: // register
			if reg, ok = uleb(b, &p); !ok {
				return false
			}
			if _, ok = uleb(b, &p); !ok {
				return false
			}
			ra(reg, raOther, 0)
		case 0x0a: // remember_state
			stack = append(stack, *row)
		case 0x0b: // restore_state
			if len(stack) == 0 {
				return false
			}
			*row = stack[len(stack)-1]
			stack = stack[:len(stack)-1]
		case 0x0c: // def_cfa
			if reg, ok = uleb(b, &p); !ok {
				return false
			}
			if n, ok = uleb(b, &p); !ok {
				return false
			}
			row.cfaReg, row.cfaOff, row.cfaValid = reg, int64(n), true
		case 0x0d: // def_cfa_register
			if reg, ok = uleb(b, &p); !ok {
				return false
			}
			row.cfaReg = reg
		case 0x0e: // def_cfa_offset
			if n, ok = uleb(b, &p); !ok {
				return false
			}
			row.cfaOff = int64(n)
		case 0x0f: // def_cfa_expression: a CFA this does not compute
			if n, ok = uleb(b, &p); !ok || n > uint64(end-p) {
				return false
			}
			p += int(n)
			row.cfaValid = false
		case 0x10, 0x16: // expression, val_expression
			if reg, ok = uleb(b, &p); !ok {
				return false
			}
			if n, ok = uleb(b, &p); !ok || n > uint64(end-p) {
				return false
			}
			p += int(n)
			ra(reg, raOther, 0)
		case 0x11: // offset_extended_sf
			if reg, ok = uleb(b, &p); !ok {
				return false
			}
			if s, ok = sleb(b, &p); !ok {
				return false
			}
			ra(reg, raOffset, s*c.dataAlign)
		case 0x12: // def_cfa_sf
			if reg, ok = uleb(b, &p); !ok {
				return false
			}
			if s, ok = sleb(b, &p); !ok {
				return false
			}
			row.cfaReg, row.cfaOff, row.cfaValid = reg, s*c.dataAlign, true
		case 0x13: // def_cfa_offset_sf
			if s, ok = sleb(b, &p); !ok {
				return false
			}
			row.cfaOff = s * c.dataAlign
		case 0x14: // val_offset
			if reg, ok = uleb(b, &p); !ok {
				return false
			}
			if _, ok = uleb(b, &p); !ok {
				return false
			}
			ra(reg, raOther, 0)
		case 0x15: // val_offset_sf
			if reg, ok = uleb(b, &p); !ok {
				return false
			}
			if _, ok = sleb(b, &p); !ok {
				return false
			}
			ra(reg, raOther, 0)
		case 0x2d: // GNU_window_save, or AArch64's negate_ra_state: no operand
		case 0x2e: // GNU_args_size
			if _, ok = uleb(b, &p); !ok {
				return false
			}
		case 0x2f: // GNU_negative_offset_extended
			if reg, ok = uleb(b, &p); !ok {
				return false
			}
			if n, ok = uleb(b, &p); !ok {
				return false
			}
			ra(reg, raOffset, -int64(n)*c.dataAlign)
		default:
			return false
		}
	}
	return true
}

func uleb(b []byte, p *int) (uint64, bool) {
	var v uint64
	for shift := uint(0); *p < len(b) && shift < 64; shift += 7 {
		x := b[*p]
		*p++
		v |= uint64(x&0x7f) << shift
		if x&0x80 == 0 {
			return v, true
		}
	}
	return 0, false
}

func sleb(b []byte, p *int) (int64, bool) {
	var v int64
	var shift uint
	for *p < len(b) && shift < 64 {
		x := b[*p]
		*p++
		v |= int64(x&0x7f) << shift
		shift += 7
		if x&0x80 == 0 {
			if shift < 64 && x&0x40 != 0 {
				v |= -1 << shift
			}
			return v, true
		}
	}
	return 0, false
}
