package bpf

import (
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// Where an OpenSSL keeps what a handshake verifies (#215). struct ssl_st is
// private, and moves between releases: the verify mode is at 0x560 of 1.1.1's,
// 0x968 of 3.0's, 0x950 of 3.5's and 0x9a0 of 4.1's. A table of releases would be
// a guess about the next one, and about a distribution's build. The library's own
// accessors say it, in their code: SSL_get_verify_mode is a load of that field.
//
// Build-tag-free, so that it is tested anywhere.

// opensslLayout is what tlsverify.bpf.c has to know of a libssl.
type opensslLayout struct {
	verifyAt uint64 // the verify mode, an int; the callback is 8 bytes on
	serverAt uint64 // whether it is a server's, an int; 0: not found
	typed    bool   // the SSL begins with its type, 0 for one on a stream
}

// readOpenSSLLayout reads the accessors of a libssl.
func readOpenSSLLayout(r io.ReaderAt) (opensslLayout, error) {
	var l opensslLayout
	f, err := elf.NewFile(r)
	if err != nil {
		return l, err
	}
	defer f.Close()
	syms, err := f.DynamicSymbols()
	if err != nil {
		return l, err
	}
	code := map[string][]byte{"SSL_get_verify_mode": nil, "SSL_get_verify_callback": nil, "SSL_is_server": nil}
	for _, s := range syms {
		if _, ok := code[s.Name]; !ok || s.Section == elf.SHN_UNDEF || s.Size == 0 || s.Size > 4096 {
			continue
		}
		for _, p := range f.Progs {
			if p.Type == elf.PT_LOAD && s.Value >= p.Vaddr && s.Value+s.Size <= p.Vaddr+p.Filesz {
				b := make([]byte, s.Size)
				if _, err := p.ReadAt(b, int64(s.Value-p.Vaddr)); err != nil {
					return l, err
				}
				code[s.Name] = b
			}
		}
	}
	return opensslLayoutOf(f.Machine, code["SSL_get_verify_mode"], code["SSL_get_verify_callback"], code["SSL_is_server"])
}

// opensslLayoutOf reads it out of the accessors' code. The mode is the one int
// SSL_get_verify_mode loads from anywhere but the start of an object, and the
// pointer 8 bytes past it has to be one that SSL_get_verify_callback loads: two
// functions that agree, or there is no answer. BoringSSL's keep both behind
// another pointer, and are refused by it.
func opensslLayoutOf(m elf.Machine, mode, callback, server []byte) (opensslLayout, error) {
	var l opensslLayout
	if len(mode) == 0 || len(callback) == 0 {
		return l, errors.New("it does not export SSL_get_verify_mode and SSL_get_verify_callback")
	}
	ints, _ := fieldLoads(m, mode)
	_, ptrs := fieldLoads(m, callback)
	at, ok := theOne(ints)
	if !ok || !ptrs[at+8] {
		return l, errors.New("its SSL_get_verify_mode is written in no way ptop reads: not an OpenSSL, or one of another shape")
	}
	l.verifyAt, l.typed = at, ints[0]
	if ints, _ := fieldLoads(m, server); len(ints) > 0 {
		l.serverAt, _ = theOne(ints)
	}
	return l, nil
}

// theOne is the only field but the first of those loaded.
func theOne(at map[uint64]bool) (uint64, bool) {
	var one uint64
	n := 0
	for a := range at {
		if a != 0 {
			one, n = a, n+1
		}
	}
	if n != 1 {
		return 0, false
	}
	return one, true
}

// fieldLoads is the offsets, from a register that is not the stack's, of the
// 32-bit and the 64-bit loads in some code. On x86-64 it tries every byte as an
// instruction's first: one that is not can only add an offset, and two offsets are
// no answer.
func fieldLoads(m elf.Machine, code []byte) (ints, ptrs map[uint64]bool) {
	ints, ptrs = map[uint64]bool{}, map[uint64]bool{}
	le := binary.LittleEndian
	switch m {
	case elf.EM_AARCH64:
		for ; len(code) >= 4; code = code[4:] {
			i := le.Uint32(code)
			if i>>5&31 == 31 {
				continue
			}
			imm := uint64(i >> 10 & 0xfff)
			switch i & 0xffc00000 { // LDR (immediate, unsigned offset)
			case 0xb9400000:
				ints[imm*4] = true
			case 0xf9400000:
				ptrs[imm*8] = true
			}
		}
	case elf.EM_X86_64:
		for i := 0; i+1 < len(code); i++ {
			if code[i] != 0x8b { // MOV r, r/m
				continue
			}
			mod, rm, rest := code[i+1]>>6, code[i+1]&7, code[i+2:]
			var at uint64
			switch {
			case rm == 4: // the stack's, or an index
				continue
			case mod == 0 && rm != 5:
			case mod == 1 && len(rest) >= 1 && rest[0] < 0x80:
				at = uint64(rest[0])
			case mod == 2 && len(rest) >= 4 && rest[3] == 0:
				at = uint64(le.Uint32(rest))
			default:
				continue
			}
			if i > 0 && code[i-1]&0xf8 == 0x48 {
				ptrs[at] = true
			} else {
				ints[at] = true
			}
		}
	}
	return ints, ptrs
}

// goTLSConn is where a crypto/tls.Conn keeps its Config and its QUIC state (0: it
// has none), in a program built by a Go version. Computed from the sources of
// every release from 1.15 to 1.27: there are two layouts. The fields of the Config
// are at the same offsets in all of them.
func goTLSConn(version, goarch string) (configAt, quicAt uint64, err error) {
	minor, err := goRegisterABI(version, goarch)
	if err != nil {
		return 0, 0, err
	}
	if minor != -1 && minor <= 20 {
		return 72, 0, nil
	}
	return 80, 32, nil
}

// goRegisterABI is the minor of a Go version ("go1.27.5": 27), -1 for a
// development build. An error for one whose functions take their arguments on the
// stack.
func goRegisterABI(version, goarch string) (int, error) {
	minor := -1
	if _, err := fmt.Sscanf(version, "go1.%d", &minor); err != nil {
		return -1, nil
	}
	oldest := 17
	if goarch == "arm64" {
		oldest = 18
	}
	if minor < oldest {
		return 0, fmt.Errorf("%s passes arguments on the stack", version)
	}
	return minor, nil
}
