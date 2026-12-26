package bpf

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"

	"github.com/trentas/ptop/pkg/symbol"
)

// A Go function begins by comparing the stack pointer with its goroutine's
// limit. When the stack has to grow, or the runtime wants the goroutine to stop,
// it calls the runtime and then JUMPS BACK TO ITS OWN FIRST INSTRUCTION. A probe
// there fires again for the one call. So a probe that counts goes on the
// instruction after the comparison's branch: the arguments are still in their
// registers and nothing is on the stack yet, which is what it was at the entry.

// goBodyMax is the longest start that is recognised.
const goBodyMax = 18

// goBodyOffset is how far into a Go function, of which code is the start, the
// instruction after the stack check is. Not ok for a function without a check,
// which is never begun again, and for one whose check is not known: a frame of
// over 4 KiB is compared another way. The forms are the same in Go 1.21, 1.22,
// 1.24, 1.26 and 1.27, on both architectures.
func goBodyOffset(code []byte, goarch string) (off uint64, ok bool) {
	switch goarch {
	case "amd64":
		return goBodyAMD64(code)
	case "arm64":
		return goBodyARM64(code)
	}
	return 0, false
}

func goBodyAMD64(code []byte) (uint64, bool) {
	at := 0
	take := func(b ...byte) bool {
		if !bytes.HasPrefix(code[at:], b) {
			return false
		}
		at += len(b)
		return true
	}
	// CMPQ SP, 16(R14); or LEAQ -frame(SP), R12 and CMPQ R12, 16(R14).
	if !take(0x49, 0x3b, 0x66, 0x10) {
		switch {
		case take(0x4c, 0x8d, 0x64, 0x24):
			at++
		case take(0x4c, 0x8d, 0xa4, 0x24):
			at += 4
		default:
			return 0, false
		}
		if at > len(code) || !take(0x4d, 0x3b, 0x66, 0x10) {
			return 0, false
		}
	}
	switch { // JLS, near or far
	case take(0x76):
		at++
	case take(0x0f, 0x86):
		at += 4
	default:
		return 0, false
	}
	if at > len(code) {
		return 0, false
	}
	return uint64(at), true
}

func goBodyARM64(code []byte) (uint64, bool) {
	var ins [4]uint32
	for i := range ins {
		if len(code) < 4*(i+1) {
			break
		}
		ins[i] = binary.LittleEndian.Uint32(code[4*i:])
	}
	isBLS := func(v uint32) bool { return v&0xff00001f == 0x54000009 }
	switch {
	case ins[0] != 0xf9400b90: // MOVD 16(g), R16
	case ins[1] == 0xeb3063ff && isBLS(ins[2]): // CMP R16, RSP
		return 12, true
	case ins[1]&0xff8003ff == 0xd10003f1 && ins[2] == 0xeb10023f && isBLS(ins[3]): // SUB $frame, RSP, R17; CMP R16, R17
		return 16, true
	}
	return 0, false
}

// goBodyAt is where in the file a probe on the Go function at vaddr goes so that
// one call is one hit. once is false when its start is not recognised, and the
// probe goes on the entry: a call can then count more than once.
func goBodyAt(f io.ReaderAt, mod *symbol.Module, name string, vaddr uint64, goarch string) (off uint64, once bool, err error) {
	off, ok := mod.FileOffset(vaddr)
	if !ok {
		return 0, false, fmt.Errorf("%s at %#x is in no file-backed segment", name, vaddr)
	}
	code := make([]byte, goBodyMax)
	n, _ := f.ReadAt(code, int64(off)) // short at the end of the file, and then not recognised
	body, once := goBodyOffset(code[:n], goarch)
	return off + body, once, nil
}
