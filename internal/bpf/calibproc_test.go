package bpf

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"testing"
)

// The probe goes on the instruction the heap probe is on, by its file offset, and
// the kernel has to take the file.
func TestCalibrationExecutable(t *testing.T) {
	for goarch, want := range map[string]struct {
		machine     elf.Machine
		entry, body []byte
	}{
		"amd64": {elf.EM_X86_64, []byte{0x48, 0xff, 0xc0}, []byte{0x55}},
		"arm64": {elf.EM_AARCH64, []byte{0x00, 0x04, 0x00, 0x91}, []byte{0xfe, 0x0f, 0x1e, 0xf8}},
	} {
		file, ok := calibELF(goarch)
		if !ok {
			t.Fatalf("%s: no program", goarch)
		}
		f, err := elf.NewFile(bytes.NewReader(file))
		if err != nil {
			t.Fatalf("%s: %v", goarch, err)
		}
		if f.Machine != want.machine || f.Type != elf.ET_EXEC {
			t.Errorf("%s: %v %v", goarch, f.Machine, f.Type)
		}
		load := f.Progs[0]
		if load.Off != 0 || load.Filesz != uint64(len(file)) || load.Flags != elf.PF_R|elf.PF_X {
			t.Errorf("%s: segment %+v of a file of %d bytes", goarch, load.ProgHeader, len(file))
		}
		if at := f.Entry - load.Vaddr; at != calibHeaders+calibStartOff {
			t.Errorf("%s: begins at %#x", goarch, at)
		}
		if !bytes.HasPrefix(file[calibOffset(false):], want.entry) || !bytes.HasPrefix(file[calibOffset(true):], want.body) {
			t.Errorf("%s: the probed instructions are not at %#x and %#x", goarch, calibOffset(false), calibOffset(true))
		}
	}
	if _, ok := calibELF("riscv64"); ok {
		t.Error("a program for an architecture without one")
	}
	// The count the code has in it is the one the time is divided by.
	if n := binary.LittleEndian.Uint32(calibAMD64[0x4a:]); n != calibrationCalls {
		t.Errorf("amd64 makes %d calls", n)
	}
	if n := calibARM64[0x50/4] >> 5 & 0xffff; n != calibrationCalls {
		t.Errorf("arm64 makes %d calls", n)
	}
}
