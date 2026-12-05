package bpf

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/cilium/ebpf/btf"
)

// Kernel 7.1 extended the BTF header from 24 to 32 bytes: the last eight hold
// the offset and length of a new layout section. cilium/ebpf before v0.22
// required every header byte past 24 to be zero, so on those kernels loading
// the kernel's BTF failed with "header padding: encountered non-zero byte",
// and every CO-RE program (syscalls, io, network) failed to load (#208).
//
// The 24-byte case is the control: it parses on every cilium/ebpf version, so
// a failure of the 32-byte case alone points at the header, not the blob.
func TestBTFHeaderParses(t *testing.T) {
	for _, tc := range []struct {
		name   string
		layout bool
	}{
		{"24-byte header", false},
		{"32-byte header with layout section", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			blob := rawBTF(t, tc.layout)
			if _, err := btf.LoadSpecFromReader(bytes.NewReader(blob)); err != nil {
				t.Fatalf("raw BTF did not parse: %v", err)
			}
		})
	}
}

// rawBTF builds the smallest valid raw BTF blob: no types and the mandatory
// empty string, optionally with the kernel 7.1 layout fields and section.
func rawBTF(t *testing.T, layout bool) []byte {
	t.Helper()
	strings := []byte{0}
	layoutData := make([]byte, 8)
	hdrLen := uint32(24)
	if layout {
		hdrLen = 32
	}

	var blob bytes.Buffer
	write := func(v any) {
		if err := binary.Write(&blob, binary.LittleEndian, v); err != nil {
			t.Fatal(err)
		}
	}
	write(uint16(0xeb9f)) // magic
	write(uint8(1))       // version
	write(uint8(0))       // flags
	write(hdrLen)
	write(uint32(0))            // type_off
	write(uint32(0))            // type_len
	write(uint32(0))            // str_off
	write(uint32(len(strings))) // str_len
	if layout {
		write(uint32(4))               // layout_off, 4-byte aligned after the strings
		write(uint32(len(layoutData))) // layout_len
	}
	blob.Write(strings)
	if layout {
		blob.Write(make([]byte, 4-len(strings))) // pad to layout_off
		blob.Write(layoutData)
	}
	return blob.Bytes()
}
