package bpf

import (
	"encoding/binary"
	"os"
	"regexp"
	"strconv"
	"testing"
)

// TestTLSRecordLayoutMatchesTheSource holds ParseTLSHeader's offsets to the
// struct the program writes (#216). The struct is reached only through the
// ring's reserve, so the object's BTF does not carry it; tls.bpf.c asserts
// every member's offset at compile time instead, and this reads the asserts
// back. A member moved in the C and not here would read one endpoint as
// another, and the classify collector's destinations would be wrong with
// nothing failing.
func TestTLSRecordLayoutMatchesTheSource(t *testing.T) {
	src, err := os.ReadFile("programs/tls.bpf.c")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]int{ // as ParseTLSHeader reads them
		"ts_ns": 0, "tgid": 8, "pid": 12, "fd": 16, "dir": 20, "len": 24,
		"captured": 28, "family": 32, "lport": 34, "rport": 36, "sock": 38,
		"laddr": 40, "raddr": 56, "data": TLSEventHeaderSize,
	}
	re := regexp.MustCompile(`__builtin_offsetof\(struct tls_event, (\w+)\) == (\d+)`)
	got := map[string]int{}
	for _, m := range re.FindAllSubmatch(src, -1) {
		got[string(m[1])], _ = strconv.Atoi(string(m[2]))
	}
	for name, off := range want {
		if g, ok := got[name]; !ok {
			t.Errorf("tls.bpf.c asserts no offset for tls_event.%s", name)
		} else if g != off {
			t.Errorf("tls_event.%s: at %d in the C, the parser reads %d", name, g, off)
		}
	}
	size := regexp.MustCompile(`sizeof\(struct tls_event\) == (\d+)`).FindSubmatch(src)
	if size == nil {
		t.Fatal("tls.bpf.c asserts no size for tls_event")
	}
	if n, _ := strconv.Atoi(string(size[1])); n != tlsEventSize {
		t.Errorf("tls_event is %d bytes in the C, the parser reads %d", n, tlsEventSize)
	}
	if got := binary.Size(TLSEventHeader{}); got != TLSEventHeaderSize {
		t.Errorf("TLSEventHeader is %d bytes, want %d", got, TLSEventHeaderSize)
	}
	if got := binary.Size(TLSEventRecord{}); got != tlsEventSize {
		t.Errorf("TLSEventRecord is %d bytes, want %d", got, tlsEventSize)
	}
}

// ParseTLSHeader reads each field where the asserts put it, and slices the
// data without a copy.
func TestParseTLSHeader(t *testing.T) {
	raw := make([]byte, tlsEventSize)
	le := binary.LittleEndian
	le.PutUint64(raw[0:], 7)
	le.PutUint32(raw[8:], 100)
	le.PutUint32(raw[12:], 101)
	le.PutUint32(raw[16:], uint32(0xffffffff)) // fd -1
	le.PutUint32(raw[20:], TLSDirRead)
	le.PutUint32(raw[24:], 9000)
	le.PutUint32(raw[28:], 5)
	le.PutUint16(raw[32:], 10)
	le.PutUint16(raw[34:], 443)
	le.PutUint16(raw[36:], 51000)
	raw[38] = TLSSockInet
	raw[40], raw[71] = 0xaa, 0xbb
	copy(raw[TLSEventHeaderSize:], "hello world")
	h, data, err := ParseTLSHeader(raw)
	if err != nil {
		t.Fatal(err)
	}
	if h.TsNs != 7 || h.TGID != 100 || h.PID != 101 || h.FD != -1 || h.Dir != TLSDirRead ||
		h.Len != 9000 || h.Captured != 5 || h.Family != 10 || h.LPort != 443 || h.RPort != 51000 ||
		h.Sock != TLSSockInet || h.LAddr[0] != 0xaa || h.RAddr[15] != 0xbb {
		t.Fatalf("header %+v", h)
	}
	if string(data) != "hello" {
		t.Fatalf("data %q, want the 5 captured bytes", data)
	}
	data[0] = 'J'
	if raw[TLSEventHeaderSize] != 'J' {
		t.Fatal("ParseTLSHeader copied the data; it must slice the record")
	}
	if _, _, err := ParseTLSHeader(raw[:tlsEventSize-1]); err == nil {
		t.Fatal("a short record parsed")
	}
}
