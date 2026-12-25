package bpf

import (
	"encoding/binary"
	"net"
	"net/netip"
	"reflect"
	"runtime"
	"testing"
	"unsafe"
)

// The size of net.Dialer in each Go version, as each toolchain gave it
// (unsafe.Sizeof), and in the one that built this test.
func TestGoNetworkOffset(t *testing.T) {
	for v, want := range map[string]uint64{
		"go1.18.10": 96, "go1.19": 96, "go1.20.14": 104, "go1.21.13": 112, "go1.22.12": 112, "go1.23.4": 144,
		"go1.24.4": 144, "go1.25.5 X:nosynchashtriemap": 144, "go1.28rc1": 144, "devel go1.29-abc": 144, "": 144,
	} {
		if got, err := goNetworkOffset(v, "arm64"); err != nil || got != want {
			t.Errorf("%q: %d %v, want %d", v, got, err, want)
		}
	}
	for v, arch := range map[string]string{"go1.17.13": "arm64", "go1.16.15": "amd64", "go1.9": "amd64"} {
		if _, err := goNetworkOffset(v, arch); err == nil {
			t.Errorf("%s on %s passes arguments on the stack, and was taken", v, arch)
		}
	}
	if got, err := goNetworkOffset("go1.17.13", "amd64"); err != nil || got != 96 {
		t.Errorf("go1.17 on amd64: %d %v", got, err)
	}
	if got, err := goNetworkOffset(runtime.Version(), runtime.GOARCH); err != nil || got != uint64(unsafe.Sizeof(net.Dialer{})) {
		t.Errorf("%s: %d %v, want %d", runtime.Version(), got, err, unsafe.Sizeof(net.Dialer{}))
	}
}

func TestParseResolverEvent(t *testing.T) {
	raw := make([]byte, resolverEventSize)
	le := binary.LittleEndian
	le.PutUint64(raw, 5)
	le.PutUint64(raw[8:], 7)
	le.PutUint32(raw[16:], 11)
	le.PutUint32(raw[20:], 12)
	raw[31], raw[32] = 5, 1
	addrs := []string{"192.0.2.1", "192.0.2.1", "", "2001:db8::1", "192.0.2.2"}
	for i, a := range addrs {
		if a != "" {
			b := netip.MustParseAddr(a).As16()
			raw[resolverHasAt+i] = 1
			copy(raw[resolverAddrAt+16*i:], b[:])
		}
	}
	le.PutUint16(raw[28:], uint16(copy(raw[resolverNameAt:], "a.test")))
	raw[resolverHasAt+5] = 1 // past the nodes the record says it has
	want := ResolverEvent{TsNs: 5, TookNs: 7, TGID: 11, TID: 12, Name: "a.test", NameRead: true, Cut: true,
		Addrs: []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("192.0.2.2")}}
	if got, err := ParseResolverEvent(raw); err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v %v\nwant %+v", got, err, want)
	}
	le.PutUint16(raw[28:], 0xffff)
	if got, _ := ParseResolverEvent(raw); got.NameRead || got.Name != "" {
		t.Errorf("a name that was not read: %+v", got)
	}
	if _, err := ParseResolverEvent(raw[:len(raw)-1]); err == nil {
		t.Error("a short record was taken")
	}
}
