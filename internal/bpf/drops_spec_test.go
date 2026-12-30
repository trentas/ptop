package bpf

import (
	"testing"
	"unsafe"
)

// The kernel's side is programs/drops.bpf.c.
func TestDropsLayouts(t *testing.T) {
	for name, c := range map[string][2]uintptr{
		"drops_key":  {unsafe.Sizeof(dropsKey{}), 40},
		"drops_val":  {unsafe.Sizeof(dropsVal{}), 16},
		"drops_conn": {unsafe.Sizeof(dropsConnKey{}), 24},
		"drops_port": {unsafe.Sizeof(dropsPortKey{}), 8},
	} {
		if c[0] != c[1] {
			t.Errorf("%s is %d bytes, want %d", name, c[0], c[1])
		}
	}
	k := dropsKey{Location: 9, Reason: 3, Port: 53, Kind: 0, Role: 2, Transport: 17, Protocol: 0x0800, Flags: dropsOwnPort}
	k.Peer = [16]byte{10: 0xff, 11: 0xff, 12: 10, 15: 1}
	d := k.drop(dropsVal{2, 32}, func(uint32) string { return "r" }, func(uint64) string { return "f" })
	if d.Peer.String() != "10.0.0.1" || !d.OwnPort || d.PeerLeft || d.Freed || d.Role != DropFrom || d.Count != 2 || d.Estimated != 32 {
		t.Errorf("%+v", d)
	}
}
