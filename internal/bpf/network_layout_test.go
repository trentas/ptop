//go:build linux && ebpf

package bpf

import (
	"bytes"
	"testing"
	"unsafe"

	"github.com/cilium/ebpf"
)

// The network maps are read into Go structs by size, so a field added on one
// side and not the other reads garbage, silently (#229).
func TestNetworkMapsMatchTheGoLayouts(t *testing.T) {
	if len(networkBPFObj) == 0 {
		t.Skip("no compiled objects for this architecture")
	}
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(networkBPFObj))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name       string
		key, value uintptr
	}{
		{"net_conn_map", unsafe.Sizeof(NetConnKey{}), unsafe.Sizeof(NetConnVal{})},
		{"net_stats", 4, unsafe.Sizeof(netStatsRaw{})},
		{"peer_idle", unsafe.Sizeof(netPeerKey{}), unsafe.Sizeof(netPeerIdleRaw{})},
		{"peer_health", unsafe.Sizeof(netHealthKey{}), unsafe.Sizeof(netPeerHealthRaw{})},
		{"accept_ports", 4, 8},
		{"listen_eps", unsafe.Sizeof(netListenKey{}), 1},
	} {
		m := spec.Maps[tc.name]
		if m == nil {
			t.Errorf("network.bpf.o has no %s map", tc.name)
			continue
		}
		if uintptr(m.KeySize) != tc.key || uintptr(m.ValueSize) != tc.value {
			t.Errorf("%s: key %d value %d, the Go side reads key %d value %d",
				tc.name, m.KeySize, m.ValueSize, tc.key, tc.value)
		}
	}
}
