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
		{"accept_ports", 4, unsafe.Sizeof(netPortIn{})},
		{"no_listener", unsafe.Sizeof(netRefusedKey{}), 8},
		{"net_netns", 4, 1},
		{"listened", unsafe.Sizeof(netNSPort{}), 1},
		{"machine_addrs", 16, 1},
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

// The socket iterator's record is copied into NetSock by size, so every member
// the program writes must sit where the Go side reads it (#229). A local
// variable's type is not in the object's BTF, so the program pins each offset
// with a _Static_assert, and this pins the same ones.
func TestNetSockMatchesTheProgramsLayout(t *testing.T) {
	var s NetSock
	if got := unsafe.Sizeof(s); got != 112 {
		t.Fatalf("NetSock is %d bytes, the program's struct is 112", got)
	}
	for _, f := range []struct {
		name      string
		got, want uintptr
	}{
		{"key", unsafe.Offsetof(s.Key), 0},
		{"ino", unsafe.Offsetof(s.Ino), 40},
		{"jiffies", unsafe.Offsetof(s.Jiffies), 48},
		{"ktime", unsafe.Offsetof(s.KtimeNs), 56},
		{"rcv_nxt", unsafe.Offsetof(s.RcvNxt), 64},
		{"copied_seq", unsafe.Offsetof(s.CopiedSeq), 68},
		{"rcv_wup", unsafe.Offsetof(s.RcvWup), 72},
		{"rcv_wnd", unsafe.Offsetof(s.RcvWnd), 76},
		{"snd_wnd", unsafe.Offsetof(s.SndWnd), 80},
		{"snd_nxt", unsafe.Offsetof(s.SndNxt), 84},
		{"write_seq", unsafe.Offsetof(s.WriteSeq), 88},
		{"lrcvtime", unsafe.Offsetof(s.LrcvTime), 92},
		{"chrono_start", unsafe.Offsetof(s.ChronoStart), 96},
		{"chrono_rwnd", unsafe.Offsetof(s.ChronoRwnd), 100},
		{"state", unsafe.Offsetof(s.State), 104},
		{"chrono_type", unsafe.Offsetof(s.ChronoType), 105},
	} {
		if f.got != f.want {
			t.Errorf("NetSock's %s at %d, the program's at %d", f.name, f.got, f.want)
		}
	}
}
