package collector

import (
	"fmt"
	"net/netip"
	"reflect"
	"testing"

	"github.com/trentas/ptop/internal/bpf"
)

func TestDropsSeed(t *testing.T) {
	v4 := func(a, b, c, d byte) (out [16]byte) { copy(out[:], []byte{a, b, c, d}); return }
	mapped := netip.MustParseAddr("::ffff:10.0.0.9").As16()
	conns, ports := dropsSeed([]SocketInfo{
		{Family: "TCP", AF: 10, SPort: 80, DAddr: mapped, DPort: 4000, StateNum: 1}, // accepted, by an IPv6 listener
		{Family: "TCP", AF: 10, SPort: 80, StateNum: tcpStateLISTEN},
		{Family: "TCP", AF: 2, SPort: 5000, DAddr: v4(10, 0, 0, 1), DPort: 443, StateNum: 1},
		{Family: "TCP", AF: 2, SPort: 5001, StateNum: 7}, // bound, and connected to nobody
		{Family: "UDP", AF: 2, SPort: 53},
		{Family: "UDP", AF: 2, SPort: 6000, DAddr: v4(10, 0, 0, 2), DPort: 53},
		{Family: "UDP", AF: 2},
	})
	wantConns := []bpf.DropsConn{
		{Peer: netip.MustParseAddr("10.0.0.9"), Port: 80, PeerPort: 4000, Accepted: true},
		{Peer: netip.MustParseAddr("10.0.0.1"), Port: 5000, PeerPort: 443},
	}
	wantPorts := []bpf.DropsPort{{Port: 80}, {Port: 53, UDP: true}, {Port: 6000, UDP: true, Ephemeral: true}}
	if !reflect.DeepEqual(conns, wantConns) || !reflect.DeepEqual(ports, wantPorts) {
		t.Errorf("got %+v, %+v", conns, ports)
	}
}

func TestLocalAddresses(t *testing.T) {
	const trie = `Main:
  +-- 0.0.0.0/0 3 0 5
     |-- 0.0.0.0
        /0 universe UNICAST
     +-- 10.1.0.0/24 2 0 2
        |-- 10.1.0.0
           /24 link UNICAST
        |-- 10.1.0.7
           /32 host LOCAL
        |-- 10.1.0.255
           /32 link BROADCAST
     |-- 127.0.0.1
        /32 host LOCAL
Local:
        |-- 10.1.0.7
           /32 host LOCAL
`
	const inet6 = "00000000000000000000000000000001 01 80 10 80       lo\n" +
		"fd000000000000000000000000000007 02 40 00 80     eth0\nfe800000000000000000000000000001 02 40 20 80     eth0\n"
	if got := fmt.Sprint(localAddresses(trie, inet6)); got != "[10.1.0.7 fd00::7]" {
		t.Error(got)
	}
}
