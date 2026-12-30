package collector

import (
	"net/netip"
	"reflect"
	"testing"

	"github.com/trentas/ptop/internal/bpf"
)

func TestPacketDropsByReason(t *testing.T) {
	a, b := netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.0.0.2")
	const ip, udp = 0x0800, 17
	in := []bpf.TargetDrop{
		{Freed: true, Role: bpf.DropFor, Reason: "queue_purge", Protocol: ip, Transport: 6, Count: 90, Estimated: 90},
		{Role: bpf.DropNobody, Reason: "ip_inhdr", Protocol: 0x88cc, Count: 1, Estimated: 1},
		{Role: bpf.DropFrom, Reason: "no_socket", Function: "f", Protocol: ip, Transport: udp, Peer: a, Port: 53, Count: 3, Estimated: 3},
		{Role: bpf.DropFrom, Reason: "no_socket", Function: "f", Protocol: ip, Transport: udp, Peer: b, Port: 53, Count: 4, Estimated: 64},
		{Role: bpf.DropFrom, Reason: "no_socket", Function: "f", Protocol: ip, Transport: udp, PeerLeft: true, Count: 2, Estimated: 2},
		// The same reason, for the target: another line.
		{Role: bpf.DropFor, Reason: "no_socket", Function: "f", Protocol: ip, Transport: udp, Peer: a, Port: 53, OwnPort: true, Count: 5, Estimated: 5},
		// A number the kernel's types do not name stays one.
		{Role: bpf.DropFor, Reason: "173", Protocol: ip, Transport: udp, Peer: a, Count: 2, Estimated: 2},
	}
	got := packetDrops(in, bpf.DropsCounts{Lost: [2]uint64{1, 2}, LeftOut: [2]uint64{3, 4}, Claims: 5, Skipped: 6}, 1)
	want := PacketDrops{Lost: 1, FreedLost: 2, LeftOut: 3, FreedLeftOut: 4, UntrackedSockets: 5, SkippedRuns: 6, Rows: []PacketDropRow{
		{Role: PacketDropSent, Reason: "no_socket", Function: "f", Protocol: "udp", Count: 9, Estimated: 69, TotalPeers: 2, OmittedPeerDrops: 3, PeerUnknown: 2,
			Peers: []PacketDropPeer{{Address: "10.0.0.2", Port: 53, Count: 4, Estimated: 64}}},
		{Role: PacketDropReceived, Reason: "no_socket", Function: "f", Protocol: "udp", Count: 5, Estimated: 5, TotalPeers: 1,
			Peers: []PacketDropPeer{{Address: "10.0.0.1", Port: 53, OwnPort: true, Count: 5, Estimated: 5}}},
		{Role: PacketDropReceived, Reason: "173", Protocol: "udp", Count: 2, Estimated: 2, TotalPeers: 1,
			Peers: []PacketDropPeer{{Address: "10.0.0.1", Count: 2, Estimated: 2}}},
		{Role: PacketDropUnattributed, Reason: "ip_inhdr", Protocol: "0x88cc", Count: 1, Estimated: 1},
		{Role: PacketDropReceived, Freed: true, Reason: "queue_purge", Protocol: "tcp", Count: 90, Estimated: 90},
	}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
}
