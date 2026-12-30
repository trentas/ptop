package report

import (
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	pb "github.com/trentas/ptop/pkg/streampb"
)

// Each count is the window's own, and what a peer list left out is said.
func TestPacketDropsOverTheWindow(t *testing.T) {
	const sent, nobody = pb.PacketDropRole_PACKET_DROP_ROLE_SENT, pb.PacketDropRole_PACKET_DROP_ROLE_UNATTRIBUTED
	reading := func(a, b, more, freed uint64, estimated *uint64) *pb.PacketDrops {
		return &pb.PacketDrops{Lost: 5 + more, Rows: []*pb.PacketDropRow{
			{Role: sent, Reason: "no_socket", Function: "tcp_v4_rcv", Protocol: "tcp", Count: a + b + 2, Estimated: estimated, PeerUnknown: 2, Peers: []*pb.PacketDropPeer{
				{Address: "10.0.0.1", Port: 80, Count: a}, {Address: "10.0.0.2", Port: 80, Count: b}}},
			{Role: nobody, Reason: "not_specified", Freed: true, Count: freed},
			{Role: nobody, Reason: "ip_inhdr", Count: 4},
		}}
	}
	var a dropsAgg
	if a.report(1) != nil {
		t.Fatal("a report of no reading")
	}
	at := time.Unix(1000, 0)
	a.add(at.UnixNano(), reading(10, 1, 0, 7, nil))
	a.add(at.Add(2*time.Second).UnixNano(), reading(13, 9, 3, 9, proto.Uint64(24+30)))
	got := a.report(1)
	want := &pb.PacketDropsReport{Readings: 2, SpanMs: 2000, Drops: &pb.PacketDrops{Lost: 3, Rows: []*pb.PacketDropRow{
		{Role: sent, Reason: "no_socket", Function: "tcp_v4_rcv", Protocol: "tcp", Count: 11, Estimated: proto.Uint64(41), TotalPeers: 2, OmittedPeerDrops: 3,
			Peers: []*pb.PacketDropPeer{{Address: "10.0.0.2", Port: 80, Count: 8}}},
		{Role: nobody, Reason: "not_specified", Freed: true, Count: 2},
	}}}
	if !proto.Equal(got, want) {
		t.Errorf("got  %v\nwant %v", got, want)
	}
}
