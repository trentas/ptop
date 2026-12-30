package report

import (
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	pb "github.com/trentas/ptop/pkg/streampb"
)

func TestDbClientsOverTheWindow(t *testing.T) {
	const protocol, port = pb.DbDetectedBy_DB_DETECTED_BY_PROTOCOL, pb.DbDetectedBy_DB_DETECTED_BY_PORT
	reading := func(by pb.DbDetectedBy, a, early, b uint64, waiting uint32) *pb.DbClients {
		return &pb.DbClients{TotalPeers: 3, LostConnections: a, Peers: []*pb.DbClientPeer{
			{Address: "10.0.0.1", Port: 5432, Kind: "postgresql", DetectedBy: by, Connections: 1, Open: 1, Waiting: waiting, LongestWaitNs: uint64(waiting) * 5,
				Exchanges: a, AnswerSumNs: a * 100, Answer: []uint64{0, a}, UnreadSumNs: a, Unread: []uint64{a, 0}, Overlapped: early + 1, Early: early, Pipelined: early > 0},
			{Address: "10.0.0.2", Port: 3306, Kind: "mysql", DetectedBy: port, Exchanges: b, Answer: []uint64{b, 0}, Unread: []uint64{b, 0}},
			{Address: "10.0.0.3", Port: 3306, Kind: "mysql", DetectedBy: port, Connections: 4, Open: 4, Exchanges: 9}, // idle throughout
		}}
	}
	var a dbClientAgg
	if a.report(1) != nil {
		t.Fatal("a report of no reading")
	}
	at := time.Unix(1000, 0)
	a.add(at.UnixNano(), reading(port, 10, 3, 1, 0))
	a.add(at.Add(2*time.Second).UnixNano(), reading(protocol, 15, 3, 3, 1))
	got := a.report(1)
	want := &pb.DbClientsReport{Readings: 2, SpanMs: 2000, Clients: &pb.DbClients{TotalPeers: 2, OmittedExchanges: 2, LostConnections: 5, Peers: []*pb.DbClientPeer{
		{Address: "10.0.0.1", Port: 5432, Kind: "postgresql", DetectedBy: protocol, Open: 1, Waiting: 1, LongestWaitNs: 5,
			Exchanges: 5, AnswerSumNs: 500, Answer: []uint64{0, 5}, UnreadSumNs: 5, Unread: []uint64{5, 0}},
	}}}
	if !proto.Equal(got, want) {
		t.Errorf("got  %v\nwant %v", got, want)
	}
}

// Nothing of a query can be in the event: its only text is where the server is, and what it is.
func TestDbClientsHasNoFieldForAPayload(t *testing.T) {
	text := map[protoreflect.FullName]bool{"ptop.v1.DbClientPeer.address": true, "ptop.v1.DbClientPeer.kind": true}
	seen := 0
	var walk func(protoreflect.MessageDescriptor)
	walk = func(m protoreflect.MessageDescriptor) {
		for i := range m.Fields().Len() {
			f := m.Fields().Get(i)
			switch f.Kind() {
			case protoreflect.BytesKind:
				t.Errorf("%s has bytes", f.FullName())
			case protoreflect.StringKind:
				if seen++; !text[f.FullName()] {
					t.Errorf("%s is a text", f.FullName())
				}
			case protoreflect.MessageKind:
				walk(f.Message())
			}
		}
	}
	walk((&pb.DbClientsReport{}).ProtoReflect().Descriptor())
	if seen != len(text) {
		t.Errorf("%d texts, want %d", seen, len(text))
	}
}
