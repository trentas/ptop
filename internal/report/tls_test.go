package report

import (
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/trentas/ptop/pkg/collector"
	pb "github.com/trentas/ptop/pkg/streampb"
)

func tlsDest(remote string, port uint32, dir pb.TlsDirection, calls, inspected, skipped uint64, counts ...uint64) *pb.TlsDestination {
	kind := pb.TlsDestinationKind_TLS_DESTINATION_KIND_REMOTE
	if remote == "" {
		kind = pb.TlsDestinationKind_TLS_DESTINATION_KIND_ACCEPTED
	}
	d := &pb.TlsDestination{Kind: kind, Remote: remote, LocalPort: port, Direction: dir,
		Calls: calls, BytesInspected: inspected, BytesSkipped: skipped}
	for i := 0; i+1 < len(counts); i += 2 {
		d.Counts = append(d.Counts, &pb.DataClassCount{DataClass: pb.DataClass(counts[i]), Count: counts[i+1]})
	}
	return d
}

const (
	cpf   = uint64(pb.DataClass_DATA_CLASS_CPF)
	email = uint64(pb.DataClass_DATA_CLASS_EMAIL)
	jwt   = uint64(pb.DataClass_DATA_CLASS_JWT)
	write = pb.TlsDirection_TLS_DIRECTION_WRITE
	read  = pb.TlsDirection_TLS_DIRECTION_READ
)

// Each destination's counts are its growth over the window: the baseline
// reading is subtracted, a destination first seen later started at zero, one
// with no call in the window is left out, and the lost calls are differenced
// too.
func TestTlsClassifyIsTheDifferenceFromTheBaseline(t *testing.T) {
	base := &pb.TlsClassification{ClassifiersVersion: 1,
		Destinations: []*pb.TlsDestination{
			tlsDest("203.0.113.7:443", 0, write, 10, 1000, 0, cpf, 5),
			tlsDest("198.51.100.9:443", 0, write, 3, 300, 0, email, 1), // quiet in the window
		},
		LostWriteCalls: proto.Uint64(2), LostWriteBytes: proto.Uint64(200), LostReadCalls: proto.Uint64(0), LostReadBytes: proto.Uint64(0)}
	last := &pb.TlsClassification{ClassifiersVersion: 1,
		Destinations: []*pb.TlsDestination{
			tlsDest("203.0.113.7:443", 0, write, 25, 2500, 900, cpf, 9, email, 4),
			tlsDest("198.51.100.9:443", 0, write, 3, 300, 0, email, 1),
			tlsDest("", 8443, read, 7, 700, 0, jwt, 7), // new in the window
		},
		LostWriteCalls: proto.Uint64(5), LostWriteBytes: proto.Uint64(500), LostReadCalls: proto.Uint64(1), LostReadBytes: proto.Uint64(40)}
	r := build(t, Config{TopN: 10}, probes(collector.SubsystemTLS), ev(0, base), ev(1, last)).GetTlsClassify()
	if r == nil {
		t.Fatal("no tls_classify section")
	}
	if r.GetReadings() != 2 || r.GetClassifiersVersion() != 1 || r.GetTotalDestinations() != 2 || r.GetOmittedDestinations() != 0 {
		t.Fatalf("readings %d version %d total %d omitted %d", r.GetReadings(), r.GetClassifiersVersion(), r.GetTotalDestinations(), r.GetOmittedDestinations())
	}
	// Ranked by values: the remote's 4 cpf + 4 email beat the listener's 7 jwt.
	d0, d1 := r.GetDestinations()[0], r.GetDestinations()[1]
	if d0.GetRemote() != "203.0.113.7:443" || d0.GetCalls() != 15 || d0.GetBytesInspected() != 1500 || d0.GetBytesSkipped() != 900 {
		t.Errorf("first row %v", d0)
	}
	if got := d0.GetCounts(); len(got) != 2 || got[0].GetCount() != 4 || got[1].GetCount() != 4 {
		t.Errorf("first row's counts %v, want cpf 4 and email 4", got)
	}
	if d1.GetLocalPort() != 8443 || d1.GetCalls() != 7 || d1.GetCounts()[0].GetCount() != 7 {
		t.Errorf("second row %v", d1)
	}
	totals := map[pb.DataClass]uint64{}
	for _, c := range r.GetTotals() {
		totals[c.GetDataClass()] = c.GetCount()
	}
	if totals[pb.DataClass_DATA_CLASS_CPF] != 4 || totals[pb.DataClass_DATA_CLASS_EMAIL] != 4 || totals[pb.DataClass_DATA_CLASS_JWT] != 7 || len(totals) != 3 {
		t.Errorf("totals %v", totals)
	}
	if r.GetBytesInspected() != 2200 || r.GetBytesSkipped() != 900 {
		t.Errorf("bytes %d inspected %d skipped", r.GetBytesInspected(), r.GetBytesSkipped())
	}
	if r.GetLostWriteCalls() != 3 || r.GetLostWriteBytes() != 300 || r.GetLostReadCalls() != 1 || r.GetLostReadBytes() != 40 {
		t.Errorf("lost %v", r)
	}
}

// Cut at top-N, the totals still count every row; and a baseline without
// the kernel's lost count leaves the lost fields absent, never 0.
func TestTlsClassifyCutAndLostUnknown(t *testing.T) {
	first := &pb.TlsClassification{ClassifiersVersion: 1}
	last := &pb.TlsClassification{ClassifiersVersion: 1}
	for i, n := range []uint64{1, 2, 3} {
		last.Destinations = append(last.Destinations, tlsDest("203.0.113."+string(rune('1'+i))+":443", 0, write, n, n, 0, cpf, n))
	}
	last.LostWriteCalls, last.LostWriteBytes, last.LostReadCalls, last.LostReadBytes = proto.Uint64(1), proto.Uint64(1), proto.Uint64(1), proto.Uint64(1)
	r := build(t, Config{TopN: 2}, probes(collector.SubsystemTLS), ev(0, first), ev(1, last)).GetTlsClassify()
	if len(r.GetDestinations()) != 2 || r.GetOmittedDestinations() != 1 || r.GetTotalDestinations() != 3 {
		t.Fatalf("rows %d omitted %d total %d", len(r.GetDestinations()), r.GetOmittedDestinations(), r.GetTotalDestinations())
	}
	if r.GetDestinations()[0].GetCalls() != 3 {
		t.Errorf("the busiest row is not first: %v", r.GetDestinations()[0])
	}
	if len(r.GetTotals()) != 1 || r.GetTotals()[0].GetCount() != 6 {
		t.Errorf("totals %v, want cpf 6 over all three", r.GetTotals())
	}
	if r.LostWriteCalls != nil {
		t.Errorf("lost %d, want absent: the baseline had no count", r.GetLostWriteCalls())
	}
}

// The section is absent when --tls-classify did not run, and taken back when
// the tls probe fails mid-window.
func TestTlsClassifyAbsentOrRetracted(t *testing.T) {
	if r := build(t, Config{}, probes(collector.SubsystemCPU)); r.GetTlsClassify() != nil {
		t.Errorf("a section with no reading: %v", r.GetTlsClassify())
	}
	reading := &pb.TlsClassification{ClassifiersVersion: 1,
		Destinations: []*pb.TlsDestination{tlsDest("203.0.113.7:443", 0, write, 1, 1, 0, cpf, 1)}}
	failed := &pb.ProbeInfo{Name: collector.SubsystemTLS, State: pb.ProbeState_PROBE_STATE_FAILED, Detail: collector.FilterBlindPrefix}
	r := build(t, Config{}, probes(collector.SubsystemTLS), ev(0, reading), ev(1, failed), ev(1.1, reading))
	if r.GetTlsClassify() != nil {
		t.Errorf("a failed probe kept its section: %v", r.GetTlsClassify())
	}
}
