package report

import (
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/trentas/ptop/pkg/collector"
	pb "github.com/trentas/ptop/pkg/streampb"
)

// The readings are cumulative: the report is the last less the first. The suites
// are over every row, also those the list leaves out (#215).
func TestTLSHandshakesOverTheSpan(t *testing.T) {
	param := func(id uint32, name string) *pb.TlsParam { return &pb.TlsParam{Id: id, Name: name} }
	row := func(remote string, version uint32, outcome pb.TlsOutcome, n uint64) *pb.TlsHandshakeRow {
		return &pb.TlsHandshakeRow{Role: pb.TlsRole_TLS_ROLE_CLIENT, Remote: remote, Outcome: outcome,
			Version: param(version, "v"), Cipher: param(1, "c"), Count: n}
	}
	ok, alert := pb.TlsOutcome_TLS_OUTCOME_NEGOTIATED, pb.TlsOutcome_TLS_OUTCOME_ALERT
	reading := func(a, b, c, d, old uint64) *pb.TlsHandshakes {
		return &pb.TlsHandshakes{Handshakes: a + b + c + d + old, Pending: 1, NotSeen: a, RingLost: proto.Uint64(a), PlaintextHttpPrivate: b,
			PlaintextHttp: []*pb.PlaintextHttp{{Remote: "8.8.8.8:80", Connections: b}, {Remote: "9.9.9.9:80", Connections: 7}},
			Rows: []*pb.TlsHandshakeRow{row("1.1.1.1:443", 0x304, ok, a), row("2.2.2.2:443", 0x304, ok, b),
				row("3.3.3.3:443", 0x301, ok, c), row("1.1.1.1:443", 0x304, alert, d), row("4.4.4.4:443", 0x304, ok, old)}}
	}
	r := build(t, Config{TopN: 2}, probes(collector.SubsystemTLSMeta), ev(0, reading(5, 3, 1, 1, 9)), ev(2, reading(105, 53, 3, 11, 9))).GetTlsHandshakes()
	h := r.GetHandshakes()
	if r.GetReadings() != 2 || r.GetSpanMs() != 2000 || h.GetHandshakes() != 162 || h.GetPending() != 1 || h.GetNotSeen() != 100 || h.GetRingLost() != 100 || h.GetPlaintextHttpPrivate() != 50 {
		t.Errorf("totals: %v", r)
	}
	if len(h.Rows) != 2 || h.Rows[0].Count != 100 || h.Rows[1].Count != 50 || r.GetOmittedRows() != 2 || r.GetOmittedHandshakes() != 12 {
		t.Errorf("rows: %v, omitted %d with %d", h.Rows, r.GetOmittedRows(), r.GetOmittedHandshakes())
	}
	if len(h.PlaintextHttp) != 1 || h.PlaintextHttp[0].Connections != 50 {
		t.Errorf("http: %v", h.PlaintextHttp)
	}
	// TLS 1.0 is below the cut, and in the suites; the alert negotiated nothing.
	if s := r.GetSuites(); len(s) != 2 || s[0].Count != 150 || s[0].GetVersion().GetId() != 0x304 || s[1].Count != 2 || s[1].GetVersion().GetId() != 0x301 {
		t.Errorf("suites: %v", s)
	}
	// The ring's losses were not read at the start: their growth is unknown.
	first := reading(5, 3, 1, 1, 9)
	first.RingLost = nil
	if h := build(t, Config{}, probes(collector.SubsystemTLSMeta), ev(0, first), ev(1, reading(6, 3, 1, 1, 9))).GetTlsHandshakes().GetHandshakes(); h.RingLost != nil {
		t.Errorf("ring_lost %d, want absent", h.GetRingLost())
	}
	blind := &pb.ProbeInfo{Name: collector.SubsystemTLSMeta, State: pb.ProbeState_PROBE_STATE_FAILED}
	if got := build(t, Config{}, probes(collector.SubsystemTLSMeta), ev(0, first), ev(1, reading(6, 3, 1, 1, 9)), ev(2, blind)).GetTlsHandshakes(); got != nil {
		t.Errorf("a failed probe kept its section: %v", got)
	}
}
