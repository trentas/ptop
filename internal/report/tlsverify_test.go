package report

import (
	"testing"

	"github.com/trentas/ptop/pkg/collector"
	pb "github.com/trentas/ptop/pkg/streampb"
)

func TestTLSVerification(t *testing.T) {
	site := func(f string, n uint64) *pb.TlsVerificationSite {
		return &pb.TlsVerificationSite{Count: n, CallSite: &pb.StackFrame{Func: f}}
	}
	reading := func(a, asked, b, c, old uint64) *pb.TlsVerification {
		row := func(remote string, checked, custom bool, n uint64) *pb.TlsVerificationRow {
			return &pb.TlsVerificationRow{Count: n, Library: pb.TlsLibrary_TLS_LIBRARY_GO, Checked: checked, CustomCheck: custom, Remote: remote}
		}
		one := row("1.1.1.1:443", false, false, a)
		one.ResultRead, one.StackCopies, one.Sites = asked, a, []*pb.TlsVerificationSite{site("late", a/4), site("early", a-a/4), site("before", 2)}
		return &pb.TlsVerification{Go: true, Handshakes: a + b + c + old, NotRead: a, Pending: 1, Rows: []*pb.TlsVerificationRow{
			one, row("2.2.2.2:443", true, false, b), row("1.1.1.1:443", false, true, c), row("3.3.3.3:443", false, false, old)}}
	}
	evs := []*pb.Event{ev(0, reading(8, 1, 100, 1, 9)), ev(2, reading(48, 11, 900, 4, 9))}
	r := build(t, Config{TopN: 2}, probes(collector.SubsystemTLSVerify), evs...).GetTlsVerification()
	v := r.GetVerification()
	if r.GetReadings() != 2 || r.GetSpanMs() != 2000 || !v.GetGo() || v.GetHandshakes() != 843 || v.GetNotRead() != 40 || v.GetPending() != 1 {
		t.Errorf("totals: %v", r)
	}
	// The ones that verify nothing come first, few as they are, and the totals of
	// those are over every row.
	if len(v.Rows) != 2 || v.Rows[0].Count != 40 || v.Rows[0].ResultRead != 10 || v.Rows[0].StackCopies != 40 || v.Rows[1].Count != 3 || !v.Rows[1].CustomCheck ||
		r.GetOmittedRows() != 1 || r.GetOmittedHandshakes() != 800 {
		t.Errorf("rows: %v, omitted %d with %d", v.Rows, r.GetOmittedRows(), r.GetOmittedHandshakes())
	}
	if s := v.Rows[0].Sites; len(s) != 2 || s[0].Count != 30 || s[0].GetCallSite().GetFunc() != "early" || s[1].Count != 10 {
		t.Errorf("sites: %v", s)
	}
	if r.GetUnchecked() != 43 || r.GetUncheckedNoCustom() != 30 {
		t.Errorf("%d unchecked, %d with no check known", r.GetUnchecked(), r.GetUncheckedNoCustom())
	}
	blind := &pb.ProbeInfo{Name: collector.SubsystemTLSVerify, State: pb.ProbeState_PROBE_STATE_FAILED}
	if got := build(t, Config{}, probes(collector.SubsystemTLSVerify), append(evs, ev(3, blind))...).GetTlsVerification(); got != nil {
		t.Errorf("a failed probe kept its section: %v", got)
	}
}
