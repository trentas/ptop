package report

import (
	"testing"

	pb "github.com/trentas/ptop/pkg/streampb"
)

func TestDBStatementsReport(t *testing.T) {
	lock := func(n, ns uint64) *pb.DbStatementWait {
		return &pb.DbStatementWait{Name: "Lock", Source: pb.DbWaitSource_DB_WAIT_SOURCE_SERVER, Count: n, Ns: ns}
	}
	row := func(fp string, calls, ns uint64, w *pb.DbStatementWaits) *pb.DbStatement {
		return &pb.DbStatement{Fingerprint: fp, Template: "t-" + fp, Calls: calls, SumNs: ns, Latency: []uint64{calls, 0}, Waits: w}
	}
	var a dbStatementAgg
	if a.report(5) != nil {
		t.Error("a report of no reading")
	}
	a.add(1e9, &pb.DbStatements{Engine: "postgresql", TotalStatements: 2, NotRun: 3, Statements: []*pb.DbStatement{
		row("a", 10, 1000, &pb.DbStatementWaits{Calls: 10, SumNs: 1000, Waits: []*pb.DbStatementWait{lock(5, 500)}}), row("idle", 4, 9999, nil)}})
	a.add(3e9, &pb.DbStatements{Engine: "postgresql", TotalStatements: 4, NotRun: 5, WaitsOff: true, Statements: []*pb.DbStatement{
		row("a", 30, 5000, &pb.DbStatementWaits{Calls: 14, SumNs: 1400, Waits: []*pb.DbStatementWait{lock(6, 700)}}), row("idle", 4, 9999, nil), row("b", 7, 300, nil)}})
	r := a.report(1)
	d := r.GetStatements()
	if r.Readings != 2 || r.SpanMs != 2000 || r.TruncatedReadings != 1 || d.NotRun != 2 || !d.WaitsOff || d.TotalStatements != 2 || d.OmittedCalls != 7 || d.OmittedNs != 300 || len(d.Statements) != 1 {
		t.Fatalf("%v", r)
	}
	s := d.Statements[0]
	if s.Fingerprint != "a" || s.Calls != 20 || s.SumNs != 4000 || s.Latency[0] != 20 || s.Waits.Calls != 4 || s.Waits.SumNs != 400 || len(s.Waits.Waits) != 1 || s.Waits.Waits[0].Count != 1 || s.Waits.Waits[0].Ns != 200 {
		t.Errorf("%v", s)
	}
}
