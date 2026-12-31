package report

import (
	pb "github.com/trentas/ptop/pkg/streampb"
)

// ─── The statements a database server ran (#213) ────────────────────────────

// dbStatementAgg differences the cumulative DbStatements readings: the last less the first.
type dbStatementAgg struct {
	span      span
	last      *pb.DbStatements
	counts    [8]mono
	rows      map[string]*dbStatementRow // by fingerprint
	truncated uint32
}

type dbStatementRow struct {
	last    *pb.DbStatement
	counts  [6]mono // calls, sum; and of the waits: calls, sum, run queue, unclassed
	latency []mono
	waits   map[dbWaitName]*[2]mono
}

type dbWaitName struct {
	name   string
	source pb.DbWaitSource
}

func (a *dbStatementAgg) add(ts int64, d *pb.DbStatements) {
	base := a.span.add(ts)
	a.last = d
	if a.rows == nil {
		a.rows = map[string]*dbStatementRow{}
	}
	for i, v := range [...]uint64{d.OverflowCalls, d.UnnamedCalls, d.UnnamedNs, d.NotRun, d.Unfinished, d.RingLost, d.ThreadsFull, d.SkippedRuns} {
		a.counts[i].see(v, base)
	}
	for _, s := range d.Statements {
		r := a.rows[s.Fingerprint]
		if r == nil {
			r = &dbStatementRow{waits: map[dbWaitName]*[2]mono{}}
			a.rows[s.Fingerprint] = r
		}
		r.last = s
		w := s.GetWaits()
		for i, v := range [...]uint64{s.Calls, s.SumNs, w.GetCalls(), w.GetSumNs(), w.GetRunqNs(), w.GetUnclassedWaits()} {
			r.counts[i].see(v, base)
		}
		seeAll(&r.latency, s.Latency, base)
		for _, x := range w.GetWaits() {
			k := dbWaitName{x.Name, x.Source}
			if r.waits[k] == nil {
				r.waits[k] = &[2]mono{}
			}
			r.waits[k][0].see(x.Count, base)
			r.waits[k][1].see(x.Ns, base)
		}
	}
	if int(d.TotalStatements) > len(d.Statements) {
		a.truncated++
	}
}

func (a *dbStatementAgg) report(n int) *pb.DbStatementsReport {
	if a.span.n == 0 {
		return nil
	}
	c := func(i int) uint64 { return a.counts[i].delta() }
	out := &pb.DbStatements{Engine: a.last.Engine, Version: a.last.Version, ChildProcesses: a.last.ChildProcesses, WaitsOff: a.last.WaitsOff,
		OverflowCalls: c(0), UnnamedCalls: c(1), UnnamedNs: c(2), NotRun: c(3), Unfinished: c(4), RingLost: c(5), ThreadsFull: c(6), SkippedRuns: c(7)}
	var rows []*pb.DbStatement
	for fp, r := range a.rows {
		c := func(i int) uint64 { return r.counts[i].delta() }
		if c(0) == 0 {
			continue // none in the span
		}
		s := &pb.DbStatement{Fingerprint: fp, Template: r.last.Template, TextCut: r.last.TextCut, Calls: c(0), SumNs: c(1), MaxNs: r.last.MaxNs, Latency: deltas(r.latency)}
		if c(2) > 0 {
			s.Waits = &pb.DbStatementWaits{Calls: c(2), SumNs: c(3), RunqNs: c(4), UnclassedWaits: c(5)}
			for k, w := range r.waits {
				if w[0].delta() > 0 {
					s.Waits.Waits = append(s.Waits.Waits, &pb.DbStatementWait{Name: k.name, Source: k.source, Count: w[0].delta(), Ns: w[1].delta()})
				}
			}
			s.Waits.Waits, _ = ranked(s.Waits.Waits, len(s.Waits.Waits), func(x *pb.DbStatementWait) float64 { return float64(x.Ns) },
				func(x *pb.DbStatementWait) string { return x.Source.String() + x.Name })
		}
		rows = append(rows, s)
	}
	out.TotalStatements = uint32(len(rows))
	var rest []*pb.DbStatement
	out.Statements, rest = ranked(rows, n, func(x *pb.DbStatement) float64 { return float64(x.SumNs) }, func(x *pb.DbStatement) string { return x.Fingerprint })
	for _, s := range rest {
		out.OmittedCalls += s.Calls
		out.OmittedNs += s.SumNs
	}
	return &pb.DbStatementsReport{Readings: a.span.n, SpanMs: a.span.ms(), Statements: out, TruncatedReadings: a.truncated}
}
