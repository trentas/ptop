package report

import (
	"fmt"

	"google.golang.org/protobuf/proto"

	pb "github.com/trentas/ptop/pkg/streampb"
)

// ─── TLS handshakes (#215) ──────────────────────────────────────────────────

// tlsMetaAgg differences the cumulative TlsHandshakes readings.
type tlsMetaAgg struct {
	span     span
	last     *pb.TlsHandshakes
	totals   [5]mono
	ring     mono
	ringBase bool // the baseline had it
	ringSeen bool
	rows     map[string]*tlsRowAgg
	http     map[string]*mono
}

type tlsRowAgg struct {
	row   *pb.TlsHandshakeRow
	count mono
}

// tlsRowKey is every field of a row but its count.
func tlsRowKey(r *pb.TlsHandshakeRow) string {
	return fmt.Sprintf("%d|%s|%d|%s|%d|%d|%d|%d|%d|%d|%s|%d|%t|%t|%d|%t", r.GetRole(), r.GetRemote(), r.GetLocalPort(), r.GetSni(),
		r.GetOutcome(), r.GetVersion().GetId(), r.GetCipher().GetId(), r.GetGroup().GetId(), r.GetDhBits(), r.GetSignature().GetId(),
		r.GetCertKey(), r.GetCertBits(), r.GetResumed(), r.GetEchOffered(), r.GetAlert().GetId(), r.GetAlertSent())
}

func (a *tlsMetaAgg) add(ts int64, h *pb.TlsHandshakes) {
	base := a.span.add(ts)
	a.last = h
	if a.rows == nil {
		a.rows, a.http = map[string]*tlsRowAgg{}, map[string]*mono{}
	}
	for i, v := range [...]uint64{h.GetHandshakes(), h.GetUntracked(), h.GetNotSeen(), h.GetPlaintextHttpPrivate(), h.GetPlaintextHttpUntracked()} {
		a.totals[i].see(v, base)
	}
	if h.RingLost != nil {
		if !a.ringSeen {
			a.ringBase = base
		}
		a.ring.see(h.GetRingLost(), !a.ringSeen)
		a.ringSeen = true
	}
	for _, r := range h.GetRows() {
		k := tlsRowKey(r)
		if a.rows[k] == nil {
			a.rows[k] = &tlsRowAgg{row: r}
		}
		a.rows[k].count.see(r.GetCount(), base)
	}
	for _, p := range h.GetPlaintextHttp() {
		if a.http[p.GetRemote()] == nil {
			a.http[p.GetRemote()] = &mono{}
		}
		a.http[p.GetRemote()].see(p.GetConnections(), base)
	}
}

func (a *tlsMetaAgg) report(n int) *pb.TlsHandshakesReport {
	if a.span.n == 0 {
		return nil
	}
	h := &pb.TlsHandshakes{
		Handshakes: a.totals[0].delta(), Untracked: a.totals[1].delta(), NotSeen: a.totals[2].delta(),
		PlaintextHttpPrivate: a.totals[3].delta(), PlaintextHttpUntracked: a.totals[4].delta(),
		Pending: a.last.GetPending(),
	}
	// Known at both ends, or the difference is of another span.
	if a.ringBase && a.last.RingLost != nil {
		lost := a.ring.delta()
		h.RingLost = &lost
	}
	r := &pb.TlsHandshakesReport{Readings: a.span.n, SpanMs: a.span.ms(), Handshakes: h}

	var rows []*pb.TlsHandshakeRow
	suites := map[string]*pb.TlsSuite{}
	for _, x := range a.rows {
		c := x.count.delta()
		if c == 0 {
			continue
		}
		row := proto.Clone(x.row).(*pb.TlsHandshakeRow)
		row.Count = c
		rows = append(rows, row)
		if row.GetOutcome() != pb.TlsOutcome_TLS_OUTCOME_NEGOTIATED {
			continue
		}
		k := fmt.Sprint(row.GetRole(), row.GetVersion().GetId(), row.GetCipher().GetId(), row.GetGroup().GetId())
		if suites[k] == nil {
			suites[k] = &pb.TlsSuite{Role: row.Role, Version: row.Version, Cipher: row.Cipher, Group: row.Group}
		}
		suites[k].Count += c
	}
	top, rest := ranked(rows, n, func(x *pb.TlsHandshakeRow) float64 { return float64(x.Count) }, tlsRowKey)
	h.Rows, r.OmittedRows = top, uint32(len(rest))
	for _, x := range rest {
		r.OmittedHandshakes += x.Count
	}
	var http []*pb.PlaintextHttp
	for remote, m := range a.http {
		if c := m.delta(); c > 0 {
			http = append(http, &pb.PlaintextHttp{Remote: remote, Connections: c})
		}
	}
	topHTTP, restHTTP := ranked(http, n, func(x *pb.PlaintextHttp) float64 { return float64(x.Connections) },
		func(x *pb.PlaintextHttp) string { return x.Remote })
	h.PlaintextHttp, r.OmittedPlaintextHttp = topHTTP, uint32(len(restHTTP))
	var all []*pb.TlsSuite
	for _, s := range suites {
		all = append(all, s)
	}
	r.Suites, _ = ranked(all, len(all), func(x *pb.TlsSuite) float64 { return float64(x.Count) },
		func(x *pb.TlsSuite) string {
			return fmt.Sprint(x.GetRole(), x.GetVersion().GetId(), x.GetCipher().GetId(), x.GetGroup().GetId())
		})
	return r
}
