package report

import (
	"fmt"

	pb "github.com/trentas/ptop/pkg/streampb"
)

// ─── TLS classification (#216) ─────────────────────────────────────────────

// tlsAgg differences --tls-classify's readings: each destination's growth
// from the baseline reading to the highest since. A reading carries every
// destination the collector holds, uncut, so a destination absent from the
// baseline started at zero.
type tlsAgg struct {
	span    span
	version uint32
	rows    map[tlsKey]*tlsRow
	// The ring's lost calls, known only when the baseline carried them.
	lostKnown bool
	lost      [4]mono // write calls, write bytes, read calls, read bytes
}

type tlsKey struct {
	kind   pb.TlsDestinationKind
	remote string
	port   uint32
	dir    pb.TlsDirection
}

type tlsRow struct {
	calls, inspected, skipped mono
	classes                   map[pb.DataClass]*mono
}

func (a *tlsAgg) add(ts int64, c *pb.TlsClassification) {
	baseline := a.span.add(ts)
	a.version = c.GetClassifiersVersion()
	if a.rows == nil {
		a.rows = make(map[tlsKey]*tlsRow)
	}
	for _, d := range c.GetDestinations() {
		k := tlsKey{d.GetKind(), d.GetRemote(), d.GetLocalPort(), d.GetDirection()}
		r := a.rows[k]
		if r == nil {
			r = &tlsRow{classes: make(map[pb.DataClass]*mono)}
			a.rows[k] = r
		}
		r.calls.see(d.GetCalls(), baseline)
		r.inspected.see(d.GetBytesInspected(), baseline)
		r.skipped.see(d.GetBytesSkipped(), baseline)
		for _, cc := range d.GetCounts() {
			m := r.classes[cc.GetDataClass()]
			if m == nil {
				m = &mono{}
				r.classes[cc.GetDataClass()] = m
			}
			m.see(cc.GetCount(), baseline)
		}
	}
	if c.LostWriteCalls == nil {
		return
	}
	if baseline {
		a.lostKnown = true
	}
	for i, v := range [4]uint64{c.GetLostWriteCalls(), c.GetLostWriteBytes(), c.GetLostReadCalls(), c.GetLostReadBytes()} {
		a.lost[i].see(v, baseline)
	}
}

func (a *tlsAgg) report(n int) *pb.TlsClassifyReport {
	if a.span.n == 0 {
		return nil
	}
	r := &pb.TlsClassifyReport{Readings: a.span.n, ClassifiersVersion: a.version}
	type row struct {
		d      *pb.TlsDestination
		values uint64
	}
	var rows []row
	totals := map[pb.DataClass]uint64{}
	for k, x := range a.rows {
		calls := x.calls.delta()
		if calls == 0 {
			continue // nothing in the window
		}
		d := &pb.TlsDestination{
			Kind:           k.kind,
			Remote:         k.remote,
			LocalPort:      k.port,
			Direction:      k.dir,
			Calls:          calls,
			BytesInspected: x.inspected.delta(),
			BytesSkipped:   x.skipped.delta(),
		}
		var values uint64
		for c := range pb.DataClass_name {
			m := x.classes[pb.DataClass(c)]
			if m == nil || m.delta() == 0 {
				continue
			}
			d.Counts = append(d.Counts, &pb.DataClassCount{DataClass: pb.DataClass(c), Count: m.delta()})
			values += m.delta()
			totals[pb.DataClass(c)] += m.delta()
		}
		sortClassCounts(d.Counts)
		r.BytesInspected += d.BytesInspected
		r.BytesSkipped += d.BytesSkipped
		rows = append(rows, row{d, values})
	}
	r.TotalDestinations = uint32(len(rows))
	top, rest := ranked(rows, n,
		func(x row) float64 { return float64(x.values)*1e12 + float64(x.d.BytesInspected) },
		func(x row) string {
			return fmt.Sprintf("%d|%s|%05d|%d", x.d.Kind, x.d.Remote, x.d.LocalPort, x.d.Direction)
		})
	for _, x := range top {
		r.Destinations = append(r.Destinations, x.d)
	}
	r.OmittedDestinations = uint32(len(rest))
	for c := range pb.DataClass_name {
		if v := totals[pb.DataClass(c)]; v > 0 {
			r.Totals = append(r.Totals, &pb.DataClassCount{DataClass: pb.DataClass(c), Count: v})
		}
	}
	sortClassCounts(r.Totals)
	if a.lostKnown {
		r.LostWriteCalls = new(a.lost[0].delta())
		r.LostWriteBytes = new(a.lost[1].delta())
		r.LostReadCalls = new(a.lost[2].delta())
		r.LostReadBytes = new(a.lost[3].delta())
	}
	return r
}

// sortClassCounts orders a destination's classes by the enum, so a report
// reads the same however its maps were iterated.
func sortClassCounts(c []*pb.DataClassCount) {
	for i := 1; i < len(c); i++ {
		for j := i; j > 0 && c[j].DataClass < c[j-1].DataClass; j-- {
			c[j], c[j-1] = c[j-1], c[j]
		}
	}
}
