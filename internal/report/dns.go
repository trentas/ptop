package report

import (
	"fmt"
	"sort"

	pb "github.com/trentas/ptop/pkg/streampb"
)

// ─── DNS (#237) ─────────────────────────────────────────────────────────────

// dnsAgg differences the cumulative Dns readings: the last less the first.
type dnsAgg struct {
	span      span
	last      *pb.Dns
	totals    [10]mono
	ring      [2]mono // lost, encrypted
	ringBase  bool    // the baseline had them
	ringSeen  bool
	gaps      []mono
	rows      map[string]*dnsRowAgg
	names     map[pb.DnsOutcome]map[string]*[2]mono // count, search_path
	omitted   map[pb.DnsOutcome]*mono
	search    map[string]*dnsSearchAgg
	overflow  map[pb.DnsOutcome]bool
	truncated uint32
	asked     map[string]*[2]mono // count, answered (#217)
	zones     map[string]*dnsZoneAgg
	past      [2]mono // queries of the names, and of the zones, not listed
}

type dnsZoneAgg struct {
	queries, fresh, untold, bytes, entropy mono
	longest                                uint32
}

type dnsRowAgg struct {
	row                             *pb.DnsRow
	count, search, latCount, latSum mono
	buckets                         []mono
}

type dnsSearchAgg struct {
	lookups, expansions mono
	buckets             []mono
}

func seeAll(h *[]mono, vs []uint64, base bool) {
	for len(*h) < len(vs) {
		*h = append(*h, mono{})
	}
	for i, v := range vs {
		(*h)[i].see(v, base)
	}
}

func deltas(h []mono) []uint64 {
	var out []uint64
	for i := range h {
		out = append(out, h[i].delta())
	}
	return out
}

func (a *dnsAgg) add(ts int64, d *pb.Dns) {
	base := a.span.add(ts)
	a.last = d
	if a.rows == nil {
		a.rows = map[string]*dnsRowAgg{}
		a.names = map[pb.DnsOutcome]map[string]*[2]mono{}
		a.omitted = map[pb.DnsOutcome]*mono{}
		a.search = map[string]*dnsSearchAgg{}
		a.overflow = map[pb.DnsOutcome]bool{}
		a.asked, a.zones = map[string]*[2]mono{}, map[string]*dnsZoneAgg{}
	}
	for i, v := range [...]uint64{d.GetQueries(), d.GetTcpQueries(), d.GetUntracked(), d.GetRetransmits(),
		d.GetRetransmitGapSumNs(), d.GetLateAnswers(), d.GetUnmatched(), d.GetUnread()} {
		a.totals[i].see(v, base)
	}
	if d.RingLost != nil {
		first := !a.ringSeen
		a.ringSeen = true
		if first {
			a.ringBase = base
		}
		a.ring[0].see(d.GetRingLost(), first)
		a.ring[1].see(d.GetEncryptedSends(), first)
	}
	seeAll(&a.gaps, d.GetRetransmitGaps(), base)
	for _, r := range d.GetRows() {
		k := fmt.Sprintf("%s\x00%s\x00%d\x00%s", r.GetResolver(), r.GetQtype(), r.GetOutcome(), r.GetDetail())
		row := a.rows[k]
		if row == nil {
			row = &dnsRowAgg{}
			a.rows[k] = row
		}
		row.row = r
		row.count.see(r.GetCount(), base)
		row.search.see(r.GetSearchPath(), base)
		row.latCount.see(r.GetLatencyCount(), base)
		row.latSum.see(r.GetLatencySumNs(), base)
		seeAll(&row.buckets, r.GetLatencyBuckets(), base)
	}
	cut := false
	for _, f := range d.GetFailures() {
		names := a.names[f.GetOutcome()]
		if names == nil {
			names = map[string]*[2]mono{}
			a.names[f.GetOutcome()] = names
			a.omitted[f.GetOutcome()] = &mono{}
		}
		for _, n := range f.GetNames() {
			m := names[n.GetName()]
			if m == nil {
				m = &[2]mono{}
				names[n.GetName()] = m
			}
			m[0].see(n.GetCount(), base)
			m[1].see(n.GetSearchPath(), base)
		}
		cut = cut || f.GetOmittedQueries() > 0
		a.overflow[f.GetOutcome()] = f.GetOverflowed()
		a.omitted[f.GetOutcome()].see(f.GetOmittedQueries(), base)
	}
	for _, n := range d.GetNames() {
		m := a.asked[n.GetName()]
		if m == nil {
			m = &[2]mono{}
			a.asked[n.GetName()] = m
		}
		m[0].see(n.GetCount(), base)
		m[1].see(n.GetAnswered(), base)
	}
	for _, z := range d.GetZones() {
		m := a.zones[z.GetZone()]
		if m == nil {
			m = &dnsZoneAgg{}
			a.zones[z.GetZone()] = m
		}
		m.queries.see(z.GetQueries(), base)
		m.fresh.see(z.GetNewNames(), base)
		m.untold.see(z.GetUntoldQueries(), base)
		m.bytes.see(z.GetSubdomainBytes(), base)
		m.entropy.see(z.GetEntropyMillibits(), base)
		m.longest = z.GetLongestSubdomain()
	}
	a.past[0].see(d.GetOmittedNameQueries(), base)
	a.past[1].see(d.GetOmittedZoneQueries(), base)
	cut = cut || d.GetOmittedNameQueries() > 0 || d.GetOmittedZoneQueries() > 0
	if cut {
		a.truncated++
	}
	for _, s := range d.GetSearch() {
		m := a.search[s.GetQtype()]
		if m == nil {
			m = &dnsSearchAgg{}
			a.search[s.GetQtype()] = m
		}
		m.lookups.see(s.GetLookups(), base)
		m.expansions.see(s.GetExpansions(), base)
		seeAll(&m.buckets, s.GetBuckets(), base)
	}
}

// whatWasAsked is the names and the zones of the span (#217).
func (a *dnsAgg) whatWasAsked(d *pb.Dns, n int) {
	var names []*pb.DnsAsked
	for name, m := range a.asked {
		if c := m[0].delta(); c > 0 {
			names = append(names, &pb.DnsAsked{Name: name, Count: c, Answered: min(m[1].delta(), c)})
		}
	}
	d.TotalNames, d.NamesOverflowed = uint32(len(names)), a.last.GetNamesOverflowed()
	d.OmittedNameQueries = a.past[0].delta()
	top, rest := ranked(names, n, func(x *pb.DnsAsked) float64 { return float64(x.Count) },
		func(x *pb.DnsAsked) string { return x.Name })
	d.Names = top
	for _, x := range rest {
		d.OmittedNameQueries += x.Count
	}
	var zones []*pb.DnsZone
	for zone, m := range a.zones {
		if q := m.queries.delta(); q > 0 {
			zones = append(zones, &pb.DnsZone{Zone: zone, Queries: q, NewNames: m.fresh.delta(),
				UntoldQueries: m.untold.delta(), SubdomainBytes: m.bytes.delta(),
				LongestSubdomain: m.longest, EntropyMillibits: m.entropy.delta()})
		}
	}
	d.TotalZones, d.ZonesOverflowed = uint32(len(zones)), a.last.GetZonesOverflowed()
	d.OmittedZoneQueries = a.past[1].delta()
	ztop, zrest := ranked(zones, n, func(x *pb.DnsZone) float64 { return float64(x.NewNames)*1e9 + float64(x.Queries) },
		func(x *pb.DnsZone) string { return x.Zone })
	d.Zones = ztop
	for _, x := range zrest {
		d.OmittedZoneQueries += x.Queries
	}
}

func (a *dnsAgg) report(n int) *pb.DnsReport {
	if a.span.n == 0 {
		return nil
	}
	t := func(i int) uint64 { return a.totals[i].delta() }
	d := &pb.Dns{
		TimeoutNs: a.last.GetTimeoutNs(), Pending: a.last.GetPending(),
		Queries: t(0), TcpQueries: t(1), Untracked: t(2), Retransmits: t(3), RetransmitGapSumNs: t(4),
		LateAnswers: t(5), Unmatched: t(6), Unread: t(7),
		RetransmitGaps: deltas(a.gaps),
	}
	// Known at both ends, or the difference is of another span.
	if a.ringBase && a.last.RingLost != nil {
		lost, enc := a.ring[0].delta(), a.ring[1].delta()
		d.RingLost, d.EncryptedSends = &lost, &enc
	}
	r := &pb.DnsReport{Readings: a.span.n, SpanMs: a.span.ms(), Dns: d, TruncatedReadings: a.truncated}

	var rows []*dnsRowAgg
	keys := map[*dnsRowAgg]string{}
	for k, row := range a.rows {
		if row.count.delta() > 0 {
			rows = append(rows, row)
			keys[row] = k
		}
	}
	top, rest := ranked(rows, n, func(x *dnsRowAgg) float64 { return float64(x.count.delta()) },
		func(x *dnsRowAgg) string { return keys[x] })
	for _, x := range top {
		d.Rows = append(d.Rows, &pb.DnsRow{
			Resolver: x.row.GetResolver(), Qtype: x.row.GetQtype(), Outcome: x.row.GetOutcome(), Detail: x.row.GetDetail(),
			// A step before the window can be told to be one within it.
			Count: x.count.delta(), SearchPath: min(x.search.delta(), x.count.delta()),
			LatencyBuckets: deltas(x.buckets), LatencyCount: x.latCount.delta(), LatencySumNs: x.latSum.delta(),
		})
	}
	r.OmittedRows = uint32(len(rest))
	for _, x := range rest {
		r.OmittedRowQueries += x.count.delta()
	}

	outcomes := make([]pb.DnsOutcome, 0, len(a.names))
	for o := range a.names {
		outcomes = append(outcomes, o)
	}
	sort.Slice(outcomes, func(i, j int) bool { return outcomes[i] < outcomes[j] })
	for _, o := range outcomes {
		f := &pb.DnsFailure{Outcome: o, Overflowed: a.overflow[o], OmittedQueries: a.omitted[o].delta()}
		var names []*pb.DnsName
		for name, m := range a.names[o] {
			if c, s := m[0].delta(), m[1].delta(); c > s {
				names = append(names, &pb.DnsName{Name: name, Count: c, SearchPath: s})
			}
		}
		f.TotalNames = uint32(len(names))
		top, rest := ranked(names, n, func(x *pb.DnsName) float64 { return float64(x.Count - x.SearchPath) },
			func(x *pb.DnsName) string { return x.Name })
		f.Names = top
		for _, x := range rest {
			f.OmittedQueries += x.Count - x.SearchPath
		}
		if f.TotalNames > 0 || f.OmittedQueries > 0 {
			d.Failures = append(d.Failures, f)
		}
	}
	a.whatWasAsked(d, n)
	var types []string
	for q := range a.search {
		types = append(types, q)
	}
	sort.Strings(types)
	for _, q := range types {
		if m := a.search[q]; m.lookups.delta() > 0 {
			d.Search = append(d.Search, &pb.DnsSearch{Qtype: q, Lookups: m.lookups.delta(),
				Expansions: m.expansions.delta(), Buckets: deltas(m.buckets)})
		}
	}
	return r
}
