package report

import (
	"sort"

	pb "github.com/trentas/ptop/pkg/streampb"
)

// ─── The resolver (#217) ────────────────────────────────────────────────────

// resolverAgg differences the cumulative Resolver readings: the last less the
// first. What a target has of the two sources does not change in a window.
type resolverAgg struct {
	span                                   span
	last                                   *pb.Resolver
	calls, sum, failed, dials, omitted, un mono
	kernel                                 [2]mono // lost, unknown dials
	kernelBase, kernelSeen                 bool
	failures                               map[string]*mono
	names                                  map[string]*[2]mono // count, failed
	truncated                              uint32
}

func (a *resolverAgg) add(ts int64, r *pb.Resolver) {
	base := a.span.add(ts)
	a.last = r
	if a.names == nil {
		a.failures, a.names = map[string]*mono{}, map[string]*[2]mono{}
	}
	a.calls.see(r.GetLookups().GetCalls(), base)
	a.sum.see(r.GetLookups().GetSumNs(), base)
	a.failed.see(r.GetLookups().GetFailed(), base)
	a.dials.see(r.GetDials().GetCount(), base)
	a.omitted.see(r.GetOmittedNameCalls(), base)
	a.un.see(r.GetUnread(), base)
	if r.RingLost != nil {
		first := !a.kernelSeen
		a.kernelSeen = true
		if first {
			a.kernelBase = base
		}
		a.kernel[0].see(r.GetRingLost(), first)
		a.kernel[1].see(r.GetDials().GetUnknown(), first)
	}
	for _, f := range r.GetLookups().GetFailures() {
		m := a.failures[f.GetCode()]
		if m == nil {
			m = &mono{}
			a.failures[f.GetCode()] = m
		}
		m.see(f.GetCount(), base)
	}
	for _, n := range r.GetNames() {
		m := a.names[n.GetName()]
		if m == nil {
			m = &[2]mono{}
			a.names[n.GetName()] = m
		}
		m[0].see(n.GetCount(), base)
		m[1].see(n.GetFailed(), base)
	}
	if r.GetOmittedNameCalls() > 0 {
		a.truncated++
	}
}

func (a *resolverAgg) report(n int) *pb.ResolverReport {
	if a.span.n == 0 {
		return nil
	}
	r := &pb.Resolver{OmittedNameCalls: a.omitted.delta(), NamesOverflowed: a.last.GetNamesOverflowed(), Unread: a.un.delta()}
	if a.last.GetLookups() != nil {
		r.Lookups = &pb.ResolverLookups{Calls: a.calls.delta(), SumNs: a.sum.delta(), Failed: a.failed.delta()}
		for code, m := range a.failures {
			if c := m.delta(); c > 0 {
				r.Lookups.Failures = append(r.Lookups.Failures, &pb.ResolverFailure{Code: code, Count: c})
			}
		}
		sort.Slice(r.Lookups.Failures, func(i, j int) bool {
			x, y := r.Lookups.Failures[i], r.Lookups.Failures[j]
			return x.Count > y.Count || x.Count == y.Count && x.Code < y.Code
		})
	}
	if a.last.GetDials() != nil {
		r.Dials = &pb.ResolverDials{Count: a.dials.delta()}
	}
	// Known at both ends, or the difference is of another span.
	if a.kernelBase && a.last.RingLost != nil {
		lost, unknown := a.kernel[0].delta(), a.kernel[1].delta()
		r.RingLost = &lost
		if r.Dials != nil {
			r.Dials.Unknown = &unknown
		}
	}
	var names []*pb.ResolverName
	for name, m := range a.names {
		if c := m[0].delta(); c > 0 {
			names = append(names, &pb.ResolverName{Name: name, Count: c, Failed: min(m[1].delta(), c)})
		}
	}
	r.TotalNames = uint32(len(names))
	top, rest := ranked(names, n, func(x *pb.ResolverName) float64 { return float64(x.Count) },
		func(x *pb.ResolverName) string { return x.Name })
	r.Names = top
	for _, x := range rest {
		r.OmittedNameCalls += x.Count
	}
	return &pb.ResolverReport{Readings: a.span.n, SpanMs: a.span.ms(), Resolver: r, TruncatedReadings: a.truncated}
}
