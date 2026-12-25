package report

import (
	"testing"

	"google.golang.org/protobuf/proto"

	pb "github.com/trentas/ptop/pkg/streampb"
)

func TestResolverReport(t *testing.T) {
	read := func(calls, failed, dials, web, lost uint64, known bool) *pb.Resolver {
		r := &pb.Resolver{Lookups: &pb.ResolverLookups{Calls: calls, SumNs: calls * 100, Failed: failed,
			Failures: []*pb.ResolverFailure{{Code: "EAI_NONAME", Count: failed}}},
			Dials: &pb.ResolverDials{Count: dials},
			Names: []*pb.ResolverName{{Name: "web", Count: web}, {Name: "gone", Count: failed, Failed: failed}, {Name: "old", Count: 3}}}
		if known {
			r.RingLost, r.Dials.Unknown = proto.Uint64(lost), proto.Uint64(2*lost)
		}
		return r
	}
	run := func(rs ...*pb.Resolver) *pb.Resolver {
		var a resolverAgg
		for i, r := range rs {
			a.add(int64(i)*1e9, r)
		}
		return a.report(1).GetResolver()
	}
	got := run(read(10, 1, 5, 6, 4, true), read(30, 4, 9, 20, 7, true))
	want := &pb.Resolver{Lookups: &pb.ResolverLookups{Calls: 20, SumNs: 2000, Failed: 3, Failures: []*pb.ResolverFailure{{Code: "EAI_NONAME", Count: 3}}},
		Dials: &pb.ResolverDials{Count: 4, Unknown: proto.Uint64(6)}, Names: []*pb.ResolverName{{Name: "web", Count: 14}},
		TotalNames: 2, OmittedNameCalls: 3, RingLost: proto.Uint64(3)}
	if !proto.Equal(got, want) {
		t.Errorf("got  %v\nwant %v", got, want)
	}
	// Losses that were not read at both ends have no difference.
	for _, r := range []*pb.Resolver{run(read(1, 0, 0, 0, 0, false), read(2, 0, 0, 0, 9, true)), run(read(1, 0, 0, 0, 0, true), read(2, 0, 0, 0, 0, false))} {
		if r.RingLost != nil || r.GetDials().Unknown != nil {
			t.Errorf("losses out of one reading: %v", r)
		}
	}
	// A lane that was not watched is absent, not 0.
	if r := run(&pb.Resolver{Lookups: &pb.ResolverLookups{}}, &pb.Resolver{Lookups: &pb.ResolverLookups{}}); r.Lookups == nil || r.Dials != nil {
		t.Errorf("libc alone: %v", r)
	}
	if (&resolverAgg{}).report(1) != nil {
		t.Error("no reading, and a section")
	}
}
