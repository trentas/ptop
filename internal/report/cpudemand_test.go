package report

import (
	"testing"

	"github.com/trentas/ptop/pkg/collector"
	pb "github.com/trentas/ptop/pkg/streampb"
)

func TestCPUDemandReport(t *testing.T) {
	read := func(epoch uint32, periods, censored uint64, buckets map[float64]uint64, threads uint64) *pb.CpuDemand {
		d := &pb.CpuDemand{Cgroup: "/a", Epoch: epoch, Periods: periods, Censored: censored, Missed: 1, UsageUsec: periods * 10,
			Runnable: &pb.RunnableThreads{Readings: threads, Buckets: []*pb.RunnableBucket{{LeThreads: 2, Count: threads}}}}
		for _, le := range []float64{0.5, 1} {
			if n := buckets[le]; n > 0 {
				d.Buckets = append(d.Buckets, &pb.CpuDemandBucket{LeCores: le, Count: n})
			}
		}
		return d
	}
	r := build(t, Config{TopN: 5}, probes(collector.SubsystemCPUDemand),
		ev(0, read(1, 10, 2, map[float64]uint64{0.5: 10}, 100)),
		ev(1, read(1, 18, 4, map[float64]uint64{0.5: 10, 1: 8}, 180))).GetCpuDemand()
	d := r.GetDemand()
	if r.GetReadings() != 2 || d.GetPeriods() != 8 || d.GetCensored() != 2 || d.GetMissed() != 0 || d.GetUsageUsec() != 80 || r.GetChanges() != 0 ||
		len(d.GetBuckets()) != 1 || d.GetBuckets()[0].GetLeCores() != 1 || d.GetBuckets()[0].GetCount() != 8 ||
		d.GetRunnable().GetReadings() != 80 || d.GetRunnable().GetBuckets()[0].GetCount() != 80 {
		t.Errorf("= %v, want the difference of the two", r)
	}
	// The limit changed: what was under it is counted, and in nothing else.
	r = build(t, Config{TopN: 5}, probes(collector.SubsystemCPUDemand),
		ev(0, read(1, 10, 2, map[float64]uint64{0.5: 10}, 100)),
		ev(1, read(1, 18, 4, map[float64]uint64{0.5: 18}, 180)),
		ev(2, read(2, 5, 0, map[float64]uint64{1: 5}, 40)),
		ev(3, read(2, 9, 0, map[float64]uint64{1: 9}, 90))).GetCpuDemand()
	if d := r.GetDemand(); r.GetChanges() != 1 || r.GetEarlierPeriods() != 10 || d.GetPeriods() != 9 || d.GetBuckets()[0].GetCount() != 9 || d.GetRunnable().GetReadings() != 90 {
		t.Errorf("= %v, want 1 change, 10 periods before it, and 9 since", r)
	}
	if r := build(t, Config{}, probes()).GetCpuDemand(); r != nil {
		t.Errorf("no reading: %v", r)
	}
}
