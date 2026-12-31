package report

import (
	"google.golang.org/protobuf/proto"

	pb "github.com/trentas/ptop/pkg/streampb"
)

// ─── The CPU used in each enforcement period (#223) ─────────────────────────

// cpuDemandAgg differences the cumulative CpuDemand readings of the last epoch. An epoch
// that began in the window counts from its start.
type cpuDemandAgg struct {
	span        span
	first, last *pb.CpuDemand // first is nil for an epoch that began in the window
	changes     uint32
	earlier     uint64
}

func (a *cpuDemandAgg) add(ts int64, d *pb.CpuDemand) {
	base := a.span.add(ts)
	switch {
	case base:
		a.first = d
	case d.Epoch != a.last.Epoch:
		p := a.delta()
		a.earlier += p.Periods + p.Censored + p.Missed
		a.changes += d.Epoch - a.last.Epoch
		a.first = nil
	}
	a.last = d
}

// delta is the last reading less the first.
func (a *cpuDemandAgg) delta() *pb.CpuDemand {
	d := proto.Clone(a.last).(*pb.CpuDemand)
	f := a.first
	if f == nil {
		return d
	}
	d.Periods -= f.Periods
	d.Censored -= f.Censored
	d.CensoredElsewhere -= f.CensoredElsewhere
	d.Missed -= f.Missed
	d.UsageUsec -= f.UsageUsec
	was := map[float64]uint64{}
	for _, b := range f.Buckets {
		was[b.LeCores] = b.Count
	}
	d.Buckets = nil
	for _, b := range a.last.Buckets {
		if n := b.Count - was[b.LeCores]; n > 0 {
			d.Buckets = append(d.Buckets, &pb.CpuDemandBucket{LeCores: b.LeCores, Count: n})
		}
	}
	if d.Runnable != nil && f.Runnable != nil {
		d.Runnable.Readings -= f.Runnable.Readings
		d.Runnable.Held -= f.Runnable.Held
		n := map[uint32]uint64{}
		for _, b := range f.Runnable.Buckets {
			n[b.LeThreads] = b.Count
		}
		d.Runnable.Buckets = nil
		for _, b := range a.last.Runnable.Buckets {
			if c := b.Count - n[b.LeThreads]; c > 0 {
				d.Runnable.Buckets = append(d.Runnable.Buckets, &pb.RunnableBucket{LeThreads: b.LeThreads, Count: c})
			}
		}
	}
	return d
}

func (a *cpuDemandAgg) report() *pb.CpuDemandReport {
	if a.span.n == 0 {
		return nil
	}
	return &pb.CpuDemandReport{Readings: a.span.n, SpanMs: a.span.ms(), Demand: a.delta(), Changes: a.changes, EarlierPeriods: a.earlier}
}
