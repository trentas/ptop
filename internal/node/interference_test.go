package node

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/trentas/ptop/internal/bpf"
	pb "github.com/trentas/ptop/pkg/streampb"
)

type fakeRunq struct {
	next   map[uint64]*bpf.NodeRunq
	lost   bpf.NodeRunqLost
	who    bool
	closed bool
}

func (f *fakeRunq) Attribute(on bool) error { f.who = on; return nil }
func (f *fakeRunq) Next() (map[uint64]*bpf.NodeRunq, error) {
	n := f.next
	f.next = nil
	return n, nil
}
func (f *fakeRunq) Lost() (bpf.NodeRunqLost, error)  { return f.lost, nil }
func (f *fakeRunq) RunTime() (time.Duration, uint64) { return 0, 0 }
func (f *fakeRunq) MapBytes() uint64                 { return 1 << 20 }
func (f *fakeRunq) Close() error                     { f.closed = true; return nil }

func runqOf(ns uint64, by map[uint64]uint64) *bpf.NodeRunq {
	q := &bpf.NodeRunq{By: by}
	q.Count, q.Ns = 1, ns
	q.Hist[bpf.NodeRunqBucket(time.Duration(ns))] = 1
	for _, n := range by {
		q.Long += n
	}
	return q
}

type fakeStalls struct {
	next    map[uint64]*bpf.NodeStall
	open    []bpf.NodeStallOpen
	totals  bpf.NodeStallCPU
	softirq bool
}

func (f *fakeStalls) Softirq(on bool) error { f.softirq = on; return nil }
func (f *fakeStalls) Next() (map[uint64]*bpf.NodeStall, error) {
	n := f.next
	f.next = nil
	return n, nil
}
func (f *fakeStalls) Open() ([]bpf.NodeStallOpen, error) { return f.open, nil }
func (f *fakeStalls) Totals() (bpf.NodeStallCPU, error)  { return f.totals, nil }
func (f *fakeStalls) RunTime() (time.Duration, uint64)   { return 0, 0 }
func (f *fakeStalls) MapBytes() uint64                   { return 1 << 19 }
func (f *fakeStalls) Close() error                       { return nil }

type fakeBlocks struct {
	next   bpf.NodeBlock
	open   []bpf.NodeBlockOpen
	lost   bpf.NodeBlockLost
	closed bool
}

func (f *fakeBlocks) Next() (bpf.NodeBlock, error) {
	n := f.next
	f.next = bpf.NodeBlock{}
	return n, nil
}
func (f *fakeBlocks) Open() ([]bpf.NodeBlockOpen, error) { return f.open, nil }
func (f *fakeBlocks) Lost() (bpf.NodeBlockLost, error)   { return f.lost, nil }
func (f *fakeBlocks) RunTime() (time.Duration, uint64)   { return 0, 0 }
func (f *fakeBlocks) MapBytes() uint64                   { return 1 << 18 }
func (f *fakeBlocks) Close() error                       { f.closed = true; return nil }

func interferer(t *testing.T) (*Recorder, *interference, *[]*fakeRunq) {
	r, s, made, _ := stalled(t, stallsUntold{}, nil)
	return r, s, made
}

func stalled(t *testing.T, untold stallsUntold, fails error) (*Recorder, *interference, *[]*fakeRunq, *fakeStalls) {
	return blocked(t, untold, fails, func() (blockTracer, error) { return nil, errors.New("no BTF") })
}

func blocked(t *testing.T, untold stallsUntold, fails error, blocks func() (blockTracer, error)) (*Recorder, *interference, *[]*fakeRunq, *fakeStalls) {
	made, stalls := &[]*fakeRunq{}, &fakeStalls{softirq: true}
	r, _ := startsNode(t, Options{Budget: Budget{Cooldown: time.Minute}, blocks: blocks, stalls: func() (stallTracer, stallsUntold, error) {
		if fails != nil {
			return nil, stallsUntold{}, fails
		}
		return stalls, untold, nil
	}, runq: func() (runqTracer, string, error) {
		if len(*made) == 2 {
			return nil, "", errors.New("no such hook")
		}
		f := &fakeRunq{who: true}
		*made = append(*made, f)
		return f, "", nil
	}}, func() (startupTracer, error) { return &fakeStarts{made: make(chan struct{}, 1)}, nil })
	r.mu.Lock() // the governor asks for it
	r.interference = &interference{r: r}
	r.mu.Unlock()
	r.interference.open()
	return r, r.interference, made, stalls
}

func TestInterferenceAddsUp(t *testing.T) {
	r, s, made := interferer(t)
	f := (*made)[0]
	f.next = map[uint64]*bpf.NodeRunq{
		7: runqOf(10e6, map[uint64]uint64{8: 4e6, 9: 3e6, 7: 1e6, bpf.NodeRunqQuota: 1e6, bpf.NodeRunqUnattributed: 1e6}),
		8: runqOf(1000, nil),
	}
	f.lost = bpf.NodeRunqLost{FalseMarks: 2}
	s.turn(r.clock.now())
	f.next = map[uint64]*bpf.NodeRunq{7: runqOf(5e6, map[uint64]uint64{9: 5e6})}
	f.lost = bpf.NodeRunqLost{FalseMarks: 5, Waits: 1}
	res := r.ReadInterference(&pb.ReadInterferenceRequest{Occupants: 1})
	if len(res.Held) != 2 || res.Held[0].Owner.CgroupId != 7 {
		t.Fatalf("the most held up is not the first: %v", res.Held)
	}
	q := res.Held[0].RunQueue
	if q.Waits != 2 || q.WaitNs != 15e6 || q.LongWaitNs != 15e6 || q.QuotaNs != 1e6 || q.OwnNs != 1e6 || q.UnattributedNs != 1e6 {
		t.Errorf("the waits of both intervals: %v", q)
	}
	if len(q.Occupants) != 1 || q.Occupants[0].Owner.CgroupId != 9 || q.Occupants[0].Ns != 8e6 || q.OtherOccupantsNs != 4e6 {
		t.Errorf("who ran: %v, others %d", q.Occupants, q.OtherOccupantsNs)
	}
	// 10ms is in [2^13, 2^14) µs, and 5ms in [2^12, 2^13).
	if n := len(q.Histogram); n != 14 || q.Histogram[13] != 1 || q.Histogram[12] != 1 {
		t.Errorf("histogram: %v", q.Histogram)
	}
	if l := res.Losses; l.AsleepWaits != 5 || l.Waits != 1 || !res.OccupantsWhole {
		t.Errorf("losses %v, whole %v", l, res.OccupantsWhole)
	}
	if res = r.ReadInterference(&pb.ReadInterferenceRequest{Top: 1, CgroupIds: []uint64{8}}); len(res.Held) != 1 || res.Held[0].Owner.CgroupId != 8 {
		t.Errorf("one was asked for: %v", res.Held)
	}
	if res = r.ReadInterference(&pb.ReadInterferenceRequest{To: timestamppb.New(r.started.Add(-time.Hour))}); len(res.Held) != 0 || res.From != nil || res.OccupantsWhole {
		t.Errorf("a window before it all: %v", res)
	}
}

func TestInterferenceIsBounded(t *testing.T) {
	r, s, made := interferer(t)
	for range 12 {
		m := map[uint64]*bpf.NodeRunq{}
		for id := range uint64(2000) {
			m[id+1] = runqOf(1000, nil)
		}
		(*made)[0].next = m
		s.turn(r.clock.now())
	}
	if s.rows != interferenceRows || len(s.past) != 10 {
		t.Errorf("%d rows of %d intervals kept", s.rows, len(s.past))
	}
}

func TestInterferenceSheds(t *testing.T) {
	r, s, made, stalls := stalled(t, stallsUntold{}, nil)
	now := r.clock.now()
	read := func() *pb.ReadInterferenceResponse { return r.ReadInterference(&pb.ReadInterferenceRequest{}) }
	if !s.spare() || s.spare() {
		t.Error("one step is given up at a time")
	}
	s.step(now)
	f := (*made)[0]
	f.next = map[uint64]*bpf.NodeRunq{7: runqOf(3e6, nil)}
	res := read()
	if f.who || f.closed || res.OccupantsWhole || res.NotWatched != 0 || len(res.Sheds) != 1 || len(res.Held) != 1 {
		t.Errorf("who ran goes, and the waits stay: %v", res)
	}
	if !s.spare() {
		t.Error("the softirqs' time is not given up")
	}
	s.step(now)
	if res = read(); stalls.softirq || f.closed || len(res.Sheds) != 2 || res.SoftirqNotTold == "" || res.NotWatched != 0 {
		t.Errorf("the softirqs' time goes next: %v", res)
	}
	if !s.spare() {
		t.Error("the waits are not given up")
	}
	s.step(now)
	if s.spare() {
		t.Error("there is no more to give up")
	}
	if res = read(); !f.closed || s.mapped() != 1<<19 || res.NotWatched != wasShed || len(res.Sheds) != 3 || res.Sheds[0].To != nil || res.Sheds[1].To != nil || res.Sheds[2].To != nil {
		t.Errorf("the waits go: closed %v, %v", f.closed, res)
	}
	if len(res.Held) != 1 {
		t.Errorf("what was counted before is lost: %v", res.Held)
	}
	s.step(now.Add(3 * time.Minute)) // each shed doubled the cooldown
	if len(*made) != 1 {
		t.Fatal("back too soon")
	}
	s.step(now.Add(4 * time.Minute))
	if res = read(); len(*made) != 2 || res.NotWatched != 0 || res.Sheds[0].To == nil || res.Sheds[1].To == nil || res.Sheds[2].To == nil || !stalls.softirq || res.SoftirqNotTold != "" {
		t.Errorf("not back: %v", res)
	}
}

func TestTheStallsAreAPartOfTheRow(t *testing.T) {
	r, s, made, f := stalled(t, stallsUntold{memcg: "no such event"}, nil)
	(*made)[0].next = map[uint64]*bpf.NodeRunq{7: runqOf(5e6, map[uint64]uint64{9: 5e6}), 8: runqOf(1000, nil)}
	f.next = map[uint64]*bpf.NodeStall{
		7: {Softirq: [bpf.NodeSoftirqs]uint64{3: 100}},
		8: {Global: bpf.NodeReclaim{Count: 2, Ns: 4e6}, Softirq: [bpf.NodeSoftirqs]uint64{3: 2e6, 1: 5}},
	}
	f.totals = bpf.NodeStallCPU{KswapdWakes: 3, LostReclaim: 1, IdleNs: [bpf.NodeSoftirqs]uint64{7: 9}}
	s.turn(r.clock.now())
	f.next = map[uint64]*bpf.NodeStall{8: {Memcg: bpf.NodeReclaim{Count: 1, Ns: 10}}}
	f.totals.KswapdWakes, f.totals.ThreadNs = 5, [bpf.NodeSoftirqs]uint64{9: 4}
	f.open = []bpf.NodeStallOpen{{CgroupID: 8, For: 20}, {CgroupID: 8, For: 30}, {CgroupID: 11, Memcg: true, For: 40}}
	res := r.ReadInterference(&pb.ReadInterferenceRequest{})
	if len(res.Held) != 3 || res.Held[0].Owner.CgroupId != 8 || res.Held[1].Owner.CgroupId != 7 || res.Held[2].Owner.CgroupId != 11 {
		t.Fatalf("not by what they lost in all: %v", res.Held)
	}
	h := res.Held[0]
	if g, m := h.Reclaim.GetGlobal(), h.Reclaim.GetMemcg(); g.GetStalls() != 2 || g.GetNs() != 4e6 || g.GetOpen() != 2 || g.GetOpenNs() != 50 || m.GetStalls() != 1 || m.GetNs() != 10 || m.GetOpen() != 0 {
		t.Errorf("reclaims: %v", h.Reclaim)
	}
	if len(h.Softirqs) != 2 || h.Softirqs[0].Vector != "TIMER" || h.Softirqs[1].Vector != "NET_RX" || h.Softirqs[1].Ns != 2e6 || h.RunQueue.GetWaits() != 1 {
		t.Errorf("the rest of the row: %v", h)
	}
	if h = res.Held[2]; h.RunQueue != nil || h.Reclaim.GetGlobal() != nil || h.Reclaim.GetMemcg().GetOpenNs() != 40 {
		t.Errorf("one in its first stall: %v", h)
	}
	m := res.Machine
	if m.GetKswapdWakes() != 5 || len(m.SoftirqsIdle) != 1 || m.SoftirqsIdle[0].Vector != "SCHED" || len(m.SoftirqsThread) != 1 || m.SoftirqsThread[0].Ns != 4 || res.Losses.Reclaims != 1 {
		t.Errorf("the machine: %v, losses %v", m, res.Losses)
	}
	if res.ReclaimNotTold != "no such event" || res.SoftirqNotTold != "" || res.SoftirqWatchedNs == 0 || res.SoftirqWatchedNs != res.WatchedNs {
		t.Errorf("what is told: %q, %q, %d of %d ns", res.ReclaimNotTold, res.SoftirqNotTold, res.SoftirqWatchedNs, res.WatchedNs)
	}
	if res = r.ReadInterference(&pb.ReadInterferenceRequest{CgroupIds: []uint64{11}}); len(res.Held) != 1 {
		t.Errorf("one in its first stall, asked for: %v", res.Held)
	}
}

// One part that cannot be seen leaves the others, and is no step for the budget.
func TestInterferenceWithoutAPart(t *testing.T) {
	r, s, _, _ := stalled(t, stallsUntold{}, errors.New("no BTF"))
	res := r.ReadInterference(&pb.ReadInterferenceRequest{})
	if res.ReclaimNotTold != "no BTF" || res.SoftirqNotTold != "no BTF" || res.SoftirqWatchedNs != 0 || res.WatchedNs == 0 || res.Machine.KswapdWakes != nil {
		t.Errorf("without the stalls: %v", res)
	}
	if got := s.untold(); len(got) != 2 {
		t.Errorf("the probe's detail: %q", got)
	}
	var parts []pb.NodeInterferencePart
	for s.spare() {
		s.step(r.clock.now())
	}
	for _, shed := range r.ReadInterference(&pb.ReadInterferenceRequest{}).Sheds {
		parts = append(parts, shed.Interference)
	}
	if len(parts) != 2 || parts[0] != pb.NodeInterferencePart_NODE_INTERFERENCE_PART_OCCUPANTS || parts[1] != pb.NodeInterferencePart_NODE_INTERFERENCE_PART_RUN_QUEUE {
		t.Errorf("steps: %v", parts)
	}
}

func TestStealByCPU(t *testing.T) {
	dir := t.TempDir()
	write := func(s string) map[int]time.Duration {
		if err := os.WriteFile(filepath.Join(dir, "stat"), []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
		return readSteal(dir)
	}
	was := write("cpu  9 9 9 9 9 9 9 30 0 0\ncpu0 1 1 1 1 1 1 1 10 0 0\ncpu1 1 1 1 1 1 1 1 20 0 0\ncpu2 1 1 1 1 1 1 1 5 0 0\nintr 1 2 3 4 5 6 7 8 9\n")
	is := write("cpu0 1 1 1 1 1 1 1 14 0 0\ncpu1 1 1 1 1 1 1 1 20 0 0\ncpu2 1 1 1 1 1 1 1 4 0 0\ncpu3 1 1 1 1 1 1 1 7 0 0\n")
	got := stolen(was, is)
	if len(got) != 2 || got[0] != 40*time.Millisecond || got[1] != 0 {
		t.Errorf("stolen: %v", got)
	}
	if stolen(nil, is) != nil || readSteal(t.TempDir()) != nil {
		t.Error("no reading is told as one")
	}
}

func TestPressure(t *testing.T) {
	p := parsePressure("some avg10=1.50 avg60=0.20 avg300=0.03 total=77\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=5\n")
	if p.GetSome().GetAvg10() != 1.5 || p.GetSome().GetTotalUsec() != 77 || p.GetFull().GetTotalUsec() != 5 {
		t.Errorf("pressure: %v", p)
	}
	if p = parsePressure("some avg10=0.00 avg60=0.00 avg300=0.00 total=0\n"); p == nil || p.Full != nil {
		t.Errorf("with no line of all: %v", p)
	}
	if parsePressure("") != nil || cgroupPressure(t.TempDir()) != nil {
		t.Error("nothing kept is told as a zero")
	}
}

func TestTheDisks(t *testing.T) {
	var made []*fakeBlocks
	r, s, _, _ := blocked(t, stallsUntold{}, nil, func() (blockTracer, error) {
		made = append(made, &fakeBlocks{})
		return made[len(made)-1], nil
	})
	const sda, sdb = bpf.NodeDevice(8<<20 | 9<<8), bpf.NodeDevice(8<<20 | 10<<8) // of none here
	own := func(id uint64, d bpf.NodeDevice, op bpf.NodeBlockOp) bpf.NodeBlockOwner {
		return bpf.NodeBlockOwner{CgroupID: id, Device: d, Op: op}
	}
	sum := func(n, ns uint64) bpf.NodeBlockSum {
		return bpf.NodeBlockSum{Count: n, Bytes: n * 4096, QueuedNs: 1, DeviceNs: ns}
	}
	f := made[0]
	f.next = bpf.NodeBlock{
		Owners: map[bpf.NodeBlockOwner]bpf.NodeBlockSum{
			own(7, sda, bpf.NodeBlockRead): sum(1, 10), own(8, sda, bpf.NodeBlockWrite): sum(5, 100), own(9, sda, bpf.NodeBlockWrite): sum(2, 50),
			own(7, sdb, bpf.NodeBlockRead): sum(1, 20), own(1, sda, bpf.NodeBlockWrite): sum(1, 3), own(0, sda, bpf.NodeBlockOther): sum(1, 4),
		},
		Disks: map[bpf.NodeBlockDevice]bpf.NodeBlockDisk{
			{Device: sda, Op: bpf.NodeBlockWrite}: {NodeBlockSum: sum(8, 153), Hist: [bpf.NodeRunqBuckets]uint32{2: 8}},
			{Device: sda, Op: bpf.NodeBlockRead}:  {NodeBlockSum: sum(1, 10)},
			{Device: sda, Op: bpf.NodeBlockOther}: {NodeBlockSum: sum(1, 4)},
			{Device: sdb, Op: bpf.NodeBlockRead}:  {NodeBlockSum: sum(1, 20)},
		},
	}
	s.turn(r.clock.now())
	f.next = bpf.NodeBlock{Owners: map[bpf.NodeBlockOwner]bpf.NodeBlockSum{own(7, sda, bpf.NodeBlockRead): sum(1, 10)},
		Disks: map[bpf.NodeBlockDevice]bpf.NodeBlockDisk{{Device: sda, Op: bpf.NodeBlockRead}: {NodeBlockSum: sum(1, 10)}}}
	f.lost = bpf.NodeBlockLost{Open: 1, Owners: 2, Disks: 4}
	f.open = []bpf.NodeBlockOpen{{NodeBlockOwner: own(7, sda, bpf.NodeBlockRead), For: 5}, {NodeBlockOwner: own(7, sda, bpf.NodeBlockRead), For: 9}}
	res := r.ReadInterference(&pb.ReadInterferenceRequest{CgroupIds: []uint64{7}, Occupants: 1})
	if len(res.Disks) != 2 || res.Disks[0].All.Device != sda.String() || res.Disks[1].All.Device != sdb.String() || res.DiskWatchedNs == 0 || res.DiskNotTold != "" {
		t.Fatalf("not both, the busiest first: %v", res.Disks)
	}
	d := res.Disks[0]
	if d.All.Reads.Requests != 2 || d.All.Reads.DeviceNs != 20 || d.All.Writes.Requests != 8 || d.All.Others.Requests != 1 || len(d.ReadHistogram) != 0 || len(d.WriteHistogram) != 3 || d.WriteHistogram[2] != 8 {
		t.Errorf("the whole: %v", d)
	}
	if len(d.Issuers) != 1 || d.Issuers[0].Owner.CgroupId != 8 || d.Issuers[0].Writes.Bytes != 5*4096 {
		t.Errorf("who had it the longest, whoever was asked for: %v", d.Issuers)
	}
	if d.OtherIssuers.GetWrites().GetRequests() != 2 || d.OtherIssuers.GetReads().GetRequests() != 2 || d.Unattributed.GetWrites().GetRequests() != 1 || d.Unattributed.GetOthers().GetRequests() != 1 {
		t.Errorf("the rest %v, and the machine's %v", d.OtherIssuers, d.Unattributed)
	}
	if d.Open != 2 || d.LongestOpenNs != 9 || res.Disks[1].OtherIssuers != nil || res.Disks[1].Unattributed != nil {
		t.Errorf("open: %v; the other: %v", d, res.Disks[1])
	}
	if len(res.Held) != 1 || len(res.Held[0].Disks) != 2 || res.Held[0].Disks[0].Reads.Requests != 2 || res.Held[0].Disks[0].Writes != nil {
		t.Errorf("its own row: %v", res.Held)
	}
	if res.Losses.DiskRequests != 5 || res.Losses.DiskOwners != 2 {
		t.Errorf("losses: %v", res.Losses)
	}
	for s.level.Load() < runqAlone && s.spare() {
		s.step(r.clock.now())
	}
	if res = r.ReadInterference(&pb.ReadInterferenceRequest{}); !f.closed || res.DiskNotTold == "" || res.NotWatched != 0 || len(res.Sheds) != 3 || res.Sheds[2].Interference != pb.NodeInterferencePart_NODE_INTERFERENCE_PART_DISKS {
		t.Errorf("the disks go before the waits: %v", res)
	}
	s.step(r.clock.now().Add(time.Hour))
	if res = r.ReadInterference(&pb.ReadInterferenceRequest{}); len(made) != 2 || res.DiskNotTold != "" {
		t.Errorf("not back: %d, %q", len(made), res.DiskNotTold)
	}
}

func TestWhetherTheKernelTellsWhose(t *testing.T) {
	dir := t.TempDir()
	if ownersUntold("") == "" || ownersUntold(dir) == "" {
		t.Error("told with no hierarchy")
	}
	for controllers, want := range map[string]bool{"cpu io memory\n": true, "cpu iox memory\n": false, "\n": false} {
		if err := os.WriteFile(filepath.Join(dir, "cgroup.controllers"), []byte(controllers), 0o644); err != nil {
			t.Fatal(err)
		}
		if got := ownersUntold(dir) == ""; got != want {
			t.Errorf("%q: told %v, want %v", controllers, got, want)
		}
	}
}
