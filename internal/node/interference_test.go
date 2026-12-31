package node

import (
	"errors"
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

func interferer(t *testing.T) (*Recorder, *interference, *[]*fakeRunq) {
	made := &[]*fakeRunq{}
	r, _ := startsNode(t, Options{Budget: Budget{Cooldown: time.Minute}, runq: func() (runqTracer, string, error) {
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
	return r, r.interference, made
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
	if len(res.RunQueues) != 2 || res.RunQueues[0].Owner.CgroupId != 7 {
		t.Fatalf("the most held up is not the first: %v", res.RunQueues)
	}
	q := res.RunQueues[0]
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
	if res = r.ReadInterference(&pb.ReadInterferenceRequest{Top: 1, CgroupIds: []uint64{8}}); len(res.RunQueues) != 1 || res.RunQueues[0].Owner.CgroupId != 8 {
		t.Errorf("one was asked for: %v", res.RunQueues)
	}
	if res = r.ReadInterference(&pb.ReadInterferenceRequest{To: timestamppb.New(r.started.Add(-time.Hour))}); len(res.RunQueues) != 0 || res.From != nil || res.OccupantsWhole {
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
	r, s, made := interferer(t)
	now := r.clock.now()
	read := func() *pb.ReadInterferenceResponse { return r.ReadInterference(&pb.ReadInterferenceRequest{}) }
	if !s.spare() || s.spare() {
		t.Error("one step is given up at a time")
	}
	s.step(now)
	f := (*made)[0]
	f.next = map[uint64]*bpf.NodeRunq{7: runqOf(3e6, nil)}
	res := read()
	if f.who || f.closed || res.OccupantsWhole || res.NotWatched != 0 || len(res.Sheds) != 1 || len(res.RunQueues) != 1 {
		t.Errorf("who ran goes, and the waits stay: %v", res)
	}
	if !s.spare() {
		t.Error("the waits are not given up")
	}
	s.step(now)
	if s.spare() {
		t.Error("there is no more to give up")
	}
	if res = read(); !f.closed || s.mapped() != 0 || res.NotWatched != wasShed || len(res.Sheds) != 2 || res.Sheds[0].To == nil || res.Sheds[1].To != nil {
		t.Errorf("the waits go: closed %v, %v", f.closed, res)
	}
	if len(res.RunQueues) != 1 {
		t.Errorf("what was counted before is lost: %v", res.RunQueues)
	}
	s.step(now.Add(time.Minute)) // the second shed doubled the cooldown
	if len(*made) != 1 {
		t.Fatal("back too soon")
	}
	s.step(now.Add(2 * time.Minute))
	if res = read(); len(*made) != 2 || res.NotWatched != 0 || res.Sheds[1].To == nil {
		t.Errorf("not back: %v", res)
	}
}
