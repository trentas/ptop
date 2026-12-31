package node

import (
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/trentas/ptop/internal/bpf"
	pb "github.com/trentas/ptop/pkg/streampb"
)

type fakeStarts struct {
	mu     sync.Mutex
	made   chan struct{}
	ended  []bpf.NodeStart
	open   int
	busy   bool
	counts bpf.NodeStartupCounts
	closed bool
}

func (f *fakeStarts) Made() <-chan struct{} { return f.made }
func (f *fakeStarts) Poll(time.Time) ([]bpf.NodeStart, int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := f.ended
	f.ended = nil
	return out, f.open, nil
}
func (f *fakeStarts) Following() bool { f.mu.Lock(); defer f.mu.Unlock(); return f.busy }
func (f *fakeStarts) Counts() (bpf.NodeStartupCounts, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.counts, nil
}
func (f *fakeStarts) RunTime() (time.Duration, uint64) { return 0, 0 }
func (f *fakeStarts) MapBytes() uint64                 { return 1 << 20 }
func (f *fakeStarts) Close() error                     { f.mu.Lock(); defer f.mu.Unlock(); f.closed = true; return nil }

// startsNode is a recorder whose starts the test looks at itself: its own watch is over.
func startsNode(t *testing.T, opts Options, open func() (startupTracer, error)) (*Recorder, map[string]uint64) {
	from, ids := limitNode(t, map[uint32]fakeNetns{})
	r, _ := recorderOf(t, from.owners, opts)
	r.opts.starts = func(time.Duration) (startupTracer, error) { return open() }
	r.mu.Lock() // the governor asks for them
	r.startups = &startups{r: r, byWork: map[string][]*nodeStart{}}
	r.mu.Unlock()
	r.startups.open()
	return r, ids
}

func TestTheStartsThatAreKept(t *testing.T) {
	f := &fakeStarts{made: make(chan struct{}, 1), open: 3}
	r, ids := startsNode(t, Options{}, func() (startupTracer, error) { return f, nil })
	now := r.clock.now()
	add := func(of string, n int) {
		for range n {
			now = now.Add(time.Second)
			f.ended = append(f.ended, bpf.NodeStart{CgroupID: ids[of], Ago: 500 * time.Millisecond})
			r.startups.look(now)
		}
	}
	add("service", 1)
	add("container", startsEach+2)
	res, docs := r.ReadStartups(&pb.ReadStartupsRequest{})
	if len(res.Starts) != startsEach+1 || len(docs) != len(res.Starts) || res.Forgotten != 2 || res.Open != 3 || res.NotWatched != 0 {
		t.Fatalf("%d starts, %d documents, %d forgotten, %d open, %v; want %d, as many, 2, 3", len(res.Starts), len(docs), res.Forgotten, res.Open, res.NotWatched, startsEach+1)
	}
	for i, s := range res.Starts[1:] {
		if !s.Time.AsTime().After(res.Starts[i].Time.AsTime()) {
			t.Errorf("start %d is not after the one before it", i+1)
		}
	}
	if want := now.Add(-500 * time.Millisecond); !res.Starts[startsEach].Time.AsTime().Equal(want) {
		t.Errorf("the last began at %v, want its exec's %v", res.Starts[startsEach].Time.AsTime(), want)
	}
	if res, _ = r.ReadStartups(&pb.ReadStartupsRequest{PodUids: []string{podUID}}); len(res.Starts) != startsEach || res.Starts[0].Owner.PodUid != podUID {
		t.Errorf("the pod's: %d starts", len(res.Starts))
	}
	if res, _ = r.ReadStartups(&pb.ReadStartupsRequest{CgroupIds: []uint64{ids["service"]}}); len(res.Starts) != 1 {
		t.Errorf("the service's: %d starts, want 1", len(res.Starts))
	}

	// Past the most of all, the oldest goes, whoever's it is.
	for i := range startsMost {
		r.startups.file(&nodeStart{at: now.Add(time.Duration(i+1) * time.Second), owner: &pb.NodeOwner{CgroupId: uint64(1e6 + i)}})
	}
	res, _ = r.ReadStartups(&pb.ReadStartupsRequest{})
	if len(res.Starts) != startsMost || res.Forgotten != 2+startsEach+1 || res.Starts[0].Owner.CgroupId != 1e6 {
		t.Errorf("%d starts, %d forgotten, the first of %d", len(res.Starts), res.Forgotten, res.Starts[0].Owner.CgroupId)
	}
}

// A start's time is the wall clock's as the client reads it, after a step too.
func TestAStartIsToldByTheWallClock(t *testing.T) {
	var c steppedClock
	r, _ := startsNode(t, Options{measure: c.measure}, func() (startupTracer, error) { return &fakeStarts{made: make(chan struct{}, 1)}, nil })
	c.step(r, 24*time.Hour)
	r.startups.file(&nodeStart{at: r.clock.now(), owner: &pb.NodeOwner{CgroupId: 7}})
	res, docs := r.ReadStartups(&pb.ReadStartupsRequest{})
	if len(res.Starts) != 1 || len(docs) != 1 {
		t.Fatalf("%d starts and %d documents, want 1 of each", len(res.Starts), len(docs))
	}
	if d := c.now().Sub(res.Starts[0].Time.AsTime()); d.Abs() > time.Minute {
		t.Errorf("the start is told %v from the wall clock's time", d)
	}
}

func TestTheBudgetStopsTheStarts(t *testing.T) {
	var made []*fakeStarts
	r, _ := startsNode(t, Options{Budget: Budget{Cooldown: time.Minute}}, func() (startupTracer, error) {
		if len(made) == 2 {
			return nil, errors.New("no such hook")
		}
		made = append(made, &fakeStarts{made: make(chan struct{}, 1)})
		return made[len(made)-1], nil
	})
	s, now := r.startups, r.clock.now()
	read := func() *pb.ReadStartupsResponse { res, _ := r.ReadStartups(&pb.ReadStartupsRequest{}); return res }
	spare := func() bool { r.mu.Lock(); defer r.mu.Unlock(); return s.spare() }
	if s.mapped() != 1<<20 {
		t.Errorf("the maps are %d bytes", s.mapped())
	}
	if spare() {
		t.Error("gave up programs that are not attached: they cost nothing")
	}
	made[0].busy = true
	s.look(now)
	made[0].counts = bpf.NodeStartupCounts{NoSlot: 3, Late: 1, NoRoom: 2, Sandboxes: 5}
	if !spare() || spare() {
		t.Error("the programs are given up once")
	}
	s.look(now)
	res := read()
	if !made[0].closed || s.mapped() != 0 || res.NotWatched != wasShed || len(res.Sheds) != 1 || res.Sheds[0].To != nil {
		t.Errorf("shed: closed %v, %d bytes, %v", made[0].closed, s.mapped(), res)
	}
	if m := res.NotObserved; m.NoWindow != 3 || m.NotAttached != 1 || m.NoRoom != 2 || m.PodSandboxes != 5 {
		t.Errorf("the counts of a probe that is closed: %v", m)
	}
	s.look(now.Add(59 * time.Second))
	if len(made) != 1 {
		t.Fatal("back before the cooldown")
	}
	s.look(now.Add(time.Minute))
	if len(made) != 2 {
		t.Fatal("not back after the cooldown")
	}
	made[1].counts.NoSlot = 4
	if res = read(); res.NotWatched != 0 || res.Sheds[0].To == nil || res.NotObserved.NoWindow != 7 {
		t.Errorf("back: %v", res)
	}
	made[1].busy = true
	s.look(now.Add(2 * time.Minute))
	spare()
	s.look(now.Add(2 * time.Minute))
	s.look(now.Add(3 * time.Minute))
	if res = read(); res.NotWatched != wasShed {
		t.Errorf("the second time it waits twice as long: %v", res.NotWatched)
	}
	s.look(now.Add(4 * time.Minute))
	if res = read(); res.NotWatched != unsupported || res.NotWatchedDetail != "no such hook" || res.NotObserved.NoWindow != 7 {
		t.Errorf("could not come back: %v", res)
	}
}

func TestStartsThatWereNotAskedFor(t *testing.T) {
	r, _ := testRecorder(t, Options{})
	res, docs := r.ReadStartups(&pb.ReadStartupsRequest{})
	if res.NotWatched != disabled || !strings.Contains(res.NotWatchedDetail, ClassStartups) || res.NotObserved != nil || len(docs) != 0 {
		t.Errorf("%v", res)
	}
	if CheckStartups(&pb.ReadStartupsRequest{PodUids: []string{""}}) == nil {
		t.Error("took a pod with no uid")
	}
}
