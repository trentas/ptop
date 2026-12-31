package node

import (
	"fmt"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/trentas/ptop/internal/bpf"
	"github.com/trentas/ptop/pkg/collector"
	pb "github.com/trentas/ptop/pkg/streampb"
)

// The start of each new container (#243): the startup probe with a window a container, and
// the documents of the last ones. It is no class of events, and has no ring.

const (
	startsEach = 8 // of a pod, or of a container that is in none
	startsMost = 256
	// startupBusy is how often the windows are looked at while one is open, or may be
	// soon. Else startupQuiet: a container's making is told at once.
	startupBusy   = 250 * time.Millisecond
	startupQuiet  = 5 * time.Second
	startupCharge = time.Second
)

// startupTracer is *bpf.NodeStartupTracer.
type startupTracer interface {
	Made() <-chan struct{}
	Poll(now time.Time) (ended []bpf.NodeStart, open int, err error)
	Following() bool
	Counts() (bpf.NodeStartupCounts, error)
	RunTime() (time.Duration, uint64)
	MapBytes() uint64
	Close() error
}

func openStartupTracer(limit time.Duration) (startupTracer, error) {
	t, err := bpf.OpenNodeStartupTracer(limit, collector.PathClassesOf)
	if err != nil { // not a nil pointer in an interface
		return nil, err
	}
	return t, nil
}

type nodeStart struct {
	at    time.Time
	owner *pb.NodeOwner
	doc   collector.Startup
}

type startups struct {
	r     *Recorder
	timed dbTiming // watch's alone
	bytes atomic.Uint64
	// The governor asks under the recorder's mutex, and mu is held while programs detach.
	busy, drop atomic.Bool // they follow a start; the budget asks for them
	said       string      // the last error: it is told once. watch's alone

	mu        sync.Mutex
	src       startupTracer
	byWork    map[string][]*nodeStart
	kept      int
	forgotten uint64
	opened    int
	missed    bpf.NodeStartupCounts // of the tracers that were closed
	sheds     []*pb.NodeShed
	off       string // why there is no tracer
	absence   pb.NodeCountAbsence
	again     time.Time
	wait      time.Duration
}

// open loads the probe.
func (s *startups) open() {
	src, err := s.r.opts.starts(s.r.opts.StartupWindow)
	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil {
		s.off, s.absence = err.Error(), pb.NodeCountAbsence_NODE_COUNT_ABSENCE_UNSUPPORTED_KERNEL
		fmt.Fprintf(os.Stderr, "[ptop] node: no container's start is followed: %v\n", err)
		return
	}
	s.src, s.off, s.absence = src, "", 0
	s.bytes.Store(src.MapBytes())
	if n := len(s.sheds); n > 0 && s.sheds[n-1].To == nil {
		s.sheds[n-1].To = timestamppb.New(s.r.clock.now())
	}
}

// mapped is what the probe's maps take, for the budget.
func (s *startups) mapped() uint64 {
	if s == nil {
		return 0
	}
	return s.bytes.Load()
}

// spare gives the programs up for the budget, if they cost anything now.
func (s *startups) spare() bool {
	return s != nil && s.busy.Load() && s.drop.CompareAndSwap(false, true)
}

func (s *startups) watch() {
	defer s.r.wg.Done()
	defer s.close()
	charged := s.r.clock.now()
	for {
		s.mu.Lock()
		var made <-chan struct{}
		every := startupQuiet
		if s.src != nil {
			made = s.src.Made()
			if s.src.Following() {
				every = startupBusy
			}
		}
		s.mu.Unlock()
		t := time.NewTimer(every)
		select {
		case <-s.r.stop:
			t.Stop()
			return
		case _, ok := <-made:
			if !ok { // it reads no more, and has said so
				time.Sleep(startupBusy)
			}
		case <-t.C:
		}
		t.Stop()
		now := s.r.clock.now()
		s.look(now)
		if now.Sub(charged) >= startupCharge {
			charged = now
			s.cost(now)
		}
	}
}

// cost charges the programs that follow a tree to the budget. The two that wait for a
// container cost what its making and an exec do.
func (s *startups) cost(now time.Time) {
	var on []timed
	s.mu.Lock()
	if s.src != nil && s.src.Following() {
		on = append(on, s.src)
	}
	s.mu.Unlock()
	s.r.charge(&s.timed, on, now)
}

// look files the starts that are over, and does what the budget asked for.
func (s *startups) look(now time.Time) {
	s.r.mu.Lock()
	level := s.r.room.level
	s.r.mu.Unlock()
	s.mu.Lock()
	reopen := s.src == nil && s.absence == wasShed && level == 0 && !now.Before(s.again)
	if s.src != nil && s.drop.Load() {
		s.shed(now)
	}
	src := s.src
	s.mu.Unlock()
	if reopen {
		s.open()
	}
	if src == nil {
		return
	}
	s.mu.Lock()
	ended, open, err := src.Poll(now)
	s.opened = open
	s.mu.Unlock()
	s.busy.Store(src.Following())
	if err == nil {
		s.said = ""
	} else if err.Error() != s.said {
		s.said = err.Error()
		fmt.Fprintf(os.Stderr, "[ptop] node: containers' starts: %v\n", err)
	}
	for _, e := range ended {
		s.file(&nodeStart{at: now.Add(-e.Ago), owner: s.r.owners.of(e.CgroupID), doc: collector.StartupOf(e.Reading, s.r.opts.StartupWindow)})
	}
}

// shed closes the probe for a while. The caller holds mu.
func (s *startups) shed(now time.Time) {
	b := s.r.opts.Budget
	s.wait = min(max(2*s.wait, b.Cooldown), maxBackoff*b.Cooldown)
	s.again = now.Add(s.wait)
	s.off, s.absence = "to stay within the budget", wasShed
	s.sheds = append(s.sheds, &pb.NodeShed{From: timestamppb.New(now), Reason: pb.NodeShedReason_NODE_SHED_REASON_BUDGET})
	if n := len(s.sheds) - startsMost; n > 0 {
		s.sheds = s.sheds[n:]
	}
	s.drain()
	fmt.Fprintf(os.Stderr, "[ptop] node: not following containers' starts for %v, to stay within the budget\n", s.wait)
}

// drain closes the probe and keeps its counts. The caller holds mu.
func (s *startups) drain() {
	if s.src == nil {
		return
	}
	s.missed = s.counts()
	s.bytes.Store(0)
	_ = s.src.Close()
	s.src, s.opened = nil, 0
	s.busy.Store(false)
	s.drop.Store(false)
}

func (s *startups) counts() bpf.NodeStartupCounts {
	m := s.missed
	if s.src != nil {
		if c, err := s.src.Counts(); err == nil {
			m.NoSlot, m.Late, m.NoRoom, m.Sandboxes = m.NoSlot+c.NoSlot, m.Late+c.Late, m.NoRoom+c.NoRoom, m.Sandboxes+c.Sandboxes
		}
	}
	return m
}

func (s *startups) close() {
	s.mu.Lock()
	s.drain()
	s.mu.Unlock()
	s.r.charge(&s.timed, nil, s.r.clock.now())
}

func startedBy(o *pb.NodeOwner) string {
	if o.PodUid != "" {
		return o.PodUid
	}
	return fmt.Sprint(o.ContainerId, " ", o.CgroupId)
}

func (s *startups) file(n *nodeStart) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := startedBy(n.owner)
	s.byWork[key] = append(s.byWork[key], n)
	s.kept++
	if len(s.byWork[key]) > startsEach {
		s.forget(key)
	}
	for s.kept > startsMost {
		oldest := ""
		for k, l := range s.byWork {
			if oldest == "" || l[0].at.Before(s.byWork[oldest][0].at) {
				oldest = k
			}
		}
		s.forget(oldest)
	}
}

func (s *startups) forget(key string) {
	l := slices.Delete(s.byWork[key], 0, 1)
	if s.byWork[key] = l; len(l) == 0 {
		delete(s.byWork, key)
	}
	s.kept--
	s.forgotten++
}

// CheckStartups refuses a request ReadStartups cannot answer.
func CheckStartups(req *pb.ReadStartupsRequest) error {
	return CheckSummary(&pb.SummarizeRequest{PodUids: req.PodUids, CgroupIds: req.CgroupIds})
}

// ReadStartups has the starts that are over, and the document of each, in the same order.
func (r *Recorder) ReadStartups(req *pb.ReadStartupsRequest) (*pb.ReadStartupsResponse, []collector.Startup) {
	defer r.answering()()
	out := &pb.ReadStartupsResponse{RecorderStarted: timestamppb.New(r.started), Ptop: r.opts.Build}
	s := r.startups
	if s == nil {
		out.NotWatched, out.NotWatchedDetail = pb.NodeCountAbsence_NODE_COUNT_ABSENCE_DISABLED, "--events leaves "+ClassStartups+" out"
		return out, nil
	}
	var of []*nodeStart
	var owners []*pb.NodeEvent // a container that is gone is known by its start alone
	s.mu.Lock()
	for _, l := range s.byWork {
		of = append(of, l...)
	}
	s.mu.Unlock()
	for _, n := range of {
		owners = append(owners, &pb.NodeEvent{Owner: n.owner})
	}
	if len(req.PodUids)+len(req.CgroupIds) > 0 {
		named := r.named(&pb.SummarizeRequest{PodUids: req.PodUids, CgroupIds: req.CgroupIds}, owners)
		of = slices.DeleteFunc(of, func(n *nodeStart) bool {
			return !slices.ContainsFunc(named, func(w *workload) bool { return w.matches(n.owner) })
		})
	}
	slices.SortFunc(of, func(a, b *nodeStart) int { return a.at.Compare(b.at) })
	var docs []collector.Startup
	for _, n := range of {
		out.Starts = append(out.Starts, &pb.NodeStartup{Owner: n.owner, Time: timestamppb.New(n.at)})
		docs = append(docs, n.doc)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.counts()
	out.Open, out.Forgotten, out.Sheds = uint32(s.opened), s.forgotten, slices.Clone(s.sheds)
	out.NotObserved = &pb.NodeStartupsMissed{NoWindow: m.NoSlot, NotAttached: m.Late, NoRoom: m.NoRoom, PodSandboxes: m.Sandboxes}
	out.NotWatched, out.NotWatchedDetail = s.absence, s.off
	return outward(r.clock, out), docs
}
