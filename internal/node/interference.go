package node

import (
	"cmp"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/trentas/ptop/internal/bpf"
	pb "github.com/trentas/ptop/pkg/streampb"
)

// Who holds up whom (#238): how long each workload's threads wait for a CPU, and whose ran
// there meanwhile. It is no class of events, and has no ring: its rows are kept by interval.

const (
	interferenceEvery = 10 * time.Second
	// interferenceRows is what is kept, a row a cgroup and an interval. On a machine with 200
	// busy cgroups that is a quarter of an hour, and on one with 30 an hour and a half.
	interferenceRows = 20000
	// maxOccupants is what a row keeps by name, the most first. The rest is one figure.
	maxOccupants     = 8
	defaultOccupants = 5
	mostOccupants    = 20
	defaultWaiters   = 20
	mostWaiters      = 200
)

// runqTracer is *bpf.NodeRunqTracer.
type runqTracer interface {
	Attribute(on bool) error
	Next() (map[uint64]*bpf.NodeRunq, error)
	Lost() (bpf.NodeRunqLost, error)
	RunTime() (time.Duration, uint64)
	MapBytes() uint64
	Close() error
}

func openRunqTracer() (runqTracer, string, error) {
	t, err := bpf.OpenNodeRunqTracer()
	if err != nil { // not a nil pointer in an interface
		return nil, "", err
	}
	return t, t.NoQuota, nil
}

// runqRow is one cgroup's waits in an interval.
type runqRow struct {
	owner *pb.NodeOwner
	bpf.NodeRunqWait
	by             []occupied // other cgroups, the most first
	rest, own      uint64
	quota, unknown uint64
}

type occupied struct {
	owner *pb.NodeOwner
	ns    uint64
}

type runqInterval struct {
	from, to time.Time
	rows     []*runqRow
	whole    bool // who ran was told all along
	lost     bpf.NodeRunqLost
}

// What of it is on. The budget takes one step at a time.
const (
	runqWhole = iota
	runqWaits // who ran is not told
	runqOff
)

type interference struct {
	r     *Recorder
	timed dbTiming // watch's alone
	bytes atomic.Uint64
	// The governor asks under the recorder's mutex.
	level, want atomic.Int32
	said        string // watch's alone

	mu      sync.Mutex
	src     runqTracer
	noQuota string
	past    []*runqInterval // the oldest first
	rows    int
	since   time.Time // the open interval's
	partial bool      // who ran was not told in some of it
	lost    bpf.NodeRunqLost
	sheds   []*pb.NodeShed
	off     string // why there is no tracer
	absence pb.NodeCountAbsence
	again   time.Time
	wait    time.Duration
}

func (s *interference) open() {
	src, noQuota, err := s.r.opts.runq()
	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil {
		s.off, s.absence = err.Error(), pb.NodeCountAbsence_NODE_COUNT_ABSENCE_UNSUPPORTED_KERNEL
		fmt.Fprintf(os.Stderr, "[ptop] node: no wait for a CPU is seen: %v\n", err)
		return
	}
	s.src, s.noQuota, s.off, s.absence, s.lost = src, noQuota, "", 0, bpf.NodeRunqLost{}
	s.since, s.partial = s.r.clock.now(), false
	s.bytes.Store(src.MapBytes())
}

// mapped is what the probe's maps take, for the budget.
func (s *interference) mapped() uint64 {
	if s == nil {
		return 0
	}
	return s.bytes.Load()
}

// spare gives up a step for the budget: who ran in the waits, and then the waits.
func (s *interference) spare() bool {
	if s == nil {
		return false
	}
	at := s.level.Load()
	return at < runqOff && s.want.CompareAndSwap(at, at+1)
}

func (s *interference) watch() {
	defer s.r.wg.Done()
	defer s.close()
	t := time.NewTicker(startupCharge)
	defer t.Stop()
	for {
		select {
		case <-s.r.stop:
			return
		case <-t.C:
		}
		now := s.r.clock.now()
		s.step(now)
		s.mu.Lock()
		due := s.src != nil && now.Sub(s.since) >= interferenceEvery
		var on []timed
		if s.src != nil {
			on = append(on, s.src)
		}
		s.mu.Unlock()
		if due {
			s.turn(now)
		}
		s.r.charge(&s.timed, on, now)
	}
}

// step does what the budget asked for, and puts it all back once it can.
func (s *interference) step(now time.Time) {
	s.r.mu.Lock()
	calm := s.r.room.level == 0
	s.r.mu.Unlock()
	at, want := s.level.Load(), s.want.Load()
	switch {
	case want > at:
		if want == runqOff {
			s.turn(now) // what was counted so far stays
		}
		s.mu.Lock()
		b := s.r.opts.Budget
		s.wait = min(max(2*s.wait, b.Cooldown), maxBackoff*b.Cooldown)
		s.again = now.Add(s.wait)
		s.endShed(now)
		what := "who runs while others wait for a CPU"
		detail := pb.NodeInterferencePart_NODE_INTERFERENCE_PART_OCCUPANTS
		if want == runqOff {
			what, detail = "how long the workloads wait for a CPU", pb.NodeInterferencePart_NODE_INTERFERENCE_PART_RUN_QUEUE
		}
		s.sheds = append(s.sheds, &pb.NodeShed{From: timestamppb.New(now), Reason: pb.NodeShedReason_NODE_SHED_REASON_BUDGET, Interference: detail})
		if n := len(s.sheds) - startsMost; n > 0 {
			s.sheds = s.sheds[n:]
		}
		s.partial = true
		var err error
		if want == runqOff {
			s.drop("to stay within the budget", wasShed)
		} else if s.src != nil {
			err = s.src.Attribute(false)
		}
		s.mu.Unlock()
		s.level.Store(want)
		s.say(err)
		fmt.Fprintf(os.Stderr, "[ptop] node: not watching %s for %v, to stay within the budget\n", what, s.wait)
	case at > runqWhole && calm:
		s.mu.Lock()
		due := !now.Before(s.again)
		src := s.src
		s.mu.Unlock()
		if !due {
			return
		}
		if src == nil {
			s.open()
		} else {
			s.say(src.Attribute(true))
		}
		s.mu.Lock()
		s.endShed(now)
		s.mu.Unlock()
		s.level.Store(runqWhole)
		s.want.Store(runqWhole)
	}
}

// endShed closes the open one. The caller holds mu.
func (s *interference) endShed(now time.Time) {
	if n := len(s.sheds); n > 0 && s.sheds[n-1].To == nil {
		s.sheds[n-1].To = timestamppb.New(now)
	}
}

func (s *interference) say(err error) {
	if err == nil {
		s.said = ""
	} else if err.Error() != s.said {
		s.said = err.Error()
		fmt.Fprintf(os.Stderr, "[ptop] node: waits for a CPU: %v\n", err)
	}
}

// turn ends the interval and files it.
func (s *interference) turn(now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.src == nil {
		return
	}
	waits, err := s.src.Next()
	lost, lerr := s.src.Lost()
	s.say(cmp.Or(err, lerr))
	at := &runqInterval{from: s.since, to: now, whole: !s.partial && s.level.Load() == runqWhole}
	if lerr == nil {
		at.lost = bpf.NodeRunqLost{Waits: lost.Waits - s.lost.Waits, PairNs: lost.PairNs - s.lost.PairNs,
			FalseMarks: lost.FalseMarks - s.lost.FalseMarks, Unmarked: lost.Unmarked - s.lost.Unmarked}
		s.lost = lost
	}
	s.since, s.partial = now, s.level.Load() != runqWhole
	for id, w := range waits {
		at.rows = append(at.rows, s.r.runqRow(id, w))
	}
	s.past = append(s.past, at)
	s.rows += len(at.rows)
	for s.rows > interferenceRows && len(s.past) > 1 {
		s.rows -= len(s.past[0].rows)
		s.past = slices.Delete(s.past, 0, 1)
	}
}

func (r *Recorder) runqRow(id uint64, w *bpf.NodeRunq) *runqRow {
	row := &runqRow{owner: r.owners.of(id), NodeRunqWait: w.NodeRunqWait}
	for by, ns := range w.By {
		switch by {
		case bpf.NodeRunqUnattributed:
			row.unknown += ns
		case bpf.NodeRunqQuota:
			row.quota += ns
		case id:
			row.own += ns
		default:
			row.by = append(row.by, occupied{r.owners.of(by), ns})
		}
	}
	slices.SortFunc(row.by, func(a, b occupied) int {
		return cmp.Or(cmp.Compare(b.ns, a.ns), cmp.Compare(a.owner.CgroupId, b.owner.CgroupId))
	})
	for _, o := range row.by[min(len(row.by), maxOccupants):] {
		row.rest += o.ns
	}
	row.by = slices.Clip(row.by[:min(len(row.by), maxOccupants)])
	return row
}

// drop closes the probe. The caller holds mu.
func (s *interference) drop(why string, absence pb.NodeCountAbsence) {
	if s.src == nil {
		return
	}
	s.off, s.absence = why, absence
	s.bytes.Store(0)
	_ = s.src.Close()
	s.src = nil
}

func (s *interference) close() {
	s.mu.Lock()
	s.drop("closed", 0)
	s.mu.Unlock()
	s.r.charge(&s.timed, nil, s.r.clock.now())
}

// CheckInterference refuses a request ReadInterference cannot answer.
func CheckInterference(req *pb.ReadInterferenceRequest) error {
	if req.Top > mostWaiters || req.Occupants > mostOccupants {
		return fmt.Errorf("top is %d at most, and occupants %d", mostWaiters, mostOccupants)
	}
	return CheckSummary(&pb.SummarizeRequest{From: req.From, To: req.To, PodUids: req.PodUids, CgroupIds: req.CgroupIds})
}

// waiter adds up the rows of one cgroup.
type waiter struct {
	runqRow
	of map[uint64]*occupied
}

func (w *waiter) add(row *runqRow) {
	w.Count, w.Ns, w.Long = w.Count+row.Count, w.Ns+row.Ns, w.Long+row.Long
	for i, n := range row.Hist {
		w.Hist[i] += n
	}
	w.rest, w.own, w.quota, w.unknown = w.rest+row.rest, w.own+row.own, w.quota+row.quota, w.unknown+row.unknown
	for _, o := range row.by {
		if had := w.of[o.owner.CgroupId]; had != nil {
			had.ns += o.ns
		} else {
			w.of[o.owner.CgroupId] = &occupied{o.owner, o.ns}
		}
	}
}

func (w *waiter) wire(top int) *pb.NodeHeld {
	out := &pb.NodeRunQueue{
		Waits: w.Count, WaitNs: w.Ns, LongWaitNs: w.Long,
		QuotaNs: w.quota, OwnNs: w.own, UnattributedNs: w.unknown, OtherOccupantsNs: w.rest,
	}
	last := len(w.Hist)
	for last > 0 && w.Hist[last-1] == 0 {
		last--
	}
	for _, n := range w.Hist[:last] {
		out.Histogram = append(out.Histogram, uint64(n))
	}
	var by []*occupied
	for _, o := range w.of {
		by = append(by, o)
	}
	slices.SortFunc(by, func(a, b *occupied) int {
		return cmp.Or(cmp.Compare(b.ns, a.ns), cmp.Compare(a.owner.CgroupId, b.owner.CgroupId))
	})
	for i, o := range by {
		if i < top {
			out.Occupants = append(out.Occupants, &pb.NodeOccupant{Owner: o.owner, Ns: o.ns})
		} else {
			out.OtherOccupantsNs += o.ns
		}
	}
	return &pb.NodeHeld{Owner: w.owner, RunQueue: out}
}

// ReadInterference adds up a window's waits, by who waited.
func (r *Recorder) ReadInterference(req *pb.ReadInterferenceRequest) *pb.ReadInterferenceResponse {
	defer r.answering()()
	r.clock.check()
	out := &pb.ReadInterferenceResponse{RecorderStarted: timestamppb.New(r.started), Ptop: r.opts.Build,
		LongWaitThresholdNs: uint64(bpf.NodeRunqThreshold)}
	s := r.interference
	if s == nil {
		out.NotWatched, out.NotWatchedDetail = pb.NodeCountAbsence_NODE_COUNT_ABSENCE_DISABLED, "--events leaves "+ClassInterference+" out"
		return out
	}
	now := r.clock.now()
	spans := r.asked(req.From, req.To)(now)
	if slices.ContainsFunc(spans, func(a span) bool { return !a.to.Before(now) }) { // with the interval that is open
		s.turn(now)
	}
	s.mu.Lock()
	past := slices.Clone(s.past)
	out.NotWatched, out.NotWatchedDetail, out.QuotaNotTold = s.absence, s.off, s.noQuota
	out.Sheds = slices.Clone(s.sheds)
	s.mu.Unlock()

	sums := map[uint64]*waiter{}
	lost := &pb.NodeInterferenceLosses{}
	out.OccupantsWhole = true
	for _, at := range past {
		if !slices.ContainsFunc(spans, func(a span) bool { return at.to.After(a.from) && at.from.Before(a.to) }) {
			continue
		}
		if out.From == nil {
			out.From = timestamppb.New(at.from)
		}
		out.To = timestamppb.New(at.to)
		out.WatchedNs += uint64(at.to.Sub(at.from))
		out.OccupantsWhole = out.OccupantsWhole && at.whole
		lost.Waits, lost.OccupantsNs = lost.Waits+at.lost.Waits, lost.OccupantsNs+at.lost.PairNs
		lost.AsleepWaits, lost.AsleepUntold = lost.AsleepWaits+at.lost.FalseMarks, lost.AsleepUntold+at.lost.Unmarked
		for _, row := range at.rows {
			w := sums[row.owner.CgroupId]
			if w == nil {
				w = &waiter{runqRow: runqRow{owner: row.owner}, of: map[uint64]*occupied{}}
				sums[row.owner.CgroupId] = w
			}
			w.add(row)
		}
	}
	out.OccupantsWhole = out.OccupantsWhole && out.From != nil
	out.Losses = lost
	var all []*waiter
	var owners []*pb.NodeEvent // a cgroup that is gone is known by its rows alone
	for _, w := range sums {
		all = append(all, w)
		owners = append(owners, &pb.NodeEvent{Owner: w.owner})
	}
	if len(req.PodUids)+len(req.CgroupIds) > 0 {
		named := r.named(&pb.SummarizeRequest{PodUids: req.PodUids, CgroupIds: req.CgroupIds}, owners)
		all = slices.DeleteFunc(all, func(w *waiter) bool {
			return !slices.ContainsFunc(named, func(n *workload) bool { return n.matches(w.owner) })
		})
	}
	slices.SortFunc(all, func(a, b *waiter) int {
		return cmp.Or(cmp.Compare(b.Long, a.Long), cmp.Compare(b.Ns, a.Ns), strings.Compare(a.owner.CgroupPath, b.owner.CgroupPath))
	})
	top, occupants := cmp.Or(int(req.Top), defaultWaiters), cmp.Or(int(req.Occupants), defaultOccupants)
	for i, w := range all {
		if i >= top {
			out.OmittedHeld = uint32(len(all) - top)
			break
		}
		out.Held = append(out.Held, w.wire(occupants))
	}
	return outward(r.clock, out)
}
