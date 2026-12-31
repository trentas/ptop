package node

import (
	"cmp"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/trentas/ptop/internal/bpf"
	pb "github.com/trentas/ptop/pkg/streampb"
)

// Who holds up whom (#238): how long each workload's threads wait for a CPU, and whose ran
// there meanwhile; and what else holds them up (stalls.go). It is no class of events, and has no ring: its rows are kept by interval.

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

// runqRow is what held up one cgroup in an interval.
type runqRow struct {
	owner *pb.NodeOwner
	bpf.NodeRunqWait
	stall          bpf.NodeStall
	disks          map[string]*diskUse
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
	waits    bool // they were counted
	whole    bool // who ran was told all along
	softirqs bool // they were timed
	lost     bpf.NodeRunqLost
	cpus     bpf.NodeStallCPU
	kswapd   bool
	steal    map[int]time.Duration // nil: not read
	blocks   bool                  // the disks were watched
	disks    map[string]*disk
	unowned  map[string]*diskUse
	noRoom   bpf.NodeBlockLost
}

// What of it is on. The budget takes one step at a time.
const (
	runqWhole = iota
	runqWaits // who ran is not told
	runqBare  // nor are the softirqs timed
	runqAlone // nor the disks
	runqOff   // the waits are not counted: the reclaims are all there is
	runqSteps
)

// runqSheds is what a step down gives up.
var runqSheds = map[int32]struct {
	what string
	part pb.NodeInterferencePart
}{
	runqWaits: {"who runs while others wait for a CPU", pb.NodeInterferencePart_NODE_INTERFERENCE_PART_OCCUPANTS},
	runqBare:  {"how long softirqs hold up the workloads", pb.NodeInterferencePart_NODE_INTERFERENCE_PART_SOFTIRQ},
	runqAlone: {"how long the disks take", pb.NodeInterferencePart_NODE_INTERFERENCE_PART_DISKS},
	runqOff:   {"how long the workloads wait for a CPU", pb.NodeInterferencePart_NODE_INTERFERENCE_PART_RUN_QUEUE},
}

type interference struct {
	r     *Recorder
	timed dbTiming // watch's alone
	bytes atomic.Uint64
	// The governor asks under the recorder's mutex.
	level, want atomic.Int32
	has         [runqSteps]atomic.Bool // there is such a part to give up
	said        string                 // watch's alone

	mu      sync.Mutex
	src     runqTracer
	noQuota string
	stalls  stallTracer
	noStall string // why there is no such tracer
	untolds stallsUntold
	cpus    bpf.NodeStallCPU
	steal   map[int]time.Duration
	blocks  blockTracer
	noBlock string // why there is no such tracer
	noRoom  bpf.NodeBlockLost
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
	t, untold, err := s.r.opts.stalls()
	s.mu.Lock()
	if err != nil {
		s.noStall = err.Error()
		fmt.Fprintf(os.Stderr, "[ptop] node: no reclaim of memory and no softirq is seen: %v\n", err)
	} else {
		s.stalls, s.untolds = t, untold
		s.has[runqBare].Store(untold.softirq == "")
	}
	s.steal = readSteal("/proc")
	s.since = s.r.clock.now()
	s.weigh()
	s.mu.Unlock()
	s.openBlocks()
	s.openQueue()
}

func (s *interference) openBlocks() {
	t, err := s.r.opts.blocks()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.has[runqAlone].Store(err == nil)
	if err != nil {
		s.noBlock = err.Error()
		fmt.Fprintf(os.Stderr, "[ptop] node: no request of a disk is timed: %v\n", err)
		return
	}
	s.blocks, s.noBlock, s.noRoom = t, "", bpf.NodeBlockLost{}
	s.weigh()
}

// untold is what of it cannot be seen, for the probe's detail.
func (s *interference) untold() (out []string) {
	for _, one := range []struct{ what, why string }{
		{"no wait for a CPU is seen", s.off},
		{"no reclaim of memory and no softirq is seen", s.noStall},
		{"no reclaim by the machine is seen", s.untolds.global},
		{"no reclaim at a cgroup's limit is seen", s.untolds.memcg},
		{"no wake of kswapd is seen", s.untolds.kswapd},
		{"no softirq is seen", s.untolds.softirq},
		{"no request of a disk is timed", s.noBlock},
	} {
		if one.why != "" {
			out = append(out, one.what+": "+one.why)
		}
	}
	return out
}

// weigh adds up the maps' memory. The caller holds mu.
func (s *interference) weigh() {
	n := uint64(0)
	if s.src != nil {
		n += s.src.MapBytes()
	}
	if s.stalls != nil {
		n += s.stalls.MapBytes()
	}
	if s.blocks != nil {
		n += s.blocks.MapBytes()
	}
	s.bytes.Store(n)
}

func (s *interference) openQueue() {
	src, noQuota, err := s.r.opts.runq()
	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil {
		s.off, s.absence = err.Error(), pb.NodeCountAbsence_NODE_COUNT_ABSENCE_UNSUPPORTED_KERNEL
		s.has[runqWaits].Store(false)
		s.has[runqOff].Store(false)
		fmt.Fprintf(os.Stderr, "[ptop] node: no wait for a CPU is seen: %v\n", err)
		return
	}
	s.src, s.noQuota, s.off, s.absence, s.lost = src, noQuota, "", 0, bpf.NodeRunqLost{}
	s.partial = false
	s.has[runqWaits].Store(true)
	s.has[runqOff].Store(true)
	s.weigh()
}

// mapped is what the probe's maps take, for the budget.
func (s *interference) mapped() uint64 {
	if s == nil {
		return 0
	}
	return s.bytes.Load()
}

// spare gives up a step for the budget: who ran in the waits, then the softirqs' time, then the
// disks, and then the waits. What there is none of is no step.
func (s *interference) spare() bool {
	if s == nil {
		return false
	}
	at := s.level.Load()
	for to := at + 1; to <= runqOff; to++ {
		if s.has[to].Load() {
			return s.want.CompareAndSwap(at, to)
		}
	}
	return false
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
		due := now.Sub(s.since) >= interferenceEvery
		var on []timed
		if s.src != nil {
			on = append(on, s.src)
		}
		if s.stalls != nil {
			on = append(on, s.stalls)
		}
		if s.blocks != nil {
			on = append(on, s.blocks)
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
		if want >= runqBare {
			s.turn(now) // what was counted so far stays
		}
		s.mu.Lock()
		b := s.r.opts.Budget
		s.wait = min(max(2*s.wait, b.Cooldown), maxBackoff*b.Cooldown)
		s.again = now.Add(s.wait)
		s.sheds = append(s.sheds, &pb.NodeShed{From: timestamppb.New(now), Reason: pb.NodeShedReason_NODE_SHED_REASON_BUDGET, Interference: runqSheds[want].part})
		if n := len(s.sheds) - startsMost; n > 0 {
			s.sheds = s.sheds[n:]
		}
		s.partial = true
		var err error
		switch want {
		case runqOff:
			s.drop("to stay within the budget", wasShed)
		case runqAlone:
			s.dropBlocks("to stay within the budget")
		case runqBare:
			err = s.stalls.Softirq(false)
		default:
			err = s.src.Attribute(false)
		}
		s.mu.Unlock()
		s.level.Store(want)
		s.say(err)
		fmt.Fprintf(os.Stderr, "[ptop] node: not watching %s for %v, to stay within the budget\n", runqSheds[want].what, s.wait)
	case at > runqWhole && calm:
		s.mu.Lock()
		due := !now.Before(s.again)
		src := s.src
		s.mu.Unlock()
		if !due {
			return
		}
		s.turn(now) // the part that comes back is watched from here on
		if src == nil {
			if s.has[runqOff].Load() {
				s.openQueue()
			}
		} else {
			s.say(src.Attribute(true))
		}
		if at >= runqAlone && s.has[runqAlone].Load() {
			s.openBlocks()
		}
		s.mu.Lock()
		if s.stalls != nil {
			s.say(s.stalls.Softirq(true))
		}
		s.partial = s.src == nil
		s.endSheds(now)
		s.mu.Unlock()
		s.level.Store(runqWhole)
		s.want.Store(runqWhole)
	}
}

// endSheds closes the open ones: all of it comes back at once. The caller holds mu.
func (s *interference) endSheds(now time.Time) {
	for i, shed := range s.sheds {
		if shed.To == nil { // an answer may hold it
			shed = proto.Clone(shed).(*pb.NodeShed)
			shed.To = timestamppb.New(now)
			s.sheds[i] = shed
		}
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
	level := s.level.Load()
	at := &runqInterval{from: s.since, to: now, waits: s.src != nil, whole: s.src != nil && !s.partial && level == runqWhole}
	var waits map[uint64]*bpf.NodeRunq
	var lost bpf.NodeRunqLost
	var err, lerr error
	if s.src != nil {
		waits, err = s.src.Next()
		lost, lerr = s.src.Lost()
	}
	stalls, serr := s.turnStalls(at, level)
	blocks, berr := s.turnBlocks(at)
	s.say(cmp.Or(err, lerr, serr, berr))
	if s.src != nil && lerr == nil {
		at.lost = bpf.NodeRunqLost{Waits: lost.Waits - s.lost.Waits, PairNs: lost.PairNs - s.lost.PairNs,
			FalseMarks: lost.FalseMarks - s.lost.FalseMarks, Unmarked: lost.Unmarked - s.lost.Unmarked}
		s.lost = lost
	}
	s.since, s.partial = now, s.level.Load() != runqWhole
	ids := map[uint64]bool{}
	for id := range waits {
		ids[id] = true
	}
	for id := range stalls {
		ids[id] = true
	}
	for id := range blocks {
		ids[id] = true
	}
	for id := range ids {
		at.rows = append(at.rows, s.r.runqRow(id, waits[id], stalls[id], blocks[id]))
	}
	s.past = append(s.past, at)
	s.rows += len(at.rows)
	for s.rows > interferenceRows && len(s.past) > 1 {
		s.rows -= len(s.past[0].rows)
		s.past = slices.Delete(s.past, 0, 1)
	}
}

// turnStalls is the interval's stalls and what the machine lost in it. The caller holds mu.
func (s *interference) turnStalls(at *runqInterval, level int32) (map[uint64]*bpf.NodeStall, error) {
	steal := readSteal("/proc")
	at.steal, s.steal = stolen(s.steal, steal), steal
	if s.stalls == nil {
		return nil, nil
	}
	at.softirqs, at.kswapd = s.untolds.softirq == "" && level < runqBare, s.untolds.kswapd == ""
	rows, err := s.stalls.Next()
	cpus, cerr := s.stalls.Totals()
	if cerr == nil {
		at.cpus, s.cpus = cpus.Since(s.cpus), cpus
	}
	return rows, cmp.Or(err, cerr)
}

func (r *Recorder) runqRow(id uint64, w *bpf.NodeRunq, st *bpf.NodeStall, disks map[string]*diskUse) *runqRow {
	row := &runqRow{owner: r.owners.of(id), disks: disks}
	if st != nil {
		row.stall = *st
	}
	if w == nil {
		return row
	}
	row.NodeRunqWait = w.NodeRunqWait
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
	_ = s.src.Close()
	s.src = nil
	s.weigh()
}

// dropBlocks closes the disks' probe. The caller holds mu.
func (s *interference) dropBlocks(why string) {
	if s.blocks == nil {
		return
	}
	_ = s.blocks.Close()
	s.blocks, s.noBlock = nil, why
	s.weigh()
}

func (s *interference) close() {
	s.mu.Lock()
	s.drop("closed", 0)
	s.dropBlocks("closed")
	if s.stalls != nil {
		_ = s.stalls.Close()
		s.stalls, s.noStall = nil, "closed"
	}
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
	w.stall.Add(&row.stall)
	for name, u := range row.disks {
		if w.disks[name] == nil {
			w.disks[name] = &diskUse{}
		}
		w.disks[name].add(u)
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

// heldNs is the time the threads lost, for the order.
func (w *waiter) heldNs() uint64 {
	n := w.Long + w.stall.Global.Ns + w.stall.Memcg.Ns
	for _, ns := range w.stall.Softirq {
		n += ns
	}
	for _, u := range w.disks {
		n += u[bpf.NodeBlockRead].QueuedNs + u[bpf.NodeBlockRead].DeviceNs
	}
	return n
}

func (w *waiter) wire(top int, open []bpf.NodeStallOpen, root string) *pb.NodeHeld {
	held := &pb.NodeHeld{Owner: w.owner, Reclaim: reclaimWire(&w.stall, open), Softirqs: softirqsWire(&w.stall.Softirq), Disks: usesWire(w.disks)}
	if root != "" && w.owner.CgroupPath != "" {
		held.Pressure = cgroupPressure(filepath.Join(root, w.owner.CgroupPath))
	}
	if w.Count == 0 {
		return held
	}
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
	held.RunQueue = out
	return held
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
	untilNow := slices.ContainsFunc(spans, func(a span) bool { return !a.to.Before(now) })
	if untilNow { // with the interval that is open
		s.turn(now)
	}
	s.mu.Lock()
	past := slices.Clone(s.past)
	out.NotWatched, out.NotWatchedDetail, out.QuotaNotTold = s.absence, s.off, s.noQuota
	out.Sheds = slices.Clone(s.sheds)
	out.ReclaimNotTold, out.SoftirqNotTold = cmp.Or(s.noStall, s.untolds.global, s.untolds.memcg), cmp.Or(s.noStall, s.untolds.softirq)
	if s.stalls != nil && s.untolds.softirq == "" && s.level.Load() >= runqBare {
		out.SoftirqNotTold = "to stay within the budget"
	}
	open := map[uint64][]bpf.NodeStallOpen{}
	if s.stalls != nil && untilNow {
		all, _ := s.stalls.Open()
		for _, o := range all {
			open[o.CgroupID] = append(open[o.CgroupID], o)
		}
	}
	out.DiskNotTold, out.DiskOwnersNotTold = s.noBlock, ownersUntold(r.owners.root)
	var requests []bpf.NodeBlockOpen
	if s.blocks != nil && untilNow {
		requests, _ = s.blocks.Open()
	}
	s.mu.Unlock()

	sums := map[uint64]*waiter{}
	of := func(o *pb.NodeOwner) *waiter {
		w := sums[o.CgroupId]
		if w == nil {
			w = &waiter{runqRow: runqRow{owner: o, disks: map[string]*diskUse{}}, of: map[uint64]*occupied{}}
			sums[o.CgroupId] = w
		}
		return w
	}
	machine := &strain{steal: map[int]time.Duration{}}
	disks, unowned := map[string]*disk{}, map[string]*diskUse{}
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
		if at.waits {
			out.WatchedNs += uint64(at.to.Sub(at.from))
		}
		if at.softirqs {
			out.SoftirqWatchedNs += uint64(at.to.Sub(at.from))
		}
		machine.add(at)
		if at.blocks {
			out.DiskWatchedNs += uint64(at.to.Sub(at.from))
		}
		for name, d := range at.disks {
			if disks[name] == nil {
				disks[name] = &disk{}
			}
			disks[name].add(d)
		}
		for name, u := range at.unowned {
			if unowned[name] == nil {
				unowned[name] = &diskUse{}
			}
			unowned[name].add(u)
		}
		lost.DiskRequests, lost.DiskOwners = lost.DiskRequests+at.noRoom.Open+at.noRoom.Disks, lost.DiskOwners+at.noRoom.Owners
		lost.Reclaims, lost.SoftirqNs = lost.Reclaims+at.cpus.LostReclaim, lost.SoftirqNs+at.cpus.LostSoftirqNs
		out.OccupantsWhole = out.OccupantsWhole && at.whole
		lost.Waits, lost.OccupantsNs = lost.Waits+at.lost.Waits, lost.OccupantsNs+at.lost.PairNs
		lost.AsleepWaits, lost.AsleepUntold = lost.AsleepWaits+at.lost.FalseMarks, lost.AsleepUntold+at.lost.Unmarked
		for _, row := range at.rows {
			of(row.owner).add(row)
		}
	}
	for id := range open { // one that is in its first stall has no row yet
		of(r.owners.of(id))
	}
	if out.From != nil {
		out.Machine = machine.wire()
	}
	out.OccupantsWhole = out.OccupantsWhole && out.From != nil
	out.Losses = lost
	var all []*waiter
	var owners []*pb.NodeEvent // a cgroup that is gone is known by its rows alone
	for _, w := range sums {
		all = append(all, w)
		owners = append(owners, &pb.NodeEvent{Owner: w.owner})
	}
	top, occupants := cmp.Or(int(req.Top), defaultWaiters), cmp.Or(int(req.Occupants), defaultOccupants)
	// Whoever was asked for: who else keeps the disk is what one asks to know.
	out.Disks = r.disksWire(disks, unowned, all, requests, occupants)
	if len(req.PodUids)+len(req.CgroupIds) > 0 {
		named := r.named(&pb.SummarizeRequest{PodUids: req.PodUids, CgroupIds: req.CgroupIds}, owners)
		all = slices.DeleteFunc(all, func(w *waiter) bool {
			return !slices.ContainsFunc(named, func(n *workload) bool { return n.matches(w.owner) })
		})
	}
	slices.SortFunc(all, func(a, b *waiter) int {
		return cmp.Or(cmp.Compare(b.heldNs(), a.heldNs()), cmp.Compare(b.Ns, a.Ns), strings.Compare(a.owner.CgroupPath, b.owner.CgroupPath))
	})
	for i, w := range all {
		if i >= top {
			out.OmittedHeld = uint32(len(all) - top)
			break
		}
		out.Held = append(out.Held, w.wire(occupants, open[w.owner.CgroupId], r.owners.root))
	}
	return outward(r.clock, out)
}
