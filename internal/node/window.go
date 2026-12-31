package node

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/trentas/ptop/internal/bpf"
	pb "github.com/trentas/ptop/pkg/streampb"
)

// event1 is an event as a ring holds it.
type event1 struct {
	at  time.Time
	msg []byte
}

// openEvent is one of an interval that has not ended: it is in no ring yet.
type openEvent struct {
	event1
	class pb.NodeEventClass
}

// window is what the rings hold of a time, and all that says how whole it is.
// It is taken at one instant.
type window struct {
	from, to, asked time.Time
	// spans are what of from to to was asked for: all of it, unless the wall
	// clock was set back and read the times asked for twice.
	spans     []span
	clock     *clock
	every     time.Duration                   // failures are counted together for so long
	since     map[pb.NodeEventClass]time.Time // of the classes recorded
	rings     map[pb.NodeEventClass]*pb.NodeRing
	events    []event1        // of the classes asked for, by time
	losses    []loss          // that touch it
	sheds     []shed          // that touch it
	undecided []*pb.NodeOwner // of names that did not exist, and may be steps of a walk
	missing   map[bpf.NodeHook]string
	budget    *pb.NodeBudget
	detectors map[pb.NodeHostEventClass]detector
	logWhy    string // the kernel's log is not read
	logBehind bool   // it was not read to its end
	linkWhy   string // the network interfaces are not followed
	hostSince map[bpf.NodeHook]time.Time
	syscalls  *pb.NodeSyscallErrors // nil: the class is off
}

// answering marks an answer in progress, whose cost is the client's.
func (r *Recorder) answering() (done func()) {
	r.mu.Lock()
	r.dumps++
	r.mu.Unlock()
	return func() {
		r.mu.Lock()
		r.dumps--
		r.dumped = true
		r.mu.Unlock()
	}
}

// asked is the spans of a request's window.
func (r *Recorder) asked(from, to *timestamppb.Timestamp) func(now time.Time) []span {
	return func(now time.Time) []span { return r.clock.spans(from, to, now) }
}

// window reads what the kernel has recorded so far, and takes the time asked
// for of the classes asked for. No start: as far back as both cover. With
// taken, the events stay where they are: it is called at the instant the window
// is taken, with the counts of the intervals that have not ended.
func (r *Recorder) window(ctx context.Context, spans func(now time.Time) []span, of []pb.NodeEventClass, taken func(open []openEvent)) (*window, error) {
	fail, calls, written, flowed := slices.Contains(of, failures), slices.Contains(of, syscalls), slices.Contains(of, disks), slices.Contains(of, flows)
	r.clock.check()
	r.readLinks()
	r.log.read(logFlush) // before the time of asking: a line is no older than its reading
	v := &window{
		asked: r.clock.now(), clock: r.clock, every: r.src.AggInterval(), since: map[pb.NodeEventClass]time.Time{}, rings: map[pb.NodeEventClass]*pb.NodeRing{},
		missing: r.src.Missing(),
	}
	if err := r.sync(ctx); err != nil {
		return nil, err
	}
	v.logWhy, v.logBehind = r.log.state()
	v.linkWhy = r.links.unwatched()
	r.readLosses()
	r.fileSteps(v.asked)

	r.aggMu.Lock()
	defer r.aggMu.Unlock()
	var ended, open []bpf.NodeAggregate
	if fail || calls {
		ended, open = r.readCounted(true, calls, true)
	}
	var writes []openEvent
	if written {
		writes = r.readDisks(true)
	}
	if flowed {
		writes = append(writes, r.readFlows(true)...)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	rest := append(r.takeCounted(ended, open, true), writes...)
	r.readDetectors(v.asked)
	v.detectors, v.hostSince = maps.Clone(r.detectors), maps.Clone(r.hostSince)
	for class, g := range r.rings {
		g.expire(v.asked)
		v.since[class] = g.since
		v.rings[class] = &pb.NodeRing{
			MaxBytes: uint64(g.maxBytes), MaxAgeSeconds: uint64(r.opts.RingAge / time.Second),
			Bytes: uint64(g.bytes), Events: uint64(g.n),
		}
	}
	v.spans = spans(v.asked)
	if v.spans[0].from.IsZero() {
		since := v.covered(of)
		for len(v.spans) > 1 && v.spans[0].to.Before(since) {
			v.spans = v.spans[1:]
		}
		if v.spans[0].from.Before(since) {
			v.spans[0].from = since
		}
	}
	v.from, v.to = v.spans[0].from, v.spans[len(v.spans)-1].to
	for _, l := range r.losses {
		if v.meets(l.after, l.before) {
			v.losses = append(v.losses, l)
		}
	}
	for _, s := range r.sheds {
		to := s.to
		if to.IsZero() { // it still is
			to = v.to
		}
		if v.meets(s.from, to) {
			v.sheds = append(v.sheds, s)
		}
	}
	if fail && r.rings[failures] != nil {
		v.undecided = r.undecided(v)
	}
	v.budget = r.budget()
	v.syscalls = r.syscallErrors(v)
	if taken != nil {
		taken(rest)
		return v, nil
	}
	if g := r.rings[core]; slices.Contains(of, core) && g != nil {
		for at, msg := range g.between(v.from, v.to) {
			if v.in(at) {
				v.events = append(v.events, event1{at, msg})
			}
		}
	}
	for _, class := range []pb.NodeEventClass{failures, syscalls, disks, flows} {
		g := r.rings[class]
		if g == nil || !slices.Contains(of, class) {
			continue
		}
		// A counted failure is filed by its last one, and its first may be in
		// the window alone: holds says, once it is read.
		for at, msg := range g.between(v.from, v.to.Add(g.disorder)) {
			if !at.Before(v.from) && !at.After(v.to.Add(g.disorder)) {
				v.events = append(v.events, event1{at, msg})
			}
		}
	}
	if fail || calls || written || flowed {
		for _, e := range rest {
			if slices.Contains(of, e.class) {
				v.events = append(v.events, e.event1)
			}
		}
		slices.SortStableFunc(v.events, func(a, b event1) int { return a.at.Compare(b.at) })
	}
	return v, nil
}

// covered is since when every class asked for, of those recorded, is held.
func (v *window) covered(of []pb.NodeEventClass) time.Time {
	var t time.Time
	for class, since := range v.since {
		if slices.Contains(of, class) && since.After(t) {
			t = since
		}
	}
	if t.IsZero() {
		return v.asked
	}
	return t
}

// holds reports whether an event lies in the window, or some of the ones it
// counts may.
func (v *window) holds(ev *pb.NodeEvent) bool {
	return v.meets(times(ev))
}

// meets reports whether a time asked for lies between the two.
func (v *window) meets(first, last time.Time) bool {
	return slices.ContainsFunc(v.spans, func(s span) bool { return !last.Before(s.from) && !first.After(s.to) })
}

// in reports whether an instant was asked for.
func (v *window) in(at time.Time) bool { return v.meets(at, at) }

func times(ev *pb.NodeEvent) (first, last time.Time) {
	if c := ev.Counted; c != nil {
		return c.First.AsTime(), c.Last.AsTime()
	}
	return ev.Time.AsTime(), ev.Time.AsTime()
}

const (
	whole          = pb.NodeCountAbsence_NODE_COUNT_ABSENCE_UNSPECIFIED
	notCovered     = pb.NodeCountAbsence_NODE_COUNT_ABSENCE_NOT_COVERED
	unsupported    = pb.NodeCountAbsence_NODE_COUNT_ABSENCE_UNSUPPORTED_KERNEL
	wasShed        = pb.NodeCountAbsence_NODE_COUNT_ABSENCE_SHED
	disabled       = pb.NodeCountAbsence_NODE_COUNT_ABSENCE_DISABLED
	notImplemented = pb.NodeCountAbsence_NODE_COUNT_ABSENCE_NOT_IMPLEMENTED
	wasLost        = pb.NodeCountAbsence_NODE_COUNT_ABSENCE_LOST
	intervalCut    = pb.NodeCountAbsence_NODE_COUNT_ABSENCE_INTERVAL_CUT
	unresolvedKind = pb.NodeCountAbsence_NODE_COUNT_ABSENCE_UNRESOLVED
	unknown        = pb.NodeCountAbsence_NODE_COUNT_ABSENCE_UNKNOWN_WORKLOAD
	wasSampled     = pb.NodeCountAbsence_NODE_COUNT_ABSENCE_SAMPLED
	undecided      = pb.NodeCountAbsence_NODE_COUNT_ABSENCE_UNDECIDED

	disabledInKernel = pb.NodeCountAbsence_NODE_COUNT_ABSENCE_DISABLED_IN_KERNEL
)

// status says whether the whole window of a kind was recorded, and if not why.
func (v *window) status(i kindInfo) (pb.NodeCountAbsence, string) {
	if i.host {
		return v.hostWhole()
	}
	if !i.made() {
		return notImplemented, "this ptop does not record it"
	}
	if _, on := v.since[i.class]; !on {
		return disabled, "its class is not in --events"
	}
	if why, gone := v.missing[i.hook]; gone {
		return unsupported, why
	}
	if since := v.hostSince[i.hook]; v.from.Before(since) {
		return notCovered, "it has been watched since " + v.clock.wall(since).UTC().Format(time.RFC3339)
	}
	if why, detail := v.held(i.class); why != whole {
		return why, detail
	}
	for _, s := range v.sheds {
		if slices.Contains(s.unit.kinds, i.kind) {
			return wasShed, "not watched for part of the window, to stay within the budget"
		}
	}
	sampled := false
	for _, l := range v.losses {
		if l.touches(i.kind) {
			if l.sampled {
				sampled = true
				continue
			}
			return lossAbsence(l)
		}
	}
	if sampled && i.hook == bpf.NodeHookDrops {
		return wasSampled, "a CPU dropped more than 256 packets in 17ms, and one in 16 of the rest was looked at"
	}
	if sampled {
		return wasSampled, fmt.Sprintf("the machine made more than %d DNS queries a second, and a part of them was followed", bpf.NodeDNSLimit)
	}
	return whole, ""
}

// held says whether a class's ring has all of the window.
func (v *window) held(c pb.NodeEventClass) (pb.NodeCountAbsence, string) {
	if since := v.since[c]; v.from.Before(since) {
		return notCovered, "the ring goes back to " + v.clock.wall(since).UTC().Format(time.RFC3339)
	}
	if v.to.After(v.asked) {
		return notCovered, "the window ends in the future"
	}
	return whole, ""
}

func lossAbsence(l loss) (pb.NodeCountAbsence, string) {
	if l.log {
		return wasLost, "the kernel's log was written faster than ptop reads it"
	}
	if l.host == linkDown || l.host == linkUp {
		return wasLost, "the kernel had no room for what it told of the network interfaces"
	}
	if l.skipped {
		return wasLost, "the kernel skipped runs of its program, which may have missed some"
	}
	return wasLost, "the kernel had no room for some records"
}

// wireLosses are the losses that touch the window, one for each kind. With
// class, only its own.
func (v *window) wireLosses(class *pb.NodeEventClass) (out []*pb.NodeLoss) {
	for _, l := range v.losses {
		kinds := l.kinds
		if len(kinds) == 0 {
			kinds = []pb.NodeEventKind{pb.NodeEventKind_NODE_EVENT_KIND_UNSPECIFIED}
		}
		for _, k := range kinds {
			if i, ok := kindOf(k); class != nil && ok && i.class != *class {
				continue
			}
			out = append(out, &pb.NodeLoss{
				After: timestamppb.New(l.after), Before: timestamppb.New(l.before), Kind: k, Records: l.n, SkippedRuns: l.skipped, Sampled: l.sampled,
				HostClass: l.wireHost(k),
			})
		}
	}
	return out
}

func (v *window) wireSheds(class *pb.NodeEventClass) (out []*pb.NodeShed) {
	for _, s := range v.sheds {
		if i, ok := kindOf(s.unit.kinds[0]); class != nil && ok && i.class != *class {
			continue
		}
		w := &pb.NodeShed{Kinds: s.unit.kinds, From: timestamppb.New(s.from), Reason: s.reason}
		if !s.to.IsZero() {
			w.To = timestamppb.New(s.to)
		}
		out = append(out, w)
	}
	return out
}

// probe is the probe's state over the window: partial when it overlaps a shed.
func (v *window) probe(p *pb.ProbeInfo) *pb.ProbeInfo {
	var names []string
	for _, s := range v.sheds {
		if !slices.Contains(names, s.unit.name) {
			names = append(names, s.unit.name)
		}
	}
	if len(names) == 0 {
		return p
	}
	p = proto.Clone(p).(*pb.ProbeInfo)
	p.State = pb.ProbeState_PROBE_STATE_PARTIAL
	p.Detail = strings.TrimPrefix(p.Detail+"; not watched for part of the window, to stay within the budget: "+strings.Join(names, ", "), "; ")
	return p
}
