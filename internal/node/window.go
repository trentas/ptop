package node

import (
	"context"
	"fmt"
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

// window is what the rings hold of a time, and all that says how whole it is.
// It is taken at one instant.
type window struct {
	from, to, asked time.Time
	since           map[pb.NodeEventClass]time.Time // of the classes recorded
	rings           map[pb.NodeEventClass]*pb.NodeRing
	events          []event1        // of the classes asked for, by time
	losses          []loss          // that touch it
	sheds           []shed          // that touch it
	undecided       []*pb.NodeOwner // of names that did not exist, and may be steps of a walk
	missing         map[bpf.NodeHook]string
	budget          *pb.NodeBudget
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

// window reads what the kernel has recorded so far, and takes the time from
// from to to of the classes asked for. No from: as far back as both cover. With
// taken, the events stay where they are: it is called at the instant the window
// is taken, with the counts of the intervals that have not ended.
func (r *Recorder) window(ctx context.Context, from, to *timestamppb.Timestamp, sec, fail bool, taken func(open []event1)) (*window, error) {
	v := &window{
		asked: time.Now(), since: map[pb.NodeEventClass]time.Time{}, rings: map[pb.NodeEventClass]*pb.NodeRing{},
		missing: r.src.Missing(),
	}
	if err := r.sync(ctx); err != nil {
		return nil, err
	}
	r.readLosses()

	r.aggMu.Lock()
	defer r.aggMu.Unlock()
	var ended, open []bpf.NodeAggregate
	if fail {
		ended, open = r.readCounted(true)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	rest := r.takeCounted(ended, open, true)
	for class, g := range r.rings {
		g.expire(v.asked)
		v.since[class] = g.since
		v.rings[class] = &pb.NodeRing{
			MaxBytes: uint64(g.maxBytes), MaxAgeSeconds: uint64(r.opts.RingAge / time.Second),
			Bytes: uint64(g.bytes), Events: uint64(g.n),
		}
	}
	v.from, v.to = v.covered(sec, fail), v.asked
	if from != nil {
		v.from = from.AsTime()
	}
	if to != nil {
		v.to = to.AsTime()
	}
	for _, l := range r.losses {
		if !l.before.Before(v.from) && !l.after.After(v.to) {
			v.losses = append(v.losses, l)
		}
	}
	for _, s := range r.sheds {
		if !s.from.After(v.to) && (s.to.IsZero() || !s.to.Before(v.from)) {
			v.sheds = append(v.sheds, s)
		}
	}
	if fail && r.rings[failures] != nil {
		v.undecided = r.undecided(v.from, v.to)
	}
	v.budget = r.budget()
	if taken != nil {
		taken(rest)
		return v, nil
	}
	if g := r.rings[core]; sec && g != nil {
		for at, msg := range g.between(v.from, v.to) {
			if !at.Before(v.from) && !at.After(v.to) {
				v.events = append(v.events, event1{at, msg})
			}
		}
	}
	if g := r.rings[failures]; fail && g != nil {
		// A counted failure is filed by its last one, and its first may be in
		// the window alone: holds says, once it is read.
		for at, msg := range g.between(v.from, v.to.Add(g.disorder)) {
			if !at.Before(v.from) && !at.After(v.to.Add(g.disorder)) {
				v.events = append(v.events, event1{at, msg})
			}
		}
		v.events = append(v.events, rest...)
		slices.SortStableFunc(v.events, func(a, b event1) int { return a.at.Compare(b.at) })
	}
	return v, nil
}

// covered is since when every class asked for, of those recorded, is held.
func (v *window) covered(sec, fail bool) time.Time {
	var t time.Time
	for class, since := range v.since {
		if (class == core && sec || class == failures && fail) && since.After(t) {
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
	first, last := span(ev)
	return !last.Before(v.from) && !first.After(v.to)
}

func span(ev *pb.NodeEvent) (first, last time.Time) {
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
)

// status says whether the whole window of a kind was recorded, and if not why.
func (v *window) status(i kindInfo) (pb.NodeCountAbsence, string) {
	if i.rec == 0 {
		return notImplemented, "this ptop does not record it"
	}
	since, on := v.since[i.class]
	if !on {
		return disabled, "its class is not in --events"
	}
	if why, gone := v.missing[i.hook]; gone {
		return unsupported, why
	}
	if v.from.Before(since) {
		return notCovered, "the ring goes back to " + since.UTC().Format(time.RFC3339)
	}
	if v.to.After(v.asked) {
		return notCovered, "the window ends in the future"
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
			if l.skipped {
				return wasLost, "the kernel skipped runs of its program, which may have missed some"
			}
			return wasLost, "the kernel had no room for some records"
		}
	}
	if sampled {
		return wasSampled, fmt.Sprintf("the machine made more than %d DNS queries a second, and a part of them was followed", bpf.NodeDNSLimit)
	}
	return whole, ""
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
