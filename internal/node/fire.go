package node

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/trentas/ptop/pkg/streampb"
)

const (
	// maxWindowBytes is one kept window's events, maxKeptBytes every kept
	// window's and report's together. The oldest go first.
	maxWindowBytes = 2 << 20
	maxKeptBytes   = 8 << 20
	maxFiresHeld   = 64
)

// fire is a condition that happened, and its evidence. Recorder.mu guards it.
type fire struct {
	id       uint64
	a        *armed
	at       time.Time // the event's
	from, to time.Time
	event    *pb.NodeEvent
	since    map[pb.NodeEventClass]time.Time // when it fired: nothing is evicted from here on

	open    bool // events that are filed go here too
	live    []event1
	liveLen int
	omitted uint64

	window  *pb.DumpHeader
	events  []event1
	dropped bool

	capture pb.NodeCaptureOutcome
	detail  string
	report  *pb.CaptureReport
}

func (f *fire) ready() bool {
	return (f.window != nil || f.dropped) && f.capture != pb.NodeCaptureOutcome_NODE_CAPTURE_OUTCOME_RUNNING
}

func (f *fire) wire() *pb.NodeTriggerFire {
	return &pb.NodeTriggerFire{
		FireId: f.id, TriggerId: f.a.id, Trigger: f.a.t, FiredAt: timestamppb.New(f.at), Event: f.event, Ready: f.ready(),
		Window: f.window, WindowOmitted: f.omitted, WindowDropped: f.dropped,
		Capture: f.capture, CaptureDetail: f.detail, Report: f.report,
	}
}

func (f *fire) bytes() (n int) {
	for _, e := range f.events {
		n += len(e.msg)
	}
	if f.report != nil {
		n += proto.Size(f.report)
	}
	return n
}

// keeps reports whether an event is evidence: the trigger's workload's, or
// perhaps its own.
func (f *fire) keeps(o *pb.NodeOwner) bool {
	return o.Attribution == pb.NodeAttribution_NODE_ATTRIBUTION_UNRESOLVED || f.a.mine(o)
}

// file puts an event in its ring, and in the windows being kept. The caller
// holds mu.
func (r *Recorder) file(ev *pb.NodeEvent, at time.Time, msg []byte) {
	i, _ := kindOf(ev.Kind)
	if g := r.rings[i.class]; g != nil {
		g.add(at, msg)
	}
	for _, f := range r.fires {
		if !f.open || at.Before(f.from) || !f.keeps(ev.Owner) {
			continue
		}
		if f.liveLen+len(msg) > maxWindowBytes/2 {
			f.omitted++
			continue
		}
		f.live = append(f.live, event1{at, msg})
		f.liveLen += len(msg)
	}
}

// match fires the triggers that waited for ev, whose last occurrence is at. For
// failures counted together, last is that on the kernel's clock: the wall
// clock's differs by microseconds from one reading to the next, and would have
// one failure fire twice. The caller holds mu.
func (r *Recorder) match(ev *pb.NodeEvent, at time.Time, last time.Duration) {
	select {
	case <-r.stop: // Close waits for what fires have started
		return
	default:
	}
	for _, a := range r.armed {
		if a.matches(ev, at, last) {
			a.counted = max(a.counted, last)
			r.fire(a, ev, at)
		}
	}
}

// waiting reports whether an event of a time could fire anything.
func (r *Recorder) waiting(at time.Time, last time.Duration) bool {
	return slices.ContainsFunc(r.armed, func(a *armed) bool { return a.waits(at, last) })
}

func (r *Recorder) fire(a *armed, ev *pb.NodeEvent, at time.Time) {
	seconds := func(n *uint32) time.Duration { return time.Duration(*n) * time.Second }
	a.fires++
	if d := seconds(a.t.CooldownSeconds); d > 0 { // with none, two CPUs' events may come out of order
		a.next = at.Add(d)
	}
	r.lastFire++
	f := &fire{
		id: r.lastFire, a: a, at: at, event: ev, open: true, since: map[pb.NodeEventClass]time.Time{},
		from: at.Add(-seconds(a.t.PreSeconds)), to: at.Add(seconds(a.t.PostSeconds)),
	}
	// What the rings hold of the window. Their bytes stay once they move on.
	var past []event1
	for class, g := range r.rings {
		f.since[class] = g.since
		for at, msg := range g.between(f.from, f.to) {
			if !at.Before(f.from) {
				past = append(past, event1{at, msg})
			}
		}
	}
	r.fires = append(r.fires, f)
	if len(r.fires) > maxFiresHeld {
		r.fires = r.fires[1:]
	}
	r.wg.Add(1)
	go r.collect(f, past)
	r.startCapture(f)
	r.tell()
}

// tell wakes who watches the fires. The caller holds mu.
func (r *Recorder) tell() {
	close(r.news)
	r.news = make(chan struct{})
}

// collect keeps f's window once it is over.
func (r *Recorder) collect(f *fire, past []event1) {
	defer r.wg.Done()
	// Nearest to the event first, should there be too many.
	slices.SortStableFunc(past, func(a, b event1) int { return a.at.Compare(b.at) })
	var kept []event1
	size, omitted := 0, uint64(0)
	for _, e := range slices.Backward(past) {
		var ev pb.NodeEvent
		if proto.Unmarshal(e.msg, &ev) != nil || !f.keeps(ev.Owner) {
			continue
		}
		if size += len(e.msg); size > maxWindowBytes/2 {
			omitted++
			continue
		}
		kept = append(kept, event1{e.at, slices.Clone(e.msg)}) // not the ring's segment
	}
	past = nil

	select {
	case <-r.stop:
		return
	case <-time.After(f.to.Sub(r.clock.now()) + time.Millisecond):
	}
	ctx, cancel := context.WithTimeout(context.Background(), syncTimeout)
	defer cancel()
	v, err := r.window(ctx, func(time.Time) []span { return []span{{f.from, f.to}} }, []pb.NodeEventClass{failures, syscalls, disks, flows}, func(open []openEvent) {
		f.open = false
		kept = append(kept, f.live...)
		for _, e := range open {
			kept = append(kept, e.event1)
		}
		f.live = nil
	})
	r.mu.Lock()
	defer r.mu.Unlock()
	defer r.tell()
	if err != nil {
		f.open, f.live, f.dropped, f.detail = false, nil, true, "the window was not kept: "+err.Error()
		return
	}
	v.since = f.since
	kept = slices.DeleteFunc(kept, func(e event1) bool {
		var ev pb.NodeEvent
		return proto.Unmarshal(e.msg, &ev) != nil || !v.holds(&ev) || !f.keeps(ev.Owner)
	})
	slices.SortStableFunc(kept, func(a, b event1) int { return a.at.Compare(b.at) })
	v.events = kept
	f.omitted += omitted
	h, events, err := r.header(v, &pb.DumpRequest{Kinds: r.recordedKinds(f.since), IncludeUnresolved: true})
	if err != nil {
		f.dropped, f.detail = true, "the window was not kept: "+err.Error()
		return
	}
	h.Complete = h.Complete && f.omitted == 0
	f.window, f.events = h, events
	r.fitKept()
}

// recordedKinds are those of the classes given.
func (r *Recorder) recordedKinds(of map[pb.NodeEventClass]time.Time) []pb.NodeEventKind {
	return kindsWhere(func(i kindInfo) bool { _, on := of[i.class]; return on })
}

// fitKept drops the oldest windows and reports past the bound. The caller holds
// mu.
func (r *Recorder) fitKept() {
	total := 0
	for _, f := range slices.Backward(r.fires) {
		if n := f.bytes(); n > 0 {
			if total += n; total > maxKeptBytes {
				total -= n
				f.events, f.report, f.dropped = nil, nil, true
			}
		}
	}
}

// kept is the window a fire kept, as Dump sends it.
func (r *Recorder) kept(req *pb.DumpRequest) (*pb.DumpHeader, []event1, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	i := slices.IndexFunc(r.fires, func(f *fire) bool { return f.id == req.FireId })
	if i < 0 {
		return nil, nil, &Refusal{"NOT_FOUND", fmt.Sprintf("no fire %d is held", req.FireId)}
	}
	f := r.fires[i]
	switch {
	case f.dropped:
		return nil, nil, &Refusal{"NOT_FOUND", fmt.Sprintf("the window of fire %d was dropped", f.id)}
	case f.window == nil:
		return nil, nil, &Refusal{"NOT_READY", fmt.Sprintf("the window of fire %d ends at %s", f.id, r.clock.wall(f.to).UTC().Format(time.RFC3339))}
	}
	if len(req.Kinds) == 0 {
		return f.window, f.events, nil
	}
	h := proto.Clone(f.window).(*pb.DumpHeader)
	var events []event1
	h.Unresolved = 0
	for _, e := range f.events {
		var ev pb.NodeEvent
		if err := proto.Unmarshal(e.msg, &ev); err != nil {
			return nil, nil, err
		}
		if slices.Contains(req.Kinds, ev.Kind) {
			events = append(events, e)
			if ev.Owner.Attribution == pb.NodeAttribution_NODE_ATTRIBUTION_UNRESOLVED {
				h.Unresolved++
			}
		}
	}
	h.Events = uint64(len(events))
	return h, events, nil
}

// WatchFires sends the fires held, then each one as it happens, and each again
// once its evidence is whole.
func (r *Recorder) WatchFires(ctx context.Context, after uint64, send func(*pb.NodeTriggerFire) error) error {
	sent := map[uint64]bool{} // whether it was ready
	for {
		var out []*pb.NodeTriggerFire
		r.mu.Lock()
		held := map[uint64]bool{}
		for _, f := range r.fires {
			held[f.id] = true
			was, known := sent[f.id]
			if f.id > after && (!known || !was && f.ready()) {
				out = append(out, outward(r.clock, f.wire()))
				sent[f.id] = f.ready()
			}
		}
		news := r.news
		r.mu.Unlock()
		for id := range sent {
			if !held[id] {
				delete(sent, id)
			}
		}
		for _, f := range out {
			if err := send(f); err != nil {
				return err
			}
		}
		select {
		case <-news:
		case <-ctx.Done():
			return ctx.Err()
		case <-r.stop:
			return errors.New("the recorder has stopped")
		}
	}
}
