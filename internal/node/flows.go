package node

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"slices"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/trentas/ptop/internal/bpf"
	pb "github.com/trentas/ptop/pkg/streampb"
)

// Who the machine's workloads talk to over TCP, and how much (#222). The kernel's sockets
// keep the bytes (programs/nodeflow.bpf.c), and bpf.NodeFlow is a row of an interval.

const (
	flowKind = pb.NodeEventKind_NODE_EVENT_KIND_FLOW

	// maxFlowRows is what is kept of an interval, the most bytes first. The rest is one
	// row a cgroup and direction, so that what a workload carried stays whole.
	maxFlowRows  = 1024
	defaultFlows = 10
	maxFlows     = 1000 // of a workload, in an answer
)

var flowDirections = map[bpf.NodeFlowDirection]pb.NodeFlowDirection{
	bpf.NodeFlowOut: pb.NodeFlowDirection_NODE_FLOW_DIRECTION_OUT,
	bpf.NodeFlowIn:  pb.NodeFlowDirection_NODE_FLOW_DIRECTION_IN,
}

var flowDestinations = map[bpf.NodeFlowDst]pb.NodeFlowDestination{
	bpf.NodeFlowSocket:     pb.NodeFlowDestination_NODE_FLOW_DESTINATION_SOCKET,
	bpf.NodeFlowPostNAT:    pb.NodeFlowDestination_NODE_FLOW_DESTINATION_POST_NAT,
	bpf.NodeFlowUnresolved: pb.NodeFlowDestination_NODE_FLOW_DESTINATION_UNRESOLVED,
}

// cutFlows leaves each interval maxFlowRows rows, and adds up the rest by cgroup and
// direction, with what the kernel had no row for.
func cutFlows(rows []bpf.NodeFlow) (out []bpf.NodeFlow) {
	type key struct {
		interval  time.Duration
		cgroup    uint64
		direction bpf.NodeFlowDirection
	}
	rest := map[key]*bpf.NodeFlow{}
	slices.SortFunc(rows, func(a, b bpf.NodeFlow) int {
		return cmp.Or(cmp.Compare(a.Interval, b.Interval), cmp.Compare(b.Sent+b.Received, a.Sent+a.Received), cmp.Compare(b.Begun, a.Begun),
			cmp.Compare(a.CgroupID, b.CgroupID), a.Peer.Compare(b.Peer), cmp.Compare(a.Port, b.Port))
	})
	n := 0
	for i, f := range rows {
		if i == 0 || rows[i-1].Interval != f.Interval {
			n = 0
		}
		if !f.Rest {
			if n++; n <= maxFlowRows {
				out = append(out, f)
				continue
			}
		}
		k := key{f.Interval, f.CgroupID, f.Direction}
		if o := rest[k]; o != nil {
			o.Sent, o.Received, o.Begun = o.Sent+f.Sent, o.Received+f.Received, o.Begun+f.Begun
			o.First, o.Last = min(o.First, f.First), max(o.Last, f.Last)
			continue
		}
		rest[k] = &bpf.NodeFlow{Interval: f.Interval, CgroupID: f.CgroupID, Direction: f.Direction, Rest: true,
			Sent: f.Sent, Received: f.Received, Begun: f.Begun, First: f.First, Last: f.Last}
	}
	for _, o := range slices.SortedFunc(maps.Values(rest), func(a, b *bpf.NodeFlow) int {
		return cmp.Or(cmp.Compare(a.Interval, b.Interval), cmp.Compare(a.CgroupID, b.CgroupID), cmp.Compare(a.Direction, b.Direction))
	}) {
		out = append(out, *o)
	}
	return out
}

// flowEvent is a row on the wire's terms, but for its times, as counted has them.
func flowEvent(f bpf.NodeFlow, owner *pb.NodeOwner, every time.Duration, boot time.Time) *pb.NodeEvent {
	at := func(d time.Duration) *timestamppb.Timestamp { return timestamppb.New(boot.Add(d)) }
	w := &pb.NodeFlow{Direction: flowDirections[f.Direction], BytesSent: f.Sent, BytesReceived: f.Received, Others: f.Rest}
	addr := func(a netip.AddrPort) string {
		if a.Port() == 0 {
			return a.Addr().String()
		}
		return a.String()
	}
	if !f.Rest {
		w.Peer = addr(f.Peer)
	}
	switch f.Direction {
	case bpf.NodeFlowIn:
		w.Accepted, w.LocalPort = f.Begun, uint32(f.Port)
	case bpf.NodeFlowOut:
		w.Opened = f.Begun
		if f.Rest {
			break
		}
		if w.Destination = flowDestinations[f.Dst]; f.Dst == bpf.NodeFlowPostNAT {
			w.Service = addr(f.Service)
		}
	}
	return &pb.NodeEvent{
		Time: at(f.First), Kind: flowKind, Owner: owner, Detail: &pb.NodeEvent_Flow{Flow: w},
		Counted: &pb.NodeCounted{IntervalStart: at(f.Interval), IntervalNs: uint64(every), Count: f.Begun, First: at(f.First), Last: at(f.Last)},
	}
}

// readFlows files the flows of the intervals that have ended, and returns those of the
// ones that have not, if they are wanted. The caller holds aggMu, and not mu.
func (r *Recorder) readFlows(wanted bool) (open []openEvent) {
	r.mu.Lock()
	on := r.rings[flows] != nil
	r.mu.Unlock()
	if !on {
		return nil
	}
	ended, still, err := r.src.Flows(sinceBoot()-countedSettle, wanted)
	if err != nil {
		r.flowErr.Do(func() { fmt.Fprintf(os.Stderr, "[ptop] node: reading the flows: %v\n", err) })
	}
	owners := map[uint64]*pb.NodeOwner{}
	for _, rows := range [][]bpf.NodeFlow{ended, still} {
		for _, f := range rows {
			if owners[f.CgroupID] == nil {
				owners[f.CgroupID] = r.owners.of(f.CgroupID)
			}
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	boot := r.clock.base
	for n, rows := range [][]bpf.NodeFlow{cutFlows(ended), cutFlows(still)} {
		for _, f := range rows {
			ev := flowEvent(f, owners[f.CgroupID], r.src.AggInterval(), boot)
			msg, err := proto.Marshal(ev)
			if err != nil {
				continue
			}
			if last := boot.Add(f.Last); n == 1 {
				open = append(open, openEvent{event1{last, msg}, flows})
			} else {
				r.file(ev, last, msg)
			}
		}
	}
	return open
}

// CheckFlows refuses a request that would be answered with something other than what
// it asks for.
func CheckFlows(req *pb.ReadFlowsRequest) error {
	if req.Top > maxFlows {
		return fmt.Errorf("top of %d is over the most, %d", req.Top, maxFlows)
	}
	return CheckSummary(&pb.SummarizeRequest{From: req.From, To: req.To, PodUids: req.PodUids, CgroupIds: req.CgroupIds})
}

// ReadFlows adds up a window's flows, by workload.
func (r *Recorder) ReadFlows(ctx context.Context, req *pb.ReadFlowsRequest) (*pb.ReadFlowsResponse, error) {
	defer r.answering()()
	class := flows
	v, err := r.window(ctx, r.asked(req.From, req.To), []pb.NodeEventClass{class}, nil)
	if err != nil {
		return nil, err
	}
	out := &pb.ReadFlowsResponse{
		From: timestamppb.New(v.from), To: timestamppb.New(v.to), IntervalNs: uint64(v.every), Ptop: r.opts.Build, Budget: v.budget,
		Coverage: &pb.NodeClassCoverage{Class: class, Ring: v.rings[class], Sheds: v.wireSheds(&class), Losses: v.wireLosses(&class)},
	}
	if since, on := v.since[class]; on {
		out.Coverage.CoveredFrom = timestamppb.New(since)
	}
	i, _ := kindOf(flowKind)
	out.Absence, out.Detail = v.status(i)
	if why := r.src.FlowTranslations(); why != "" && out.Absence != disabled {
		out.Gaps = append(out.Gaps, why)
	}

	var events []*pb.NodeEvent
	for _, e := range v.events {
		ev := &pb.NodeEvent{}
		if err := proto.Unmarshal(e.msg, ev); err != nil {
			return nil, err
		}
		// The bytes of an open connection are of the time between two readings, and the
		// second is past the end of the interval they are filed under.
		start := ev.Counted.IntervalStart.AsTime()
		if v.meets(start, start.Add(v.every)) || v.holds(ev) {
			events = append(events, ev)
		}
	}
	var sums []*flowSum
	sum := func(owner *pb.NodeOwner) *flowSum {
		s := &flowSum{w: &pb.NodeFlowWorkload{Owner: owner, Absence: out.Absence}, flows: map[flowKey]*pb.NodeFlow{}}
		sums = append(sums, s)
		return s
	}
	lost := false // some are of a cgroup that is not known
	if named := r.named(&pb.SummarizeRequest{PodUids: req.PodUids, CgroupIds: req.CgroupIds}, events); len(named) > 0 {
		for _, w := range named {
			s := sum(w.owner)
			short := false
			for _, ev := range events {
				if w.matches(ev.Owner) {
					s.add(ev.GetFlow())
				} else if ev.Owner.Attribution == pb.NodeAttribution_NODE_ATTRIBUTION_UNRESOLVED || w.partOf(ev.Owner) {
					short = true
				}
			}
			switch {
			case out.Absence != whole:
			case !w.known:
				s.w.Absence = unknown
			case short:
				s.w.Absence = unresolvedKind
			}
		}
	} else {
		by := map[string]*flowSum{}
		for _, ev := range events {
			key, owner := workloadOf(ev.Owner)
			if by[key] == nil {
				by[key] = sum(owner)
			}
			by[key].add(ev.GetFlow())
			lost = lost || ev.Owner.Attribution == pb.NodeAttribution_NODE_ATTRIBUTION_UNRESOLVED
		}
		for _, s := range sums {
			if lost && s.w.Absence == whole && s.w.Owner.Attribution != pb.NodeAttribution_NODE_ATTRIBUTION_UNRESOLVED {
				s.w.Absence = unresolvedKind
			}
		}
	}
	slices.SortStableFunc(sums, func(a, b *flowSum) int {
		return cmp.Or(cmp.Compare(b.w.BytesSent+b.w.BytesReceived, a.w.BytesSent+a.w.BytesReceived), cmp.Compare(b.w.Opened+b.w.Accepted, a.w.Opened+a.w.Accepted))
	})
	if len(sums) > maxWorkloads {
		out.OmittedWorkloads = uint64(len(sums) - maxWorkloads)
		sums = sums[:maxWorkloads]
	}
	top := int(req.Top)
	if top == 0 {
		top = defaultFlows
	}
	for _, s := range sums {
		out.Workloads = append(out.Workloads, s.cut(top))
	}
	return outward(r.clock, out), nil
}

type flowKey struct {
	direction     pb.NodeFlowDirection
	destination   pb.NodeFlowDestination
	peer, service string
	port          uint32
	others        bool
}

// flowSum is a workload's flows over a window.
type flowSum struct {
	w     *pb.NodeFlowWorkload
	flows map[flowKey]*pb.NodeFlow
}

func (s *flowSum) add(f *pb.NodeFlow) {
	k := flowKey{f.Direction, f.Destination, f.Peer, f.Service, f.LocalPort, f.Others}
	to := s.flows[k]
	if to == nil {
		to = &pb.NodeFlow{Direction: f.Direction, Destination: f.Destination, Peer: f.Peer, Service: f.Service, LocalPort: f.LocalPort, Others: f.Others}
		s.flows[k] = to
	}
	to.BytesSent, to.BytesReceived = to.BytesSent+f.BytesSent, to.BytesReceived+f.BytesReceived
	to.Opened, to.Accepted = to.Opened+f.Opened, to.Accepted+f.Accepted
	s.w.BytesSent, s.w.BytesReceived = s.w.BytesSent+f.BytesSent, s.w.BytesReceived+f.BytesReceived
	s.w.Opened, s.w.Accepted = s.w.Opened+f.Opened, s.w.Accepted+f.Accepted
}

// cut is the workload with its top flows.
func (s *flowSum) cut(top int) *pb.NodeFlowWorkload {
	all := slices.SortedFunc(maps.Values(s.flows), func(a, b *pb.NodeFlow) int {
		return cmp.Or(cmp.Compare(b.BytesSent+b.BytesReceived, a.BytesSent+a.BytesReceived), cmp.Compare(b.Opened+b.Accepted, a.Opened+a.Accepted),
			cmp.Compare(a.Direction, b.Direction), cmp.Compare(a.Peer, b.Peer), cmp.Compare(a.LocalPort, b.LocalPort), cmp.Compare(a.Service, b.Service))
	})
	s.w.Flows = all[:min(top, len(all))]
	s.w.OmittedFlows = uint64(len(all) - len(s.w.Flows))
	return s.w
}

var errFlowsSummary = errors.New("the flow class has no counts: ReadFlows adds it up")
