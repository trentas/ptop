package node

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/trentas/ptop/pkg/streampb"
)

const (
	maxWorkloads = 1000 // of a summary, asked for or answered
	maxRows      = 64   // of one count
)

// CheckSummary refuses a request that would be answered with something other
// than what it asks for.
func CheckSummary(req *pb.SummarizeRequest) error {
	if slices.Contains(req.PodUids, "") {
		return errors.New("pod_uids has an empty uid")
	}
	if slices.Contains(req.CgroupIds, 0) {
		return errors.New("cgroup_ids has a 0")
	}
	if n := len(req.PodUids) + len(req.CgroupIds); n > maxWorkloads {
		return fmt.Errorf("%d workloads named, over the most, %d", n, maxWorkloads)
	}
	for _, c := range req.Classes {
		if c == disks {
			return errDisksSummary
		}
		if c == flows {
			return errFlowsSummary
		}
		if !slices.Contains(allClasses, c) {
			return fmt.Errorf("unknown event class %d", int32(c))
		}
	}
	return checkWindow(req.From, req.To)
}

// tally counts the events of one kind, or of one row of it.
type tally struct {
	// Those inside the window are lo at least and hi at most. They differ only
	// for failures counted together across an edge of it.
	lo, hi      uint64
	est         uint64    // what lo stands for, when only a part was followed
	first, last time.Time // that are known to be inside
}

func (t *tally) add(ev *pb.NodeEvent, v *window) {
	n := uint64(1)
	if ev.Counted != nil {
		n = ev.Counted.Count
	}
	est := max(n, ev.Counted.GetEstimated())
	first, last := times(ev)
	in, out := uint64(0), uint64(0) // of the two whose time is known
	for _, at := range []time.Time{first, last} {
		if !v.in(at) {
			out++
			continue
		}
		in++
		if t.first.IsZero() || at.Before(t.first) {
			t.first = at
		}
		if at.After(t.last) {
			t.last = at
		}
	}
	if out == 0 {
		t.lo, t.hi, t.est = t.lo+n, t.hi+n, t.est+est
		return
	}
	t.lo += in
	t.est += est / n * in
	t.hi += n - min(out, n)
}

func (t *tally) times() (first, last *timestamppb.Timestamp) {
	if t.first.IsZero() {
		return nil, nil
	}
	return timestamppb.New(t.first), timestamppb.New(t.last)
}

type rowTally struct {
	tally
	row *pb.NodeFailureRow
}

type kindTally struct {
	tally
	rows map[string]*rowTally
}

// workload is a pod, or a container or cgroup outside of one, and its counts.
type workload struct {
	owner      *pb.NodeOwner
	known      bool
	matches    func(*pb.NodeOwner) bool // for one that was named
	events     uint64
	counts     map[pb.NodeEventKind]*kindTally
	unresolved map[pb.NodeEventKind]bool // some may be its own; one that was named
	undecided  uint64                    // names that did not exist, and may be steps of a walk
}

// partOf reports whether the workload is a container of the pod that o says whole:
// what is known of the pod alone may be the container's.
func (w *workload) partOf(o *pb.NodeOwner) bool {
	return o.PodUid != "" && o.ContainerId == "" && o.PodUid == w.owner.PodUid && w.owner.ContainerId != ""
}

func (w *workload) add(ev *pb.NodeEvent, v *window) {
	k := w.counts[ev.Kind]
	if k == nil {
		k = &kindTally{rows: map[string]*rowTally{}}
		w.counts[ev.Kind] = k
	}
	before := k.hi
	k.tally.add(ev, v)
	if ev.GetSyscallError().GetCall().GetVerdict() != pb.ErrorExpectation_ERROR_EXPECTATION_EXPECTED {
		w.events += k.hi - before // an expected failure is a healthy program's
	}
	row := failureRow(ev)
	if row == nil {
		return
	}
	b, err := proto.MarshalOptions{Deterministic: true}.Marshal(row)
	if err != nil {
		return
	}
	r := k.rows[string(b)]
	if r == nil {
		r = &rowTally{row: row}
		k.rows[string(b)] = r
	}
	r.tally.add(ev, v)
}

// failureRow is the closed fields of a failure. Nil for the security core's
// kinds, whose fields are paths and addresses.
func failureRow(ev *pb.NodeEvent) *pb.NodeFailureRow {
	row := &pb.NodeFailureRow{ContainerId: ev.Owner.ContainerId}
	switch d := ev.Detail.(type) {
	case *pb.NodeEvent_Exit:
		s := d.Exit.Status
		row.Fields = &pb.NodeFailureRow_Exit{Exit: &pb.NodeExitFields{
			Status: s.Status, Signal: s.Signal, CoreDumped: s.CoreDumped,
			OomKilled: d.Exit.OomKilled, NamespaceInit: d.Exit.PidInNamespace == 1,
		}}
	case *pb.NodeEvent_Signal:
		s := d.Signal
		f := &pb.NodeSignalFields{Signal: s.Signal, Code: s.Code, Result: s.Result, Sender: s.Sender, SenderComm: s.SenderComm, SenderClass: s.SenderClass}
		if o := s.SenderOwner; o != nil {
			f.SenderAttribution = o.Attribution
			f.SenderSameWorkload = o.PodUid != "" && o.PodUid == ev.Owner.PodUid || o.CgroupId != 0 && o.CgroupId == ev.Owner.CgroupId
		}
		row.Fields = &pb.NodeFailureRow_Signal{Signal: f}
	case *pb.NodeEvent_OomKill:
		k := d.OomKill.Kill
		row.Fields = &pb.NodeFailureRow_OomKill{OomKill: &pb.NodeOomFields{
			Scope: k.Scope, LimitAttribution: d.OomKill.LimitOwner.GetAttribution(), LimitBytes: k.LimitBytes, GroupKill: k.GroupKill,
		}}
	case *pb.NodeEvent_ConnectionFailure:
		c := d.ConnectionFailure
		row.Fields = &pb.NodeFailureRow_Connection{Connection: &pb.NodeConnectionFields{
			Reason: c.Reason, Errno: c.Errno, Handshake: c.Handshake,
		}}
	case *pb.NodeEvent_DnsFailure:
		f := d.DnsFailure
		row.Fields = &pb.NodeFailureRow_Dns{Dns: &pb.NodeDnsFields{Outcome: f.Outcome, Rcode: f.Rcode, Errno: f.Errno, QueryType: f.QueryType}}
	case *pb.NodeEvent_Inbound:
		row.Fields = &pb.NodeFailureRow_Inbound{Inbound: d.Inbound}
	case *pb.NodeEvent_LimitReached:
		l := d.LimitReached
		row.Fields = &pb.NodeFailureRow_LimitReached{LimitReached: &pb.NodeLimitFields{
			Resource: l.Resource, Comm: l.Comm, LimitAttribution: l.LimitOwner.GetAttribution(),
		}}
	case *pb.NodeEvent_WriteRefused:
		row.Fields = &pb.NodeFailureRow_WriteRefused{WriteRefused: d.WriteRefused}
	case *pb.NodeEvent_PacketDrop:
		p := d.PacketDrop
		row.Fields = &pb.NodeFailureRow_PacketDrop{PacketDrop: &pb.NodePacketDrop{Reason: p.Reason, Function: p.Function, Protocol: p.Protocol, Received: p.Received}}
	case *pb.NodeEvent_SyscallError:
		row.Fields = &pb.NodeFailureRow_SyscallError{SyscallError: d.SyscallError.Call}
	default:
		return nil
	}
	return row
}

// workloadOf is the key of the workload an event is counted in when none was
// named, and its owner as the summary gives it.
func workloadOf(o *pb.NodeOwner) (string, *pb.NodeOwner) {
	switch {
	case o.Attribution == pb.NodeAttribution_NODE_ATTRIBUTION_UNRESOLVED:
		return "unresolved", &pb.NodeOwner{Attribution: o.Attribution}
	case o.PodUid != "":
		return "pod " + o.PodUid, podOf(o)
	case o.ContainerId != "":
		return "container " + o.ContainerId, o
	}
	return fmt.Sprint("cgroup ", o.CgroupId), o
}

// podOf is a pod's own owner: no container's, and no cgroup's.
func podOf(o *pb.NodeOwner) *pb.NodeOwner {
	return &pb.NodeOwner{Attribution: o.Attribution, PodUid: o.PodUid, PodNamespace: o.PodNamespace, PodName: o.PodName}
}

// named is the workloads a request names, whether or not they have events.
func (r *Recorder) named(req *pb.SummarizeRequest, events []*pb.NodeEvent) (out []*workload) {
	// The cgroups known now, or else one that an event of the window names: it
	// may be long gone.
	find := func(ok func(*pb.NodeOwner) bool) *pb.NodeOwner {
		if o := r.owners.find(ok); o != nil {
			return o
		}
		for _, ev := range events {
			if ok(ev.Owner) {
				return ev.Owner
			}
		}
		return nil
	}
	resolved := func(o *pb.NodeOwner) bool {
		return o.Attribution != pb.NodeAttribution_NODE_ATTRIBUTION_UNRESOLVED
	}
	add := func(o *pb.NodeOwner, known bool, matches func(*pb.NodeOwner) bool) {
		out = append(out, &workload{owner: o, known: known, matches: matches,
			counts: map[pb.NodeEventKind]*kindTally{}, unresolved: map[pb.NodeEventKind]bool{}})
	}
	for _, id := range req.CgroupIds {
		o := find(func(o *pb.NodeOwner) bool { return o.CgroupId == id && o.CgroupPath != "" })
		if o == nil {
			add(&pb.NodeOwner{Attribution: pb.NodeAttribution_NODE_ATTRIBUTION_UNRESOLVED, CgroupId: id}, false,
				func(o *pb.NodeOwner) bool { return o.CgroupId == id })
			continue
		}
		below := strings.TrimSuffix(o.CgroupPath, "/") + "/"
		add(o, true, func(o *pb.NodeOwner) bool { return o.CgroupId == id || strings.HasPrefix(o.CgroupPath, below) })
	}
	for _, uid := range req.PodUids {
		mine := func(o *pb.NodeOwner) bool { return o.PodUid == uid && resolved(o) }
		if o := find(mine); o != nil {
			add(podOf(o), true, mine)
		} else {
			add(&pb.NodeOwner{Attribution: pb.NodeAttribution_NODE_ATTRIBUTION_POD, PodUid: uid}, false, mine)
		}
	}
	return out
}

// Summarize counts a window's events by workload, kind and closed fields. A
// count is given only where the whole window of its kind was recorded, so a 0
// is a measurement (#234).
func (r *Recorder) Summarize(ctx context.Context, req *pb.SummarizeRequest) (*pb.SummarizeResponse, error) {
	defer r.answering()()
	wants := func(c pb.NodeEventClass) bool {
		return c != disks && c != flows && (len(req.Classes) == 0 || slices.Contains(req.Classes, c))
	}
	of := slices.DeleteFunc(slices.Clone(allClasses), func(c pb.NodeEventClass) bool { return !wants(c) })
	v, err := r.window(ctx, r.asked(req.From, req.To), of, nil)
	if err != nil {
		return nil, err
	}
	events := make([]*pb.NodeEvent, 0, len(v.events))
	for _, e := range v.events {
		ev := &pb.NodeEvent{}
		if err := proto.Unmarshal(e.msg, ev); err != nil {
			return nil, err
		}
		if v.holds(ev) {
			events = append(events, ev)
		}
	}

	out := &pb.SummarizeResponse{
		From: timestamppb.New(v.from), To: timestamppb.New(v.to),
		Probe: v.probe(r.probe), Ptop: r.opts.Build, Budget: v.budget, RuntimeNamesVersion: runtimeNamesVersion,
	}
	for _, c := range of {
		cov := &pb.NodeClassCoverage{Class: c, Ring: v.rings[c], Sheds: v.wireSheds(&c), Losses: v.wireLosses(&c)}
		if since, on := v.since[c]; on {
			cov.CoveredFrom = timestamppb.New(since)
		}
		out.Coverage = append(out.Coverage, cov)
	}

	if wants(syscalls) {
		out.SyscallErrors = v.syscalls
	}
	if wants(failures) {
		out.HostEvents = v.countHost(events)
	}
	// They are no workload's. One with a hung task has nothing else to show.
	events = slices.DeleteFunc(events, func(ev *pb.NodeEvent) bool { return ev.Kind == nodeEvent })

	all := r.named(req, events)
	if len(all) > 0 {
		for _, ev := range events {
			lost := ev.Owner.Attribution == pb.NodeAttribution_NODE_ATTRIBUTION_UNRESOLVED
			for _, w := range all {
				if w.matches(ev.Owner) {
					w.add(ev, v)
				} else if lost || w.partOf(ev.Owner) {
					w.unresolved[ev.Kind] = true
				}
			}
		}
		for _, o := range v.undecided {
			for _, w := range all {
				if w.matches(o) {
					w.undecided++
				} else if o.Attribution == pb.NodeAttribution_NODE_ATTRIBUTION_UNRESOLVED {
					w.unresolved[pb.NodeEventKind_NODE_EVENT_KIND_DNS_FAILURE] = true
				}
			}
		}
	} else {
		by, unresolved := map[string]*workload{}, map[pb.NodeEventKind]bool{}
		of := func(o *pb.NodeOwner) *workload {
			key, owner := workloadOf(o)
			w := by[key]
			if w == nil {
				w = &workload{owner: owner, known: true, counts: map[pb.NodeEventKind]*kindTally{}, unresolved: unresolved}
				if owner.Attribution == pb.NodeAttribution_NODE_ATTRIBUTION_UNRESOLVED {
					w.unresolved = nil // they are its own
				}
				by[key] = w
				all = append(all, w)
			}
			return w
		}
		for _, ev := range events {
			of(ev.Owner).add(ev, v)
			if ev.Owner.Attribution == pb.NodeAttribution_NODE_ATTRIBUTION_UNRESOLVED {
				unresolved[ev.Kind] = true
			}
		}
		for _, o := range v.undecided {
			of(o).undecided++
			if o.Attribution == pb.NodeAttribution_NODE_ATTRIBUTION_UNRESOLVED {
				unresolved[pb.NodeEventKind_NODE_EVENT_KIND_DNS_FAILURE] = true
			}
		}
		slices.SortStableFunc(all, func(a, b *workload) int { return cmp.Compare(b.events, a.events) })
		if len(all) > maxWorkloads {
			out.OmittedWorkloads = uint64(len(all) - maxWorkloads)
			all = all[:maxWorkloads]
		}
	}

	for _, w := range all {
		out.Workloads = append(out.Workloads, &pb.NodeWorkload{Owner: w.owner})
	}
	for _, i := range kinds {
		if !wants(i.class) || i.host {
			continue
		}
		why, detail := v.status(i)
		out.Kinds = append(out.Kinds, &pb.NodeKindStatus{Kind: i.kind, Absence: why, Detail: detail})
		for n, w := range all {
			out.Workloads[n].Counts = append(out.Workloads[n].Counts, w.count(i.kind, why))
		}
	}
	return outward(r.clock, out), nil
}

// count puts one kind's count on the wire, or why there is none. why is the
// kind's own, over the window.
func (w *workload) count(kind pb.NodeEventKind, why pb.NodeCountAbsence) *pb.NodeKindCount {
	out := &pb.NodeKindCount{Kind: kind, Absence: why}
	k := w.counts[kind]
	if k == nil {
		k = &kindTally{}
	}
	most := k.hi
	if kind == pb.NodeEventKind_NODE_EVENT_KIND_DNS_FAILURE {
		most += w.undecided
	}
	switch {
	case why == disabled || why == notImplemented || why == unsupported:
		return out // nothing could have been recorded
	case !w.known:
		out.Absence = unknown
	case why != whole:
	case w.unresolved[kind]:
		out.Absence = unresolvedKind
	case k.lo != k.hi:
		out.Absence, out.AtMost = intervalCut, &most
	case most != k.hi:
		out.Absence, out.AtMost = undecided, &most
	}
	if why == wasSampled {
		out.Estimated = &k.est
	}
	if out.Absence == whole {
		out.Count = &k.lo
	} else {
		out.AtLeast = &k.lo
	}
	out.First, out.Last = k.times()

	rows := make([]*rowTally, 0, len(k.rows))
	for _, r := range k.rows {
		rows = append(rows, r)
	}
	slices.SortFunc(rows, func(a, b *rowTally) int {
		return cmp.Or(cmp.Compare(verdictRank(a.row.GetSyscallError().GetVerdict()), verdictRank(b.row.GetSyscallError().GetVerdict())), cmp.Compare(b.hi, a.hi), a.first.Compare(b.first), cmp.Compare(a.row.String(), b.row.String()))
	})
	if len(rows) > maxRows {
		out.OmittedRows = uint64(len(rows) - maxRows)
		rows = rows[:maxRows]
	}
	for _, r := range rows {
		r.row.Count = r.lo
		if r.lo != r.hi {
			r.row.AtMost = &r.hi
		}
		if why == wasSampled {
			r.row.Estimated = &r.est
		}
		r.row.First, r.row.Last = r.times()
		out.Rows = append(out.Rows, r.row)
	}
	return out
}
