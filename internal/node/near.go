package node

import (
	"fmt"
	"slices"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/trentas/ptop/pkg/streampb"
)

// The limit_near trigger (#231): a ceiling that binds a workload is so many percent
// full. No event says so, and the levels are read at most once a second, for the
// workloads and the resources that triggers are armed on.

const (
	nearEvery = time.Second
	// nearShare is blockedShare, of these looks.
	nearShare = 100
)

// nearness is how full a ceiling is, in percent. What the kernel can take back of a
// cgroup's memory is not in it: a cgroup that reads files is always full of that.
func nearness(l *pb.NodeLimit) (percent float64, ok bool) {
	if l.Level == nil || l.Ceiling == nil {
		return 0, false
	}
	level := *l.Level
	level -= min(level, l.GetReclaimableBytes())
	return 100 * float64(level) / float64(max(*l.Ceiling, 1)), true
}

// limitKey tells one ceiling from another, from look to look.
func limitKey(l *pb.NodeLimit) string {
	return fmt.Sprint(l.NetworkNamespace, " ", l.Local, " ", l.Remote, " ", l.CeilingFrom, " ", l.Owner.CgroupPath, " ", l.Process.GetPid(), " ", l.UserNamespace, " ", l.GetUid())
}

// readNear reads the ceilings that bind a trigger's workload. The caller holds
// limitMu.
func (r *Recorder) readNear(a *armed) *limitReading {
	read := r.limits.cgroups
	switch a.t.Limit {
	case conntrack, ports, acceptQueue, neighbours:
		read = r.limits.namespaces
	case processFDs, nodeFiles, nodeThreads:
		read = r.limits.processes
	case inotifyInstances, inotifyWatches:
		read = r.limits.users
	}
	w := r.owners.wanted([]func(*pb.NodeOwner) bool{a.mine})
	return read([]pb.NodeLimitResource{a.t.Limit}, w)[a.t.Limit]
}

// checkNear refuses a trigger with no ceiling to wait at. The caller holds armMu.
func (r *Recorder) checkNear(a *armed) *Refusal {
	r.owners.refresh()
	r.limitMu.Lock()
	defer r.limitMu.Unlock()
	l := r.readNear(a)
	known := slices.ContainsFunc(l.rows, func(row *pb.NodeLimit) bool { _, ok := nearness(row); return ok })
	comes := slices.Contains([]pb.NodeLimitResource{ports, acceptQueue, processFDs, inotifyInstances, inotifyWatches}, a.t.Limit) // with what it does next
	switch {
	case known:
	case len(l.gaps) > 0:
		return refuse("UNSUPPORTED_KERNEL", "%s", l.gaps[0])
	case len(l.rows) > 0 && l.rows[0].Unread != "":
		return refuse("UNSUPPORTED_KERNEL", "%s", l.rows[0].Unread)
	case !comes:
		return refuse("INVALID_PARAMETER", "no ceiling of this kind binds it")
	}
	a.near = map[string]bool{}
	r.lookNear(a, l, r.clock.now())
	return nil
}

// lookNear says which ceiling is the nearest of those that are near and that no
// fire told of, and marks what is near as told once fired is called.
func (r *Recorder) lookNear(a *armed, l *limitReading, now time.Time) (ev *pb.NodeEvent, fired func()) {
	status := &pb.NodeLimitScan{Time: timestamppb.New(now), IntervalNs: uint64(max(r.limitGap, nearEvery)), Gaps: l.gaps}
	near, told := map[string]bool{}, map[string]bool{}
	var nearest, found *pb.NodeLimit
	var most, percent float64
	others := uint32(0)
	for _, row := range l.rows {
		p, ok := nearness(row)
		if !ok {
			if row.Unread != "" {
				status.Unread++
			}
			continue
		}
		if nearest == nil || p > most {
			nearest, most = row, p
		}
		if p < float64(a.t.LimitPercent) {
			continue
		}
		status.Near++
		key := limitKey(row)
		near[key] = true
		if a.near[key] {
			told[key] = true
			continue
		}
		others++
		if found == nil || p > percent {
			found, percent = row, p
		}
	}
	for _, row := range []*pb.NodeLimit{nearest, found} {
		if row.GetProcess() != nil {
			row.Process = processNow(int(row.Process.Pid))
		}
	}
	status.Nearest = nearest
	r.mu.Lock()
	a.nearScan = status
	r.mu.Unlock()
	a.near = told // one that is below now is news when it is near again
	if found == nil {
		return nil, nil
	}
	ev = &pb.NodeEvent{
		Time: timestamppb.New(now), Kind: pb.NodeEventKind_NODE_EVENT_KIND_LIMIT_NEAR, Owner: found.Owner, Process: found.Process,
		Detail: &pb.NodeEvent_LimitNear{LimitNear: &pb.NodeLimitNear{Resource: a.t.Limit, Limit: found, Percent: percent, Others: others - 1}},
	}
	// The machine's ceilings, and those above, are not the workload's own. It is what
	// the trigger is about, and what a capture is of.
	if of, _ := r.owners.dirs(a.mine); !a.mine(found.Owner) && len(of) > 0 {
		ev.Owner = of[0]
	}
	return ev, func() { a.near = near }
}

// watchNear fires the limit_near triggers. The caller holds armMu.
func (r *Recorder) watchNear(now time.Time) {
	if now.Before(r.limitNext) {
		return
	}
	r.mu.Lock()
	var due []*armed
	for _, a := range r.armed {
		if a.near != nil && !a.exhausted() { // in its cool-down too: a level may go below
			due = append(due, a)
		}
	}
	r.mu.Unlock()
	if len(due) == 0 || !r.limitMu.TryLock() { // a client's reading is at it
		return
	}
	defer r.limitMu.Unlock()
	began := time.Now()
	for _, a := range due {
		l := r.readNear(a)
		ev, fired := r.lookNear(a, l, now)
		if ev == nil {
			continue
		}
		if a.t.Limit == conntrack { // once a fire: it walks the table
			r.mu.Lock()
			waits := a.waits(now, 0)
			r.mu.Unlock()
			if waits { // the status has the row already, and a client may be reading it
				limit := proto.Clone(ev.GetLimitNear().Limit).(*pb.NodeLimit)
				r.limits.whoTracks(&limitReading{rows: []*pb.NodeLimit{limit}})
				ev.GetLimitNear().Limit = limit
			}
		}
		r.mu.Lock()
		if a.waits(now, 0) {
			select {
			case <-r.stop:
			default:
				fired()
				r.fire(a, ev, now)
			}
		}
		r.mu.Unlock()
	}
	r.limitGap = nearShare * time.Since(began)
	r.mu.Lock()
	for _, a := range due { // as watchBlocked
		scan := proto.Clone(a.nearScan).(*pb.NodeLimitScan)
		scan.IntervalNs = uint64(max(r.limitGap, nearEvery))
		a.nearScan = scan
	}
	r.mu.Unlock()
	r.limitNext = now.Add(r.limitGap - nearEvery/2) // as blockedNext
}
