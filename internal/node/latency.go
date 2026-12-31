package node

import (
	"cmp"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/trentas/ptop/internal/bpf"
	pb "github.com/trentas/ptop/pkg/streampb"
)

// The latency_above trigger (#235): what a workload talks to is slow. peer_rtt is the
// kernel's own round trip of each connection, read from inet_diag once a second, of the
// network namespaces of the workload alone. db_client is how long its databases take to
// answer (#230): the programs of that probe, on the workload's cgroup, for as long as the
// trigger is armed.

const (
	peerRTT  = pb.NodeLatencyAxis_NODE_LATENCY_AXIS_PEER_RTT
	dbClient = pb.NodeLatencyAxis_NODE_LATENCY_AXIS_DB_CLIENT

	latencyEvery = time.Second
	// latencyShare is blockedShare, of these looks.
	latencyShare = 100
	maxLatencyMs = 600_000

	// A database's answers are taken over dbWindow, of dbExchanges at least: one slow
	// statement among many fast ones is told as it is waited for.
	dbWindow    = 10 * time.Second
	dbExchanges = 5
	// Its programs are timed in one look of dbTimedEvery: the kernel times every program
	// of the machine meanwhile.
	dbTimedEvery = 10
	// dbTripNs is what a run costs past what the kernel times of it.
	dbTripNs = 40
)

// dbTracer is *bpf.DBClientTracer.
type dbTracer interface {
	Peers() ([]bpf.DBPeer, bpf.DBLost, error)
	Connections() ([]bpf.DBConnection, error)
	Now() (uint64, error) // SinceNs's clock
	RunTime() (time.Duration, uint64)
	MapBytes() uint64
	Close() error
}

func openDBTracer(cgroup string) (dbTracer, error) {
	t, err := bpf.OpenDBClientTracer(bpf.TargetCgroup(cgroup), nil)
	if err != nil { // not a nil *DBClientTracer in an interface
		return nil, err
	}
	return t, nil
}

// latencyWatch is a latency_above trigger's own. armMu guards it.
type latencyWatch struct {
	told  map[string]bool   // the peers a fire told of, until one is seen below
	acked map[uint64]uint64 // of each connection, the bytes acknowledged at the last look

	cgroup string
	owner  *pb.NodeOwner
	db     dbTracer // nil: of a peer_rtt, or off
	taken  []dbTaken
	off    string    // why db is
	again  time.Time // when it is tried again
	wait   time.Duration
}

type dbTaken struct {
	at    time.Time
	peers map[dbServer]dbSums
}
type dbServer struct {
	addr netip.AddrPort
	kind bpf.DBKind
}
type dbSums struct{ exchanges, answerNs uint64 }

// slow is what one look has of a peer.
type slow struct {
	is    *pb.NodeLatency
	owner *pb.NodeOwner
}

func slowKey(l *pb.NodeLatency) string { return fmt.Sprint(l.Peer, " ", l.LocalPort) }

// checkLatency refuses a trigger whose scope cannot be read, and takes its first look.
// The caller holds armMu.
func (r *Recorder) checkLatency(a *armed) *Refusal {
	r.owners.refresh()
	of, root := r.owners.dirs(a.mine)
	if root == "" || r.owners.v1 {
		return refuse("UNSUPPORTED_KERNEL", "a workload's connections are told by cgroup v2, and this node's containers are not in it, or it cannot be read")
	}
	l := &latencyWatch{told: map[string]bool{}}
	if a.t.LatencyAxis == dbClient {
		if !a.t.EnableCollectors {
			return refuse("COLLECTOR_OFF", "db_client needs the programs of the dbclient probe, which run at every TCP send and read of the machine")
		}
		// Sorted: what is above the others comes first. Where a pod's own cgroup is not
		// known its containers' parent is that.
		top := of[0].CgroupPath
		if !allBelow(of, top) {
			top = top[:max(strings.LastIndexByte(top, '/'), 0)]
		}
		if top == "" || !allBelow(of, top) {
			return refuse("INVALID_PARAMETER", "its cgroups are not all below one, and db_client follows one")
		}
		l.cgroup, l.owner = top, of[0]
		if no := r.openDB(l); no != nil {
			return no
		}
	}
	a.latency = l
	r.limitMu.Lock()
	rtts := r.readRTT([]*armed{a})
	r.limitMu.Unlock()
	r.lookLatency(a, rtts, r.clock.now()) // what came before it was armed is not its
	return nil
}

func allBelow(of []*pb.NodeOwner, top string) bool {
	return !slices.ContainsFunc(of, func(o *pb.NodeOwner) bool {
		return o.CgroupPath != top && !strings.HasPrefix(o.CgroupPath, strings.TrimSuffix(top, "/")+"/")
	})
}

// openDB loads the database's programs for a trigger, if the budget has room for them.
func (r *Recorder) openDB(l *latencyWatch) *Refusal {
	r.mu.Lock()
	level := r.room.level
	r.mu.Unlock()
	if level > 0 {
		return refuse("BUDGET", "node mode is over its CPU budget already, and has stopped watching some events")
	}
	db, err := r.opts.db(l.cgroup)
	if err != nil {
		return refuse("UNSUPPORTED_KERNEL", "%v", err)
	}
	bytes := db.MapBytes()
	r.mu.Lock()
	fits := !r.usage.known || r.usage.memory+r.dbBytes+bytes <= r.opts.Budget.MaxMemoryBytes
	if fits {
		r.dbBytes += bytes
		r.dbOpen++
	}
	r.mu.Unlock()
	if !fits {
		_ = db.Close()
		return refuse("BUDGET", "the programs' maps take %d MiB, over what the memory budget has left", bytes>>20)
	}
	l.db, l.off, l.taken = db, "", nil
	return nil
}

func (r *Recorder) closeDB(l *latencyWatch, why string) {
	if l == nil || l.db == nil {
		return
	}
	bytes := l.db.MapBytes()
	_ = l.db.Close()
	l.db, l.off = nil, why
	r.mu.Lock()
	r.dbBytes -= min(bytes, r.dbBytes)
	r.dbOpen--
	r.mu.Unlock()
}

// lookLatency reads what a trigger waits for once, and returns the slowest peer that is
// over its time and that no fire told of, with what marks it as told.
func (r *Recorder) lookLatency(a *armed, rtts *rttLook, now time.Time) (ev *pb.NodeEvent, fired func()) {
	l := a.latency
	status := &pb.NodeLatencyScan{Time: timestamppb.New(now), IntervalNs: uint64(max(r.latencyGap, latencyEvery))}
	var seen []slow
	if a.t.LatencyAxis == dbClient {
		seen = r.readDB(a, l, now, status)
	} else {
		status.Gaps = rtts.gaps
		seen = r.peersRTT(a, l, rtts)
	}
	over := uint64(a.t.LatencyMs) * uint64(time.Millisecond)
	var worst, found *slow
	others := uint32(0)
	for i := range seen {
		s := &seen[i]
		if worst == nil || s.is.LatencyNs > worst.is.LatencyNs {
			worst = s
		}
		key := slowKey(s.is)
		if s.is.LatencyNs < over {
			delete(l.told, key) // it is news when it is slow again
			continue
		}
		status.Above++
		if l.told[key] {
			continue
		}
		others++
		if found == nil || s.is.LatencyNs > found.is.LatencyNs {
			found = s
		}
	}
	if worst != nil {
		status.Highest = worst.is
	}
	r.mu.Lock()
	a.latencyScan, a.dbOff = status, l.off
	r.mu.Unlock()
	if found == nil {
		return nil, nil
	}
	is := proto.Clone(found.is).(*pb.NodeLatency)
	is.Others = others - 1
	ev = &pb.NodeEvent{
		Time: timestamppb.New(now), Kind: pb.NodeEventKind_NODE_EVENT_KIND_LATENCY_ABOVE, Owner: found.owner,
		Detail: &pb.NodeEvent_Latency{Latency: is},
	}
	return ev, func() {
		for _, s := range seen {
			if s.is.LatencyNs >= over {
				l.told[slowKey(s.is)] = true
			}
		}
	}
}

// rttLook is the connections of the workloads of every peer_rtt trigger, at one look.
type rttLook struct {
	conns []rttConn
	gaps  []string
}
type rttConn struct {
	tcpSocket
	owner    *pb.NodeOwner
	accepted bool
}

// readRTT reads the connections of the triggers' workloads: one walk of the machine's
// processes, for the network namespaces they are in, and one dump of each. The caller
// holds limitMu.
func (r *Recorder) readRTT(of []*armed) *rttLook {
	look := &rttLook{}
	var matches []func(*pb.NodeOwner) bool
	for _, a := range of {
		if a.t.LatencyAxis == peerRTT {
			matches = append(matches, a.mine)
		}
	}
	if len(matches) == 0 {
		return look
	}
	list, err := r.owners.namespaces()
	if err != nil {
		look.gaps = append(look.gaps, fmt.Sprintf("%s: which network namespace is the machine's", errnoOf(err)))
		return look
	}
	w := r.owners.wanted(matches)
	list = slices.DeleteFunc(list, func(n netnsAt) bool { return !w.in(n.ino) })
	err = r.limits.enter(list, func(_ netnsAt, v netView, err error) {
		first := len(look.conns)
		listening := map[uint16]bool{}
		if err == nil {
			err = v.roundTrips(func(s tcpSocket) {
				if s.state == tcpListen {
					listening[s.local.Port()] = true
				} else if o := r.owners.of(s.cgroup); w.owns(o) {
					look.conns = append(look.conns, rttConn{tcpSocket: s, owner: o})
				}
			})
		}
		if err != nil && !ended(err) {
			look.gaps = append(look.gaps, fmt.Sprintf("%s: the connections of a network namespace", errnoOf(err)))
		}
		for i := first; i < len(look.conns); i++ {
			c := &look.conns[i]
			c.accepted = listening[c.local.Port()]
		}
	})
	if err != nil {
		look.gaps = append(look.gaps, fmt.Sprintf("%s: the network namespaces", errnoOf(err)))
	}
	return look
}

// peersRTT is the smoothed round trip to the trigger's peers, the highest of the
// connections of each that had something acknowledged since the last look: that is what the
// kernel measures it by.
func (r *Recorder) peersRTT(a *armed, l *latencyWatch, look *rttLook) []slow {
	was := l.acked
	l.acked = map[uint64]uint64{}
	if len(look.gaps) > 0 { // one that was not read now is not a new one at the next look
		maps.Copy(l.acked, was)
	}
	over := uint64(a.t.LatencyMs) * uint64(time.Millisecond)
	peers := map[string]*slow{}
	for _, c := range look.conns {
		if !a.mine(c.owner) {
			continue
		}
		before, known := was[c.cookie]
		l.acked[c.cookie] = c.acked
		if was == nil || c.rtt == 0 || known && c.acked <= before {
			continue // the first look, or nothing was measured since the last
		}
		is := &pb.NodeLatency{Axis: peerRTT, Peer: c.remote.String(), LatencyNs: uint64(c.rtt)}
		if c.accepted { // the peer's port is any
			is.Peer, is.LocalPort = c.remote.Addr().String(), uint32(c.local.Port())
		}
		key := slowKey(is)
		p := peers[key]
		if p == nil {
			p = &slow{is, c.owner}
			peers[key] = p
		} else if is.LatencyNs > p.is.LatencyNs {
			p.is.LatencyNs, p.owner = is.LatencyNs, c.owner
		}
		if is.LatencyNs >= over {
			p.is.Connections++
		}
	}
	out := make([]slow, 0, len(peers))
	for _, p := range peers {
		out = append(out, *p)
	}
	slices.SortFunc(out, func(a, b slow) int { return cmp.Compare(slowKey(a.is), slowKey(b.is)) })
	return out
}

// readDB reads how long each database took to answer over the last dbWindow, on average,
// or how long a request waits for one now, if that is longer.
func (r *Recorder) readDB(a *armed, l *latencyWatch, now time.Time, status *pb.NodeLatencyScan) []slow {
	if l.db == nil {
		return nil
	}
	peers, lost, err := l.db.Peers()
	open, err1 := l.db.Connections()
	mono, err2 := l.db.Now()
	for _, err := range []error{err, err1, err2} {
		if err != nil {
			status.Gaps = append(status.Gaps, err.Error())
			return nil
		}
	}
	if n := lost.Connections + lost.PeerConnections; n > 0 {
		status.Gaps = append(status.Gaps, fmt.Sprintf("%d connections had no room", n))
	}
	if lost.SkippedRuns > 0 {
		status.Gaps = append(status.Gaps, fmt.Sprintf("the kernel skipped %d runs", lost.SkippedRuns))
	}
	sums := map[dbServer]dbSums{}
	for _, p := range peers {
		k := dbServer{netip.AddrPortFrom(p.Addr, p.Port), p.Kind}
		s := sums[k]
		sums[k] = dbSums{s.exchanges + p.Exchanges, s.answerNs + p.AnswerNs}
	}
	l.taken = append(l.taken, dbTaken{now, sums})
	for len(l.taken) > 2 && now.Sub(l.taken[1].at) >= dbWindow {
		l.taken = l.taken[1:]
	}
	over := uint64(a.t.LatencyMs) * uint64(time.Millisecond)
	waits, waiting := map[dbServer]uint64{}, map[dbServer]uint32{}
	for _, c := range open {
		if k := (dbServer{netip.AddrPortFrom(c.Addr, c.Port), c.Kind}); c.Waiting && mono > c.SinceNs {
			d := mono - c.SinceNs
			waits[k] = max(waits[k], d)
			if d >= over {
				waiting[k]++
			}
		}
	}
	var out []slow
	add := func(k dbServer, exchanges, mean uint64) {
		is := &pb.NodeLatency{Axis: dbClient, Peer: k.addr.String(), Database: dbName(k.kind), LatencyNs: mean, Exchanges: exchanges}
		if w := waits[k]; w > mean && w >= over {
			is.LatencyNs, is.Waiting, is.Connections = w, true, waiting[k]
		} else if exchanges < dbExchanges {
			return
		}
		out = append(out, slow{is, l.owner})
	}
	for k, s := range sums {
		first := l.taken[0].peers[k]
		n, ns := s.exchanges-first.exchanges, s.answerNs-first.answerNs
		add(k, n, ns/max(n, 1))
		delete(waits, k)
	}
	for k := range waits { // its first answer has not come
		add(k, 0, 0)
	}
	slices.SortFunc(out, func(a, b slow) int { return cmp.Compare(slowKey(a.is), slowKey(b.is)) })
	return out
}

func dbName(k bpf.DBKind) string {
	return map[bpf.DBKind]string{bpf.DBKindPostgres: "postgresql", bpf.DBKindMySQL: "mysql"}[k]
}

// watchLatency fires the latency_above triggers. The caller holds armMu.
func (r *Recorder) watchLatency(now time.Time) {
	r.mu.Lock()
	var due []*armed
	drop := r.dbDrop
	r.dbDrop = false
	level := r.room.level
	for _, a := range r.armed {
		if a.latency != nil && !a.exhausted() { // in its cool-down too: a peer may be fast again
			due = append(due, a)
		}
	}
	r.mu.Unlock()
	r.timeDB(due, now)
	for _, a := range due {
		l := a.latency
		if l.cgroup == "" {
			continue
		}
		if drop && l.db != nil {
			r.closeDB(l, "to stay within the budget")
			l.wait = min(max(2*l.wait, r.opts.Budget.Cooldown), maxBackoff*r.opts.Budget.Cooldown)
			l.again = now.Add(l.wait)
		} else if l.db == nil && level == 0 && !now.Before(l.again) {
			if no := r.openDB(l); no != nil {
				l.off, l.again = no.Detail, now.Add(max(l.wait, r.opts.Budget.Cooldown))
			}
		}
	}
	if len(due) == 0 || now.Before(r.latencyNext) || !r.limitMu.TryLock() { // as watchNear
		return
	}
	began := time.Now()
	rtts := r.readRTT(due)
	r.limitMu.Unlock()
	for _, a := range due {
		ev, fired := r.lookLatency(a, rtts, now)
		if ev == nil {
			continue
		}
		r.mu.Lock()
		done := false
		if a.waits(now, 0) {
			select {
			case <-r.stop:
			default:
				fired()
				r.fire(a, ev, now)
				done = a.exhausted()
			}
		}
		r.mu.Unlock()
		if done {
			r.closeDB(a.latency, "")
		}
	}
	r.latencyGap = latencyShare * time.Since(began)
	r.mu.Lock()
	for _, a := range due { // as watchBlocked
		scan := proto.Clone(a.latencyScan).(*pb.NodeLatencyScan)
		scan.IntervalNs = uint64(max(r.latencyGap, latencyEvery))
		a.latencyScan = scan
	}
	r.mu.Unlock()
	r.latencyNext = now.Add(r.latencyGap - latencyEvery/2) // as blockedNext
}

// dbTiming is what a tracer's programs were timed to cost.
type dbTiming struct {
	looks int
	on    io.Closer // the kernel times programs now
	since time.Time
	ran   map[timed]time.Duration
	rate  float64 // ns a second, of all of them
	at    time.Time
}

type timed interface {
	RunTime() (time.Duration, uint64)
}

// timeDB charges the databases' programs to the budget.
func (r *Recorder) timeDB(due []*armed, now time.Time) {
	var on []timed
	for _, a := range due {
		if db := a.latency.db; db != nil {
			on = append(on, db)
		}
	}
	r.charge(&r.dbTimed, on, now)
}

// charge adds to the budget what programs of a tracer's own cost since the last call, by
// what the last timed look had. One that was not on at the last call is timed at once.
func (r *Recorder) charge(t *dbTiming, on []timed, now time.Time) {
	ran := map[timed]time.Duration{}
	for _, one := range on {
		ns, runs := one.RunTime()
		ran[one] = ns + time.Duration(runs*dbTripNs)
		if _, known := t.ran[one]; !known {
			t.looks = 0
		}
	}
	if t.on != nil {
		_ = t.on.Close()
		t.on = nil
		spent := time.Duration(0)
		for one, d := range ran {
			if was, ok := t.ran[one]; ok {
				spent += d - was
			}
		}
		if dt := now.Sub(t.since).Seconds(); dt > 0 {
			t.rate = float64(spent) / dt
		}
	}
	if len(ran) == 0 {
		t.looks, t.rate, t.ran = 0, 0, nil
	} else {
		if t.looks%dbTimedEvery == 0 {
			if on, err := bpf.CountRunTime(); err == nil {
				t.on, t.since, t.ran = on, now, ran
			}
		}
		t.looks++
	}
	if dt := now.Sub(t.at); !t.at.IsZero() && dt > 0 && dt < time.Minute {
		r.mu.Lock()
		r.dbSpent += time.Duration(t.rate * dt.Seconds())
		r.mu.Unlock()
	}
	t.at = now
}
