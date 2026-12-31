package node

import (
	"errors"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/trentas/ptop/internal/bpf"
	pb "github.com/trentas/ptop/pkg/streampb"
)

func slowPeer(axis pb.NodeLatencyAxis, ms uint32) *pb.NodeTrigger {
	return &pb.NodeTrigger{
		Kind: pb.NodeTriggerKind_NODE_TRIGGER_KIND_LATENCY_ABOVE, LatencyAxis: axis, LatencyMs: ms, EnableCollectors: axis == dbClient,
		Scope: &pb.NodeTrigger_PodUid{PodUid: podUID}, TtlSeconds: 600, MaxFires: 10, CooldownSeconds: proto.Uint32(0), PostSeconds: proto.Uint32(0),
	}
}

type fakeDB struct {
	peers  []bpf.DBPeer
	open   []bpf.DBConnection
	closed int
	bytes  uint64
}

func (f *fakeDB) Peers() ([]bpf.DBPeer, bpf.DBLost, error) { return f.peers, bpf.DBLost{}, nil }
func (f *fakeDB) Connections() ([]bpf.DBConnection, error) { return f.open, nil }
func (f *fakeDB) Now() (uint64, error)                     { return uint64(time.Hour), nil }
func (f *fakeDB) RunTime() (time.Duration, uint64)         { return 0, 0 }
func (f *fakeDB) MapBytes() uint64                         { return f.bytes }
func (f *fakeDB) Close() error                             { f.closed++; return nil }

// latencyNode is limitNode under a recorder that runs, whose own looks are put off.
func latencyNode(t *testing.T, spaces map[uint32]fakeNetns, opts Options) (r *Recorder, ids map[string]uint64, look func() []*pb.NodeLatency) {
	from, ids := limitNode(t, spaces)
	r, _ = recorderOf(t, from.owners, opts)
	r.armMu.Lock()
	r.limits = from.limits
	r.latencyNext = r.clock.now().Add(time.Hour)
	r.armMu.Unlock()
	start, looks, told := r.clock.now(), 0, 0
	return r, ids, func() (out []*pb.NodeLatency) {
		r.armMu.Lock()
		defer r.armMu.Unlock()
		looks++
		r.latencyNext = time.Time{}
		r.watchLatency(start.Add(time.Duration(looks) * time.Second))
		r.latencyNext = start.Add(time.Hour)
		r.mu.Lock()
		defer r.mu.Unlock()
		for _, f := range r.fires[told:] {
			out = append(out, f.event.GetLatency())
		}
		told = len(r.fires)
		return out
	}
}

func TestThePeerRTTTrigger(t *testing.T) {
	spaces := map[uint32]fakeNetns{}
	r, ids, look := latencyNode(t, spaces, Options{})
	conn := func(cookie uint64, local, remote, of string, rtt time.Duration, acked uint64) tcpSocket {
		return tcpSocket{state: 1, local: netip.MustParseAddrPort(local), remote: netip.MustParseAddrPort(remote), cgroup: ids[of], cookie: cookie, rtt: rtt, acked: acked}
	}
	const ms = time.Millisecond
	acked := uint64(0)
	set := func(moves bool, api, db time.Duration, more ...tcpSocket) {
		if moves {
			acked++
		}
		spaces[2] = fakeNetns{socks: append([]tcpSocket{
			{state: tcpListen, local: netip.MustParseAddrPort("[::]:8080"), cgroup: ids["container"]},
			conn(1, "10.0.0.2:40000", "10.1.0.1:443", "container", api, acked),
			conn(2, "10.0.0.2:40001", "10.1.0.1:443", "container", api/2, acked),
			conn(3, "10.0.0.2:40002", "10.1.0.2:5432", "container", db, acked),
			conn(4, "10.0.0.2:40003", "10.1.0.3:443", "service", time.Second, acked), // not the pod's
		}, more...)}
	}
	set(true, 90*ms, ms)
	arm(t, r, slowPeer(peerRTT, 50))
	check := func(what, want string) {
		t.Helper()
		var got []string
		for _, l := range look() {
			got = append(got, fmt.Sprintf("%s :%d %v ×%d +%d", l.Peer, l.LocalPort, time.Duration(l.LatencyNs), l.Connections, l.Others))
		}
		if fmt.Sprint(got) != want {
			t.Errorf("%s: %v, want %s", what, got, want)
		}
	}
	check("slow, and nothing sent since the trigger was armed", "[]")
	set(true, 90*ms, ms)
	check("slow", "[10.1.0.1:443 :0 90ms ×1 +0]")
	set(true, 120*ms, ms)
	check("still", "[]")
	set(false, 10*ms, ms)
	check("nothing measured since", "[]")
	set(true, 120*ms, ms)
	check("so it is the same slowness", "[]")
	set(true, 20*ms, ms)
	check("fast", "[]")
	set(true, 60*ms, 70*ms)
	check("slow again, and another", "[10.1.0.2:5432 :0 70ms ×1 +1]")
	set(true, 10*ms, ms)
	check("both fast", "[]")
	client := conn(9, "10.0.0.2:8080", "10.9.9.9:51000", "container", 200*ms, 5)
	set(true, 10*ms, ms, client)
	check("a client's connection, new since the last look", "[10.9.9.9 :8080 200ms ×1 +0]")
	scan := r.ListTriggers().Triggers[0].LatencyScan
	if scan.Above != 1 || scan.Highest.Peer != "10.9.9.9" || len(scan.Gaps) != 0 || scan.IntervalNs < 1e9 {
		t.Errorf("the last look: %v", scan)
	}
}

func TestTheDBClientTrigger(t *testing.T) {
	db := &fakeDB{bytes: 1 << 20}
	var on string
	var failing error
	r, _, look := latencyNode(t, map[uint32]fakeNetns{2: {}}, Options{db: func(cgroup string) (dbTracer, error) {
		on = cgroup
		if failing != nil {
			return nil, failing
		}
		return db, nil
	}})
	refused := func(tr *pb.NodeTrigger, reason string) {
		t.Helper()
		_, err := r.Arm(&pb.ArmRequest{Trigger: tr})
		var no *Refusal
		if !errors.As(err, &no) || no.Reason != reason {
			t.Errorf("%v, want %s", err, reason)
		}
	}
	quiet := slowPeer(dbClient, 100)
	quiet.EnableCollectors = false
	refused(quiet, "COLLECTOR_OFF")
	refused(slowPeer(dbClient, 0), "MISSING_PARAMETER")
	refused(slowPeer(dbClient, maxLatencyMs+1), "INVALID_PARAMETER")
	refused(slowPeer(0, 5), "MISSING_PARAMETER")
	failing = errors.New("no such program")
	refused(slowPeer(dbClient, 100), "UNSUPPORTED_KERNEL")
	failing = nil

	const ms = uint64(time.Millisecond)
	addr := netip.MustParseAddr("10.1.0.2")
	peer := func(port uint16, exchanges, meanMs uint64) bpf.DBPeer {
		return bpf.DBPeer{Addr: addr, Port: port, Kind: bpf.DBKindPostgres, DBCounts: bpf.DBCounts{Exchanges: exchanges, AnswerNs: exchanges * meanMs * ms}}
	}
	db.peers = []bpf.DBPeer{peer(5432, 1000, 500)} // of before it was armed
	arm(t, r, slowPeer(dbClient, 100))
	if want := "/kubepods/burstable/pod" + podUID; on != want {
		t.Errorf("on the cgroup %q, want the pod's, %q", on, want)
	}
	check := func(what, want string) {
		t.Helper()
		var got []string
		for _, l := range look() {
			got = append(got, fmt.Sprintf("%s %s %d in %d waiting %v", l.Database, l.Peer, l.LatencyNs/ms, l.Exchanges, l.Waiting))
		}
		if fmt.Sprint(got) != want {
			t.Errorf("%s: %v, want %s", what, got, want)
		}
	}
	grow := func(n, meanMs uint64) {
		db.peers[0].Exchanges += n
		db.peers[0].AnswerNs += n * meanMs * ms
	}
	check("nothing asked since", "[]")
	grow(4, 300)
	check("too few to tell", "[]")
	grow(1, 300)
	check("slow", "[postgresql 10.1.0.2:5432 300 in 5 waiting false]")
	grow(50, 1)
	check("fast", "[]")
	db.open = []bpf.DBConnection{{Addr: addr, Port: 5432, Kind: bpf.DBKindPostgres, Waiting: true, SinceNs: uint64(time.Hour) - 2000*ms}}
	if got := look(); len(got) != 1 || !got[0].Waiting || got[0].LatencyNs != 2000*ms || got[0].Connections != 1 {
		t.Errorf("a request that waits: %v", got)
	}

	// The budget asks for the programs: they go, and the trigger says so.
	r.mu.Lock()
	spared := r.spareForCapture()
	again := r.spareForCapture()
	r.mu.Unlock()
	look()
	if s := r.ListTriggers().Triggers[0]; !spared || again || db.closed != 1 || s.NotWatched != wasShed {
		t.Errorf("spared %v and %v, closed %d times, %v", spared, again, db.closed, s.NotWatched)
	}
	r.armMu.Lock()
	r.armed[0].latency.again = time.Time{}
	r.armMu.Unlock()
	look()
	if s := r.ListTriggers().Triggers[0]; s.NotWatched != 0 {
		t.Errorf("back on: %v", s)
	}
	r.Disarm(r.ListTriggers().Triggers[0].TriggerId)
	r.mu.Lock()
	defer r.mu.Unlock()
	if db.closed != 2 || r.dbOpen != 0 || r.dbBytes != 0 {
		t.Errorf("disarmed: closed %d times, %d open with %d bytes", db.closed, r.dbOpen, r.dbBytes)
	}
}
