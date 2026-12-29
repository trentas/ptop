package node

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/trentas/ptop/pkg/collector"
	pb "github.com/trentas/ptop/pkg/streampb"
)

// fakeWaits answers each look with what it is given, by the pid of a cgroup's
// first process.
type fakeWaits struct {
	collector.LongWaitScanner
	min    time.Duration
	want   collector.LongWaitKind
	say    map[int]collector.LongWaitScan
	looks  int
	closed int
}

func (f *fakeWaits) Track(want collector.LongWaitKind, min time.Duration) *collector.LongWaitTracker {
	f.want, f.min = want, min
	return f.LongWaitScanner.Track(want, min)
}

func (f *fakeWaits) Scan(_ *collector.LongWaitTracker, groups map[uint64][]int) map[uint64]collector.LongWaitScan {
	f.looks++
	out := map[uint64]collector.LongWaitScan{}
	for id, pids := range groups {
		out[id] = f.say[pids[0]]
	}
	return out
}

func (f *fakeWaits) Close() error { f.closed++; return nil }

func TestTheBlockedWaitTrigger(t *testing.T) {
	if err := hostPIDs(); err != nil {
		t.Skip(err)
	}
	f := &fakeWaits{}
	var refusing error
	r, _ := testRecorder(t, Options{waits: func() (waitScanner, error) { return f, refusing }})
	r.owners.mu.Lock()
	root := r.owners.root
	r.owners.mu.Unlock()
	procs := func(container string, pids ...int) string {
		t.Helper()
		path := "/kubepods/burstable/pod" + podUID + "/" + container
		dir := filepath.Join(root, path)
		text := ""
		for _, p := range pids {
			text += strconv.Itoa(p) + "\n"
		}
		if err := errors.Join(os.MkdirAll(dir, 0o755), os.WriteFile(filepath.Join(dir, "cgroup.procs"), []byte(text), 0o600)); err != nil {
			t.Fatal(err)
		}
		return path
	}
	me, parent := os.Getpid(), os.Getppid()
	mine := procs(cid, me)
	procs("ff"+cid[2:], parent)
	on := func() *pb.NodeTrigger {
		return &pb.NodeTrigger{
			Kind: pb.NodeTriggerKind_NODE_TRIGGER_KIND_BLOCKED_WAIT, Scope: &pb.NodeTrigger_PodUid{PodUid: podUID},
			BlockedWait: pb.NodeBlockedWaitKind_NODE_BLOCKED_WAIT_KIND_ANY, BlockedSeconds: 5,
			TtlSeconds: 600, CooldownSeconds: proto.Uint32(30), PostSeconds: proto.Uint32(0), MaxFires: 2,
		}
	}
	refused := func(reason string, change func(*pb.NodeTrigger)) {
		t.Helper()
		tr := on()
		change(tr)
		_, err := r.Arm(&pb.ArmRequest{Trigger: tr})
		if no, ok := err.(*Refusal); !ok || no.Reason != reason {
			t.Errorf("%v, want %s", err, reason)
		}
	}
	refused("MISSING_PARAMETER", func(t *pb.NodeTrigger) { t.BlockedWait = 0 })
	refused("MISSING_PARAMETER", func(t *pb.NodeTrigger) { t.BlockedSeconds = 0 })
	refused("INVALID_PARAMETER", func(t *pb.NodeTrigger) { t.BlockedWait = 9 })
	refused("INVALID_PARAMETER", func(t *pb.NodeTrigger) { t.BlockedSeconds = 3601 })
	refused("UNEXPECTED_PARAMETER", func(t *pb.NodeTrigger) { t.Signal = "SIGTERM" })
	refusing = errors.New("before 6.1")
	refused("UNSUPPORTED_KERNEL", func(*pb.NodeTrigger) {})
	refusing = nil
	procs(cid, make([]int, maxWaitProcesses)...) // pids of no namespace of ptop's
	refused("INVALID_PARAMETER", func(*pb.NodeTrigger) {})
	procs(cid, me)

	sum := func(longest time.Duration, threads, conns int, isNew bool) collector.LongWaitSum {
		return collector.LongWaitSum{Longest: longest, Threads: threads, Connections: conns, PID: me, Thread: "w", New: isNew}
	}
	type kinds = map[collector.LongWaitKind]collector.LongWaitSum
	id := arm(t, r, on())
	if f.want != collector.LongWaitAny || f.min != 5*time.Second || f.looks != 1 {
		t.Fatalf("tracks %d for %v, %d looks", f.want, f.min, f.looks)
	}
	start := r.clock.now()
	for _, s := range []struct {
		name  string
		after time.Duration
		say   map[int]collector.LongWaitScan
		want  int
	}{
		{"nothing", 1 * time.Second, nil, 0},
		{"what is told already", 2 * time.Second, map[int]collector.LongWaitScan{me: {Kinds: kinds{collector.LongWaitLock: sum(9*time.Second, 1, 0, false)}}}, 0},
		{"the longest that is not", 3 * time.Second, map[int]collector.LongWaitScan{
			me: {Kinds: kinds{collector.LongWaitLock: sum(6*time.Second, 8, 0, true), collector.LongWaitSocket: sum(7*time.Second, 1, 2, true),
				collector.LongWaitDisk: sum(20*time.Second, 1, 0, false)}, Undetermined: 3, Threads: 12},
			parent: {Kinds: kinds{collector.LongWaitLock: sum(5*time.Second, 1, 0, true)}, Threads: 4},
		}, 1},
		{"within the cool-down", 10 * time.Second, map[int]collector.LongWaitScan{me: {Kinds: kinds{collector.LongWaitDisk: sum(6*time.Second, 1, 0, true)}}}, 1},
		{"past it, still so", 40 * time.Second, map[int]collector.LongWaitScan{me: {Kinds: kinds{collector.LongWaitDisk: sum(36*time.Second, 1, 0, true)}}}, 2},
		{"as many as it may", 90 * time.Second, map[int]collector.LongWaitScan{me: {Kinds: kinds{collector.LongWaitDisk: sum(80*time.Second, 1, 0, true)}}}, 2},
	} {
		f.say = s.say
		r.armMu.Lock()
		r.blockedNext = time.Time{}
		r.watchBlocked(start.Add(s.after))
		r.armMu.Unlock()
		if s.want == 1 && s.after == 3*time.Second {
			sc := r.ListTriggers().Triggers[0].WaitScan
			if sc.GetProcesses() != 2 || sc.GetThreads() != 16 || sc.GetUndetermined() != 3 || sc.GetUnreadProcesses() != 0 || sc.GetIntervalNs() < 1e9 {
				t.Errorf("the look: %v", sc)
			}
		}
		if got := len(fires(r)); got != s.want {
			t.Errorf("%s: %d fires, want %d", s.name, got, s.want)
		}
	}
	ev := fires(r)[0].Event
	w := ev.GetBlockedWait()
	if w.GetKind() != pb.NodeBlockedWaitKind_NODE_BLOCKED_WAIT_KIND_SOCKET || w.GetLongestNs() != 7e9 || w.GetThreads() != 1 || w.GetConnections() != 2 || w.GetThread() != "w" {
		t.Errorf("the first fire: %v", w)
	}
	if p := ev.Process; ev.Owner.CgroupPath != mine || p.GetPid() != uint32(me) || p.GetParentPid() != uint32(parent) || p.GetUid() != uint32(os.Getuid()) || p.GetComm() == "" {
		t.Errorf("whose: %v of %s", p, ev.Owner.CgroupPath)
	}
	if f.closed != 0 {
		t.Error("the scanner was closed with a trigger armed")
	}
	r.Disarm(id)
	if f.closed != 1 {
		t.Errorf("the scanner was closed %d times once none was left, want 1", f.closed)
	}
}

// A look that takes long is followed by a longer gap: they are 1% of a core.
func TestSlowLooksAreFurtherApart(t *testing.T) {
	if hostPIDs() != nil {
		t.Skip("not the host's pid namespace")
	}
	slow := &slowWaits{}
	r, _ := testRecorder(t, Options{waits: func() (waitScanner, error) { return slow, nil }})
	r.owners.mu.Lock()
	dir := filepath.Join(r.owners.root, "/kubepods/burstable/pod"+podUID+"/"+cid)
	r.owners.mu.Unlock()
	if err := errors.Join(os.MkdirAll(dir, 0o755), os.WriteFile(filepath.Join(dir, "cgroup.procs"), []byte(strings.Repeat("1\n", 2)), 0o600)); err != nil {
		t.Fatal(err)
	}
	r.armMu.Lock()
	r.blockedNext = r.clock.now().Add(time.Hour) // the recorder's own looks, not now
	r.armMu.Unlock()
	arm(t, r, &pb.NodeTrigger{Kind: pb.NodeTriggerKind_NODE_TRIGGER_KIND_BLOCKED_WAIT, Scope: &pb.NodeTrigger_PodUid{PodUid: podUID},
		BlockedWait: pb.NodeBlockedWaitKind_NODE_BLOCKED_WAIT_KIND_LOCK, BlockedSeconds: 5, TtlSeconds: 600})
	r.armMu.Lock()
	defer r.armMu.Unlock()
	slow.takes = 30 * time.Millisecond
	r.blockedNext = time.Time{}
	now, looks := r.clock.now(), slow.looks
	for s := range 4 {
		r.watchBlocked(now.Add(time.Duration(s) * time.Second))
		if gap := time.Duration(r.armed[0].scan.IntervalNs); gap < 3*time.Second {
			t.Errorf("%ds on, the next look is told to be %v after the last, want 3s or more", s, gap)
		}
	}
	if got := slow.looks - looks; got > 2 {
		t.Errorf("%d looks of 30ms in 4 seconds, want 1 or 2", got)
	}
}

type slowWaits struct {
	fakeWaits
	takes time.Duration
}

func (s *slowWaits) Scan(t *collector.LongWaitTracker, g map[uint64][]int) map[uint64]collector.LongWaitScan {
	time.Sleep(s.takes)
	return s.fakeWaits.Scan(t, g)
}
