package node

import (
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	pb "github.com/trentas/ptop/pkg/streampb"
)

func near(limit pb.NodeLimitResource, percent uint32) *pb.NodeTrigger {
	none := uint32(0)
	return &pb.NodeTrigger{
		Kind: pb.NodeTriggerKind_NODE_TRIGGER_KIND_LIMIT_NEAR, Scope: &pb.NodeTrigger_PodUid{PodUid: podUID},
		Limit: limit, LimitPercent: percent, TtlSeconds: 600, CooldownSeconds: &none, MaxFires: 10,
	}
}

// nearNode is limitNode under a recorder that runs, whose own looks are put off.
func nearNode(t *testing.T, spaces map[uint32]fakeNetns) (r *Recorder, look func(after time.Duration) int) {
	from, _ := limitNode(t, spaces)
	r, _ = recorderOf(t, from.owners, Options{})
	r.armMu.Lock()
	r.limits = from.limits
	r.limitNext = r.clock.now().Add(time.Hour) // its own looks, not now
	r.armMu.Unlock()
	start := r.clock.now()
	return r, func(after time.Duration) int {
		r.armMu.Lock()
		defer r.armMu.Unlock()
		r.limitNext = time.Time{}
		r.watchNear(start.Add(after))
		r.limitNext = start.Add(time.Hour)
		r.mu.Lock()
		defer r.mu.Unlock()
		return len(r.fires)
	}
}

func TestTheLimitNearTrigger(t *testing.T) {
	r, look := nearNode(t, nil)
	pod := filepath.Join(r.owners.root, "kubepods/burstable/pod"+podUID)
	memory := func(level, cache int) {
		write(t, fmt.Sprintln(level), pod, cid, "memory.current")
		write(t, fmt.Sprintf("anon 1\nfile %d\nshmem 0\ninactive_file %d\nactive_file 0\n", cache, cache), pod, cid, "memory.stat")
	}
	refused := func(tr *pb.NodeTrigger, reason string) {
		t.Helper()
		_, err := r.Arm(&pb.ArmRequest{Trigger: tr})
		var no *Refusal
		if !errors.As(err, &no) || no.Reason != reason {
			t.Errorf("%v, want %s", err, reason)
		}
	}
	refused(near(cgroupMem, 90), "INVALID_PARAMETER") // it has no limit
	write(t, "1000\n", pod, cid, "memory.max")
	memory(950, 800)
	refused(near(0, 90), "MISSING_PARAMETER")
	refused(near(99, 90), "INVALID_PARAMETER")
	refused(near(cgroupMem, 0), "MISSING_PARAMETER")
	refused(near(cgroupMem, 101), "INVALID_PARAMETER")
	refused(near(conntrack, 90), "UNSUPPORTED_KERNEL") // no namespace can be entered

	arm(t, r, near(cgroupMem, 90))
	for i, s := range []struct {
		name         string
		level, cache int
		want         int
	}{
		{"full of cache the kernel can take back", 950, 800, 0},
		{"at it", 950, 50, 1},
		{"still there", 990, 50, 1},
		{"below", 800, 50, 1},
		{"at it again", 960, 50, 2},
	} {
		memory(s.level, s.cache)
		if got := look(time.Duration(i+1) * time.Second); got != s.want {
			t.Errorf("%s: %d fires, want %d", s.name, got, s.want)
		}
	}
	st := r.ListTriggers().Triggers[0].LimitScan
	if st.GetNear() != 1 || st.GetNearest().GetLevel() != 960 || len(st.Gaps) != 0 || st.Unread != 0 || st.IntervalNs < 1e9 {
		t.Errorf("the last look: %v", st)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	ev := r.fires[0].event
	if n := ev.GetLimitNear(); n.GetPercent() != 90 || n.GetLimit().GetLevel() != 950 || n.GetOthers() != 0 || n.GetResource() != cgroupMem || ev.Owner.ContainerId != cid {
		t.Errorf("the first fire: %v", ev)
	}
}

// A ceiling above the workload fires too. The event is the workload's, so that a
// capture is of it.
func TestLimitNearFromAbove(t *testing.T) {
	r, look := nearNode(t, nil)
	pod := filepath.Join(r.owners.root, "kubepods/burstable/pod"+podUID)
	write(t, "100\n", r.owners.root, "kubepods/pids.max")
	write(t, "95\n", r.owners.root, "kubepods/pids.current")
	write(t, "10\n", pod, cid, "pids.max")
	write(t, "9\n", pod, cid, "pids.current")
	arm(t, r, near(cgroupPIDs, 90))
	if n := look(time.Second); n != 1 {
		t.Fatalf("%d fires, want 1", n)
	}
	r.mu.Lock()
	ev := r.fires[0].event
	r.mu.Unlock()
	if n := ev.GetLimitNear(); n.GetLimit().GetOwner().GetCgroupPath() != "/kubepods" || n.GetOthers() != 1 || ev.Owner.PodUid != podUID || ev.Owner.CgroupPath == "" {
		t.Errorf("%v", ev)
	}
	if n := look(2 * time.Second); n != 1 { // the other was told with it
		t.Errorf("%d fires, want 1", n)
	}
	// One that comes near while another stays.
	write(t, "5\n", pod, cid, "pids.current")
	look(3 * time.Second)
	write(t, "10\n", pod, cid, "pids.current")
	if n := look(4 * time.Second); n != 2 {
		t.Errorf("%d fires, want 2", n)
	}
}

// What a workload has none of yet can come: a listener, a connection.
func TestLimitNearOfWhatComesLater(t *testing.T) {
	spaces := map[uint32]fakeNetns{1: {}, 2: {}}
	r, look := nearNode(t, spaces)
	arm(t, r, near(acceptQueue, 100))
	if n := look(time.Second); n != 0 {
		t.Fatalf("%d fires, want 0", n)
	}
	o := r.owners.find(func(o *pb.NodeOwner) bool { return o.ContainerId == cid })
	spaces[2] = fakeNetns{socks: []tcpSocket{{state: tcpListen, queued: 5, most: 4, cgroup: o.CgroupId}}}
	if n := look(2 * time.Second); n != 1 {
		t.Errorf("%d fires, want 1", n)
	}
	// A client's reading is under way: the look is put off, and holds nobody up.
	r.limitMu.Lock()
	defer r.limitMu.Unlock()
	look(3 * time.Second)
}
