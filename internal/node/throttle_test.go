package node

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	pb "github.com/trentas/ptop/pkg/streampb"
)

func TestTheThrottledTrigger(t *testing.T) {
	r, _ := testRecorder(t, Options{})
	r.owners.mu.Lock()
	root := r.owners.root
	r.owners.mu.Unlock()
	path := "/kubepods/burstable/pod" + podUID + "/" + cid
	dir := filepath.Join(root, path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	quota := func(max string, periods, throttled int) {
		t.Helper()
		for name, text := range map[string]string{
			"cpu.max": max, "cpu.stat": fmt.Sprintf("usage_usec 9\nnr_periods %d\nnr_throttled %d\nthrottled_usec %d\nnr_bursts 0\n", periods, throttled, throttled*10),
		} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	on := func(percent uint32) *pb.NodeTrigger {
		return &pb.NodeTrigger{
			Kind: pb.NodeTriggerKind_NODE_TRIGGER_KIND_THROTTLED, Scope: &pb.NodeTrigger_PodUid{PodUid: podUID}, ThrottledPercent: percent,
			TtlSeconds: 600, CooldownSeconds: proto.Uint32(0), PostSeconds: proto.Uint32(0), MaxFires: 2,
		}
	}
	refused := func(tr *pb.NodeTrigger, reason string) {
		t.Helper()
		_, err := r.Arm(&pb.ArmRequest{Trigger: tr})
		if no, ok := err.(*Refusal); !ok || no.Reason != reason {
			t.Errorf("%v, want %s", err, reason)
		}
	}
	quota("max 100000\n", 0, 0)
	refused(on(50), "INVALID_PARAMETER") // no quota
	quota("20000 100000\n", 1000, 900)
	refused(on(0), "MISSING_PARAMETER")
	refused(on(101), "INVALID_PARAMETER")

	arm(t, r, on(50))
	fires := func() int {
		r.mu.Lock()
		defer r.mu.Unlock()
		return len(r.fires)
	}
	at := func(after time.Duration, periods, throttled int) int {
		t.Helper()
		quota("20000 100000\n", periods, throttled)
		r.armMu.Lock()
		defer r.armMu.Unlock()
		r.watchThrottled(r.clock.now().Add(after))
		return fires()
	}
	for _, s := range []struct {
		name               string
		after              time.Duration
		periods, throttled int
		want               int
	}{
		{"what came before is not counted", time.Second, 1000, 900, 0},
		{"too few periods", 2 * time.Second, 1010, 910, 0},
		{"enough, and under the share", 4 * time.Second, 1030, 914, 0},
		{"over it", 6 * time.Second, 1050, 930, 1},
		{"the same ones do not fire twice", 7 * time.Second, 1050, 930, 1},
		{"nor do periods with a rest", 60 * time.Second, 1400, 940, 1},
		{"more", 71 * time.Second, 1450, 990, 2},
		{"as many as it may", 85 * time.Second, 1550, 1090, 2},
	} {
		if got := at(s.after, s.periods, s.throttled); got != s.want {
			t.Errorf("%s: %d fires, want %d", s.name, got, s.want)
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	th := r.fires[0].event.GetThrottled()
	if th.GetPeriods() != 50 || th.GetThrottledPeriods() != 30 || th.GetThrottledNs() != 300_000 || r.fires[0].event.Owner.CgroupPath != path {
		t.Errorf("the first fire: %v", r.fires[0].event)
	}
}
