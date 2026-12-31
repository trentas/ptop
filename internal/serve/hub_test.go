package serve

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/trentas/ptop/pkg/collector"
	pb "github.com/trentas/ptop/pkg/streampb"
)

// fakeCollector is a test Collector whose channel the test drives directly.
type fakeCollector struct{ ch chan interface{} }

func newFake(buf int) *fakeCollector { return &fakeCollector{ch: make(chan interface{}, buf)} }

func (f *fakeCollector) Start(int) error               { return nil }
func (f *fakeCollector) Stop()                         {}
func (f *fakeCollector) Subscribe() <-chan interface{} { return f.ch }

func TestHubFanOut(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	f := newFake(8)
	h := NewHub(TargetPID(7), "", nil)
	sub := h.subscribe(nil)
	h.Start(ctx, collector.StartBus(ctx, []collector.Collector{f}))

	f.ch <- collector.CpuSample{UsagePct: 50, Timestamp: time.Now()}

	select {
	case resp := <-sub.ch:
		ev := resp.GetEvent()
		if ev == nil {
			t.Fatalf("expected an event, got %v", resp)
		}
		if ev.GetCategory() != pb.Category_CATEGORY_CPU {
			t.Errorf("category = %v, want CPU", ev.GetCategory())
		}
		if ev.GetPid() != 7 {
			t.Errorf("pid = %d, want 7", ev.GetPid())
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for event")
	}
}

func TestHubCategoryFilter(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	f := newFake(8)
	h := NewHub(TargetPID(1), "", nil)
	sub := h.subscribe([]pb.Category{pb.Category_CATEGORY_NETWORK})
	h.Start(ctx, collector.StartBus(ctx, []collector.Collector{f}))

	// CPU is filtered out; the network snapshot gets through. So the first (and
	// only) thing the subscriber sees must be the network event.
	f.ch <- collector.CpuSample{UsagePct: 1, Timestamp: time.Now()}
	f.ch <- []collector.NetConn{{FD: 3, Type: "TCP"}}

	select {
	case resp := <-sub.ch:
		if c := resp.GetEvent().GetCategory(); c != pb.Category_CATEGORY_NETWORK {
			t.Errorf("category = %v, want NETWORK (CPU should have been filtered)", c)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for network event")
	}

	// Nothing else should be queued (CPU was dropped by the filter, not buffered).
	select {
	case resp := <-sub.ch:
		t.Errorf("unexpected extra response: %v", resp)
	case <-time.After(100 * time.Millisecond):
	}
}

func TestHubBackpressureDrops(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Source channel large enough to hold every emit without blocking the test.
	f := newFake(subBuffer + 200)
	h := NewHub(TargetPID(1), "", nil)
	sub := h.subscribe(nil) // never read → its buffer fills, then drops
	h.Start(ctx, collector.StartBus(ctx, []collector.Collector{f}))

	const n = subBuffer + 100
	for i := 0; i < n; i++ {
		f.ch <- collector.CpuSample{UsagePct: float64(i), Timestamp: time.Now()}
	}

	// Wait for the drain goroutine to fill sub.ch and start dropping.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if atomic.LoadUint64(&sub.dropped) > 0 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if d := atomic.LoadUint64(&sub.dropped); d == 0 {
		t.Fatalf("expected drops under backpressure, got 0")
	}
}

func TestHubUnsubscribe(t *testing.T) {
	h := NewHub(TargetPID(1), "", nil)
	sub := h.subscribe(nil)
	if h.sinkCount() != 1 {
		t.Fatalf("count = %d, want 1", h.sinkCount())
	}
	h.unsubscribe(sub)
	if h.sinkCount() != 0 {
		t.Fatalf("count = %d, want 0 after unsubscribe", h.sinkCount())
	}
}

// The point of #71: the headless hub and another consumer of the same bus (the
// TUI, in the real program) each see the WHOLE stream. Before the bus they read
// the collector channel directly and split it between them.
func TestHubSharesTheBusWithAnotherConsumer(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	f := newFake(64)
	bus := collector.StartBus(ctx, []collector.Collector{f})

	h := NewHub(TargetPID(7), "", nil)
	sub := h.subscribe(nil)
	h.Start(ctx, bus)

	// Stands in for the TUI: a plain bus subscription with its own queue.
	viewer := bus.Subscribe(64)
	defer viewer.Close()

	const n = 20
	for i := 0; i < n; i++ {
		f.ch <- collector.CpuSample{UsagePct: float64(i), Timestamp: time.Now()}
	}

	for i := 0; i < n; i++ {
		select {
		case resp := <-sub.ch:
			if got := resp.GetEvent().GetCpu().GetUsagePct(); got != float64(i) {
				t.Fatalf("subscriber event %d = %v, want %v", i, got, float64(i))
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("gRPC subscriber only received %d of %d events", i, n)
		}

		select {
		case v := <-viewer.C():
			s, ok := v.(collector.CpuSample)
			if !ok || s.UsagePct != float64(i) {
				t.Fatalf("viewer value %d = %#v, want CpuSample{%v}", i, v, float64(i))
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("viewer only received %d of %d values", i, n)
		}
	}
	if d := viewer.Dropped(); d != 0 {
		t.Errorf("viewer dropped %d values", d)
	}
}

// A probe that changes state mid-capture (#154): a subscriber arriving after it
// is told the state it is in now, not the one it started in.
func TestProbeChangeUpdatesTheHandshake(t *testing.T) {
	h := NewHub(TargetPID(4242), "", nil)
	h.probes = []*pb.ProbeInfo{
		{Name: "cpu", State: pb.ProbeState_PROBE_STATE_ACTIVE, Source: "eBPF"},
		{Name: "heap", State: pb.ProbeState_PROBE_STATE_ACTIVE, Source: "eBPF"},
	}
	h.handle(collector.ProbeChange{Timestamp: time.Unix(7, 0), Status: collector.ProbeStatus{
		Name: "heap", State: collector.ProbeDisabled, Detail: "detached by --overhead-budget 5%"}})
	got := map[string]*pb.ProbeInfo{}
	for _, p := range h.targetInfo().GetProbes() {
		got[p.GetName()] = p
	}
	if p := got["heap"]; p.GetState() != pb.ProbeState_PROBE_STATE_DISABLED || p.GetDetail() != "detached by --overhead-budget 5%" {
		t.Errorf("heap after the change = %v", p)
	}
	if p := got["cpu"]; p.GetState() != pb.ProbeState_PROBE_STATE_ACTIVE || len(got) != 2 {
		t.Errorf("the other probes moved: %v", got)
	}
}

// eventsSink keeps what the hub broadcast to it.
type eventsSink struct{ evs []*pb.Event }

func (s *eventsSink) Emit(ev *pb.Event) { s.evs = append(s.evs, ev) }
func (s *eventsSink) Close() error      { return nil }

// #203: the fd collector publishes the limit right before the snapshot it was
// read for, and the wire carries them as one. A snapshot with no limit before
// it has none, never the one an earlier reading had.
func TestFDLimitRidesTheNextSnapshot(t *testing.T) {
	h := NewHub(TargetPID(4242), "", nil)
	sink := &eventsSink{}
	h.AddSink(sink)

	h.handle(collector.FDLimit{Soft: 1024, Hard: 524288})
	h.handle([]collector.FDEntry{{FD: 0}, {FD: 1}})
	h.handle([]collector.FDEntry{{FD: 0}})
	h.handle(collector.FDLimit{Soft: 0, Hard: collector.FDLimitUnlimited})
	h.handle([]collector.FDEntry{})

	if len(sink.evs) != 3 {
		t.Fatalf("%d events, want the 3 snapshots and nothing for the limits", len(sink.evs))
	}
	first, second, third := sink.evs[0].GetFds(), sink.evs[1].GetFds(), sink.evs[2].GetFds()
	if first.LimitSoft == nil || first.GetLimitSoft() != 1024 || first.GetLimitHard() != 524288 {
		t.Errorf("first snapshot = %v, want the limit read for it", first)
	}
	if second.LimitSoft != nil || second.LimitHard != nil {
		t.Errorf("second snapshot = %v, want no limit: none was read for it", second)
	}
	if third.LimitSoft == nil || third.GetLimitSoft() != 0 || third.GetLimitHard() != collector.FDLimitUnlimited {
		t.Errorf("third snapshot = %v, want a soft limit of 0 present, and unlimited as RLIM_INFINITY", third)
	}
}

// #393: the lock list's totals ride the snapshot they were read with, and a
// snapshot that arrives without them says nothing of what it cut.
func TestLockTotalsRideTheNextSnapshot(t *testing.T) {
	h := NewHub(TargetPID(4242), "", nil)
	sink := &eventsSink{}
	h.AddSink(sink)

	h.handle(collector.LockTotals{Locks: 9, OmittedWaits: 70, OmittedWaitDelta: 3})
	h.handle([]collector.LockEntry{{UAddr: 1, StackID: -1}})
	h.handle([]collector.LockEntry{{UAddr: 1, StackID: -1}})
	h.handle(collector.LockTotals{})
	h.handle([]collector.LockEntry{})

	if len(sink.evs) != 3 {
		t.Fatalf("%d events, want the 3 snapshots and nothing for the totals", len(sink.evs))
	}
	first, second, third := sink.evs[0].GetLocks(), sink.evs[1].GetLocks(), sink.evs[2].GetLocks()
	if first.GetTotalLocks() != 9 || first.GetOmittedWaits() != 70 || first.GetOmittedWaitDelta() != 3 {
		t.Errorf("first snapshot = %v, want 9 locks, 70 waits and 3 of the window omitted", first)
	}
	if second.TotalLocks != nil || second.OmittedWaits != nil || second.OmittedWaitDelta != nil {
		t.Errorf("second snapshot = %v, want no totals: none came with it", second)
	}
	if third.TotalLocks == nil || third.OmittedWaits == nil || third.OmittedWaitDelta == nil {
		t.Errorf("third snapshot = %v, want zeros that are there", third)
	}
}

// #393: every kind of target says how long its lists are.
func TestTheHandshakeSaysTheListCap(t *testing.T) {
	for _, target := range []Target{TargetPID(4242), TargetCgroup("/sys/fs/cgroup/x", 7), TargetTree("/sys/fs/cgroup/x", 7, "/bin/true")} {
		for asked, want := range map[int]uint32{0: collector.DefaultListCap, 64: 64} {
			if got := NewHub(target, "", collector.NewSet(collector.SetConfig{ListCap: asked})).targetInfo().GetListCap(); got != want {
				t.Errorf("%s, a cap of %d: list_cap = %d, want %d", target, asked, got, want)
			}
		}
	}
}

// The path a uprobe probe took reaches the wire (#218).
func TestProbeInfoCarriesTheAttachPath(t *testing.T) {
	got := probeInfo(collector.ProbeStatus{Name: "heap", State: collector.ProbeActive, Source: "eBPF", Attach: "uprobe_multi"})
	if got.GetAttach() != "uprobe_multi" || got.GetSource() != "eBPF" || got.GetState() != pb.ProbeState_PROBE_STATE_ACTIVE {
		t.Errorf("probeInfo = %v, want active via eBPF, attach uprobe_multi", got)
	}
}
