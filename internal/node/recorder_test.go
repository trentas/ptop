package node

import (
	"context"
	"errors"
	"io"
	"maps"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/trentas/ptop/internal/bpf"
	pb "github.com/trentas/ptop/pkg/streampb"
)

// fake stands in for the kernel: records wait in it, as in the kernel's ring,
// until the recorder reads them.
type fake struct {
	recs chan bpf.NodeRecord
	dns  chan bpf.NodeDNSEvent // Factor 0: a flush
	left uint64

	mu   sync.Mutex
	lost map[bpf.NodeKind]uint64
	off  map[bpf.NodeHook]bool
	cost float64 // % of a core the programs take while connections are on
	ns   float64
	read time.Time
	stay bool // Attach fails

	dropsLeft map[bpf.NodeKind]uint64
	skipped   map[bpf.NodeHook]uint64
	missing   map[bpf.NodeHook]string
	late      []bpf.NodeHook // that the next AttachLate attaches
	aggs      []bpf.NodeAggregate
	writes    []bpf.NodeDiskWrite
	flows     []bpf.NodeFlow
	shut      bool
}

func (f *fake) Attach(h bpf.NodeHook) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.stay {
		return errors.New("no")
	}
	delete(f.off, h)
	return nil
}
func (f *fake) Detach(h bpf.NodeHook) { f.mu.Lock(); f.off[h] = true; f.mu.Unlock() }
func (f *fake) WatchFailures(on bool) {
	for _, h := range []bpf.NodeHook{bpf.NodeHookExit, bpf.NodeHookSignal, bpf.NodeHookOOM, bpf.NodeHookTCPFailures, bpf.NodeHookDNS, bpf.NodeHookConfig} {
		if on {
			_ = f.Attach(h)
		} else {
			f.Detach(h)
		}
	}
}
func (f *fake) WatchSyscalls(on bool) {
	if on {
		_ = f.Attach(bpf.NodeHookSyscalls)
	} else {
		f.Detach(bpf.NodeHookSyscalls)
	}
}
func (f *fake) SyscallArgs() bool                          { return true }
func (f *fake) SetMachineAddrs(uint32, []netip.Addr) error { return nil }
func (f *fake) AttachLate() []bpf.NodeHook {
	f.mu.Lock()
	defer f.mu.Unlock()
	late := f.late
	f.late = nil
	if len(late) > 0 {
		f.missing = maps.Clone(f.missing)
	}
	for _, h := range late {
		delete(f.missing, h)
	}
	return late
}
func (f *fake) Attached(h bpf.NodeHook) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return !f.off[h]
}
func (f *fake) Cost() (bpf.NodeCost, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	now := time.Now()
	if !f.off[bpf.NodeHookTCP] && !f.read.IsZero() {
		f.ns += f.cost / 100 * float64(now.Sub(f.read))
	}
	f.read = now
	return bpf.NodeCost{Ns: f.ns}, nil
}
func (f *fake) MapBytes() uint64 { return 0 }
func (f *fake) Skipped() map[bpf.NodeHook]uint64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return maps.Clone(f.skipped)
}
func (f *fake) Missing() map[bpf.NodeHook]string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.missing
}
func (f *fake) AggInterval() time.Duration { return aggEvery }
func (f *fake) Aggregates(done time.Duration, _ bool) (ended, open []bpf.NodeAggregate, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, a := range f.aggs {
		if a.Interval+aggEvery <= done {
			ended = append(ended, a)
		} else {
			open = append(open, a)
		}
	}
	f.aggs = slices.Clone(open)
	return ended, open, nil
}

func (f *fake) DiskWrites(done time.Duration, _ bool) (ended, open []bpf.NodeDiskWrite, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, w := range f.writes {
		if w.Interval+aggEvery <= done {
			ended = append(ended, w)
		} else {
			open = append(open, w)
		}
	}
	f.writes = slices.Clone(open)
	return ended, open, nil
}

func (f *fake) Flows(done time.Duration, _ bool) (ended, open []bpf.NodeFlow, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, w := range f.flows {
		if w.Interval+aggEvery <= done {
			ended = append(ended, w)
		} else {
			open = append(open, w)
		}
	}
	f.flows = slices.Clone(open)
	return ended, open, nil
}
func (f *fake) FlowTranslations() string { return "" }

const aggEvery = 10 * time.Second

func (f *fake) load(pct float64) { f.mu.Lock(); f.cost = pct; f.mu.Unlock() }

const flushMark = ^bpf.NodeKind(0)

func newFake() *fake {
	return &fake{recs: make(chan bpf.NodeRecord, 1000), dns: make(chan bpf.NodeDNSEvent, 10000), off: map[bpf.NodeHook]bool{bpf.NodeHookSyscalls: true, bpf.NodeHookFlows: true}}
}

func (f *fake) Next() (bpf.NodeRecord, error) {
	r, ok := <-f.recs
	if !ok {
		return r, io.EOF
	}
	if r.Kind == flushMark {
		return r, bpf.ErrNodeFlushed
	}
	return r, nil
}
func (f *fake) NextDNS() (bpf.NodeDNSEvent, error) {
	idle := time.After(time.Millisecond)
	for {
		select {
		case e, ok := <-f.dns:
			switch {
			case !ok:
				return e, io.EOF
			case e.Factor == 0:
				return e, bpf.ErrNodeFlushed
			}
			return e, nil
		case <-idle:
			// With both ready select takes either, and a ring with something in it is not idle.
			if len(f.dns) == 0 {
				return bpf.NodeDNSEvent{}, bpf.ErrNodeDNSIdle
			}
		}
	}
}
func (f *fake) HasDropReason(name string) bool {
	return name == "netfilter_drop" || name == "no_socket"
}

func (f *fake) DropsLeftOut() map[bpf.NodeKind]uint64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return maps.Clone(f.dropsLeft)
}
func (f *fake) DNSLeftOut() uint64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.left
}
func (f *fake) Flush() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.shut {
		f.recs <- bpf.NodeRecord{Kind: flushMark}
		f.dns <- bpf.NodeDNSEvent{}
	}
	return nil
}
func (f *fake) Lost() map[bpf.NodeKind]uint64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := map[bpf.NodeKind]uint64{}
	for k, n := range f.lost {
		out[k] = n
	}
	return out
}
func (f *fake) lose(k bpf.NodeKind, total uint64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lost = map[bpf.NodeKind]uint64{k: total}
}
func (f *fake) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.shut {
		close(f.recs)
		close(f.dns)
	}
	f.shut = true
	return nil
}

func record(kind bpf.NodeKind, cgroup uint64) bpf.NodeRecord {
	r := bpf.NodeRecord{
		Kind: kind, CgroupID: cgroup, Boot: sinceBoot(), PID: 4, Comm: "x\xff", Path: "/bin/x",
		Local: netip.MustParseAddrPort("10.0.0.1:0"), Remote: netip.MustParseAddrPort("192.0.2.9:443"),
	}
	if kind == bpf.NodeAccept {
		r.PID = 0
	}
	return r
}

func dump(t *testing.T, r *Recorder, req *pb.DumpRequest) (h *pb.DumpHeader, evs []*pb.NodeEvent) {
	t.Helper()
	err := r.Dump(context.Background(), req, func(m *pb.DumpResponse) error {
		if g := m.GetHeader(); g != nil {
			if h != nil || len(evs) > 0 {
				t.Error("the header came twice, or late")
			}
			h = g
			return nil
		}
		evs = append(evs, m.GetEvent())
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if h.Events != uint64(len(evs)) {
		t.Errorf("the header counts %d events, %d followed", h.Events, len(evs))
	}
	return h, evs
}

func testRecorder(t *testing.T, opts Options) (*Recorder, *fake) {
	own, _ := testOwners(t)
	own.now = time.Now
	own.walk()
	return recorderOf(t, own, opts)
}

func recorderOf(t *testing.T, own *owners, opts Options) (*Recorder, *fake) {
	f := newFake()
	opts.self = func() (time.Duration, uint64, bool) { return 0, 0, true }
	if opts.openLog == nil {
		opts.openLog = (&fakeLog{}).open
	}
	if opts.links == nil {
		opts.links = (&fakeLinks{}).open
	}
	if opts.mounts == nil {
		opts.mounts = func() ([]byte, error) { return nil, nil }
	}
	r := start(f, own, nil, nil, opts)
	t.Cleanup(func() { _ = r.Close() })
	return r, f
}

// What the kernel had recorded when the dump was asked for is in it: a client
// asks because of something that has just happened.
func TestDumpHoldsWhatTheKernelHadRecorded(t *testing.T) {
	r, f := testRecorder(t, Options{})
	f.recs <- bpf.NodeRecord{Kind: bpf.NodeMkdir, CgroupID: 9, Path: "/docker/" + cid}
	for range 200 {
		f.recs <- record(bpf.NodeExec, 9)
	}
	h, evs := dump(t, r, &pb.DumpRequest{})
	if len(evs) != 200 || !h.Complete || h.Unresolved != 0 {
		t.Fatalf("%d events, complete %v, %d unresolved", len(evs), h.Complete, h.Unresolved)
	}
	if e := evs[0]; e.Owner.ContainerId != cid || e.GetExec().Path != "/bin/x" || e.Process.Comm != "x\uFFFD" {
		t.Errorf("%v", e)
	}
}

func TestDumpFilters(t *testing.T) {
	r, f := testRecorder(t, Options{})
	other := "ff" + cid[2:]
	f.recs <- bpf.NodeRecord{Kind: bpf.NodeMkdir, CgroupID: 9, Path: "/kubepods/pod" + podUID + "/" + cid}
	f.recs <- bpf.NodeRecord{Kind: bpf.NodeMkdir, CgroupID: 10, Path: "/docker/" + other}
	f.recs <- bpf.NodeRecord{Kind: bpf.NodeMkdir, CgroupID: 11, Path: "/long", PathCut: true}
	for _, cg := range []uint64{9, 10, 11} {
		f.recs <- record(bpf.NodeExec, cg)
		f.recs <- record(bpf.NodeAccept, cg)
	}
	for _, c := range []struct {
		name             string
		req              *pb.DumpRequest
		want, unresolved int
	}{
		{"everything", &pb.DumpRequest{}, 6, 2},
		{"a kind", &pb.DumpRequest{Kinds: []pb.NodeEventKind{pb.NodeEventKind_NODE_EVENT_KIND_ACCEPT}}, 3, 1},
		{"a pod", &pb.DumpRequest{PodUids: []string{podUID}}, 2, 2},
		{"a container, by its short id", &pb.DumpRequest{ContainerIds: []string{other[:12]}}, 2, 2},
		{"a pod and another's container", &pb.DumpRequest{PodUids: []string{podUID}, ContainerIds: []string{other}}, 0, 2},
		{"a pod, and what may be its", &pb.DumpRequest{PodUids: []string{podUID}, IncludeUnresolved: true}, 4, 2},
	} {
		h, evs := dump(t, r, c.req)
		if len(evs) != c.want || h.Unresolved != uint64(c.unresolved) {
			t.Errorf("%s: %d events, %d unresolved; want %d, %d", c.name, len(evs), h.Unresolved, c.want, c.unresolved)
		}
	}
	_, evs := dump(t, r, &pb.DumpRequest{Kinds: []pb.NodeEventKind{pb.NodeEventKind_NODE_EVENT_KIND_ACCEPT}})
	if evs[0].Process != nil || evs[0].GetConnection().Remote != "192.0.2.9:443" {
		t.Errorf("an accept: %v", evs[0])
	}
}

// Every way a window can be short of the truth has to show in its header.
func TestDumpSaysWhenItIsNotWhole(t *testing.T) {
	r, f := testRecorder(t, Options{})
	f.recs <- record(bpf.NodeExec, 9)
	began := time.Now()
	if h, _ := dump(t, r, &pb.DumpRequest{From: timestamppb.New(began.Add(-time.Hour))}); h.Complete {
		t.Error("a window from before the recorder began reads complete")
	}
	if h, _ := dump(t, r, &pb.DumpRequest{To: timestamppb.New(began.Add(time.Hour))}); h.Complete {
		t.Error("a window that ends in the future reads complete")
	}

	f.lose(bpf.NodeMkdir, 2)
	if h, _ := dump(t, r, &pb.DumpRequest{}); !h.Complete || len(h.Losses) != 1 || h.Losses[0].Records != 2 {
		t.Errorf("a cgroup's creation lost: complete %v, %v", h.Complete, h.Losses)
	}
	f.lose(bpf.NodeExec, 3)
	h, _ := dump(t, r, &pb.DumpRequest{})
	if h.Complete || len(h.Losses) != 2 || h.Losses[1].Records != 3 || h.Losses[1].Kind != pb.NodeEventKind_NODE_EVENT_KIND_EXEC {
		t.Errorf("execs lost: complete %v, %v", h.Complete, h.Losses)
	}
	f.lose(bpf.NodeExec, 7) // the counter only grows: four more
	time.Sleep(5 * time.Millisecond)
	if h, _ = dump(t, r, &pb.DumpRequest{}); len(h.Losses) != 3 || h.Losses[2].Records != 4 {
		t.Errorf("four more: %v", h.Losses)
	}
	time.Sleep(5 * time.Millisecond)
	after := timestamppb.Now()
	time.Sleep(5 * time.Millisecond)
	if h, _ = dump(t, r, &pb.DumpRequest{From: after}); !h.Complete || len(h.Losses) != 0 {
		t.Errorf("a window after the losses: complete %v, %v", h.Complete, h.Losses)
	}
}

func TestDumpOfARingThatEvicted(t *testing.T) {
	r, f := testRecorder(t, Options{RingBytes: 2000})
	for range 100 {
		f.recs <- record(bpf.NodeExec, 9)
	}
	h, evs := dump(t, r, &pb.DumpRequest{})
	if len(evs) == 0 || len(evs) >= 100 || h.Ring.Bytes > 2000 {
		t.Fatalf("%d events in %d bytes", len(evs), h.Ring.Bytes)
	}
	if !h.Complete || h.CoveredFrom.AsTime().After(evs[0].Time.AsTime()) {
		t.Errorf("from the oldest held: complete %v, covers from %v, oldest %v", h.Complete, h.CoveredFrom.AsTime(), evs[0].Time.AsTime())
	}
	if h, _ = dump(t, r, &pb.DumpRequest{From: timestamppb.New(h.CoveredFrom.AsTime().Add(-time.Nanosecond))}); h.Complete {
		t.Error("a window from before what was evicted reads complete")
	}
}

func TestLossesRememberedAreBounded(t *testing.T) {
	r, f := testRecorder(t, Options{})
	for i := range uint64(maxLosses + 50) {
		f.lose(bpf.NodeExec, i+1)
		r.readLosses()
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	var n uint64
	for _, l := range r.losses {
		n += l.n
	}
	if len(r.losses) != maxLosses || n != maxLosses+50 {
		t.Errorf("%d losses remembered, of %d records", len(r.losses), n)
	}
}

func TestDumpAfterCloseIsRefused(t *testing.T) {
	r, _ := testRecorder(t, Options{})
	_ = r.Close()
	<-r.done
	if err := r.Dump(context.Background(), &pb.DumpRequest{}, func(*pb.DumpResponse) error { return nil }); err == nil {
		t.Error("a dump of a closed recorder was answered")
	}
}

// The program of a container's own image, and one dropped into it since.
func TestExecSaysWhetherItsFileCameAfterTheContainer(t *testing.T) {
	boot := time.Unix(1_700_000_000, 0)
	own, _ := testOwners(t)
	rec := bpf.NodeRecord{Kind: bpf.NodeExec, NamespacePID: 7, NamespaceBoot: 100 * time.Second}
	for _, c := range []struct {
		name    string
		changed time.Time
		nsBoot  time.Duration
		want    *bool
	}{
		{"the image's", boot.Add(99 * time.Second), 100 * time.Second, new(bool)},
		{"dropped", boot.Add(101 * time.Second), 100 * time.Second, func() *bool { b := true; return &b }()},
		{"the host's namespace", boot.Add(101 * time.Second), 0, nil},
		{"no file read", time.Time{}, 100 * time.Second, nil},
	} {
		rec.FileChanged, rec.NamespaceBoot = c.changed, c.nsBoot
		got := event(rec, own, &clock{base: boot, eras: []era{{}}}).GetExec().FileChangedAfterStart
		if (got == nil) != (c.want == nil) || got != nil && *got != *c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}

func TestCheckRequest(t *testing.T) {
	now := timestamppb.Now()
	for _, c := range []struct {
		name string
		req  *pb.DumpRequest
		ok   bool
	}{
		{"nothing", &pb.DumpRequest{}, true},
		{"a short id", &pb.DumpRequest{ContainerIds: []string{cid[:12]}}, true},
		{"an lxc name", &pb.DumpRequest{ContainerIds: []string{"web"}}, true},
		{"an ambiguous id", &pb.DumpRequest{ContainerIds: []string{cid[:4]}}, false},
		{"an empty id", &pb.DumpRequest{ContainerIds: []string{""}}, false},
		{"an empty uid", &pb.DumpRequest{PodUids: []string{""}}, false},
		{"an unknown kind", &pb.DumpRequest{Kinds: []pb.NodeEventKind{99}}, false},
		{"no kind", &pb.DumpRequest{Kinds: []pb.NodeEventKind{0}}, false},
		{"backwards", &pb.DumpRequest{From: now, To: timestamppb.New(now.AsTime().Add(-time.Second))}, false},
	} {
		if err := CheckRequest(c.req); (err == nil) != c.ok {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

func TestParseClasses(t *testing.T) {
	both := bpf.NodeOptions{Core: true, Failures: true}
	for spec, want := range map[string]bpf.NodeOptions{
		"security-core": {Core: true}, " failure ": {Failures: true}, DefaultClasses: {Core: true, Failures: true, Disk: true}, "disk-writes": {Disk: true}, "flows": {Flows: true}, "failure, security-core": both,
	} {
		if got, err := ParseClasses(spec); err != nil || got != want {
			t.Errorf("%q: %+v, %v", spec, got, err)
		}
	}
	for _, spec := range []string{"", "health", "security-core,"} {
		if _, err := ParseClasses(spec); err == nil {
			t.Errorf("%q was taken", spec)
		}
	}
}
