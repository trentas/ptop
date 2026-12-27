package node

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/trentas/ptop/internal/bpf"
	pb "github.com/trentas/ptop/pkg/streampb"
)

func hostEvents(t *testing.T, s *pb.SummarizeResponse, c pb.NodeHostEventClass) *pb.NodeHostEventCount {
	t.Helper()
	if len(s.HostEvents) != len(hostClasses) {
		t.Fatalf("%d classes, want %d", len(s.HostEvents), len(hostClasses))
	}
	for _, n := range s.HostEvents {
		if n.Class == c {
			return n
		}
	}
	t.Fatalf("no %v", c)
	return nil
}

func sayHost(n *pb.NodeHostEventCount) string {
	return say(&pb.NodeKindCount{Count: n.Count, Absence: n.Absence, AtLeast: n.AtLeast, AtMost: n.AtMost})
}

func hungOn(pb.NodeHostEventClass) (int, bool) { return 120, true }

func planted(kind bpf.NodeKind, n uint64, at time.Duration, h bpf.NodeHostCount) bpf.NodeAggregate {
	a := bpf.NodeAggregate{Interval: at.Truncate(aggEvery), Kind: kind, Count: n, First: at, Last: at, Host: h}
	if kind == bpf.NodeBlockError {
		a.Errno = 5
	}
	return a
}

// The machine's own events are counted by class and by their fields, whichever
// pods a summary is of, and are no pod's.
func TestHostEventsAreCountedByClass(t *testing.T) {
	r, f := testRecorder(t, Options{setting: hungOn})
	began := time.Now()
	plantPod(f)
	const sda, sdb = 8 << 20, 8<<20 | 16
	now := sinceBoot()
	f.mu.Lock()
	f.aggs = []bpf.NodeAggregate{
		planted(bpf.NodeBlockError, 7, now, bpf.NodeHostCount{Device: sda, Op: 'W'}),
		planted(bpf.NodeBlockError, 2, now, bpf.NodeHostCount{Device: sda, Op: 'R'}),
		planted(bpf.NodeBlockError, 1, now, bpf.NodeHostCount{Device: sdb, Op: 'W'}),
		planted(bpf.NodeMachineCheck, 3, now, bpf.NodeHostCount{CPU: 5, Bank: 9}),
	}
	f.mu.Unlock()
	for range 2 {
		h := record(bpf.NodeHungTask, 9)
		h.TID, h.ThreadComm = 4242, "jbd2/sda1-8"
		f.recs <- h
	}
	time.Sleep(time.Millisecond)

	s := summarize(t, r, &pb.SummarizeRequest{From: timestamppb.New(began), PodUids: []string{podUID}})
	for c, want := range map[pb.NodeHostEventClass]string{
		blockError: "10", fsError: "0", hungTask: "2", machineCheck: "3",
		pb.NodeHostEventClass_NODE_HOST_EVENT_CLASS_CLOCK_STEP: "NOT_IMPLEMENTED",
	} {
		if got := sayHost(hostEvents(t, s, c)); got != want {
			t.Errorf("%v: %s, want %s", c, got, want)
		}
	}
	rows := hostEvents(t, s, blockError).Rows
	if len(rows) != 3 || rows[0].Count != 7 || rows[0].Event.Device != "8:0" || rows[0].Event.Operation != "write" ||
		rows[0].Event.Errno != "EIO" || rows[1].Event.Operation != "read" || rows[2].Event.Device != "8:16" || rows[0].Owner != nil {
		t.Errorf("disks: %v", rows)
	}
	if m := hostEvents(t, s, machineCheck).Rows; len(m) != 1 || m[0].Event.GetCpu() != 5 || m[0].Event.GetBank() != 9 || !m[0].Event.GetCorrected() {
		t.Errorf("machine checks: %v", m)
	}
	h := hostEvents(t, s, hungTask)
	if len(h.Rows) != 1 || h.Rows[0].Count != 2 || h.Rows[0].Event.Thread != "jbd2/sda1-8" || h.Rows[0].Event.Tid != 0 || h.Rows[0].Owner.GetPodUid() != podUID {
		t.Errorf("hung tasks: %v", h.Rows)
	}
	if !strings.Contains(h.Detail, "120s") {
		t.Errorf("a hung task's detail: %q", h.Detail)
	}
	for _, k := range s.Kinds {
		if k.Kind == nodeEvent {
			t.Error("the machine's own events are among the workloads' kinds")
		}
	}
	for _, c := range s.Workloads[0].Counts {
		if c.Kind == nodeEvent {
			t.Error("a pod has a count of the machine's own events")
		}
	}
	if s := summarize(t, r, &pb.SummarizeRequest{From: timestamppb.New(began)}); len(s.Workloads) != 0 {
		t.Errorf("the machine's own events made workloads: %v", s.Workloads)
	}
	if s := summarize(t, r, &pb.SummarizeRequest{Classes: []pb.NodeEventClass{core}}); s.HostEvents != nil {
		t.Error("they are in a summary of the security core")
	}

	d, evs := dump(t, r, &pb.DumpRequest{From: timestamppb.New(began), Kinds: []pb.NodeEventKind{nodeEvent}})
	if len(evs) != 6 || !d.Complete {
		t.Fatalf("a dump: %d events, complete %v", len(evs), d.Complete)
	}
	for _, e := range evs {
		disk := e.GetHostEvent().Class == blockError
		if own := e.Owner.Attribution == pb.NodeAttribution_NODE_ATTRIBUTION_NODE; own == (e.GetHostEvent().Class == hungTask) {
			t.Errorf("the owner of %v: %v", e.GetHostEvent(), e.Owner)
		}
		if disk && (e.Counted == nil || e.Process != nil) {
			t.Errorf("a disk's error: %v", e)
		}
	}
	if _, evs := dump(t, r, &pb.DumpRequest{From: timestamppb.New(began), Kinds: []pb.NodeEventKind{nodeEvent}, PodUids: []string{podUID}}); len(evs) != 2 {
		t.Errorf("a pod's dump has %d, want its two hung tasks", len(evs))
	}
}

// A class that was not watched all along has no zero, and says why.
func TestHostEventsGiveNoZeroTheyCannotStandBehind(t *testing.T) {
	var seconds atomic.Int32
	seconds.Store(120)
	r, f := testRecorder(t, Options{setting: func(pb.NodeHostEventClass) (int, bool) { return int(seconds.Load()), true }})
	f.mu.Lock()
	f.missing = map[bpf.NodeHook]string{bpf.NodeHookBlockError: "no such file", bpf.NodeHookFSError: "no such file"}
	f.mu.Unlock()
	check := func(when string, from time.Time, want map[pb.NodeHostEventClass]string) *pb.SummarizeResponse {
		t.Helper()
		s := summarize(t, r, &pb.SummarizeRequest{From: timestamppb.New(from)})
		for c, w := range want {
			if got := sayHost(hostEvents(t, s, c)); got != w {
				t.Errorf("%s, %v: %s, want %s", when, c, got, w)
			}
		}
		return s
	}
	began := time.Now()
	s := check("as it began", began, map[pb.NodeHostEventClass]string{
		blockError: "UNSUPPORTED_KERNEL >=0", fsError: "UNSUPPORTED_KERNEL >=0", hungTask: "0", machineCheck: "0"})
	if d := hostEvents(t, s, blockError).Detail; !strings.Contains(d, "5.18") {
		t.Errorf("why no disk is watched: %q", d)
	}
	if d, _ := dump(t, r, &pb.DumpRequest{From: timestamppb.New(began), Kinds: []pb.NodeEventKind{nodeEvent}}); !d.Complete {
		t.Error("a dump is short of a class this kernel does not have")
	}

	// ext4 is loaded: watched since then, and not before.
	f.mu.Lock()
	f.late = []bpf.NodeHook{bpf.NodeHookFSError}
	f.mu.Unlock()
	r.watchHost(r.clock.now())
	check("over ext4's loading", began, map[pb.NodeHostEventClass]string{fsError: "NOT_COVERED >=0", machineCheck: "0"})
	if d, _ := dump(t, r, &pb.DumpRequest{From: timestamppb.New(began), Kinds: []pb.NodeEventKind{nodeEvent}}); d.Complete {
		t.Error("a dump from before ext4 was watched reads whole")
	}
	time.Sleep(time.Millisecond)
	check("since", time.Now(), map[pb.NodeHostEventClass]string{fsError: "0"})

	// The detector is off for a while.
	before := time.Now()
	seconds.Store(0)
	check("the detector off", before, map[pb.NodeHostEventClass]string{hungTask: "DISABLED_IN_KERNEL >=0", fsError: "0"})
	seconds.Store(60)
	time.Sleep(time.Millisecond)
	check("over it", before, map[pb.NodeHostEventClass]string{hungTask: "DISABLED_IN_KERNEL >=0"})
	check("on again", time.Now(), map[pb.NodeHostEventClass]string{hungTask: "0"})

	// A loss is of its own class alone.
	at := time.Now()
	f.lose(bpf.NodeHungTask, 1)
	s = check("one lost", at, map[pb.NodeHostEventClass]string{hungTask: "LOST >=0", machineCheck: "0"})
	losses := s.Coverage[1].Losses
	if len(losses) != 1 || losses[0].HostClass != hungTask || losses[0].Kind != nodeEvent {
		t.Errorf("losses: %v", losses)
	}
}

func TestHostEventsOfAKernelWithoutTheDetector(t *testing.T) {
	r, f := testRecorder(t, Options{setting: func(pb.NodeHostEventClass) (int, bool) { return 0, false }})
	f.mu.Lock()
	f.missing = map[bpf.NodeHook]string{bpf.NodeHookHungTask: "no such event"}
	f.mu.Unlock()
	if n := hostEvents(t, summarize(t, r, &pb.SummarizeRequest{}), hungTask); sayHost(n) != "DISABLED_IN_KERNEL >=0" {
		t.Errorf("%v", n)
	}
	off, _ := testRecorder(t, Options{setting: hungOn, Watch: bpf.NodeOptions{Core: true}})
	if n := hostEvents(t, summarize(t, off, &pb.SummarizeRequest{}), machineCheck); sayHost(n) != "DISABLED" {
		t.Errorf("with the class off: %v", n)
	}
}

// A device that is gone when its errors are filed has its name still, for an
// interval, and then its number.
func TestDevicesAreNamedAfterTheyGo(t *testing.T) {
	d := &devices{root: t.TempDir()}
	link := filepath.Join(d.root, "8:16")
	if err := os.Symlink("../../devices/pci0/block/sdb", link); err != nil {
		t.Fatal(err)
	}
	const sdb = bpf.NodeDevice(8<<20 | 16)
	var got []string
	name := func() { got = append(got, d.name(sdb)) }
	name()
	d.refresh()
	_ = os.Remove(link)
	name()
	d.refresh()
	name()
	d.refresh()
	name()
	if want := []string{"sdb", "sdb", "sdb", "8:16"}; !slices.Equal(got, want) {
		t.Errorf("%v, want %v", got, want)
	}
}

func TestBlockOperation(t *testing.T) {
	for op, want := range map[byte]string{'R': "read", 'W': "write", 'D': "discard", 'F': "flush", 'N': "other", 'Z': "other", 0: "other"} {
		if got := blockOperation(op); got != want {
			t.Errorf("%c: %s, want %s", op, got, want)
		}
	}
}
