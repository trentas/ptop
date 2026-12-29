package node

import (
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/trentas/ptop/internal/bpf"
	pb "github.com/trentas/ptop/pkg/streampb"
)

func TestLimitReachedIsTheKernelsWord(t *testing.T) {
	r, f := testRecorder(t, Options{})
	f.missing = map[bpf.NodeHook]string{bpf.NodeHookConntrackFull: "nf_conntrack is not loaded"}
	began := time.Now()
	plantPod(f)
	now := sinceBoot()
	row := func(kind bpf.NodeKind, n uint64, l bpf.NodeLimitCount) bpf.NodeAggregate {
		a := failed(kind, 9, n, now, now)
		a.Limit = l
		return a
	}
	f.mu.Lock()
	f.aggs = []bpf.NodeAggregate{
		row(bpf.NodePortsExhausted, 5, bpf.NodeLimitCount{}),
		row(bpf.NodeForkRefused, 3, bpf.NodeLimitCount{Comm: "a", CgroupID: 9}),
		row(bpf.NodeForkRefused, 2, bpf.NodeLimitCount{Comm: "a"}),
		row(bpf.NodeFDRefused, 4, bpf.NodeLimitCount{Comm: "b"}),
	}
	f.mu.Unlock()
	time.Sleep(time.Millisecond)
	const (
		portsKind = pb.NodeEventKind_NODE_EVENT_KIND_PORTS_EXHAUSTED
		table     = pb.NodeEventKind_NODE_EVENT_KIND_CONNTRACK_FULL
		forkKind  = pb.NodeEventKind_NODE_EVENT_KIND_FORK_REFUSED
		fdKind    = pb.NodeEventKind_NODE_EVENT_KIND_FD_REFUSED
	)
	check := func(from time.Time, want map[pb.NodeEventKind]string) *pb.NodeWorkload {
		t.Helper()
		s := summarize(t, r, &pb.SummarizeRequest{From: timestamppb.New(from), PodUids: []string{podUID}})
		for k, w := range want {
			if got := say(countOf(t, s.Workloads[0], k)); got != w {
				t.Errorf("%v: %s, want %s", k, got, w)
			}
		}
		return s.Workloads[0]
	}
	w := check(began, map[pb.NodeEventKind]string{portsKind: "5", forkKind: "5", fdKind: "4", kConnect: "0", table: "UNSUPPORTED_KERNEL"})
	rows := countOf(t, w, forkKind).Rows
	if len(rows) != 2 || rows[0].GetLimitReached().LimitAttribution == 0 || rows[1].GetLimitReached().LimitAttribution != 0 {
		t.Errorf("whose limit it was: %v", rows)
	}
	_, events := dump(t, r, &pb.DumpRequest{From: timestamppb.New(began), Kinds: []pb.NodeEventKind{portsKind, forkKind}})
	for _, ev := range events {
		l := ev.GetLimitReached()
		switch {
		case ev.Kind == portsKind && (l.Resource != ports || l.Remote != "192.0.2.9:5432" || l.LimitOwner != nil):
			t.Errorf("ports: %v", l)
		case ev.Kind == forkKind && (l.Resource != cgroupPIDs || l.Comm != "a" || (l.LimitOwner != nil) != (ev.Counted.Count == 3)):
			t.Errorf("a fork: %v", ev)
		}
	}

	// The module is loaded: watched since then, and not before.
	f.mu.Lock()
	f.late = []bpf.NodeHook{bpf.NodeHookConntrackFull}
	f.mu.Unlock()
	r.watchHost(r.clock.now())
	check(began, map[pb.NodeEventKind]string{table: "NOT_COVERED >=0"})
	time.Sleep(time.Millisecond)
	check(time.Now(), map[pb.NodeEventKind]string{table: "0"})
}
