package node

import (
	"context"
	"fmt"
	"net/netip"
	"testing"

	"github.com/trentas/ptop/internal/bpf"
	pb "github.com/trentas/ptop/pkg/streampb"
)

func flowRecorder(t *testing.T) (*Recorder, *fake, func(...bpf.NodeFlow)) {
	r, f := testRecorder(t, Options{Watch: bpf.NodeOptions{Flows: true}})
	return r, f, func(rows ...bpf.NodeFlow) {
		now := sinceBoot()
		for i := range rows {
			w := &rows[i]
			w.Interval, w.First, w.Last = now.Truncate(aggEvery), now, now
		}
		f.mu.Lock()
		f.flows = append(f.flows, rows...)
		f.mu.Unlock()
	}
}

func readFlows(t *testing.T, r *Recorder, req *pb.ReadFlowsRequest) *pb.ReadFlowsResponse {
	t.Helper()
	out, err := r.ReadFlows(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestFlowsAddUp(t *testing.T) {
	r, _, plant := flowRecorder(t)
	backend, service := netip.MustParseAddrPort("10.7.2.2:8080"), netip.MustParseAddrPort("10.96.0.10:80")
	out := bpf.NodeFlow{CgroupID: 1, Direction: bpf.NodeFlowOut, Peer: backend, Service: service, Dst: bpf.NodeFlowPostNAT, Sent: 100, Received: 7, Begun: 1}
	in := bpf.NodeFlow{CgroupID: 1, Direction: bpf.NodeFlowIn, Peer: netip.MustParseAddrPort("10.7.1.2:0"), Port: 443, Sent: 5, Begun: 2}
	old := bpf.NodeFlow{CgroupID: 1, Peer: backend, Received: 1}
	plant(out, in, old, out)
	got := readFlows(t, r, &pb.ReadFlowsRequest{})
	if len(got.Workloads) != 1 || got.Absence != whole {
		t.Fatalf("%v", got)
	}
	w := got.Workloads[0]
	if w.BytesSent != 205 || w.BytesReceived != 15 || w.Opened != 2 || w.Accepted != 2 || len(w.Flows) != 3 || w.Absence != whole {
		t.Fatalf("%v", w)
	}
	f := w.Flows[0]
	if f.Peer != "10.7.2.2:8080" || f.Service != "10.96.0.10:80" || f.Destination != pb.NodeFlowDestination_NODE_FLOW_DESTINATION_POST_NAT ||
		f.BytesSent != 200 || f.Opened != 2 || f.LocalPort != 0 {
		t.Errorf("%v", f)
	}
	if f = w.Flows[1]; f.Peer != "10.7.1.2" || f.LocalPort != 443 || f.Accepted != 2 || f.Destination != 0 {
		t.Errorf("%v", f)
	}
	if f = w.Flows[2]; f.Direction != pb.NodeFlowDirection_NODE_FLOW_DIRECTION_UNSPECIFIED || f.Destination != 0 || f.Opened != 0 {
		t.Errorf("of before the recording: %v", f)
	}
	if w = readFlows(t, r, &pb.ReadFlowsRequest{Top: 1}).Workloads[0]; len(w.Flows) != 1 || w.OmittedFlows != 2 || w.BytesSent != 205 {
		t.Errorf("the most alone: %v", w)
	}
}

// A workload that is named and talked to nobody is a measurement, and only when it is.
func TestFlowsOfAnIdleWorkload(t *testing.T) {
	r, f, plant := flowRecorder(t)
	r.owners.learn(1, "/system.slice/docker-"+cid+".scope")
	req := &pb.ReadFlowsRequest{CgroupIds: []uint64{1}}
	if w := readFlows(t, r, req).Workloads; len(w) != 1 || w[0].Absence != whole || w[0].BytesSent != 0 {
		t.Errorf("idle: %v", w)
	}
	if w := readFlows(t, r, &pb.ReadFlowsRequest{PodUids: []string{"no-such-pod"}}).Workloads; w[0].Absence != unknown {
		t.Errorf("a pod nobody knows: %v", w)
	}
	plant(bpf.NodeFlow{CgroupID: 999999, Direction: bpf.NodeFlowOut, Peer: netip.MustParseAddrPort("10.0.0.1:1"), Sent: 1})
	if w := readFlows(t, r, req).Workloads; w[0].Absence != unresolvedKind {
		t.Errorf("with a flow that may be its own: %v", w)
	}
	f.mu.Lock()
	f.lost = map[bpf.NodeKind]uint64{bpf.NodeFlowCounted: 1}
	f.mu.Unlock()
	if out := readFlows(t, r, req); out.Absence != wasLost || out.Workloads[0].Absence != wasLost {
		t.Errorf("with a connection lost: %v", out)
	}
}

func TestFlowsPastTheMostKeepTheTotals(t *testing.T) {
	const n = maxFlowRows + 70
	var rows []bpf.NodeFlow
	for i := range n {
		rows = append(rows, bpf.NodeFlow{CgroupID: 1, Direction: bpf.NodeFlowOut, Sent: uint64(i + 1), Begun: 1,
			Peer: netip.AddrPortFrom(netip.MustParseAddr(fmt.Sprintf("10.0.%d.%d", i/256, i%256)), 80)})
	}
	rows = append(rows, bpf.NodeFlow{CgroupID: 1, Direction: bpf.NodeFlowOut, Rest: true, Sent: 5000, Begun: 3})
	r, _, plant := flowRecorder(t)
	plant(rows...)
	w := readFlows(t, r, &pb.ReadFlowsRequest{Top: maxFlows}).Workloads[0]
	if w.BytesSent != n*(n+1)/2+5000 || w.Opened != n+3 {
		t.Errorf("%d bytes in %d connections", w.BytesSent, w.Opened)
	}
	others := w.Flows[0]
	if !others.Others || others.BytesSent != 70*71/2+5000 || others.Opened != 73 || others.Peer != "" || others.Destination != 0 {
		t.Errorf("the rest: %v", others)
	}
	if got := cutFlows([]bpf.NodeFlow{rows[0], {CgroupID: 2, Rest: true}, {CgroupID: 1, Rest: true}}); len(got) != 3 {
		t.Errorf("the rest of two cgroups is one: %v", got)
	}
}

func TestFlowsOffAreNotAnEmptyAnswer(t *testing.T) {
	r, _ := testRecorder(t, Options{})
	if out := readFlows(t, r, &pb.ReadFlowsRequest{CgroupIds: []uint64{1}}); out.Absence != disabled || out.Workloads[0].Absence != disabled {
		t.Errorf("%v", out)
	}
	if CheckFlows(&pb.ReadFlowsRequest{Top: maxFlows + 1}) == nil {
		t.Error("a top of 1001 was taken")
	}
	if CheckSummary(&pb.SummarizeRequest{Classes: []pb.NodeEventClass{flows}}) == nil {
		t.Error("a summary of the flows was taken")
	}
}
