package node

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/trentas/ptop/internal/bpf"
	pb "github.com/trentas/ptop/pkg/streampb"
)

// Whose a dropped packet was: its socket's, its network namespace's, or by its
// addresses where a pod's traffic goes through the machine's. And of nobody where
// nothing says.
func TestADroppedPacketsOwner(t *testing.T) {
	o, _ := testOwners(t)
	const other = "7e1d2c3b-0232-4b11-8c4e-d00000000002"
	dir := func(path string, pid int) string {
		mkdir(t, o.root, path)
		if err := os.WriteFile(filepath.Join(o.root, path, "cgroup.procs"), []byte(fmt.Sprintln(pid)), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	a := dir("/kubepods/burstable/pod"+podUID+"/"+cid, 10)
	dir("/kubepods/burstable/pod"+other+"/ff"+cid[2:], 20)
	root, _ := inode(o.root)
	container, _ := inode(filepath.Join(o.root, a))
	type proc struct {
		ino     uint32
		started time.Duration
	}
	procs := map[int]proc{10: {2, 50 * time.Second}, 20: {3, 50 * time.Second}}
	clock := 100 * time.Second
	o.sinceBoot = func() time.Duration { return clock }
	o.netnsOf = func(pid int) (uint32, time.Duration, error) {
		p, ok := procs[pid]
		if !ok {
			return 0, 0, errors.New("gone")
		}
		return p.ino, p.started, nil
	}
	o.machineNetns, o.machineAddrs = 1, []netip.Addr{netip.MustParseAddr("192.0.2.1")}
	o.walk()
	spaces := map[uint32]fakeNetns{2: {addrs: []string{"127.0.0.1", "10.0.0.2"}}, 3: {addrs: []string{"127.0.0.1", "10.0.0.3"}}}
	reads, now := 0, true
	r := &Recorder{owners: o, addresses: podAddrs{enter: func(list []netnsAt, f func(netnsAt, netView, error)) error {
		reads++
		for _, n := range list {
			f(n, spaces[n.ino], nil)
		}
		return nil
	}}}
	of := func(a bpf.NodeAggregate) string {
		w := o.of(r.packetOf(&a, now))
		switch {
		case w.Attribution == pb.NodeAttribution_NODE_ATTRIBUTION_UNRESOLVED:
			return "unresolved"
		case w.PodUid != "":
			return strings.TrimSuffix(map[string]string{podUID: "a", other: "b"}[w.PodUid]+" "+w.ContainerId, " ")
		}
		return w.CgroupPath
	}
	packet := func(from, to string, change ...func(*bpf.NodeAggregate)) bpf.NodeAggregate {
		p := bpf.NodeAggregate{Kind: bpf.NodePacketDrop, First: 90 * time.Second, Drop: bpf.NodeDropCount{Netns: 1, Protocol: 0x0800, Received: true}}
		if from != "" {
			p.Drop.From, p.Drop.To = netip.MustParseAddr(from), netip.MustParseAddr(to)
		}
		for _, f := range change {
			f(&p)
		}
		return p
	}
	socket := func(id uint64) func(*bpf.NodeAggregate) { return func(p *bpf.NodeAggregate) { p.CgroupID = id } }
	netns := func(ino uint32) func(*bpf.NodeAggregate) { return func(p *bpf.NodeAggregate) { p.Drop.Netns = ino } }
	for _, c := range []struct {
		what string
		p    bpf.NodeAggregate
		want string
	}{
		{"with a socket", packet("10.0.0.3", "10.0.0.2", socket(container)), "a " + cid},
		{"in a pod's namespace", packet("8.8.8.8", "10.0.0.3", netns(3)), "b"},
		{"of the kernel's own socket there", packet("10.0.0.3", "8.8.8.8", netns(3), socket(root)), "b"},
		{"of the kernel's own socket in the machine's", packet("192.0.2.1", "10.0.0.2", socket(root)), "/"},
		{"through the machine, from a pod", packet("10.0.0.2", "8.8.8.8"), "a"},
		{"from a pod to another", packet("10.0.0.2", "10.0.0.3"), "a"},
		{"from a pod to the machine", packet("10.0.0.2", "192.0.2.1"), "a"},
		{"from a pod to everybody", packet("10.0.0.2", "10.0.0.255", func(p *bpf.NodeAggregate) { p.Drop.ToMany = true }), "a"},
		{"from elsewhere to a pod", packet("8.8.8.8", "10.0.0.3"), "b"},
		{"from the machine to a pod", packet("192.0.2.1", "10.0.0.3"), "/"},
		{"from elsewhere to the machine", packet("8.8.8.8", "192.0.2.1"), "/"},
		{"from elsewhere to everybody", packet("8.8.8.8", "192.0.2.255", func(p *bpf.NodeAggregate) { p.Drop.ToMany = true }), "/"},
		{"through the machine, between two that are not here", packet("8.8.8.8", "10.0.0.9"), "unresolved"},
		{"through the machine, with no room for its addresses", packet("", "", func(p *bpf.NodeAggregate) { p.Drop.EndsLeft = true }), "unresolved"},
		{"with its header not read", packet("", ""), "unresolved"},
		{"no IP packet", packet("", "", func(p *bpf.NodeAggregate) { p.Drop.Protocol = 0x0806 }), "/"},
		{"with neither socket nor interface", packet("", "", netns(0)), "unresolved"},
		{"let go of, in the machine's namespace", packet("", "", func(p *bpf.NodeAggregate) { p.Kind = bpf.NodePacketFreed }), "unresolved"},
	} {
		if got := of(c.p); got != c.want {
			t.Errorf("%s: %s, want %s", c.what, got, c.want)
		}
	}
	if reads != 1 {
		t.Errorf("the addresses were read %d times, want 1", reads)
	}

	// Between answers, no more often than it costs. It is not known until then.
	clock, now, r.addresses.next = 110*time.Second, false, 111*time.Second
	later := packet("10.0.0.2", "8.8.8.8")
	later.First = 105 * time.Second
	if got := of(later); got != "unresolved" || reads != 1 {
		t.Errorf("before its time: %s, after %d readings", got, reads)
	}
	clock = 111 * time.Second
	if got := of(later); got != "a" || reads != 2 {
		t.Errorf("in its time: %s, after %d readings", got, reads)
	}
	now = true

	// The first pod goes, and the second is given its address.
	delete(procs, 10)
	procs[20], spaces[3] = proc{3, 130 * time.Second}, fakeNetns{addrs: []string{"10.0.0.2"}}
	clock = 150 * time.Second
	late := packet("10.0.0.7", "8.8.8.8")
	late.First = 140 * time.Second
	if got := of(late); got != "unresolved" || reads != 3 {
		t.Errorf("an address of nobody's: %s, after %d readings", got, reads)
	}
	if got := of(packet("10.0.0.2", "8.8.8.8")); got != "a" {
		t.Errorf("before the address was another's: %s", got)
	}
	late.Drop.From = netip.MustParseAddr("10.0.0.2")
	if got := of(late); got != "b" {
		t.Errorf("after it: %s", got)
	}
	late.First = 120 * time.Second
	if got := of(late); got != "unresolved" {
		t.Errorf("after the first was last seen, and before the second: %s", got)
	}
}

// A drop is counted by its closed fields, and without its addresses in a summary. One
// that stands for others says for how many.
func TestDropsInASummary(t *testing.T) {
	r, f := testRecorder(t, Options{})
	plantPod(f)
	from := timestamppb.Now()
	at := sinceBoot()
	for i := range 3 {
		f.aggs = append(f.aggs, bpf.NodeAggregate{
			Interval: at / aggEvery * aggEvery, Kind: bpf.NodePacketDrop, CgroupID: 9, Count: 2, First: at, Last: at,
			Drop: bpf.NodeDropCount{Reason: "no_socket", Function: "udp_rcv", Netns: 1, Protocol: 0x0800, Transport: 17, Received: true,
				From: netip.MustParseAddr("192.0.2.9"), To: netip.MustParseAddr("192.0.2.1"), Port: uint16(80 + i), Estimated: 32},
		})
	}
	s := summarize(t, r, &pb.SummarizeRequest{From: from, PodUids: []string{podUID}})
	c := countOf(t, s.Workloads[0], packetDrop)
	if say(c) != "6" || len(c.Rows) != 1 || c.Rows[0].Count != 6 || c.Estimated != nil {
		t.Fatalf("%v", c)
	}
	if d := c.Rows[0].GetPacketDrop(); d.Reason != "no_socket" || d.Protocol != "udp" || d.Function != "udp_rcv" || !d.Received || d.From != "" || d.Port != 0 {
		t.Errorf("%v", d)
	}
	f.mu.Lock()
	f.dropsLeft = map[bpf.NodeKind]uint64{bpf.NodePacketDrop: 90}
	f.mu.Unlock()
	s = summarize(t, r, &pb.SummarizeRequest{From: from, PodUids: []string{podUID}})
	c = countOf(t, s.Workloads[0], packetDrop)
	if c.Absence != wasSampled || c.GetEstimated() != 96 || c.GetAtLeast() != 6 {
		t.Errorf("sampled: %v", c)
	}
	if c := countOf(t, s.Workloads[0], packetFreed); say(c) != "0" {
		t.Errorf("the other kind was not sampled: %v", c)
	}
}
