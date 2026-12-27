package node

import (
	"encoding/binary"
	"sync"
	"syscall"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/trentas/ptop/internal/bpf"
	pb "github.com/trentas/ptop/pkg/streampb"
)

// fakeLinks is a routing socket.
type fakeLinks struct {
	mu     sync.Mutex
	msgs   [][]byte
	full   bool
	listed int
}

func (f *fakeLinks) open() (linkSocket, error) { return f, nil }
func (f *fakeLinks) Close() error              { return nil }

func (f *fakeLinks) List() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.listed++
	return nil
}

func (f *fakeLinks) Read(b []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.full {
		f.full = false
		return 0, syscall.ENOBUFS
	}
	if len(f.msgs) == 0 {
		return 0, syscall.EAGAIN
	}
	n := copy(b, f.msgs[0])
	f.msgs = f.msgs[1:]
	return n, nil
}

func (f *fakeLinks) say(ms ...[]byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, m := range ms {
		f.msgs = append(f.msgs, m)
	}
}

func attr(typ uint16, v []byte) []byte {
	b := make([]byte, 4, 4+len(v)+3)
	binary.NativeEndian.PutUint16(b, uint16(4+len(v)))
	binary.NativeEndian.PutUint16(b[2:], typ)
	b = append(b, v...)
	return append(b, make([]byte, -len(b)&3)...)
}

func u32(n uint32) []byte { return binary.NativeEndian.AppendUint32(nil, n) }

// linkMessage is one of the kernel's, of family 0 or a bridge's.
func linkMessage(typ uint16, family byte, k link) []byte {
	var flags uint32
	if k.up {
		flags |= iffUp
	}
	if k.running {
		flags |= iffRunning
	}
	body := append([]byte{family, 0, 1, 0}, u32(uint32(k.index))...)
	body = append(append(body, u32(flags)...), u32(0)...)
	body = append(body, attr(iflaIfname, append([]byte(k.name), 0))...)
	if k.kind != "" {
		body = append(body, attr(iflaLinkinfo|0x8000, attr(iflaInfoKind, append([]byte(k.kind), 0)))...)
	}
	body = append(body, attr(iflaCarrierUpCount, u32(k.ups))...)
	body = append(body, attr(iflaCarrierDownCount, u32(k.downs))...)
	head := append(u32(uint32(nlmsgHeader+len(body))), byte(typ), byte(typ>>8), 0, 0)
	if binary.NativeEndian.Uint16(head[4:]) != typ {
		head[4], head[5] = head[5], head[4]
	}
	return append(append(head, make([]byte, 8)...), body...)
}

func newLink(k link) []byte { return linkMessage(rtmNewLink, 0, k) }

func TestLinksAreFollowed(t *testing.T) {
	links := &fakeLinks{}
	eth := link{index: 2, name: "eth0", up: true, running: true, ups: 1}
	veth := link{index: 9, name: "veth12", kind: "veth", up: true, running: true}
	links.say(append(newLink(eth), newLink(veth)...))
	r, _ := testRecorder(t, Options{setting: hungOn, links: links.open})
	count := func(from time.Time) (downs, ups *pb.NodeHostEventCount) {
		s := summarize(t, r, &pb.SummarizeRequest{From: timestamppb.New(from)})
		return hostEvents(t, s, linkDown), hostEvents(t, s, linkUp)
	}
	began := time.Now()
	if d, u := count(began); sayHost(d) != "0" || sayHost(u) != "0" {
		t.Errorf("at first: %s down, %s up", sayHost(d), sayHost(u))
	}

	pulled, flapped := eth, eth
	pulled.running, pulled.downs = false, 1
	flapped.ups, flapped.downs = 4, 3 // twice more, between two messages
	down := veth
	down.up, down.running = false, false
	links.say(newLink(pulled), linkMessage(rtmNewLink, 7, link{index: 2, name: "eth0"}), newLink(flapped), newLink(down))
	d, u := count(began)
	if sayHost(d) != "3" || sayHost(u) != "3" || len(d.Rows) != 1 || d.Rows[0].Event.Device != "eth0" || d.Rows[0].Event.GetTakenDown() || d.Rows[0].Event.TakenDown == nil {
		t.Errorf("a carrier that comes and goes: down %s %v, up %s", sayHost(d), d.Rows, sayHost(u))
	}

	taken := time.Now()
	off := flapped
	off.up, off.running = false, false
	links.say(newLink(off), linkMessage(rtmDelLink, 0, off))
	if d, _ := count(taken); sayHost(d) != "1" || !d.Rows[0].Event.GetTakenDown() {
		t.Errorf("taken down: %s %v", sayHost(d), d.Rows)
	}

	lost := time.Now()
	links.mu.Lock()
	links.full = true
	links.mu.Unlock()
	if d, _ := count(lost); sayHost(d) != "LOST >=0" {
		t.Errorf("with messages dropped: %s", sayHost(d))
	}
	if links.listed != 2 {
		t.Errorf("the links were asked for %d times", links.listed)
	}
}

func TestLinksThatCannotBeFollowedAreNoZero(t *testing.T) {
	r, _ := testRecorder(t, Options{setting: hungOn, links: func() (linkSocket, error) { return nil, syscall.EPERM }})
	s := summarize(t, r, &pb.SummarizeRequest{From: timestamppb.Now()})
	if got := sayHost(hostEvents(t, s, linkDown)); got != "UNSUPPORTED_KERNEL" {
		t.Error(got)
	}
	if r.Probe().State != pb.ProbeState_PROBE_STATE_PARTIAL {
		t.Error("the probe is whole")
	}
}

// A step of the clock is told with its size and who made it; one nobody was
// seen to make, or two did, with nobody.
func TestClockStepsAreTold(t *testing.T) {
	var clk steppedClock
	r, f := testRecorder(t, Options{setting: hungOn, measure: clk.measure})
	plantPod(f)
	set := func(pid uint32, by time.Duration, more ...uint32) *pb.NodeHostEventCount {
		t.Helper()
		from := r.clock.now()
		for _, p := range append([]uint32{pid}, more...) {
			if p != 0 {
				k := record(bpf.NodeClockSet, 9)
				k.PID, k.Comm = p, "chronyd"
				f.recs <- k
			}
		}
		clk.step(r, by)
		s := summarize(t, r, &pb.SummarizeRequest{From: timestamppb.New(r.clock.wall(from))})
		n := hostEvents(t, s, clockStep)
		if len(n.Rows) == 0 {
			t.Fatalf("a step of %v: %s", by, sayHost(n))
		}
		for _, row := range n.Rows {
			if row.Event.StepNs < 0 == (by < 0) && time.Duration(row.Event.StepNs).Round(time.Second) == by {
				return &pb.NodeHostEventCount{Rows: []*pb.NodeHostEventRow{row}}
			}
		}
		t.Fatalf("a step of %v is not in %v", by, n.Rows)
		return nil
	}
	if n := set(77, time.Hour); n.Rows[0].Event.Command != "chronyd" || n.Rows[0].Owner.GetPodUid() != podUID {
		t.Errorf("an hour on: %v", n.Rows)
	}
	if n := set(0, -2*time.Minute); n.Rows[0].Event.Command != "" || n.Rows[0].Owner != nil {
		t.Errorf("by nobody: %v", n.Rows)
	}
	if n := set(77, 5*time.Minute, 78); n.Rows[0].Event.Command != "" {
		t.Errorf("by either of two: %v", n.Rows)
	}
}

// A trigger on the node waits for one class of the machine's own, and keeps
// what every workload did around it.
func TestATriggerOnTheNode(t *testing.T) {
	links := &fakeLinks{}
	eth := link{index: 2, name: "eth0", up: true, running: true}
	links.say(newLink(eth))
	r, f := podRecorder(t, Options{setting: func(c pb.NodeHostEventClass) (int, bool) { return 0, c != hardLockup }, links: links.open})
	onNode := func(c pb.NodeHostEventClass) *pb.NodeTrigger {
		return &pb.NodeTrigger{Kind: pb.NodeTriggerKind_NODE_TRIGGER_KIND_NODE_EVENT, Scope: &pb.NodeTrigger_Node{Node: true}, HostClass: c,
			TtlSeconds: 60, CooldownSeconds: proto.Uint32(0), PostSeconds: proto.Uint32(0)}
	}
	for name, c := range map[string]struct {
		t      *pb.NodeTrigger
		reason string
	}{
		"no class":     {onNode(0), "MISSING_PARAMETER"},
		"on a pod":     {podTrigger(pb.NodeTriggerKind_NODE_TRIGGER_KIND_NODE_EVENT, func(t *pb.NodeTrigger) { t.HostClass = linkDown }), "INVALID_PARAMETER"},
		"no node":      {func() *pb.NodeTrigger { t := onNode(linkDown); t.Scope = &pb.NodeTrigger_Node{}; return t }(), "MISSING_SCOPE"},
		"another kind": {podTrigger(tOOM, func(t *pb.NodeTrigger) { t.Scope = &pb.NodeTrigger_Node{Node: true} }), "INVALID_PARAMETER"},
		"a capture":    {func() *pb.NodeTrigger { t := onNode(linkDown); t.Capture = &pb.NodeTriggerCapture{}; return t }(), "INVALID_PARAMETER"},
		"off":          {onNode(softLockup), "UNSUPPORTED_KERNEL"},
		"not built":    {onNode(hardLockup), "UNSUPPORTED_KERNEL"},
	} {
		_, err := r.Arm(&pb.ArmRequest{Trigger: c.t})
		if no, ok := err.(*Refusal); !ok || no.Reason != c.reason {
			t.Errorf("%s: %v, want %s", name, err, c.reason)
		}
	}
	arm(t, r, onNode(linkDown))
	if s := r.ListTriggers().Triggers[0]; s.NotWatched != whole {
		t.Errorf("not watched: %v", s)
	}
	f.recs <- record(bpf.NodeExit, 9) // a pod's
	time.Sleep(5 * time.Millisecond)
	eth.running = false
	links.say(newLink(eth))
	var got *fire
	waitFor(t, func() bool {
		r.mu.Lock()
		defer r.mu.Unlock()
		if len(r.fires) > 0 && r.fires[0].ready() {
			got = r.fires[0]
		}
		return got != nil
	})
	if got.event.GetHostEvent().GetDevice() != "eth0" || len(got.events) != 2 || got.capture != pb.NodeCaptureOutcome_NODE_CAPTURE_OUTCOME_NOT_ASKED {
		t.Errorf("fired on %v with %d events", got.event, len(got.events))
	}
}
