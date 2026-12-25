package node

import (
	"encoding/binary"
	"fmt"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/trentas/ptop/internal/bpf"
	pb "github.com/trentas/ptop/pkg/streampb"
)

const kDNS = pb.NodeEventKind_NODE_EVENT_KIND_DNS_FAILURE

// dnsPlant makes the messages of one process, in the past.
type dnsPlant struct {
	f      *fake
	boot   time.Duration // now
	cgroup uint64
	pid    uint32
	factor uint32
	id     uint16
}

func (p *dnsPlant) message(kind uint8, ago time.Duration, name string, rcode uint16) {
	var q []byte
	for _, l := range strings.Split(name, ".") {
		q = append(append(q, byte(len(l))), l...)
	}
	q = binary.BigEndian.AppendUint16(binary.BigEndian.AppendUint16(append(q, 0), 1), 1)
	e := bpf.NodeDNSEvent{CgroupID: p.cgroup, Factor: max(p.factor, 1), DNSEvent: bpf.DNSEvent{
		Kind: kind, TsNs: uint64(p.boot - ago), Sock: uint64(p.id), TGID: p.pid, TID: p.pid, Family: 2,
		Addr: [16]byte{10, 96, 0, 10}, ID: p.id, Flags: 0x0100, Question: q}}
	if kind == bpf.DNSResponse {
		e.Flags = 0x8180 | rcode
		if rcode == 0 {
			e.ANCount = 1
		}
	}
	p.f.dns <- e
}

func (p *dnsPlant) ask(ago time.Duration, name string) {
	p.id++
	p.message(bpf.DNSQuery, ago, name, 0)
}

// lookup is a query answered a millisecond later.
func (p *dnsPlant) lookup(ago time.Duration, name string, rcode uint16) {
	p.ask(ago, name)
	p.message(bpf.DNSResponse, ago-time.Millisecond, name, rcode)
}

const (
	servfail = 2
	nxdomain = 3
)

func dnsRecorder(t *testing.T) (*Recorder, *dnsPlant, *dnsPlant) {
	r, f := testRecorder(t, Options{})
	plantPod(f)
	boot := time.Since(bootWall())
	for _, g := range r.rings { // it has been recording for a while
		g.since = g.since.Add(-time.Minute)
	}
	return r, &dnsPlant{f: f, boot: boot, cgroup: 9, pid: 100, id: 1000}, &dnsPlant{f: f, boot: boot, cgroup: 10, pid: 200, id: 2000}
}

func dnsWindow(r *Recorder) *pb.SummarizeRequest {
	return &pb.SummarizeRequest{PodUids: []string{podUID}, From: timestamppb.New(time.Now().Add(-50 * time.Second))}
}

func dnsRows(c *pb.NodeKindCount) string {
	var out []string
	for _, r := range c.Rows {
		d := r.GetDns()
		out = append(out, strings.TrimSpace(fmt.Sprint(r.Count, " ", d.Outcome, " ", d.QueryType, " ", d.Rcode, d.Errno)))
	}
	return strings.Join(out, ", ")
}

func TestDNSFailuresAreCountedForWhoeverAsked(t *testing.T) {
	r, pod, cache := dnsRecorder(t)
	pod.lookup(20*time.Second, "fine.example.com", 0)
	for range 3 {
		pod.lookup(20*time.Second, "db.example.com", servfail)
	}
	pod.lookup(19*time.Second, "gone.example.com", nxdomain)
	pod.ask(18*time.Second, "slow.example.com")
	pod.ask(0, "waiting.example.com") // has 5 seconds yet
	cache.lookup(20*time.Second, "db.example.com", servfail)

	// The name that did not exist is told within a second of when it can be.
	var s *pb.SummarizeResponse
	var c *pb.NodeKindCount
	waitFor(t, func() bool {
		s = summarize(t, r, dnsWindow(r))
		c = countOf(t, s.Workloads[0], kDNS)
		return !strings.HasPrefix(say(c), "UNDECIDED")
	})
	if got := say(c) + ": " + dnsRows(c); got != "5: 3 servfail A, 1 nxdomain A, 1 timeout A" {
		t.Errorf("the pod's: %s", got)
	}
	if text := s.String(); strings.Contains(text, "example") || strings.Contains(text, "10.96.0.10") {
		t.Errorf("the summary holds a name or an address: %s", text)
	}
	_, evs := dump(t, r, &pb.DumpRequest{Kinds: []pb.NodeEventKind{kDNS}, ContainerIds: []string{"ff" + cid[2:]}})
	if len(evs) != 1 {
		t.Fatalf("%d of the other container's", len(evs))
	}
	if d := evs[0].GetDnsFailure(); d.Name != "db.example.com" || d.Resolver != "10.96.0.10" || d.Outcome != "servfail" {
		t.Errorf("%v", d)
	}
}

// The steps of a search list are no failures, and until a walk is over it is not
// said that they are, nor that there are none.
func TestANameThatDidNotExistWaitsForItsWalk(t *testing.T) {
	r, pod, _ := dnsRecorder(t)
	// All of the walk before the recorder decides on any of it: it is 20s old.
	unlock := r.HoldDNSForSelftest()
	for _, form := range []string{"api.example.com.ns.svc.cluster.local", "api.example.com.svc.cluster.local", "api.example.com.cluster.local"} {
		pod.lookup(20*time.Second, form, nxdomain)
	}
	pod.lookup(19*time.Second, "api.example.com", 0)
	unlock()
	if c := countOf(t, summarize(t, r, dnsWindow(r)).Workloads[0], kDNS); say(c) != "0" {
		t.Errorf("a walk that found its name: %s, want 0", say(c))
	}

	pod.lookup(time.Second, "new.example.com", nxdomain)
	pod.lookup(20*time.Second, "old.example.com", servfail)
	req := dnsWindow(r)
	if c := countOf(t, summarize(t, r, req).Workloads[0], kDNS); say(c) != "UNDECIDED >=1 <=2" {
		t.Errorf("a name that may be a step: %s", say(c))
	}
	h, _ := dump(t, r, &pb.DumpRequest{Kinds: []pb.NodeEventKind{kDNS}, From: req.From})
	if h.Undecided != 1 || h.Complete {
		t.Errorf("%d undecided, complete %v", h.Undecided, h.Complete)
	}
	// One that is nobody's else is asked for.
	req.PodUids = nil
	if s := summarize(t, r, req); len(s.Workloads) != 1 || say(countOf(t, s.Workloads[0], kDNS)) != "UNDECIDED >=1 <=2" {
		t.Errorf("with no workload named: %v", s.Workloads)
	}
}

// A lost answer reads as a loss, never as a timeout.
func TestALostMessageIsNoTimeout(t *testing.T) {
	r, pod, _ := dnsRecorder(t)
	pod.ask(4*time.Second, "answered.example.com")
	waitFor(t, func() bool { return len(pod.f.dns) == 0 })
	pod.f.lose(bpf.NodeDNSFailure, 1)
	s := summarize(t, r, dnsWindow(r))
	if c := countOf(t, s.Workloads[0], kDNS); say(c) != "LOST >=0" {
		t.Errorf("%s", say(c))
	}
	r.dns.mu.Lock()
	r.dns.advance(sinceBoot() + time.Minute)
	n := len(r.dns.rows)
	r.dns.mu.Unlock()
	if n != 0 {
		t.Errorf("%d failures of the query whose answer was lost", n)
	}
	// What it was the loss of may have failed after it.
	r.mu.Lock()
	l := r.losses[len(r.losses)-1]
	r.mu.Unlock()
	if !l.before.After(time.Now().Add(4*time.Second)) || !l.after.Before(time.Now().Add(-9*time.Second)) {
		t.Errorf("the loss is placed from %v to %v", time.Until(l.after), time.Until(l.before))
	}
}

func TestSampledFailuresAreEstimates(t *testing.T) {
	r, pod, _ := dnsRecorder(t)
	pod.factor = 8
	pod.lookup(20*time.Second, "db.example.com", servfail)
	pod.factor = 1
	pod.lookup(20*time.Second, "db.example.com", servfail)
	pod.f.mu.Lock()
	pod.f.left = 7
	pod.f.mu.Unlock()
	c := countOf(t, summarize(t, r, dnsWindow(r)).Workloads[0], kDNS)
	if say(c) != "SAMPLED >=2" || c.GetEstimated() != 9 || c.Rows[0].GetEstimated() != 9 {
		t.Errorf("%s, estimated %d, its row %d", say(c), c.GetEstimated(), c.Rows[0].GetEstimated())
	}
}

func TestNamesPastTheRoomAreCountedWithoutThem(t *testing.T) {
	r, pod, _ := dnsRecorder(t)
	const names = maxDNSNames + 500
	for n := range names {
		pod.lookup(20*time.Second, fmt.Sprintf("n%d.example.com", n), servfail)
	}
	// One interval or two, and the names of the first to be read.
	h, evs := dump(t, r, &pb.DumpRequest{Kinds: []pb.NodeEventKind{kDNS}})
	total, unnamed := uint64(0), uint64(0)
	for _, ev := range evs {
		total += ev.Counted.Count
		if d := ev.GetDnsFailure(); d.NameOmitted && d.Name == "" {
			unnamed += ev.Counted.Count
		}
	}
	if total != names || unnamed != 500 || !h.Complete {
		t.Errorf("%d failures, %d with no name, complete %v; want %d, 500, true", total, unnamed, h.Complete, names)
	}
}

func TestADNSShedReachesPastItsEnds(t *testing.T) {
	r, _, _ := dnsRecorder(t)
	unit := shedOrder[0]
	if unit.name != "DNS" {
		t.Fatalf("%s goes first", unit.name)
	}
	unit.kinds = kindsOfHooks(unit.hooks...)
	r.shed([]shedUnit{unit}, pb.NodeShedReason_NODE_SHED_REASON_BUDGET, usage{})
	if err := r.restore(unit); err != nil {
		t.Fatal(err)
	}
	if s := r.sheds[0]; time.Until(s.from) > -9*time.Second || time.Until(s.to) < 4*time.Second {
		t.Errorf("from %v to %v", time.Until(s.from), time.Until(s.to))
	}
}

func TestADNSFailureFiresOnceItIsTold(t *testing.T) {
	r, f := podRecorder(t, Options{})
	of := func(k pb.NodeDnsFailureKind) uint64 {
		return arm(t, r, podTrigger(pb.NodeTriggerKind_NODE_TRIGGER_KIND_DNS_FAILURE, func(tr *pb.NodeTrigger) {
			tr.DnsFailure, tr.CooldownSeconds, tr.MaxFires = k, new(uint32), 100
		}))
	}
	any, nx := of(pb.NodeDnsFailureKind_NODE_DNS_FAILURE_KIND_ANY), of(pb.NodeDnsFailureKind_NODE_DNS_FAILURE_KIND_NXDOMAIN)
	r.mu.Lock()
	for _, a := range r.armed { // a while ago
		a.at = a.at.Add(-time.Minute)
	}
	r.mu.Unlock()
	pod := &dnsPlant{f: f, boot: time.Since(bootWall()), cgroup: 9, pid: 100, id: 1}
	got := func() string {
		_ = summarize(t, r, &pb.SummarizeRequest{})
		by := map[uint64]int{}
		for _, f := range fires(r) {
			by[f.TriggerId]++
		}
		return fmt.Sprintf("any %d, nxdomain %d", by[any], by[nx])
	}
	// The name that did not exist is told seconds after the later failure.
	pod.lookup(2500*time.Millisecond, "gone.example.com", nxdomain)
	pod.lookup(2400*time.Millisecond, "gone.other.example.com", nxdomain)
	pod.lookup(2300*time.Millisecond, "db.example.com", servfail)
	if g := got(); !strings.HasPrefix(g, "any 1, ") {
		t.Errorf("after the SERVFAIL: %s", g)
	}
	waitFor(t, func() bool { return got() == "any 3, nxdomain 2" })
	for range 3 {
		if g := got(); g != "any 3, nxdomain 2" {
			t.Fatalf("read again, they fired again: %s", g)
		}
	}
}

// Failures are told in another order than they happened in: a name that did not
// exist is held for a while. Read together, each fires.
func TestDNSFailuresToldOutOfOrderAllFire(t *testing.T) {
	r, _ := podRecorder(t, Options{})
	arm(t, r, podTrigger(pb.NodeTriggerKind_NODE_TRIGGER_KIND_DNS_FAILURE, func(tr *pb.NodeTrigger) {
		tr.DnsFailure, tr.MaxFires = pb.NodeDnsFailureKind_NODE_DNS_FAILURE_KIND_ANY, 100
	}))
	r.mu.Lock()
	r.armed[0].at = r.armed[0].at.Add(-time.Minute)
	r.mu.Unlock()
	now := sinceBoot()
	r.dns.mu.Lock()
	for i, name := range []string{"first.example.com", "second.example.com", "third.example.com"} {
		at := now - time.Duration(3-i)*time.Second
		k := dnsRow{interval: at.Truncate(r.dns.every), cgroup: 9, NodeDNSCount: bpf.NodeDNSCount{Outcome: "servfail", Type: "A", Name: name}}
		a := &bpf.NodeAggregate{Kind: bpf.NodeDNSFailure, Count: 1, CgroupID: 9, Interval: k.interval, First: at, Last: at, DNS: k.NodeDNSCount}
		a.DNS.Decided = now - time.Duration(i) // the first to fail was told last
		r.dns.rows[k] = a
	}
	r.dns.mu.Unlock()
	_ = summarize(t, r, &pb.SummarizeRequest{})
	_ = summarize(t, r, &pb.SummarizeRequest{})
	if n := len(fires(r)); n != 3 {
		t.Errorf("%d of 3 fired", n)
	}
}
