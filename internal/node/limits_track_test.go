package node

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	pb "github.com/trentas/ptop/pkg/streampb"
)

func trackedFlow(proto uint8, from, to, server, back string) flow {
	p := netip.MustParseAddrPort
	return flow{proto, p(from), p(to), p(server), p(back)}
}

// A pod's connections are its own by its address, before and after a translation, and
// the machine's by the socket.
func TestWhoTracks(t *testing.T) {
	files := func(n int) map[string]string {
		return map[string]string{"sys/net/netfilter/nf_conntrack_count": fmt.Sprint(n), "sys/net/netfilter/nf_conntrack_max": "100"}
	}
	const pod, host, service = "10.1.0.2", "192.0.2.1", "10.96.0.10"
	machines := fakeNetns{files: files(9), addrs: []string{"127.0.0.1", host, "fe80::1"}, flows: []flow{
		// to a service, whose address becomes another machine's pod's
		trackedFlow(17, pod+":4000", service+":53", "10.2.0.9:53", pod+":4000"),
		trackedFlow(17, pod+":4001", service+":53", "10.2.0.9:53", pod+":4001"),
		// masqueraded: the answer comes to the machine's address
		trackedFlow(6, pod+":4002", "203.0.113.5:443", "203.0.113.5:443", host+":61000"),
		// from a client elsewhere, by a port of the machine's, to the pod
		trackedFlow(6, "198.51.100.7:5000", host+":30080", pod+":8080", "198.51.100.7:5000"),
		// the machine's own: one with a socket, one that is over, and one that is not TCP
		trackedFlow(6, host+":4003", "203.0.113.5:443", "203.0.113.5:443", host+":4003"),
		trackedFlow(6, host+":4004", "203.0.113.5:443", "203.0.113.5:443", host+":4004"),
		trackedFlow(17, "127.0.0.9:4003", "203.0.113.5:443", "203.0.113.5:443", "127.0.0.9:4003"),
		// a client elsewhere, of a server of the machine's
		trackedFlow(6, "198.51.100.7:5001", host+":22", host+":22", "198.51.100.7:5001"),
		// passing through
		trackedFlow(17, "198.51.100.7:5002", "203.0.113.5:53", "203.0.113.5:53", "198.51.100.7:5002"),
	}}
	pods := fakeNetns{files: files(0), addrs: []string{"127.0.0.1", pod, "fe80::1"}}
	setup := func(change func(*fakeNetns)) *pb.NodeLimitReading {
		spaces := map[uint32]fakeNetns{1: machines, 2: pods}
		r, ids := limitNode(t, spaces)
		m := machines
		m.socks = []tcpSocket{
			{state: 1, local: netip.MustParseAddrPort(host + ":4003"), remote: netip.MustParseAddrPort("203.0.113.5:443"), cgroup: ids["service"]},
			{state: tcpTimeWait, local: netip.MustParseAddrPort(host + ":4004"), remote: netip.MustParseAddrPort("203.0.113.5:443")},
			{state: 1, local: netip.MustParseAddrPort(host + ":22"), remote: netip.MustParseAddrPort("198.51.100.7:5001"), cgroup: ids["service"]},
		}
		if change != nil {
			change(&m)
		}
		spaces[1] = m
		return readLimit(t, r, of(conntrack))
	}
	said := func(l *pb.NodeLimitReading) string {
		var out []string
		for _, row := range l.Rows {
			if row.Owner.Attribution != pb.NodeAttribution_NODE_ATTRIBUTION_NODE && len(row.Consumers) > 0 {
				return "a pod's own table has consumers"
			}
			for _, c := range row.Consumers {
				who := cmpOr(c.Owner.PodUid, c.Owner.CgroupPath, strings.TrimPrefix(c.Owner.Attribution.String(), "NODE_ATTRIBUTION_"))
				out = append(out, strings.TrimSpace(fmt.Sprintf("%s %d opened %d %s %d", who, c.Count, c.GetOpened(), c.Remote, c.RemoteCount)))
			}
		}
		slices.Sort(out)
		return strings.Join(out, "; ")
	}
	l := setup(nil)
	for _, want := range []string{
		podUID + " 4 opened 3 10.96.0.10:53/udp 2", "UNRESOLVED 1 opened 0", "NODE 2 opened 2 203.0.113.5:443/tcp 1", "/system.slice/a.service 2 opened 1 203.0.113.5:443/tcp 1",
	} {
		if !strings.Contains(said(l), want) {
			t.Errorf("no %q in %q", want, said(l))
		}
	}
	if len(l.Gaps) != 0 {
		t.Errorf("gaps %q", l.Gaps)
	}

	// An address the machine has too is the machine's.
	l = setup(func(m *fakeNetns) { m.addrs = append(m.addrs, pod) })
	if strings.Contains(said(l), podUID) {
		t.Errorf("the machine's address read as a pod's: %q", said(l))
	}
	// A table that cannot be walked: the level stays, and no consumer is made up.
	l = setup(func(m *fakeNetns) { m.err = syscall.EPERM })
	if said(l) != "" || !slices.ContainsFunc(l.Gaps, func(g string) bool { return strings.HasPrefix(g, "EPERM: who has") }) {
		t.Errorf("%q, gaps %q", said(l), l.Gaps)
	}
}

func cmpOr(s ...string) string {
	for _, v := range s {
		if v != "" {
			return v
		}
	}
	return ""
}

func TestParseFlow(t *testing.T) {
	attr := func(typ uint16, parts ...[]byte) []byte {
		v := slices.Concat(parts...)
		b := binary.NativeEndian.AppendUint16(nil, uint16(4+len(v)))
		b = append(binary.NativeEndian.AppendUint16(b, typ), v...)
		return append(b, make([]byte, (4-len(b)%4)%4)...)
	}
	const nested = 0x8000
	tuple := func(typ uint16, src, dst netip.Addr, sport, dport byte) []byte {
		at := uint16(1)
		if src.Is6() {
			at = 3
		}
		return attr(typ|nested, attr(1|nested, attr(at, src.AsSlice()), attr(at+1, dst.AsSlice())),
			attr(2|nested, attr(1, []byte{17}), attr(2, []byte{1, sport}), attr(3, []byte{0, dport})))
	}
	for _, c := range []struct{ a, b string }{{"10.1.0.2", "10.96.0.10"}, {"fd00::2", "fd00::10"}} {
		a, b := netip.MustParseAddr(c.a), netip.MustParseAddr(c.b)
		f, ok := parseFlow(slices.Concat([]byte{2, 0, 0, 0}, tuple(1, a, b, 4, 53), tuple(2, b, a, 9, 8), attr(3, []byte{0, 0, 0, 8})))
		want := flow{17, netip.AddrPortFrom(a, 260), netip.AddrPortFrom(b, 53), netip.AddrPortFrom(b, 265), netip.AddrPortFrom(a, 8)}
		if !ok || f != want {
			t.Errorf("%+v, want %+v", f, want)
		}
	}
	if _, ok := parseFlow([]byte{2, 0, 0, 0, 9}); ok {
		t.Error("a cut message is a flow")
	}
}

func TestParseAddress(t *testing.T) {
	msg := func(attrs ...[]byte) []byte {
		return slices.Concat(append([][]byte{make([]byte, ifaMsg)}, attrs...)...)
	}
	peer, own := []byte{8, 0, 1, 0, 10, 0, 0, 1}, []byte{8, 0, 2, 0, 10, 0, 0, 2}
	for _, c := range []struct {
		b    []byte
		want string
	}{{msg(peer, own), "10.0.0.2"}, {msg(own, peer), "10.0.0.2"}, {msg(peer), "10.0.0.1"}} {
		if a, ok := parseAddress(c.b); !ok || a.String() != c.want {
			t.Errorf("%v, %v, want %s", a, ok, c.want)
		}
	}
}

// A fire tells who has the machine's table. The looks do not walk it.
func TestLimitNearTellsWhoTracks(t *testing.T) {
	walks := 0
	m := fakeNetns{addrs: []string{"192.0.2.1"}, files: map[string]string{"sys/net/netfilter/nf_conntrack_count": "2", "sys/net/netfilter/nf_conntrack_max": "2"}, walks: &walks,
		flows: []flow{
			trackedFlow(17, "10.1.0.2:1", "10.9.0.1:53", "10.9.0.1:53", "10.1.0.2:1"),
			trackedFlow(17, "10.1.0.2:2", "10.9.0.1:53", "10.9.0.1:53", "10.1.0.2:2"),
		}}
	r, look := nearNode(t, map[uint32]fakeNetns{1: m, 2: {addrs: []string{"10.1.0.2"}}})
	tr := near(conntrack, 90)
	tr.Scope = &pb.NodeTrigger_CgroupId{CgroupId: mkdir(t, r.owners.root, "/system.slice/a.service")}
	arm(t, r, tr)
	for i := range 4 {
		if n := look(time.Duration(i+1) * time.Second); n != 1 {
			t.Fatalf("%d fires, want 1", n)
		}
	}
	r.mu.Lock()
	c := r.fires[0].event.GetLimitNear().GetLimit().GetConsumers()
	r.mu.Unlock()
	if len(c) != 1 || c[0].Owner.PodUid != podUID || c[0].Count != 2 || c[0].Remote != "10.9.0.1:53/udp" || walks != 1 {
		t.Errorf("%v, %d walks", c, walks)
	}
}
