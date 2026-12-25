package collector

import (
	"fmt"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/trentas/ptop/internal/bpf"
)

func at(ip string, ttl uint32) []dnsAddress { return []dnsAddress{{netip.MustParseAddr(ip), ttl}} }

const dnsSec = uint64(time.Second)

func TestConnNames(t *testing.T) {
	ip := netip.MustParseAddr("192.0.2.1")
	n := newConnNames()
	if _, s := n.of(1, ip, 5*dnsSec); s != ConnNameUnknown {
		t.Errorf("no answer is read: %q", s)
	}
	n.begin(nameLaneWire, 2*dnsSec)
	n.resolved(1, "a.test", 10*dnsSec, at("192.0.2.1", 60))
	n.resolved(1, "b.test", 20*dnsSec, at("192.0.2.1", 0))
	n.resolved(2, "other.test", 10*dnsSec, at("192.0.2.2", 60))
	n.advance(nameLaneWire, 200*dnsSec)
	for _, tc := range []struct {
		what  string
		tgid  uint32
		ip    string
		at    uint64
		names string
		state string
	}{
		{"before the attach", 1, "192.0.2.1", 1, "", ConnNameUnknown},
		{"not seen to connect", 0, "192.0.2.1", 30, "", ConnNameUnknown},
		{"before the answer", 1, "192.0.2.1", 9, "", ConnNameUnresolved},
		{"one name", 1, "192.0.2.1", 11, "a.test", ConnNameResolved},
		{"two, the latest first", 1, "192.0.2.1", 25, "b.test a.test", ConnNameAmbiguous},
		{"a TTL of 0 past its grace", 1, "192.0.2.1", 60, "a.test", ConnNameResolved},
		{"both over", 1, "192.0.2.1", 100, "b.test a.test", ConnNameExpired},
		{"another process's", 1, "192.0.2.2", 30, "", ConnNameUnresolved},
		{"a mapped address", 1, "::ffff:192.0.2.1", 11, "a.test", ConnNameResolved},
		{"not read up to it yet", 1, "192.0.2.1", 201, "", ConnNameUnknown},
	} {
		names, state := n.of(tc.tgid, netip.MustParseAddr(tc.ip), tc.at*dnsSec)
		if got := strings.Join(names, " "); got != tc.names || state != tc.state {
			t.Errorf("%s: %q %q, want %q %q", tc.what, state, got, tc.state, tc.names)
		}
	}

	// A lost answer: no miss after it is one. What is known still is.
	n.missed(50 * dnsSec)
	n.missed(70 * dnsSec)
	for ns, want := range map[uint64]string{49: ConnNameUnresolved, 50: ConnNameUnknown, 60: ConnNameUnknown} {
		if _, s := n.of(1, netip.MustParseAddr("192.0.2.9"), ns*dnsSec); s != want {
			t.Errorf("an answer lost at 50s, a miss at %ds: %q, want %q", ns, s, want)
		}
	}
	if _, s := n.of(1, ip, 60*dnsSec); s != ConnNameResolved {
		t.Errorf("a name that is known, after a loss: %q", s)
	}
	n.end(nameLaneWire)
	if _, s := n.of(1, ip, 60*dnsSec); s != ConnNameUnknown {
		t.Errorf("answers no longer read: %q", s)
	}
}

// A program that resolves before each connect: every connection keeps the name
// it was opened with, whatever is resolved before anybody asks.
func TestConnNamesResolvedAgain(t *testing.T) {
	ip := netip.MustParseAddr("192.0.2.1")
	n := newConnNames()
	n.begin(nameLaneWire, 1)
	n.resolved(1, "a.test", 10*dnsSec, at("192.0.2.1", 60))
	n.resolved(1, "a.test", 20*dnsSec, at("192.0.2.1", 60))
	n.resolved(1, "a.test", 200*dnsSec, at("192.0.2.1", 60))
	n.advance(nameLaneWire, 300*dnsSec)
	for ns, want := range map[uint64]string{9: ConnNameUnresolved, 11: ConnNameResolved, 21: ConnNameResolved, 75: ConnNameResolved, 100: ConnNameExpired, 201: ConnNameResolved, 290: ConnNameExpired} {
		names, s := n.of(1, ip, ns*dnsSec)
		if s != want || len(names) > 1 {
			t.Errorf("connected at %ds: %q %v, want %q", ns, s, names, want)
		}
	}
	if n.entries != 2 {
		t.Errorf("%d entries, want 2", n.entries)
	}
}

func TestConnNamesAreBounded(t *testing.T) {
	n := newConnNames()
	n.begin(nameLaneWire, 1)
	for i := range 3 * connNameEntries {
		n.resolved(1, fmt.Sprintf("n%d.test", i), uint64(i+2), []dnsAddress{{netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}), 60}})
	}
	total := 0
	for _, l := range n.names {
		total += len(l)
	}
	if total != n.entries || total > connNameEntries {
		t.Errorf("%d entries, counted %d, at most %d", total, n.entries, connNameEntries)
	}
	n.advance(nameLaneWire, dnsSec)
	last := 3*connNameEntries - 1
	if names, s := n.of(1, netip.AddrFrom4([4]byte{10, byte(last >> 16), byte(last >> 8), byte(last & 255)}), dnsSec); s != ConnNameResolved {
		t.Errorf("the latest name: %q %v", s, names)
	}
	if _, s := n.of(1, netip.MustParseAddr("192.0.2.9"), dnsSec); s != ConnNameUnknown {
		t.Errorf("a miss once names were dropped: %q", s)
	}

	n = newConnNames()
	n.begin(nameLaneWire, 1)
	for i := range 3 * connNamesOfOne {
		n.resolved(1, fmt.Sprintf("n%d.test", i), uint64(i+2), at("192.0.2.1", 60))
	}
	n.advance(nameLaneWire, dnsSec)
	if names, s := n.of(1, netip.MustParseAddr("192.0.2.1"), dnsSec); s != ConnNameAmbiguous || len(names) != connNamesMost || n.entries != connNamesOfOne {
		t.Errorf("%d names of one address: %q %v, %d entries", 3*connNamesOfOne, s, names, n.entries)
	}
	if _, s := n.of(1, netip.MustParseAddr("192.0.2.9"), dnsSec); s != ConnNameUnresolved {
		t.Errorf("another address, once one had too many names: %q", s)
	}
}

// dnsRecord is an answer record: its owner by a pointer, or in full.
func dnsRecord(owner string, typ uint16, ttl uint32, data []byte) []byte {
	b := []byte{0xc0, 12}
	if owner != "" {
		q := wireQuestion(owner, 1)
		b = append([]byte(nil), q[:len(q)-4]...)
	}
	b = append(b, byte(typ>>8), byte(typ), 0, 1, byte(ttl>>24), byte(ttl>>16), byte(ttl>>8), byte(ttl), byte(len(data)>>8), byte(len(data)))
	return append(b, data...)
}

func TestParseDNSAnswers(t *testing.T) {
	v4, v6 := []byte{192, 0, 2, 1}, netip.MustParseAddr("2001:db8::1").AsSlice()
	alias := dnsRecord("", 5, 60, []byte{1, 'x', 0xc0, 12})
	all := append(append(append([]byte{}, alias...), dnsRecord("x.test", 1, 30, v4)...), dnsRecord("", 28, 1<<31, v6)...)
	want := []dnsAddress{{netip.MustParseAddr("192.0.2.1"), 30}, {netip.MustParseAddr("2001:db8::1"), 0}}
	if got, whole := parseDNSAnswers(all, 3); !whole || !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, whole %v, want %v", got, whole, want)
	}
	// Cut anywhere, it says so, and never reads past the end.
	for n := range len(all) {
		if got, whole := parseDNSAnswers(all[:n:n], 3); whole || len(got) > 1 {
			t.Fatalf("cut at %d: %v, whole %v", n, got, whole)
		}
	}
	if got, whole := parseDNSAnswers(dnsRecord("", 1, 60, []byte{1, 2, 3}), 1); !whole || len(got) != 0 {
		t.Errorf("an A record of 3 bytes: %v, whole %v", got, whole)
	}
}

func FuzzParseDNSAnswers(f *testing.F) {
	f.Add(dnsRecord("x.test", 1, 30, []byte{192, 0, 2, 1}), 1)
	f.Fuzz(func(_ *testing.T, b []byte, n int) { parseDNSAnswers(b, n&0xffff) })
}

// The records come behind their response, by the thread that read it.
func TestDNSAnswersNameConnections(t *testing.T) {
	peers := newConnNames()
	peers.begin(nameLaneWire, 1)
	p := dnsPlant{newTargetDNSAgg(peers), t}
	records := func(ms uint64, sock uint64, id uint16, tid uint32, ip byte) {
		p.add(bpf.DNSEvent{Kind: bpf.DNSAnswers, TsNs: ms * dnsMs, Sock: sock, ID: id, TGID: 7, TID: tid, ANCount: 1,
			Answers: dnsRecord("", 1, 60, []byte{192, 0, 2, ip})})
	}
	read := func(ms uint64, sock uint64, id uint16, tid uint32, name string) {
		p.add(bpf.DNSEvent{Kind: bpf.DNSResponse, TsNs: ms * dnsMs, Sock: sock, ID: id, TGID: 7, TID: tid, Family: 2,
			Addr: [16]byte{10, 0, 0, 1}, Flags: 0x8180, ANCount: 1, Question: wireQuestion(name, 1)})
	}
	// Two threads, their events between one another's. No query was seen:
	// older than the attach.
	read(10, 1, 1, 70, "a.test")
	read(11, 2, 1, 71, "b.test")
	records(10, 1, 1, 70, 1)
	records(11, 2, 1, 71, 2)
	peers.advance(nameLaneWire, 20*dnsMs)
	for ip, want := range map[string]string{"192.0.2.1": "a.test", "192.0.2.2": "b.test"} {
		if names, s := peers.of(7, netip.MustParseAddr(ip), 15*dnsMs); s != ConnNameResolved || names[0] != want {
			t.Errorf("%s: %q %v, want %s", ip, s, names, want)
		}
	}
	// Records of an answer whose response was lost are nobody's.
	records(16, 9, 9, 70, 3)
	peers.advance(nameLaneWire, 30*dnsMs)
	if names, s := peers.of(7, netip.MustParseAddr("192.0.2.3"), 20*dnsMs); s != ConnNameUnknown {
		t.Errorf("records with no response: %q %v", s, names)
	}
}

func TestDNSZones(t *testing.T) {
	for name, want := range map[string][2]string{
		"a.b.example.com.br":            {"example.com.br", "a.b"},
		"example.com":                   {"example.com", ""},
		"com.br":                        {"com.br", ""},
		"d111.cloudfront.net":           {"d111.cloudfront.net", ""},
		"api.default.svc.cluster.local": {"cluster.local", "api.default.svc"},
		"localhost":                     {"localhost", ""},
		"":                              {"", ""},
		"a..b":                          {"a..b", ""},
	} {
		if z, s := dnsZone(name); z != want[0] || s != want[1] {
			t.Errorf("%q: zone %q, sub %q, want %q", name, z, s, want)
		}
	}
	for sub, want := range map[string]float64{"": 0, "aaaa": 0, "ab": 1, "a.b": 1, "abcd": 2} {
		if got := subdomainEntropy(sub); got != want {
			t.Errorf("entropy of %q: %v, want %v", sub, got, want)
		}
	}
	z := newDNSZones()
	for i := range 6 {
		z.query("same.example.com")
		z.query(fmt.Sprintf("n%d.other.example", i))
		z.query("7.100.51.198.in-addr.arpa")
	}
	var d DNS
	z.fill(&d, 1)
	if d.TotalZones != 2 || len(d.Zones) != 1 || d.Zones[0].Zone != "other.example" || d.Zones[0].NewNames != 6 || d.OmittedZoneQueries != 6 {
		t.Errorf("zones %+v, of %d, %d queries left out", d.Zones, d.TotalZones, d.OmittedZoneQueries)
	}
	if d.TotalNames != 8 || d.Names[0].Count != 6 || d.OmittedNameQueries != 12 {
		t.Errorf("names %+v, of %d, %d queries left out", d.Names, d.TotalNames, d.OmittedNameQueries)
	}
	for i := range dnsMaxZones + dnsMaxAsked {
		z.query(fmt.Sprintf("a.z%d.example", i))
	}
	z.fill(&d, 0)
	zones, names := d.OmittedZoneQueries, d.OmittedNameQueries
	for _, r := range d.Zones {
		zones += r.Queries
	}
	for _, n := range d.Names {
		names += n.Count
	}
	total := uint64(18 + dnsMaxZones + dnsMaxAsked)
	if !d.ZonesOverflowed || !d.NamesOverflowed || zones != total-6 || names != total {
		t.Errorf("past the caps: zones hold %d of %d queries, names %d of %d", zones, total-6, names, total)
	}
}
