package collector

import (
	"encoding/binary"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/trentas/ptop/internal/bpf"
)

// dnsPlant feeds an aggregate records as the kernel writes them.
type dnsPlant struct {
	*dnsAgg
	t *testing.T
}

func wireQuestion(name string, qtype uint16) []byte {
	var b []byte
	for _, l := range strings.Split(name, ".") {
		if l != "" {
			b = append(append(b, byte(len(l))), l...)
		}
	}
	return binary.BigEndian.AppendUint16(binary.BigEndian.AppendUint16(append(b, 0), qtype), 1)
}

const dnsMs = uint64(1e6)

func (p dnsPlant) ask(ms uint64, sock uint64, id uint16, resolver byte, name string, qtype uint16) {
	p.add(bpf.DNSEvent{Kind: bpf.DNSQuery, TsNs: ms * dnsMs, Sock: sock, TGID: 1, TID: 1, Family: 2,
		Addr: [16]byte{10, 0, 0, resolver}, ID: id, Flags: 0x0100, Question: wireQuestion(name, qtype)})
}

func (p dnsPlant) answer(ms uint64, sock uint64, id uint16, resolver byte, name string, qtype uint16, rcode, records uint16) {
	p.add(bpf.DNSEvent{Kind: bpf.DNSResponse, TsNs: ms * dnsMs, Sock: sock, TGID: 1, TID: 1, Family: 2,
		Addr: [16]byte{10, 0, 0, resolver}, ID: id, Flags: 0x8180 | rcode, ANCount: records, Question: wireQuestion(name, qtype)})
}

func (p dnsPlant) end(ms uint64) DNS { p.advance(ms * dnsMs); return p.snapshot(8) }

// outcomes is a reading's counts by "resolver type outcome[ detail]", with the
// search list's steps after a slash.
func outcomes(d DNS) map[string]string {
	out := map[string]string{}
	for _, r := range d.Rows {
		k := strings.TrimSpace(fmt.Sprintf("%s %s %s %s", strings.TrimPrefix(r.Resolver, "10.0.0."), r.QType, r.Outcome, r.Detail))
		out[k] = fmt.Sprint(r.Count)
		if r.SearchPath > 0 {
			out[k] += fmt.Sprintf("/%d", r.SearchPath)
		}
	}
	return out
}

func newPlant(t *testing.T) dnsPlant { return dnsPlant{newDNSAgg(), t} }

func (p dnsPlant) want(d DNS, want map[string]string) {
	p.t.Helper()
	if got := outcomes(d); !reflect.DeepEqual(got, want) {
		p.t.Errorf("outcomes %v, want %v", got, want)
	}
	sum := d.Pending + d.Untracked
	for _, r := range d.Rows {
		sum += r.Count
	}
	if sum != d.Queries {
		p.t.Errorf("rows, pending and untracked add up to %d, queries %d", sum, d.Queries)
	}
}

func TestDNSOutcomes(t *testing.T) {
	p := newPlant(t)
	p.ask(0, 1, 1, 1, "a.example", 1)
	p.answer(3, 1, 1, 1, "A.eXample", 1, 0, 2) // the case is the resolver's to keep
	p.ask(0, 1, 2, 1, "a.example", 28)
	p.answer(4, 1, 2, 1, "a.example", 28, 0, 0)
	p.ask(0, 2, 3, 1, "gone.example", 1)
	p.answer(4, 2, 3, 1, "gone.example", 1, 3, 0)
	p.ask(0, 3, 4, 2, "b.example", 1)
	p.answer(4, 3, 4, 2, "b.example", 1, 2, 0)
	p.ask(0, 4, 5, 2, "c.example", 1)
	p.answer(4, 4, 5, 2, "c.example", 1, 5, 0)
	p.ask(0, 5, 6, 2, "d.example", 1)
	p.answer(4, 5, 6, 2, "d.example", 1, 4, 0)
	p.ask(0, 6, 7, 2, "e.example", 16)
	p.add(bpf.DNSEvent{Kind: bpf.DNSResponse, TsNs: 4 * dnsMs, Sock: 6, Family: 2, Addr: [16]byte{10, 0, 0, 2}, ID: 7,
		Flags: 0x8380, Question: wireQuestion("e.example", 16)})
	p.ask(0, 7, 8, 2, "f.example", 1)
	d := p.end(100)
	if d.Pending != 1 {
		t.Errorf("pending %d within the wait, want 1", d.Pending)
	}
	d = p.end(5001)
	p.want(d, map[string]string{"1 A answered": "1", "1 AAAA no_data": "1", "1 A nxdomain": "1", "2 A servfail": "1",
		"2 A refused": "1", "2 A other_error NOTIMP": "1", "2 TXT truncated": "1", "2 A timeout": "1"})
	for _, r := range d.Rows {
		if r.Outcome == DNSAnswered && (r.LatencySumNs != 3*dnsMs || r.LatencyBuckets[11] != 1) {
			t.Errorf("a 3 ms answer reads %d ns, buckets %v", r.LatencySumNs, r.LatencyBuckets)
		}
	}
	var names []string
	for _, f := range d.Failures {
		for _, n := range f.Names {
			names = append(names, f.Outcome.String()+" "+n.Name)
		}
	}
	if want := []string{"nxdomain gone.example", "servfail b.example", "refused c.example", "other_error d.example", "timeout f.example"}; !reflect.DeepEqual(names, want) {
		t.Errorf("failed names %v, want %v", names, want)
	}
}

// glibc sends the same query, id and all, when its timeout is over.
func TestDNSRetransmitSameID(t *testing.T) {
	p := newPlant(t)
	p.ask(0, 1, 9, 1, "a.example", 1)
	p.ask(1000, 1, 9, 1, "a.example", 1)
	p.answer(1002, 1, 9, 1, "a.example", 1, 0, 1)
	p.ask(1500, 2, 10, 1, "a.example", 1) // answered since: a new question
	p.answer(1501, 2, 10, 1, "a.example", 1, 0, 1)
	d := p.end(6000)
	p.want(d, map[string]string{"1 A answered": "2", "1 A timeout": "1"})
	if d.Retransmits != 1 || d.RetransmitGaps[19] != 1 || d.RetransmitGapSumNs != 1000*dnsMs {
		t.Errorf("retransmits %d, gaps %v", d.Retransmits, d.RetransmitGaps)
	}
	for _, r := range d.Rows {
		if r.Outcome == DNSAnswered && r.LatencyCount != 1 {
			t.Errorf("%d answers timed, want 1: the first could be either send's", r.LatencyCount)
		}
	}
}

// Go takes another id and socket, and goes on to the next resolver.
func TestDNSRetransmitNewID(t *testing.T) {
	p := newPlant(t)
	p.ask(0, 1, 1, 1, "a.example", 1)
	p.ask(1, 2, 2, 1, "a.example", 1) // another goroutine, at once: not again
	p.ask(5000, 3, 3, 2, "a.example", 1)
	p.answer(5010, 3, 3, 2, "a.example", 1, 0, 1)
	d := p.end(11000)
	p.want(d, map[string]string{"1 A timeout": "2", "2 A answered": "1"})
	if d.Retransmits != 1 || d.RetransmitGaps[22] != 1 {
		t.Errorf("retransmits %d, gaps %v, want one of 4.999 s", d.Retransmits, d.RetransmitGaps)
	}
}

// musl asks every resolver at once, and reads the first answer.
func TestDNSAskedAtOnce(t *testing.T) {
	p := newPlant(t)
	for r := byte(1); r <= 3; r++ {
		p.ask(0, 1, 7, r, "a.example", 1)
	}
	p.answer(3, 1, 7, 2, "a.example", 1, 0, 1)
	d := p.end(6000)
	p.want(d, map[string]string{"2 A answered": "1", "1 A superseded": "1", "3 A superseded": "1"})
	if d.Retransmits != 0 {
		t.Errorf("%d retransmits, want 0", d.Retransmits)
	}
}

func TestDNSLateAndUnmatched(t *testing.T) {
	p := newPlant(t)
	p.ask(0, 1, 1, 1, "a.example", 1)
	p.answer(7000, 1, 1, 1, "a.example", 1, 0, 1) // before anything said the wait was over
	p.ask(0, 2, 2, 1, "b.example", 1)
	p.end(5500)
	p.answer(8000, 2, 2, 1, "b.example", 1, 0, 1)
	p.answer(8000, 9, 9, 1, "c.example", 1, 0, 1)
	p.ask(8000, 3, 3, 1, "d.example", 1)
	p.answer(8001, 3, 3, 1, "e.example", 1, 0, 1) // the id, for another question
	p.answer(8001, 3, 3, 2, "d.example", 1, 0, 1) // the question, from another resolver
	d := p.end(20000)
	p.want(d, map[string]string{"1 A timeout": "3"})
	if d.LateAnswers != 2 || d.Unmatched != 3 {
		t.Errorf("late %d, unmatched %d, want 2 and 3", d.LateAnswers, d.Unmatched)
	}
}

// An answer nobody could read is no timeout.
func TestDNSOpaqueAnswer(t *testing.T) {
	p := newPlant(t)
	for sock := range uint64(2) {
		name := fmt.Sprintf("a%d.example", sock)
		p.ask(0, sock, 1, 1, name, 1)
		p.ask(0, sock, 2, 1, name, 28)
	}
	p.add(bpf.DNSEvent{Kind: bpf.DNSOpaque, TsNs: dnsMs, Sock: 0, Ret: 2})
	p.add(bpf.DNSEvent{Kind: bpf.DNSOpaque, TsNs: dnsMs, Sock: 1, Ret: -1})
	p.ask(2000, 3, 9, 1, "a0.example", 28) // a new lookup: the last one had its answer
	d := p.end(8000)
	p.want(d, map[string]string{"1 A timeout": "1", "1 A unread": "1", "1 AAAA unread": "2", "1 AAAA timeout": "1"})
	if d.Retransmits != 0 {
		t.Errorf("retransmits = %d, want 0", d.Retransmits)
	}
}

func TestDNSSocketErrors(t *testing.T) {
	p := newPlant(t)
	// sendmmsg sent the A and not the AAAA.
	for i, qt := range []uint16{1, 28} {
		p.add(bpf.DNSEvent{Kind: bpf.DNSQuery, TsNs: dnsMs, Sock: 1, TGID: 1, TID: 1, Family: 2, Index: uint8(i),
			Addr: [16]byte{10, 0, 0, 1}, ID: uint16(i), Question: wireQuestion("a.example", qt)})
	}
	p.add(bpf.DNSEvent{Kind: bpf.DNSUnsent, TsNs: dnsMs, Sock: 1, TGID: 1, TID: 1, Ret: 1})
	p.answer(3, 1, 0, 1, "a.example", 1, 0, 1)
	p.ask(4, 2, 5, 2, "b.example", 1)
	p.add(bpf.DNSEvent{Kind: bpf.DNSUnsent, TsNs: 4 * dnsMs, Sock: 2, TGID: 1, TID: 1, Ret: -101})
	p.ask(5, 3, 6, 2, "c.example", 1)
	p.add(bpf.DNSEvent{Kind: bpf.DNSBroken, TsNs: 6 * dnsMs, Sock: 3, TGID: 1, TID: 1, Ret: -111})
	p.want(p.end(10), map[string]string{"1 A answered": "1", "1 AAAA socket_error unsent": "1",
		"2 A socket_error ENETUNREACH": "1", "2 A socket_error ECONNREFUSED": "1"})
}

// A pod's search list: five domains, and an external name.
func TestDNSSearchPath(t *testing.T) {
	list := []string{"ns.svc.cluster.local", "svc.cluster.local", "cluster.local", "corp.example", "example"}
	p := newPlant(t)
	ts, id := uint64(0), uint16(0)
	step := func(name string, rcode uint16, wait uint64) {
		for _, qt := range []uint16{1, 28} {
			id++
			p.ask(ts, 1, id, 1, name, qt)
			p.answer(ts+wait, 1, id, 1, name, qt, rcode, 1)
		}
		ts += wait + 1
	}
	for _, s := range list {
		step("api.vendor.net."+s, 3, 1500) // slow enough that the first is long gone by the last
	}
	step("api.vendor.net", 0, 3)
	step("typo.vendor.net", 3, 3)
	for _, s := range list {
		step("typo.vendor.net."+s, 3, 3)
	}
	// A cluster's own name, found under the second domain.
	step("db.ns.svc.cluster.local", 3, 3)
	step("db.svc.cluster.local", 0, 3)
	d := p.end(ts)
	p.want(d, map[string]string{"1 A nxdomain": "12/6", "1 AAAA nxdomain": "12/6", "1 A answered": "2", "1 AAAA answered": "2"})
	want := []DNSSearch{{"A", 2, 6, []uint64{1, 0, 0, 0, 1, 0, 0, 0}}, {"AAAA", 2, 6, []uint64{1, 0, 0, 0, 1, 0, 0, 0}}}
	if !reflect.DeepEqual(d.Search, want) {
		t.Errorf("search %+v, want %+v", d.Search, want)
	}
	if f := d.Failures[0]; f.TotalNames != 6 || !strings.HasPrefix(f.Names[0].Name, "typo.") {
		t.Errorf("names that do not exist %+v, want the six of typo", f)
	}
}

// Two threads walk the list for one name: each has its own steps.
func TestDNSSearchPathTwoWalks(t *testing.T) {
	p := newPlant(t)
	for i := range uint16(2) {
		p.ask(0, 1+uint64(i), i, 1, "a.net.corp.example", 1)
		p.answer(1, 1+uint64(i), i, 1, "a.net.corp.example", 1, 3, 0)
	}
	for i := range uint16(2) {
		p.ask(2, 1+uint64(i), 10+i, 1, "a.net", 1)
		p.answer(3, 1+uint64(i), 10+i, 1, "a.net", 1, 0, 1)
	}
	d := p.end(10)
	if len(d.Search) != 1 || d.Search[0].Lookups != 2 || d.Search[0].Expansions != 2 {
		t.Errorf("search %+v, want two lookups of one expansion", d.Search)
	}
}

func TestDNSSearchPathIsNotGuessed(t *testing.T) {
	p := newPlant(t)
	p.ask(0, 1, 1, 1, "www.gone.net", 1)
	p.answer(1, 1, 1, 1, "www.gone.net", 1, 3, 0)
	p.ask(2, 1, 2, 1, "www.example.org", 1)
	p.answer(3, 1, 2, 1, "www.example.org", 1, 0, 1)
	// The same name behind a domain, but long after.
	p.ask(9000, 1, 3, 1, "www.gone.net.corp.example", 1)
	p.answer(9001, 1, 3, 1, "www.gone.net.corp.example", 1, 0, 1)
	p.want(p.end(9002), map[string]string{"1 A nxdomain": "1", "1 A answered": "2"})

	for _, c := range []struct {
		a, b string
		same bool
	}{
		{"a.net", "a.net.corp.example", true},
		{"db.svc.cluster.local", "db.ns.svc.cluster.local", true},
		{"a.net", "a.network", false},
		{"a.net", "a.net", false},
		{"www.a.net", "www.b.net", false},
		{"www.net", "www.a.net", false}, // one label is no evidence
		{"db.svc.cluster.local", "web.ns.svc.cluster.local", false},
	} {
		if got := sameLookup(c.a, c.b); got != c.same || sameLookup(c.b, c.a) != c.same {
			t.Errorf("sameLookup(%q, %q) = %v, want %v both ways", c.a, c.b, got, c.same)
		}
	}
}

func TestDNSNamesHoldNoAddress(t *testing.T) {
	p := newPlant(t)
	p.ask(0, 1, 1, 1, "4.3.2.198.in-addr.arpa", 12)
	p.answer(1, 1, 1, 1, "4.3.2.198.in-addr.arpa", 12, 3, 0)
	p.ask(0, 1, 2, 1, "1.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa", 12)
	p.answer(1, 1, 2, 1, "1.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa", 12, 2, 0)
	if s := fmt.Sprintf("%+v", p.end(10)); strings.Contains(s, "4.3.2") || strings.Contains(s, "8.b.d") ||
		!strings.Contains(s, "*.in-addr.arpa") || !strings.Contains(s, "*.ip6.arpa") {
		t.Errorf("a reverse lookup's name is not masked: %s", s)
	}
}

// Every table is bounded, and says what it left out.
func TestDNSBounds(t *testing.T) {
	p := newPlant(t)
	const n = dnsMaxTracked + 100
	for i := range uint64(n) {
		p.ask(1, i, 1, 1, fmt.Sprintf("n%d.example", i), 1)
	}
	d := p.end(2)
	if d.Pending != dnsMaxTracked || d.Untracked != 100 {
		t.Errorf("pending %d, untracked %d", d.Pending, d.Untracked)
	}
	d = p.end(5002)
	f := d.Failures[0]
	if len(f.Names) != 8 || !f.Overflowed || f.OmittedQueries != dnsMaxTracked-8 {
		t.Errorf("%d names, overflowed %v, %d queries omitted", len(f.Names), f.Overflowed, f.OmittedQueries)
	}
	p.end(60000)
	if len(p.bySock)+len(p.asked)+len(p.waiting)+len(p.past) != 0 {
		t.Errorf("still held after a minute: %d %d %d %d", len(p.bySock), len(p.asked), len(p.waiting), len(p.past))
	}
	// More rows than are kept fold into one, and none is lost.
	p = newPlant(t)
	for i := range uint16(dnsMaxRows + 50) {
		p.ask(1, 1, i, 1, "a.example", 1000+i)
		p.answer(2, 1, i, 1, "a.example", 1000+i, 0, 1)
	}
	d = p.end(3)
	var total uint64
	for _, r := range d.Rows {
		total += r.Count
	}
	if len(d.Rows) != dnsMaxRows+1 || total != dnsMaxRows+50 {
		t.Errorf("%d rows of %d queries", len(d.Rows), total)
	}
	// Answered at once, a fast target holds nothing.
	p = newPlant(t)
	for i := range uint64(50000) {
		p.ask(i/100, i, 1, 1, fmt.Sprintf("n%d.example", i), 1)
		p.answer(i/100, i, 1, 1, fmt.Sprintf("n%d.example", i), 1, 0, 1)
	}
	if d := p.end(501); d.Untracked != 0 || len(p.waiting) > 2048 || len(p.bySock) != 0 {
		t.Errorf("untracked %d, %d held", d.Untracked, len(p.waiting))
	}
}

func TestParseDNSQuestion(t *testing.T) {
	for _, c := range []struct {
		b    []byte
		name string
		ok   bool
	}{
		{wireQuestion("WWW.Example", 28), "www.example", true},
		{wireQuestion("", 28), "", true},
		{[]byte("\x03a.b\x02\x00\\\x00\x00\x1c\x00\x01"), `a\046b.\000\092`, true},
		{[]byte("\x03ab"), "", false},
		{[]byte("\x01a\x00\x00\x1c"), "", false},
		{[]byte("\xc0\x0c\x00\x1c\x00\x01"), "", false},
		{nil, "", false},
	} {
		name, qtype, ok := parseDNSQuestion(c.b)
		if name != c.name || ok != c.ok || (ok && qtype != 28) {
			t.Errorf("parseDNSQuestion(%q) = %q %d %v, want %q %v", c.b, name, qtype, ok, c.name, c.ok)
		}
	}
}

func BenchmarkDNSAnswered(b *testing.B) {
	a := newDNSAgg()
	q := bpf.DNSEvent{Kind: bpf.DNSQuery, Family: 2, Question: wireQuestion("api.vendor.net", 1)}
	b.ReportAllocs()
	for i := range b.N {
		q.TsNs, q.ID, q.Kind, q.Flags, q.ANCount = uint64(i)*1000, uint16(i), bpf.DNSQuery, 0x100, 0
		a.add(q)
		q.TsNs, q.Kind, q.Flags, q.ANCount = q.TsNs+500, bpf.DNSResponse, 0x8180, 1
		a.add(q)
		a.advance(q.TsNs)
	}
}
