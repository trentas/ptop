package collector

import (
	"fmt"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"github.com/trentas/ptop/internal/bpf"
)

func lookupOf(name string, ts uint64, rc int32, ips ...string) bpf.ResolverEvent {
	e := bpf.ResolverEvent{TsNs: ts, TookNs: 10, TGID: 1, RC: rc, Name: name, NameRead: true}
	for _, ip := range ips {
		e.Addrs = append(e.Addrs, netip.MustParseAddr(ip))
	}
	return e
}

func dialOf(addr string, ts uint64, ip string) bpf.ResolverEvent {
	e := lookupOf(addr, ts, 0, ip)
	e.Kind, e.TookNs = bpf.ResolverDial, 0
	return e
}

func TestResolverAgg(t *testing.T) {
	a := newResolverAgg(nil)
	for _, e := range []bpf.ResolverEvent{
		lookupOf("A.test.", 1, 0, "192.0.2.1"), lookupOf("a.test", 1, 0, "192.0.2.1"),
		lookupOf("gone.test", 1, -2), lookupOf("gone.test", 1, -2), lookupOf("slow.test", 1, -3), lookupOf("odd.test", 1, -77),
		lookupOf("192.0.2.9", 1, 0, "192.0.2.9"), lookupOf("127.1", 1, 0, "127.0.0.1"), lookupOf("fe80::1%eth0", 1, 0, "fe80::1"),
		dialOf("a.test:443", 1, "192.0.2.1"), dialOf("[2001:db8::1]:443", 1, "2001:db8::1"),
		{RC: 0, TookNs: 10},
	} {
		a.add(e)
	}
	got := a.snapshot(2)
	want := Resolver{Lookups: 7, LookupNs: 70, Failed: 4, Dials: 1, Unread: 1,
		Failures: []ResolverFailure{{"EAI_NONAME", 2}, {"EAI_AGAIN", 1}, {"EAI_OTHER", 1}},
		Names:    []ResolverName{{"a.test", 3, 0}, {"gone.test", 2, 2}}, TotalNames: 4, OmittedNameCalls: 2}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}

	a = newResolverAgg(nil)
	for i := range resolverNamesMost + 5 {
		a.add(lookupOf(fmt.Sprintf("n%d.test", i), 1, 0))
	}
	if s := a.snapshot(1); s.TotalNames != resolverNamesMost || !s.NamesOverflowed || s.OmittedNameCalls != resolverNamesMost+4 {
		t.Errorf("past the bound: %d names, overflowed %v, %d omitted", s.TotalNames, s.NamesOverflowed, s.OmittedNameCalls)
	}
}

func TestHostName(t *testing.T) {
	for in, want := range map[string]string{
		"a.Test": "a.test", "a.test.": "a.test", "web": "web", "1.2.3.4": "", "127.1": "", "0x7f.1": "", "1.0x1f": "", "::1": "",
		"3com": "3com", "4.a": "4.a", "x.0xyz": "x.0xyz", "": "", ".": "", "a b": `a\032b`,
	} {
		if got := hostName(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

func TestSearchDomains(t *testing.T) {
	conf := "# search no.test\nnameserver 192.0.2.1\nsearch old.test\ndomain also.old\nsearch\tNs.svc.test. svc.test\noptions ndots:5\n"
	if got := searchDomains(conf); !reflect.DeepEqual(got, []string{"ns.svc.test", "svc.test"}) {
		t.Errorf("%q", got)
	}
	if got := searchDomains("nameserver 192.0.2.1\n"); got != nil {
		t.Errorf("none: %q", got)
	}
}

// What the resolver says beside what port 53 said, in either order: the two
// come by different rings.
func TestConnNamesOfTwoSources(t *testing.T) {
	ip := netip.MustParseAddr("192.0.2.1")
	for _, tc := range []struct {
		what         string
		wire, asked  string
		names, state string
	}{
		{"the same name", "a.test", "a.test", "a.test", ConnNameResolved},
		{"a short one, completed", "web.shop.svc.test", "web", "web.shop.svc.test", ConnNameResolved},
		{"with dots of its own", "web.shop.svc.test", "web.shop", "web.shop.svc.test", ConnNameResolved},
		{"completed with no search domain", "a.com.br", "a.com", "a.com a.com.br", ConnNameAmbiguous},
		{"another name", "web.shop.svc.test", "api", "api web.shop.svc.test", ConnNameAmbiguous},
		{"the end of one", "xweb.svc.test", "web", "web xweb.svc.test", ConnNameAmbiguous},
	} {
		for _, wireFirst := range []bool{true, false} {
			n := newConnNames()
			n.searchDomains([]string{"shop.svc.test", "svc.test"})
			n.begin(nameLaneWire, 1)
			n.begin(nameLaneResolver, 1)
			wire := func() { n.resolved(1, tc.wire, 10*dnsSec, at("192.0.2.1", 60)) }
			if wireFirst {
				wire()
			}
			n.asked(1, tc.asked, 11*dnsSec, []netip.Addr{ip})
			if !wireFirst {
				wire()
			}
			n.advance(nameLaneWire, 20*dnsSec)
			if _, s := n.of(1, ip, 15*dnsSec); s != ConnNameUnknown {
				t.Errorf("%s: %q before the resolver's ring is read up to it", tc.what, s)
			}
			n.advance(nameLaneResolver, 20*dnsSec)
			names, state := n.of(1, ip, 15*dnsSec)
			got := strings.Fields(strings.Join(names, " "))
			want := strings.Fields(tc.names)
			if !wireFirst && len(got) == 2 {
				got[0], got[1] = got[1], got[0]
			}
			if !reflect.DeepEqual(got, want) || state != tc.state {
				t.Errorf("%s, port 53 first %v: %q %q, want %q %q", tc.what, wireFirst, state, names, tc.state, tc.names)
			}
			total := 0
			for _, l := range n.names {
				total += len(l)
			}
			if total != n.entries {
				t.Errorf("%s: %d entries, counted %d", tc.what, total, n.entries)
			}
		}
	}
}

// A miss is told only where every source that runs was watching.
func TestConnNamesMissNeedsEverySource(t *testing.T) {
	miss := func(wire, res uint64) string {
		n := newConnNames()
		for lane, since := range []uint64{wire, res} {
			if since != 0 {
				n.begin(lane, since*dnsSec)
				n.advance(lane, 100*dnsSec)
			}
		}
		n.asked(1, "a.test", 45*dnsSec, []netip.Addr{netip.MustParseAddr("192.0.2.1")})
		if _, s := n.of(1, netip.MustParseAddr("192.0.2.1"), 50*dnsSec); s != ConnNameResolved && wire+res > 0 && min(wire-1, res-1) < 50 {
			t.Errorf("a name that is known, port 53 since %ds and the resolver since %ds: %q", wire, res, s)
		}
		_, s := n.of(1, netip.MustParseAddr("192.0.2.9"), 50*dnsSec)
		return s
	}
	for _, tc := range []struct {
		wire, res uint64
		want      string
	}{
		{1, 1, ConnNameUnresolved}, {1, 0, ConnNameUnresolved}, {0, 1, ConnNameUnknown}, {0, 0, ConnNameUnknown},
		{60, 1, ConnNameUnknown}, {1, 60, ConnNameUnknown},
	} {
		if got := miss(tc.wire, tc.res); got != tc.want {
			t.Errorf("port 53 read since %ds, the resolver since %ds (0: never): %q, want %q", tc.wire, tc.res, got, tc.want)
		}
	}
	n := newConnNames()
	n.begin(nameLaneWire, 1)
	n.begin(nameLaneResolver, 1)
	n.advance(nameLaneWire, 100*dnsSec)
	n.end(nameLaneResolver) // its probe stopped: nobody waits for it
	if _, s := n.of(1, netip.MustParseAddr("192.0.2.9"), 50*dnsSec); s != ConnNameUnresolved {
		t.Errorf("the resolver stopped: %q", s)
	}
}
