package collector

import (
	"net"
	"net/netip"
	"slices"
	"sort"
	"strings"

	"github.com/trentas/ptop/internal/bpf"
)

// What the target asked its resolver for (#217): getaddrinfo's calls, and the
// names a Go program dialled. Beside the dns collector, which reads what goes
// over port 53, it knows the names that never did.

// resolverNamesMost bounds the names counted one by one.
const resolverNamesMost = 4096

// eaiNames are getaddrinfo's failures. glibc and musl number them alike.
var eaiNames = map[int32]string{
	-1: "EAI_BADFLAGS", -2: "EAI_NONAME", -3: "EAI_AGAIN", -4: "EAI_FAIL", -5: "EAI_NODATA", -6: "EAI_FAMILY",
	-7: "EAI_SOCKTYPE", -8: "EAI_SERVICE", -9: "EAI_ADDRFAMILY", -10: "EAI_MEMORY", -11: "EAI_SYSTEM",
	-12: "EAI_OVERFLOW", -100: "EAI_INPROGRESS", -101: "EAI_CANCELED", -102: "EAI_NOTCANCELED",
	-103: "EAI_ALLDONE", -104: "EAI_INTR", -105: "EAI_IDN_ENCODE",
}

type resolverName struct{ calls, failed uint64 }

// resolverAgg counts the records, cumulatively. The caller locks it.
type resolverAgg struct {
	conns *connNames // told each name's addresses; may be nil

	lookups, dials, unread uint64
	tookNs                 uint64
	failures               map[string]uint64
	names                  map[string]*resolverName
	untold                 uint64 // calls for names past resolverNamesMost
}

func newResolverAgg(conns *connNames) *resolverAgg {
	return &resolverAgg{conns: conns, failures: map[string]uint64{}, names: map[string]*resolverName{}}
}

func (a *resolverAgg) add(e bpf.ResolverEvent) {
	name := e.Name
	if e.Kind == bpf.ResolverDial {
		host, _, err := net.SplitHostPort(name)
		if err != nil {
			host = "" // a dialler's address has a port, or it did not get here
		}
		name = host
	}
	name = hostName(name)
	if name == "" && e.NameRead {
		return // an address by its number: nothing was looked up
	}
	failed := e.RC != 0
	if e.Kind == bpf.ResolverDial {
		a.dials++
	} else {
		a.lookups++
		a.tookNs += e.TookNs
		if failed {
			why := eaiNames[e.RC]
			if why == "" {
				why = "EAI_OTHER"
			}
			a.failures[why]++
		}
	}
	if !e.NameRead {
		a.unread++
		a.conns.missed(e.TsNs)
		return
	}
	if e.Cut {
		a.conns.missed(e.TsNs)
	}
	a.conns.asked(e.TGID, name, e.TsNs, e.Addrs)
	n := a.names[name]
	if n == nil {
		if len(a.names) >= resolverNamesMost {
			a.untold++
			return
		}
		n = &resolverName{}
		a.names[name] = n
	}
	n.calls++
	if failed {
		n.failed++
	}
}

// snapshot is the reading, its names cut at n.
func (a *resolverAgg) snapshot(n int) Resolver {
	out := Resolver{Lookups: a.lookups, LookupNs: a.tookNs, Dials: a.dials, Unread: a.unread,
		TotalNames: len(a.names), OmittedNameCalls: a.untold, NamesOverflowed: a.untold > 0}
	for why, c := range a.failures {
		out.Failed += c
		out.Failures = append(out.Failures, ResolverFailure{Code: why, Count: c})
	}
	sort.Slice(out.Failures, func(i, j int) bool {
		x, y := out.Failures[i], out.Failures[j]
		return x.Count > y.Count || x.Count == y.Count && x.Code < y.Code
	})
	for name, c := range a.names {
		out.Names = append(out.Names, ResolverName{Name: name, Count: c.calls, Failed: c.failed})
	}
	sort.Slice(out.Names, func(i, j int) bool {
		x, y := out.Names[i], out.Names[j]
		return x.Count > y.Count || x.Count == y.Count && x.Name < y.Name
	})
	if len(out.Names) > n {
		for _, x := range out.Names[n:] {
			out.OmittedNameCalls += x.Count
		}
		out.Names = slices.Clip(out.Names[:n])
	}
	return out
}

// hostName is a host as a resolver was given it, written as the dns collector
// writes a name; "" when it is an address and not a name. A name's last label is
// never a number (RFC 3696, 2): what ends in one is an address in one of the old
// forms inet_aton takes, as 127.1.
func hostName(s string) string {
	if _, err := netip.ParseAddr(s); err == nil {
		return ""
	}
	s = strings.TrimSuffix(s, ".")
	last := s[strings.LastIndexByte(s, '.')+1:]
	if last == "" || strings.Trim(last, "0123456789") == "" ||
		(strings.HasPrefix(last, "0x") || strings.HasPrefix(last, "0X")) && strings.Trim(last[2:], "0123456789abcdefABCDEF") == "" {
		return ""
	}
	var b strings.Builder
	for i := range len(s) {
		writeNameByte(&b, s[i])
	}
	return b.String()
}

// searchDomains reads the domains a resolver completes a name with: the last
// search or domain line of a resolv.conf.
func searchDomains(conf string) []string {
	var out []string
	for line := range strings.Lines(conf) {
		f := strings.Fields(line)
		if len(f) < 2 || f[0] != "search" && f[0] != "domain" {
			continue
		}
		out = nil
		for _, d := range f[1:] {
			if d = strings.ToLower(strings.TrimSuffix(d, ".")); d != "" {
				out = append(out, d)
			}
		}
	}
	return out
}
