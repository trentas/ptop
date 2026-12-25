package collector

import (
	"hash/maphash"
	"math"
	"sort"
	"strings"

	"golang.org/x/net/publicsuffix"
)

// What the target asks of each zone (#217): the figures that tell data carried
// out in names from names. A tunnel asks for a name once and never again, long
// and of many characters; a CDN's hashed names are few and come back. ptop
// gives the figures and no verdict.

const (
	dnsMaxZones = 1024
	dnsMaxAsked = 4096  // names kept, by count
	dnsMaxSeen  = 65536 // names told from new ones, by hash
)

// dnsZones is the zones and the names of a target's queries, since the attach.
type dnsZones struct {
	zones   map[string]*DNSZone
	past    uint64 // queries of zones past the cap
	asked   map[string]*DNSAsked
	unnamed uint64 // queries of names past the cap
	seen    map[uint64]struct{}
	seed    maphash.Seed
}

func newDNSZones() *dnsZones {
	return &dnsZones{zones: map[string]*DNSZone{}, asked: map[string]*DNSAsked{},
		seen: map[uint64]struct{}{}, seed: maphash.MakeSeed()}
}

// dnsZone is the domain a name is under that somebody registered, by the
// public suffix list, and what is in front of it. A name that is itself a
// suffix, or has one label, is its own zone.
func dnsZone(name string) (zone, sub string) {
	zone, err := publicsuffix.EffectiveTLDPlusOne(name)
	if err != nil {
		return name, ""
	}
	return zone, strings.TrimSuffix(strings.TrimSuffix(name, zone), ".")
}

// query counts a name asked for. A reverse lookup's holds an address, which is
// what it is long for: it is in no zone.
func (z *dnsZones) query(name string) {
	shown := maskDNSName(name)
	if a := z.asked[shown]; a != nil {
		a.Count++
	} else if len(z.asked) < dnsMaxAsked {
		z.asked[shown] = &DNSAsked{Name: shown, Count: 1}
	} else {
		z.unnamed++
	}
	if shown != name {
		return
	}
	zone, sub := dnsZone(name)
	r := z.zones[zone]
	if r == nil {
		if len(z.zones) >= dnsMaxZones {
			z.past++
			return
		}
		r = &DNSZone{Zone: zone}
		z.zones[zone] = r
	}
	r.Queries++
	r.SubdomainBytes += uint64(len(sub))
	r.LongestSubdomain = max(r.LongestSubdomain, len(sub))
	h := maphash.String(z.seed, name)
	if _, ok := z.seen[h]; ok {
		return
	}
	if len(z.seen) >= dnsMaxSeen {
		r.Untold++
		return
	}
	z.seen[h] = struct{}{}
	r.NewNames++
	r.EntropyMillibits += uint64(math.Round(1000 * subdomainEntropy(sub)))
}

func (z *dnsZones) answered(name string) {
	if a := z.asked[maskDNSName(name)]; a != nil {
		a.Answered++
	}
}

// subdomainEntropy is Shannon's, in bits a character, over the characters of
// the labels. 0 for none.
func subdomainEntropy(sub string) float64 {
	var n [256]int
	total := 0
	for i := 0; i < len(sub); i++ {
		if sub[i] != '.' {
			n[sub[i]]++
			total++
		}
	}
	h := 0.0
	for _, c := range n {
		if c > 0 {
			p := float64(c) / float64(total)
			h -= p * math.Log2(p)
		}
	}
	return h
}

// fill puts the zones, by the names new to them, and the names, by queries,
// into a reading.
func (z *dnsZones) fill(out *DNS, listCap int) {
	zones := make([]DNSZone, 0, len(z.zones))
	for _, r := range z.zones {
		zones = append(zones, *r)
	}
	sort.Slice(zones, func(i, j int) bool {
		x, y := &zones[i], &zones[j]
		if x.NewNames != y.NewNames {
			return x.NewNames > y.NewNames
		}
		if x.Queries != y.Queries {
			return x.Queries > y.Queries
		}
		return x.Zone < y.Zone
	})
	out.TotalZones, out.ZonesOverflowed, out.OmittedZoneQueries = len(zones), z.past > 0, z.past
	if listCap > 0 && len(zones) > listCap {
		for _, r := range zones[listCap:] {
			out.OmittedZoneQueries += r.Queries
		}
		zones = zones[:listCap:listCap]
	}
	names := make([]DNSAsked, 0, len(z.asked))
	for _, a := range z.asked {
		names = append(names, *a)
	}
	sort.Slice(names, func(i, j int) bool {
		if names[i].Count != names[j].Count {
			return names[i].Count > names[j].Count
		}
		return names[i].Name < names[j].Name
	})
	out.TotalNames, out.NamesOverflowed, out.OmittedNameQueries = len(names), z.unnamed > 0, z.unnamed
	if listCap > 0 && len(names) > listCap {
		for _, a := range names[listCap:] {
			out.OmittedNameQueries += a.Count
		}
		names = names[:listCap:listCap]
	}
	out.Zones, out.Names = zones, names
}
