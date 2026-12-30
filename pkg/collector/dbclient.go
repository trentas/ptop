package collector

import (
	"cmp"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/trentas/ptop/internal/bpf"
)

// dbClientListCap is how many servers a reading lists.
const dbClientListCap = 32

// The kinds of database that are known by what a client says first.
const (
	DBPostgreSQL = "postgresql"
	DBMySQL      = "mysql" // MariaDB speaks it too
)

// DBPeer is a server the user says is a database (--db-peer). An Addr that is not valid is
// any address.
type DBPeer struct {
	Addr netip.Addr
	Port uint16
	Kind string
}

var dbKind = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,31}$`)

// ParseDBPeer reads host:port=kind: an address, a name that lookup resolves, or nothing or *
// for any. A name can have several addresses.
func ParseDBPeer(spec string, lookup func(host string) ([]netip.Addr, error)) ([]DBPeer, error) {
	at, kind, ok := strings.Cut(spec, "=")
	colon := strings.LastIndexByte(at, ':')
	if !ok || colon < 0 {
		return nil, fmt.Errorf("%q: want host:port=kind, as 10.0.0.5:6432=postgresql, or :6379=redis for any host", spec)
	}
	if kind == "postgres" {
		kind = DBPostgreSQL
	}
	if !dbKind.MatchString(kind) {
		return nil, fmt.Errorf("%q: a kind is up to 32 of a-z, 0-9, _, . and -", spec)
	}
	port, err := strconv.ParseUint(at[colon+1:], 10, 16)
	if err != nil || port == 0 {
		return nil, fmt.Errorf("%q: %q is no port", spec, at[colon+1:])
	}
	host := at[:colon]
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = host[1 : len(host)-1]
	}
	if host == "" || host == "*" {
		return []DBPeer{{Port: uint16(port), Kind: kind}}, nil
	}
	addrs := []netip.Addr{}
	if a, err := netip.ParseAddr(host); err == nil {
		addrs = append(addrs, a)
	} else if addrs, err = lookup(host); err != nil {
		return nil, fmt.Errorf("%q: %w (the target can have another resolver than ptop: give an address, or :port=kind)", spec, err)
	}
	var out []DBPeer
	for _, a := range addrs {
		p := DBPeer{Addr: a.Unmap().WithZone(""), Port: uint16(port), Kind: kind}
		if !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out, nil
}

// dbKinds is the names of the kinds: the program's two, and the user's.
type dbKinds []string

func newDBKinds(peers []DBPeer) (dbKinds, []bpf.DBPeerConfig, error) {
	kinds := dbKinds{"", DBPostgreSQL, DBMySQL}
	var config []bpf.DBPeerConfig
	for _, p := range peers {
		i := slices.Index(kinds, p.Kind)
		if i < 0 {
			i = len(kinds)
			kinds = append(kinds, p.Kind)
		}
		if i >= int(bpf.DBKindUser)+bpf.DBMaxUserKinds {
			return nil, nil, fmt.Errorf("--db-peer names more than %d kinds", bpf.DBMaxUserKinds)
		}
		config = append(config, bpf.DBPeerConfig{Addr: p.Addr, Port: p.Port, Kind: bpf.DBKind(i)})
	}
	return kinds, config, nil
}

func (k dbKinds) name(i bpf.DBKind) string {
	if int(i) < len(k) {
		return k[i]
	}
	return ""
}

// dbClients is the program's counts, a line for each server and kind. The connections that
// were known in different ways are one line, which has the surest of them.
func dbClients(peers []bpf.DBPeer, conns []bpf.DBConnection, lost bpf.DBLost, kinds dbKinds, nowNs uint64, most int) DBClients {
	type key struct {
		addr netip.Addr
		port uint16
		kind bpf.DBKind
	}
	rows := map[key]*DBClientPeer{}
	for _, p := range peers {
		k := key{p.Addr, p.Port, p.Kind}
		r := rows[k]
		if r == nil {
			r = &DBClientPeer{Address: p.Addr.String(), Port: p.Port, Kind: kinds.name(p.Kind), DetectedBy: DBDetectedBy(p.By)}
			rows[k] = r
		}
		r.DetectedBy = min(r.DetectedBy, DBDetectedBy(p.By))
		r.Connections += p.Connections
		if p.By != bpf.DBByProtocol {
			r.UnprovenConnections += p.Connections
		}
		r.OlderConnections += p.Older
		r.Exchanges += p.Exchanges
		r.AnswerSumNs += p.AnswerNs
		r.UnreadSumNs += p.UnreadNs
		r.Estimated += p.Estimated
		r.Setup += p.Setup
		r.Overlapped += p.Overlapped
		r.Early += p.Early
		r.Failed += p.Failed
		r.TxBytes += p.TxBytes
		r.RxBytes += p.RxBytes
		r.RTTSamples += p.RTTSamples
		r.RTTSumUs += p.RTTSumUs
		for i := range r.Answer {
			r.Answer[i] += p.Answer[i]
			r.Unread[i] += p.Unread[i]
			r.RTT[i] += p.RTT[i]
		}
	}
	for _, c := range conns {
		r := rows[key{c.Addr, c.Port, c.Kind}]
		if r == nil {
			continue // its line had no room
		}
		r.Open++
		if c.Waiting {
			r.Waiting++
			if nowNs > c.SinceNs {
				r.LongestWaitNs = max(r.LongestWaitNs, nowNs-c.SinceNs)
			}
		}
	}
	out := DBClients{LostConnections: lost.Connections + lost.PeerConnections, SkippedRuns: lost.SkippedRuns, TotalPeers: len(rows)}
	for _, r := range rows {
		out.Peers = append(out.Peers, *r)
	}
	slices.SortFunc(out.Peers, func(a, b DBClientPeer) int {
		return cmp.Or(cmp.Compare(b.Exchanges, a.Exchanges), cmp.Compare(a.Address, b.Address), cmp.Compare(a.Port, b.Port), cmp.Compare(a.Kind, b.Kind))
	})
	cut := min(most, len(out.Peers))
	for _, r := range out.Peers[cut:] {
		out.OmittedExchanges += r.Exchanges
	}
	out.Peers = out.Peers[:cut]
	return out
}
