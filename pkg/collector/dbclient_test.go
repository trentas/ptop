package collector

import (
	"errors"
	"net/netip"
	"reflect"
	"testing"

	"github.com/trentas/ptop/internal/bpf"
)

func TestParseDBPeer(t *testing.T) {
	a, b, six := netip.MustParseAddr("10.0.0.5"), netip.MustParseAddr("10.0.0.6"), netip.MustParseAddr("fd00::1")
	lookup := func(host string) ([]netip.Addr, error) {
		if host != "db.internal" {
			return nil, errors.New("no such host")
		}
		return []netip.Addr{a, netip.MustParseAddr("::ffff:10.0.0.5"), b}, nil
	}
	for _, c := range []struct {
		spec string
		want []DBPeer
	}{
		{"10.0.0.5:6432=postgres", []DBPeer{{a, 6432, DBPostgreSQL}}},
		{"[fd00::1]:3307=mysql", []DBPeer{{six, 3307, DBMySQL}}},
		{":6379=redis", []DBPeer{{Port: 6379, Kind: "redis"}}},
		{"*:6379=redis", []DBPeer{{Port: 6379, Kind: "redis"}}},
		{"db.internal:1521=oracle", []DBPeer{{a, 1521, "oracle"}, {b, 1521, "oracle"}}},
		{"other:1521=oracle", nil}, {"10.0.0.5=redis", nil}, {"10.0.0.5:0=redis", nil}, {"10.0.0.5:70000=redis", nil},
		{"10.0.0.5:6379", nil}, {":6379=", nil}, {":6379=Redis!", nil}, {"", nil},
	} {
		got, err := ParseDBPeer(c.spec, lookup)
		if (err != nil) != (c.want == nil) || !reflect.DeepEqual(got, c.want) {
			t.Errorf("%q: %v, %v; want %v", c.spec, got, err, c.want)
		}
	}
}

// A kind of ptop's own keeps its number, and one the user has twice is one.
func TestDBKinds(t *testing.T) {
	kinds, config, err := newDBKinds([]DBPeer{{Port: 1, Kind: "redis"}, {Port: 2, Kind: DBMySQL}, {Port: 3, Kind: "redis"}, {Port: 4, Kind: "oracle"}})
	if err != nil {
		t.Fatal(err)
	}
	want := []bpf.DBKind{bpf.DBKindUser, bpf.DBKindMySQL, bpf.DBKindUser, bpf.DBKindUser + 1}
	for i, c := range config {
		if c.Kind != want[i] {
			t.Errorf("%d: kind %d, want %d", i, c.Kind, want[i])
		}
	}
	if kinds.name(bpf.DBKindPostgres) != DBPostgreSQL || kinds.name(bpf.DBKindUser+1) != "oracle" || kinds.name(200) != "" {
		t.Errorf("names: %q", kinds)
	}
	many := make([]DBPeer, bpf.DBMaxUserKinds+1)
	for i := range many {
		many[i] = DBPeer{Port: 1, Kind: string(rune('a'+i/26)) + string(rune('a'+i%26))}
	}
	if _, _, err := newDBKinds(many); err == nil {
		t.Error("more kinds than there is room for were taken")
	}
}

func TestDBClientsAreALineEach(t *testing.T) {
	a, b := netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.0.0.2")
	n := func(connections, older, exchanges uint64) bpf.DBCounts {
		c := bpf.DBCounts{Connections: connections, Older: older, Exchanges: exchanges, AnswerNs: exchanges * 10, UnreadNs: exchanges, Overlapped: 2, Early: 1, TxBytes: 5}
		c.Answer[3] = exchanges
		return c
	}
	peers := []bpf.DBPeer{
		// One server: connections of before, known by the port, and of now.
		{Addr: a, Port: 5432, Kind: bpf.DBKindPostgres, By: bpf.DBByPort, DBCounts: n(2, 2, 10)},
		{Addr: a, Port: 5432, Kind: bpf.DBKindPostgres, By: bpf.DBByProtocol, DBCounts: n(3, 0, 20)},
		// The same place, and another kind: a line of its own.
		{Addr: a, Port: 5432, Kind: bpf.DBKindMySQL, By: bpf.DBByProtocol, DBCounts: n(1, 0, 4)},
		{Addr: b, Port: 6379, Kind: bpf.DBKindUser, By: bpf.DBByConfig, DBCounts: n(1, 0, 7)},
	}
	conns := []bpf.DBConnection{
		{Addr: a, Port: 5432, Kind: bpf.DBKindPostgres, By: bpf.DBByPort, Waiting: true, SinceNs: 700},
		{Addr: a, Port: 5432, Kind: bpf.DBKindPostgres, By: bpf.DBByProtocol, Waiting: true, SinceNs: 400},
		{Addr: a, Port: 5432, Kind: bpf.DBKindPostgres, By: bpf.DBByProtocol, SinceNs: 1},
		{Addr: b, Port: 1, Kind: bpf.DBKindPostgres, Waiting: true}, // of no line
	}
	got := dbClients(peers, conns, bpf.DBLost{Connections: 1, PeerConnections: 2, SkippedRuns: 3}, dbKinds{"", DBPostgreSQL, DBMySQL, "redis"}, 1000, 2)
	if got.TotalPeers != 3 || len(got.Peers) != 2 || got.OmittedExchanges != 4 || got.LostConnections != 3 || got.SkippedRuns != 3 {
		t.Fatalf("got %+v", got)
	}
	want := DBClientPeer{Address: "10.0.0.1", Port: 5432, Kind: DBPostgreSQL, DetectedBy: DBDetectedByProtocol,
		Connections: 5, UnprovenConnections: 2, OlderConnections: 2, Open: 3, Waiting: 2, LongestWaitNs: 600,
		Exchanges: 30, AnswerSumNs: 300, UnreadSumNs: 30, Overlapped: 4, Early: 2, TxBytes: 10}
	want.Answer[3] = 30
	if got.Peers[0] != want {
		t.Errorf("got  %+v\nwant %+v", got.Peers[0], want)
	}
	if p := got.Peers[1]; p.Kind != "redis" || p.DetectedBy != DBDetectedByConfig || p.UnprovenConnections != 1 {
		t.Errorf("the second is %+v", p)
	}
}
