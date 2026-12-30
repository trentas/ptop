package bpf

import "net/netip"

// The databases the target is a client of (#230), as programs/dbclient.bpf.c counts them.
// Build-tag-free: the collector reads it in every build.

// DBKind is which database a connection is to. From DBKindUser up it is DBPeerConfig's.
type DBKind uint8

const (
	DBKindNone     DBKind = 0
	DBKindPostgres DBKind = 1
	DBKindMySQL    DBKind = 2
	DBKindUser     DBKind = 3
)

// DBMaxUserKinds is how many kinds of the user's fit.
const DBMaxUserKinds = 256 - int(DBKindUser)

// DBKnownBy is what told the kind.
type DBKnownBy uint8

const (
	DBByProtocol DBKnownBy = 1 // the first bytes the target sent
	DBByConfig   DBKnownBy = 2 // DBPeerConfig
	DBByPort     DBKnownBy = 3
)

// DBPeerConfig is a server the user named. An Addr that is not valid is any.
type DBPeerConfig struct {
	Addr netip.Addr
	Port uint16
	Kind DBKind
}

// DBBuckets is how many buckets a histogram has: i counts [2^i, 2^(i+1)) µs, 0 those under
// 1 too, and the last all above.
const DBBuckets = 32

// DBPeer is the connections to one server that were known in one way, since the attach.
type DBPeer struct {
	Addr netip.Addr
	Port uint16
	Kind DBKind
	By   DBKnownBy
	DBCounts
}

// DBCounts mirrors struct db_counts.
type DBCounts struct {
	Connections, Older            uint64
	Exchanges, AnswerNs, UnreadNs uint64
	Estimated                     uint64
	Setup, Overlapped, Early      uint64
	Failed                        uint64
	TxBytes, RxBytes              uint64
	RTTSamples, RTTSumUs          uint64
	Answer, Unread, RTT           [DBBuckets]uint64
}

// DBConnection is one that is open.
type DBConnection struct {
	Addr    netip.Addr
	Port    uint16
	Kind    DBKind
	By      DBKnownBy
	Waiting bool   // a request is out
	SinceNs uint64 // CLOCK_MONOTONIC, of its last send
}

// DBLost is what there was no room for, since the attach, and the runs the kernel skipped.
type DBLost struct{ Connections, PeerConnections, SkippedRuns uint64 }

// These mirror struct db_peer and db_conn.
type dbPeerKey struct {
	Addr     [16]byte
	Port     uint16
	Kind, By uint8
	_        uint32
}
type dbConn struct {
	Peer            dbPeerKey
	FirstNs, LastNs uint64
	RTTNs           uint64
	Sends, Mark     uint32
	LastSeq, TxSeen uint32
	RxSeen          uint32
	Setup           uint16
	Early, _        uint8
}

func (k dbPeerKey) addr() netip.Addr { return netip.AddrFrom16(k.Addr).Unmap() }

func (c DBPeerConfig) key() dbPeerKey {
	k := dbPeerKey{Port: c.Port}
	if c.Addr.IsValid() {
		k.Addr = c.Addr.As16()
	}
	return k
}
