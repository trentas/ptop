package collector

import (
	"cmp"
	"net/netip"
	"slices"

	"github.com/trentas/ptop/internal/bpf"
)

// dropsListCap is how many other ends of each reason are listed.
const dropsListCap = 8

// packetDrops is the program's counts by reason, each with the other ends that had the
// most of them. A reason has a line of its own whether or not it is a cause, and so does
// what is of nobody known.
func packetDrops(drops []bpf.TargetDrop, counts bpf.DropsCounts, most int) PacketDrops {
	type key struct {
		role                       PacketDropRole
		freed                      bool
		reason, function, protocol string
	}
	type peerKey struct {
		addr netip.Addr
		port uint16
		own  bool
	}
	rows, peers := map[key]*PacketDropRow{}, map[key]map[peerKey]*PacketDropPeer{}
	for _, d := range drops {
		k := key{PacketDropRole(d.Role), d.Freed, d.Reason, d.Function, bpf.DropProtocol(d.Protocol, d.Transport)}
		r := rows[k]
		if r == nil {
			r = &PacketDropRow{Role: k.role, Freed: k.freed, Reason: k.reason, Function: k.function, Protocol: k.protocol}
			rows[k], peers[k] = r, map[peerKey]*PacketDropPeer{}
		}
		r.Count += d.Count
		r.Estimated += d.Estimated
		if d.PeerLeft {
			r.PeerUnknown += d.Count
		}
		if !d.Peer.IsValid() {
			continue
		}
		p := peerKey{d.Peer, d.Port, d.OwnPort}
		e := peers[k][p]
		if e == nil {
			e = &PacketDropPeer{Address: d.Peer.String(), Port: d.Port, OwnPort: d.OwnPort}
			peers[k][p] = e
		}
		e.Count += d.Count
		e.Estimated += d.Estimated
	}
	out := PacketDrops{
		Lost: counts.Lost[0], FreedLost: counts.Lost[1], LeftOut: counts.LeftOut[0], FreedLeftOut: counts.LeftOut[1],
		UntrackedSockets: counts.Claims, SkippedRuns: counts.Skipped,
	}
	for k, r := range rows {
		for _, p := range peers[k] {
			r.Peers = append(r.Peers, *p)
		}
		slices.SortFunc(r.Peers, func(a, b PacketDropPeer) int {
			return cmp.Or(cmp.Compare(b.Count, a.Count), cmp.Compare(a.Address, b.Address), cmp.Compare(a.Port, b.Port), compareBool(a.OwnPort, b.OwnPort))
		})
		r.TotalPeers = len(r.Peers)
		for _, p := range r.Peers[min(most, len(r.Peers)):] {
			r.OmittedPeerDrops += p.Count
		}
		r.Peers = r.Peers[:min(most, len(r.Peers))]
		out.Rows = append(out.Rows, *r)
	}
	slices.SortFunc(out.Rows, func(a, b PacketDropRow) int {
		return cmp.Or(compareBool(a.Freed, b.Freed), cmp.Compare(b.Count, a.Count), cmp.Compare(a.Role, b.Role),
			cmp.Compare(a.Reason, b.Reason), cmp.Compare(a.Function, b.Function), cmp.Compare(a.Protocol, b.Protocol))
	})
	return out
}

// compareBool has false first.
func compareBool(a, b bool) int {
	switch {
	case a == b:
		return 0
	case b:
		return -1
	}
	return 1
}
