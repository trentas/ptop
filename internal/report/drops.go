package report

import (
	"cmp"
	"fmt"
	"sort"

	pb "github.com/trentas/ptop/pkg/streampb"
)

// ─── The packets the kernel threw away (#232) ───────────────────────────────

// dropsAgg differences the cumulative PacketDrops readings: the last less the first.
type dropsAgg struct {
	span      span
	last      *pb.PacketDrops
	totals    [6]mono
	rows      map[dropRowKey]*dropRow
	truncated uint32
}

type dropRowKey struct {
	role                       pb.PacketDropRole
	freed                      bool
	reason, function, protocol string
}

type dropRow struct {
	count, stands, unknown mono
	peers                  map[dropPeerKey]*[2]mono // count, and what it stands for
}

type dropPeerKey struct {
	address string
	port    uint32
	own     bool
}

func (a *dropsAgg) add(ts int64, d *pb.PacketDrops) {
	base := a.span.add(ts)
	a.last = d
	if a.rows == nil {
		a.rows = map[dropRowKey]*dropRow{}
	}
	for i, v := range [...]uint64{d.Lost, d.FreedLost, d.LeftOut, d.FreedLeftOut, d.UntrackedSockets, d.SkippedRuns} {
		a.totals[i].see(v, base)
	}
	stands := func(count uint64, estimated *uint64) uint64 {
		if estimated != nil {
			return *estimated
		}
		return count
	}
	cut := false
	for _, r := range d.Rows {
		k := dropRowKey{r.Role, r.Freed, r.Reason, r.Function, r.Protocol}
		row := a.rows[k]
		if row == nil {
			row = &dropRow{peers: map[dropPeerKey]*[2]mono{}}
			a.rows[k] = row
		}
		row.count.see(r.Count, base)
		row.stands.see(stands(r.Count, r.Estimated), base)
		row.unknown.see(r.PeerUnknown, base)
		for _, p := range r.Peers {
			k := dropPeerKey{p.Address, p.Port, p.OwnPort}
			m := row.peers[k]
			if m == nil {
				m = &[2]mono{}
				row.peers[k] = m
			}
			m[0].see(p.Count, base)
			m[1].see(stands(p.Count, p.Estimated), base)
		}
		cut = cut || r.OmittedPeerDrops > 0
	}
	if cut {
		a.truncated++
	}
}

func (a *dropsAgg) report(n int) *pb.PacketDropsReport {
	if a.span.n == 0 {
		return nil
	}
	out := &pb.PacketDrops{Lost: a.totals[0].delta(), FreedLost: a.totals[1].delta(), LeftOut: a.totals[2].delta(),
		FreedLeftOut: a.totals[3].delta(), UntrackedSockets: a.totals[4].delta(), SkippedRuns: a.totals[5].delta()}
	inPart := func(count, stands uint64) *uint64 {
		if stands == count {
			return nil
		}
		return &stands
	}
	for k, m := range a.rows {
		count := m.count.delta()
		if count == 0 {
			continue
		}
		row := &pb.PacketDropRow{Role: k.role, Freed: k.freed, Reason: k.reason, Function: k.function, Protocol: k.protocol,
			Count: count, Estimated: inPart(count, m.stands.delta()), PeerUnknown: m.unknown.delta()}
		var peers []*pb.PacketDropPeer
		listed := uint64(0)
		for p, m := range m.peers {
			if c := m[0].delta(); c > 0 {
				peers = append(peers, &pb.PacketDropPeer{Address: p.address, Port: p.port, OwnPort: p.own, Count: c, Estimated: inPart(c, m[1].delta())})
			}
		}
		row.TotalPeers = uint32(len(peers))
		row.Peers, _ = ranked(peers, n, func(x *pb.PacketDropPeer) float64 { return float64(x.Count) },
			func(x *pb.PacketDropPeer) string { return fmt.Sprint(x.Address, x.Port, x.OwnPort) })
		for _, p := range row.Peers {
			listed += p.Count
		}
		// What is freed or nobody's has no peers at all, and leaves none out.
		if !k.freed && k.role != pb.PacketDropRole_PACKET_DROP_ROLE_UNATTRIBUTED {
			row.OmittedPeerDrops = count - min(count, listed+row.PeerUnknown)
		}
		out.Rows = append(out.Rows, row)
	}
	sort.Slice(out.Rows, func(i, j int) bool {
		x, y := out.Rows[i], out.Rows[j]
		if x.Freed != y.Freed {
			return y.Freed
		}
		return cmp.Or(cmp.Compare(y.Count, x.Count), cmp.Compare(x.Role, y.Role), cmp.Compare(x.Reason, y.Reason),
			cmp.Compare(x.Function, y.Function), cmp.Compare(x.Protocol, y.Protocol)) < 0
	})
	return &pb.PacketDropsReport{Readings: a.span.n, SpanMs: a.span.ms(), Drops: out, TruncatedReadings: a.truncated}
}
