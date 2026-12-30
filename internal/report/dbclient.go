package report

import (
	"fmt"

	pb "github.com/trentas/ptop/pkg/streampb"
)

// ─── How long the databases took to answer (#230) ───────────────────────────

// dbClientAgg differences the cumulative DbClients readings: the last less the first.
type dbClientAgg struct {
	span          span
	last          *pb.DbClients
	lost, skipped mono
	peers         map[dbPeerKey]*dbPeerAgg
	truncated     uint32
}

type dbPeerKey struct {
	address string
	port    uint32
	kind    string
}

type dbPeerAgg struct {
	last                *pb.DbClientPeer
	counts              [15]mono
	answer, unread, rtt []mono
}

func (a *dbClientAgg) add(ts int64, d *pb.DbClients) {
	base := a.span.add(ts)
	a.last = d
	if a.peers == nil {
		a.peers = map[dbPeerKey]*dbPeerAgg{}
	}
	a.lost.see(d.LostConnections, base)
	a.skipped.see(d.SkippedRuns, base)
	for _, p := range d.Peers {
		k := dbPeerKey{p.Address, p.Port, p.Kind}
		m := a.peers[k]
		if m == nil {
			m = &dbPeerAgg{}
			a.peers[k] = m
		}
		m.last = p
		for i, v := range [...]uint64{p.Connections, p.UnprovenConnections, p.OlderConnections, p.Exchanges, p.AnswerSumNs, p.UnreadSumNs, p.Estimated,
			p.Overlapped, p.Early, p.Setup, p.Failed, p.TxBytes, p.RxBytes, p.RttSamples, p.RttSumUs} {
			m.counts[i].see(v, base)
		}
		seeAll(&m.answer, p.Answer, base)
		seeAll(&m.unread, p.Unread, base)
		seeAll(&m.rtt, p.Rtt, base)
	}
	if int(d.TotalPeers) > len(d.Peers) {
		a.truncated++
	}
}

func (a *dbClientAgg) report(n int) *pb.DbClientsReport {
	if a.span.n == 0 {
		return nil
	}
	out := &pb.DbClients{LostConnections: a.lost.delta(), SkippedRuns: a.skipped.delta()}
	listed := map[dbPeerKey]bool{} // by the last reading: another's connections are gone
	for _, p := range a.last.Peers {
		listed[dbPeerKey{p.Address, p.Port, p.Kind}] = true
	}
	var peers []*pb.DbClientPeer
	for k, m := range a.peers {
		c := func(i int) uint64 { return m.counts[i].delta() }
		p := &pb.DbClientPeer{Address: k.address, Port: k.port, Kind: k.kind, DetectedBy: m.last.DetectedBy,
			Connections: c(0), UnprovenConnections: c(1), OlderConnections: c(2), Exchanges: c(3), AnswerSumNs: c(4), UnreadSumNs: c(5), Estimated: c(6),
			Overlapped: c(7), Early: c(8), Pipelined: c(8) > 0, Setup: c(9), Failed: c(10), TxBytes: c(11), RxBytes: c(12), RttSamples: c(13), RttSumUs: c(14),
			Answer: deltas(m.answer), Unread: deltas(m.unread), Rtt: deltas(m.rtt)}
		if listed[k] {
			p.Open, p.Waiting, p.LongestWaitNs = m.last.Open, m.last.Waiting, m.last.LongestWaitNs
		}
		if p.Connections+p.Exchanges+p.Failed+p.TxBytes+p.RxBytes == 0 && p.Waiting == 0 {
			continue // nothing of it in the span
		}
		peers = append(peers, p)
	}
	out.TotalPeers = uint32(len(peers))
	var rest []*pb.DbClientPeer
	out.Peers, rest = ranked(peers, n, func(x *pb.DbClientPeer) float64 { return float64(x.Exchanges) },
		func(x *pb.DbClientPeer) string { return fmt.Sprint(x.Address, x.Port, x.Kind) })
	for _, p := range rest {
		out.OmittedExchanges += p.Exchanges
	}
	return &pb.DbClientsReport{Readings: a.span.n, SpanMs: a.span.ms(), Clients: out, TruncatedReadings: a.truncated}
}
