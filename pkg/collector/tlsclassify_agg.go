package collector

import (
	"cmp"
	"net"
	"slices"

	"github.com/trentas/ptop/internal/bpf"
)

// The --tls-classify aggregate (#216): each call's counts, added to its
// destination's row. Build-tag-free: tested on any OS.

// tlsClassifyMaxDestinations bounds the rows. Past it a new destination is
// folded into one TLSDestOverflow row per direction, never dropped.
const tlsClassifyMaxDestinations = 512

type tlsDestKey struct {
	kind   TLSDestKind
	family uint16
	addr   [16]byte
	port   uint16
	dir    uint32
}

type tlsDestRow struct {
	calls, inspected, skipped uint64
	counts                    [numDataClasses]uint64
}

type tlsClassAgg struct {
	rows    map[tlsDestKey]*tlsDestRow
	maxRows int
	// accepted says whether local, a connection's own endpoint, is one the
	// target listens on, for a call at ts (the kernel's monotonic clock).
	// nil reads every connection as the target's own.
	accepted func(local netEndpoint, ts uint64) bool
	garbled  uint64
}

func newTLSClassAgg(accepted func(netEndpoint, uint64) bool) *tlsClassAgg {
	return &tlsClassAgg{
		rows:     make(map[tlsDestKey]*tlsDestRow),
		maxRows:  tlsClassifyMaxDestinations,
		accepted: accepted,
	}
}

// consume classifies one ring record and zeroes it, whatever it held: when
// it returns, the record's plaintext is gone from ptop's memory.
func (a *tlsClassAgg) consume(raw []byte) {
	defer clear(raw)
	h, data, err := bpf.ParseTLSHeader(raw)
	if err != nil {
		a.garbled++
		return
	}
	a.add(h, data)
}

// add counts one call. data is the bytes the kernel copied of it.
func (a *tlsClassAgg) add(h bpf.TLSEventHeader, data []byte) {
	row := a.row(a.keyOf(h))
	row.calls++
	row.inspected += uint64(len(data))
	if h.Len > 0 && int(h.Len) > len(data) {
		row.skipped += uint64(int(h.Len) - len(data))
	}
	classifyPlaintext(data, &row.counts)
}

func (a *tlsClassAgg) keyOf(h bpf.TLSEventHeader) tlsDestKey {
	k := tlsDestKey{dir: h.Dir & 1}
	switch h.Sock {
	case bpf.TLSSockNoFD:
		k.kind = TLSDestNoFD
	case bpf.TLSSockInet:
		local := netEndpoint{family: h.Family, addr: h.LAddr, port: h.LPort}
		if a.accepted != nil && a.accepted(local, h.TsNs) {
			k.kind, k.port = TLSDestAccepted, h.LPort
			break
		}
		k.kind, k.family, k.addr, k.port = TLSDestRemote, h.Family, h.RAddr, h.RPort
	default:
		k.kind = TLSDestNotInet
	}
	return k
}

func (a *tlsClassAgg) row(k tlsDestKey) *tlsDestRow {
	if r, ok := a.rows[k]; ok {
		return r
	}
	if len(a.rows) >= a.maxRows {
		k = tlsDestKey{kind: TLSDestOverflow, dir: k.dir}
		if r, ok := a.rows[k]; ok {
			return r
		}
	}
	r := &tlsDestRow{}
	a.rows[k] = r
	return r
}

// snapshot is the aggregate as published: every row, in a fixed order.
func (a *tlsClassAgg) snapshot() TLSClassification {
	out := TLSClassification{ClassifiersVersion: TLSClassifiersVersion}
	keys := make([]tlsDestKey, 0, len(a.rows))
	for k := range a.rows {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(x, y tlsDestKey) int {
		return cmp.Or(cmp.Compare(x.kind, y.kind), cmp.Compare(x.family, y.family),
			slices.Compare(x.addr[:], y.addr[:]), cmp.Compare(x.port, y.port), cmp.Compare(x.dir, y.dir))
	})
	for _, k := range keys {
		r := a.rows[k]
		d := TLSDestination{
			Kind:           k.kind,
			Dir:            tlsDir(k.dir),
			Calls:          r.calls,
			BytesInspected: r.inspected,
			BytesSkipped:   r.skipped,
		}
		switch k.kind {
		case TLSDestRemote:
			d.Remote = formatNetAddr(endpointIP(k.family, k.addr).String(), k.port, k.family)
		case TLSDestAccepted:
			d.LocalPort = k.port
		}
		for c, n := range r.counts {
			if n > 0 {
				d.Counts = append(d.Counts, TLSClassCount{Class: DataClass(c), Count: n})
			}
		}
		out.Destinations = append(out.Destinations, d)
	}
	return out
}

func endpointIP(family uint16, addr [16]byte) net.IP {
	if family == 10 { // AF_INET6
		return net.IP(addr[:])
	}
	return net.IP(addr[:4])
}

// tlsListeners decides whether a connection was accepted on one of the
// target's listeners: #195's rule (listensOn), against a table read from
// /proc. A verdict is cached by local endpoint: every connection a listener
// accepted shares the listener's.
//
// A new local endpoint the table does not hold reads it again when the
// table predates the call, at most every minGap: a listener opened since the
// last reading would otherwise make its first callers read as peers. Inside
// minGap the verdict is the last table's, and is not cached.
type tlsListeners struct {
	read    func() []netEndpoint
	now     func() uint64 // the calls' clock: monotonic nanoseconds
	minGap  uint64
	eps     []netEndpoint
	readAt  uint64
	verdict map[netEndpoint]bool
}

const tlsListenerVerdicts = 4096

func (l *tlsListeners) refresh() {
	l.eps, l.readAt = l.read(), l.now()
	// A refusal is only as good as the table: drop them, keep what was
	// found on a listener.
	for ep, v := range l.verdict {
		if !v {
			delete(l.verdict, ep)
		}
	}
}

func (l *tlsListeners) accepted(local netEndpoint, ts uint64) bool {
	if v, ok := l.verdict[local]; ok {
		return v
	}
	if !listensOn(l.eps, local) && l.readAt < ts && l.now()-l.readAt >= l.minGap {
		l.refresh()
	}
	v := listensOn(l.eps, local)
	if v || l.readAt >= ts {
		if l.verdict == nil || len(l.verdict) >= tlsListenerVerdicts {
			l.verdict = make(map[netEndpoint]bool)
		}
		l.verdict[local] = v
	}
	return v
}
