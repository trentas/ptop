package node

import (
	"cmp"
	"encoding/binary"
	"errors"
	"io/fs"
	"net/netip"
	"slices"
	"strconv"

	pb "github.com/trentas/ptop/pkg/streampb"
)

// Who has the connections the machine's network namespace tracks (#231). The table has
// no cgroup in it, and the traffic of every pod can go through it. It has the addresses
// of both ends, and a pod's are its own.

// flow is a connection in the table, by its two directions: who opened it and what it
// asked for, and who answers and to whom, after any translation.
type flow struct {
	proto        uint8
	from, to     netip.AddrPort
	server, back netip.AddrPort
}

const tcpProto = 6

// parseFlow reads a struct nfgenmsg and its attributes.
func parseFlow(b []byte) (f flow, ok bool) {
	const genMsg = 4
	if len(b) < genMsg {
		return f, false
	}
	attributes(b[genMsg:], func(typ uint16, v []byte) {
		switch typ {
		case 1: // CTA_TUPLE_ORIG
			f.from, f.to, f.proto = parseTuple(v)
		case 2: // CTA_TUPLE_REPLY
			f.server, f.back, _ = parseTuple(v)
		}
	})
	return f, f.from.IsValid() && f.server.IsValid()
}

func parseTuple(b []byte) (src, dst netip.AddrPort, proto uint8) {
	var from, to netip.Addr
	var sport, dport uint16
	attributes(b, func(typ uint16, v []byte) {
		switch typ {
		case 1: // CTA_TUPLE_IP
			attributes(v, func(typ uint16, v []byte) {
				a, ok := netip.AddrFromSlice(v)
				switch {
				case !ok:
				case typ == 1 || typ == 3: // CTA_IP_V4_SRC, CTA_IP_V6_SRC
					from = a
				case typ == 2 || typ == 4:
					to = a
				}
			})
		case 2: // CTA_TUPLE_PROTO
			attributes(v, func(typ uint16, v []byte) {
				switch {
				case typ == 1 && len(v) >= 1:
					proto = v[0]
				case typ == 2 && len(v) >= 2:
					sport = binary.BigEndian.Uint16(v)
				case typ == 3 && len(v) >= 2:
					dport = binary.BigEndian.Uint16(v)
				}
			})
		}
	})
	return netip.AddrPortFrom(from, sport), netip.AddrPortFrom(to, dport), proto
}

const ifaMsg = 8 // struct ifaddrmsg

// parseAddress reads a struct ifaddrmsg and its attributes.
func parseAddress(b []byte) (a netip.Addr, ok bool) {
	if len(b) < ifaMsg {
		return a, false
	}
	var local bool
	attributes(b[ifaMsg:], func(typ uint16, v []byte) {
		if typ == 2 || typ == 1 && !local { // IFA_LOCAL is the interface's own where there is an IFA_ADDRESS too
			if got, valid := netip.AddrFromSlice(v); valid {
				a, ok, local = got, true, typ == 2
			}
		}
	})
	return a, ok
}

// ends is a connected socket, as its own side sees it.
type ends struct{ local, remote netip.AddrPort }

type trackedTo struct {
	proto uint8
	to    netip.AddrPort
}

// holder is what one workload has in the table.
type holder struct {
	c      *pb.NodeLimitConsumer
	opened uint64
	to     map[trackedTo]uint64
}

// whoTracks fills in who has the connections of the machine's own table. The others are
// each one workload's, which is the row's owner. It walks the table, so it is not for
// every look of a trigger.
func (l *limitReader) whoTracks(into *limitReading) {
	list, err := l.owners.namespaces()
	if err != nil {
		return // the rows were read by it, and it is their gap
	}
	at := slices.IndexFunc(into.rows, func(r *pb.NodeLimit) bool { return r.NetworkNamespace == list[0].ino && r.GetLevel() > 0 })
	if at < 0 {
		return
	}
	var (
		whose = map[netip.Addr]*pb.NodeOwner{}
		held  = map[string]*holder{}
		keys  = map[*pb.NodeOwner]string{}
		seen  int // destinations
		blind int
	)
	unresolved := &pb.NodeOwner{Attribution: pb.NodeAttribution_NODE_ATTRIBUTION_UNRESOLVED}
	add := func(o *pb.NodeOwner, f flow, opened bool) {
		key, ok := keys[o]
		if !ok {
			var w *pb.NodeOwner
			key, w = workloadOf(o)
			keys[o] = key
			if held[key] == nil {
				held[key] = &holder{c: &pb.NodeLimitConsumer{Owner: w}, to: map[trackedTo]uint64{}}
			}
		}
		h := held[key]
		if h.c.Count++; !opened {
			return
		}
		h.opened++
		to := trackedTo{f.proto, f.to}
		if h.to[to] == 0 {
			if seen++; seen > maxDestinations {
				return
			}
		}
		h.to[to]++
	}
	err = l.enter(append(slices.Clone(list[1:]), list[0]), func(n netnsAt, v netView, err error) {
		if n.ino != list[0].ino {
			if err == nil {
				err = v.addresses(func(a netip.Addr) {
					if a.IsLoopback() || a.IsLinkLocalUnicast() {
						return // every namespace has these
					}
					if was, ok := whose[a]; ok && was != n.owner {
						whose[a] = unresolved
						return
					}
					whose[a] = n.owner
				})
			}
			if err != nil && !ended(err) {
				blind++
			}
			return
		}
		if err == nil {
			err = v.addresses(func(a netip.Addr) { whose[a] = machine })
		}
		// Its own end of a TCP connection has a socket, and the socket a cgroup.
		sockets := map[ends]uint64{}
		if err == nil {
			if err := v.sockets(connected, func(s tcpSocket) {
				if s.cgroup != 0 {
					sockets[ends{s.local, s.remote}] = s.cgroup
				}
			}); err != nil {
				into.gap("%s: which of the machine's own processes have tracked connections", errnoOf(err))
			}
		}
		place := func(f flow, local, remote netip.AddrPort) *pb.NodeOwner {
			o := whose[local.Addr()]
			if local.Addr().IsLoopback() {
				o = machine
			}
			if o == machine && f.proto == tcpProto {
				if cgroup := sockets[ends{local, remote}]; cgroup != 0 {
					return l.owners.of(cgroup)
				}
			}
			return o
		}
		if err == nil {
			err = v.tracked(func(f flow) {
				if o := place(f, f.from, f.to); o != nil {
					add(o, f, true)
				} else if o := place(f, f.server, f.back); o != nil {
					add(o, f, false)
				} else {
					add(unresolved, f, false)
				}
			})
		}
		if err != nil {
			why := errnoOf(err)
			if errors.Is(err, fs.ErrNotExist) {
				why = "ENOENT"
			}
			into.gap("%s: who has the connections the machine tracks", why)
			clear(held)
		}
	})
	if err != nil {
		into.gap("%s: who has the connections the machine tracks", errnoOf(err))
		return
	}
	if blind > 0 {
		into.gap("the addresses of %d network namespaces could not be read: what they track is not told as theirs", blind)
	}
	by := tallyBy{}
	for key, h := range held {
		h.c.Opened = &h.opened
		if seen <= maxDestinations {
			var most trackedTo
			for to, n := range h.to {
				if n > h.c.RemoteCount || n == h.c.RemoteCount && cmp.Or(to.to.Compare(most.to), cmp.Compare(to.proto, most.proto)) < 0 {
					most, h.c.RemoteCount = to, n
				}
			}
			if h.c.RemoteCount > 0 {
				h.c.Remote = most.to.String() + "/" + protoName(most.proto)
			}
		}
		by[key] = h.c
	}
	by.consume(into.rows[at])
}

func protoName(p uint8) string {
	switch p {
	case 1:
		return "icmp"
	case tcpProto:
		return "tcp"
	case 17:
		return "udp"
	case 58:
		return "icmpv6"
	case 132:
		return "sctp"
	}
	return strconv.Itoa(int(p))
}
