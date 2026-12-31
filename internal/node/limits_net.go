package node

import (
	"cmp"
	"encoding/binary"
	"errors"
	"io/fs"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	pb "github.com/trentas/ptop/pkg/streampb"
)

// The ceilings that network namespaces have (#231), each read from inside.

// namespaces are the network namespaces with a process in them: the machine's
// first, and then by number.
func (o *owners) namespaces() (out []netnsAt, err error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.machineNetns == 0 { // watchAddrs tells it where failures are recorded
		if o.machineNetns, _, err = o.netnsOf(1); err != nil {
			return nil, err
		}
	}
	unresolved := &pb.NodeOwner{Attribution: pb.NodeAttribution_NODE_ATTRIBUTION_UNRESOLVED}
	if o.root != "" {
		o.scanNetns()
		for ino, c := range o.netns {
			n := netnsAt{ino, c.pid, unresolved} // more than one workload's
			if k := o.byID[c.cgroup]; k != nil {
				n.owner = k.owner
			}
			out = append(out, n)
		}
	}
	slices.SortFunc(out, func(a, b netnsAt) int { return cmp.Compare(a.ino, b.ino) })
	return append([]netnsAt{{o.machineNetns, 1, machine}}, out...), nil
}

// destination is what a local port is taken for: the kernel can give it to a
// connection to another one.
type destination struct {
	from netip.Addr
	to   netip.AddrPort
}

type portsHeld struct {
	n, over uint64 // over: of n, in TIME_WAIT
	by      map[uint64]uint64
}

// neighTable is one family's neighbour table, as a network namespace has it.
type neighTable struct {
	in             netnsAt
	family         string // "ipv4", "ipv6"
	row            *pb.NodeLimit
	entries        uint64 // of the table, and of every namespace that shares it
	exempt, others uint64 // the namespace's own
}

func (l *limitReader) namespaces(of []pb.NodeLimitResource, w *wanted) map[pb.NodeLimitResource]*limitReading {
	out := readingsOf(of)
	every := func(format string, args ...any) {
		for _, into := range out {
			into.gap(format, args...)
		}
	}
	list, err := l.owners.namespaces()
	if err != nil {
		every("%s: which network namespace is the machine's", errnoOf(err))
		return out
	}
	if l.owners.root == "" {
		every("the cgroup hierarchy cannot be read, and the workloads' network namespaces are found by it")
	}
	neigh, tracks := out[neighbours], out[conntrack]
	if neigh == nil && w != nil {
		list = slices.DeleteFunc(list, func(n netnsAt) bool { return !w.in(n.ino) })
	}
	if neigh != nil && l.neighNetns == nil {
		list = append(list, netnsAt{})
	}
	var tables []*neighTable
	refused := map[string]int{}
	err = l.enter(list, func(n netnsAt, v netView, err error) {
		if n.pid == 0 {
			if err == nil {
				_, err = v.read(neighStat["ipv4"])
				if its := err == nil; its || errors.Is(err, fs.ErrNotExist) {
					l.neighNetns = &its
				}
			}
			return
		}
		if err != nil {
			if !ended(err) {
				refused[errnoOf(err)]++
			}
			return
		}
		if neigh != nil { // the entries of all of them can be in one table
			tables = append(tables, readNeighbours(n, v, neigh)...)
		}
		if !w.in(n.ino) {
			return
		}
		if tracks != nil {
			readConntrack(n, v, tracks)
		}
		l.readSockets(n, v, w, out[ports], out[acceptQueue])
	})
	if err != nil {
		every("%s: the network namespaces", errnoOf(err))
	}
	for why, k := range refused {
		every("%s: %d network namespaces could not be entered", why, k)
	}
	if tracks != nil && len(tracks.rows) == 0 && len(tracks.gaps) == 0 {
		tracks.gap("nf_conntrack is not loaded: the kernel tracks no connection")
	}
	if neigh != nil {
		l.settleNeighbours(tables, w, neigh)
	}
	return out
}

// readConntrack reads one namespace's connection tracking. The maximum is the
// machine's, and each namespace's count is held to it alone.
func readConntrack(n netnsAt, v netView, into *limitReading) {
	b, err := v.read("sys/net/netfilter/nf_conntrack_count")
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	row := &pb.NodeLimit{Scope: scopeNetns, NetworkNamespace: n.ino, Owner: n.owner, CeilingFrom: "net.netfilter.nf_conntrack_max"}
	level, err := figure(b, err, 0)
	put(row, &row.Level, level, err, "nf_conntrack_count")
	b, err = v.read("sys/net/netfilter/nf_conntrack_max")
	most, err := figure(b, err, 0)
	put(row, &row.Ceiling, most, err, "nf_conntrack_max")
	if err == nil && most == 0 { // before 7.0 it could be, and was no ceiling
		row.Ceiling = nil
	}
	var sums map[string]uint64
	b, err = v.read("thread-self/net/stat/nf_conntrack")
	if err == nil {
		sums = statSums(string(b))
	} else { // it is there with CONFIG_NF_CONNTRACK_PROCFS alone
		sums = map[string]uint64{}
		err = v.conntrack(func(b []byte) { addConntrackStats(b, sums) })
	}
	if err != nil {
		into.gap("%s: what the kernel counted at the maximum, in some network namespaces", errnoOf(err))
	}
	for _, c := range []string{"drop", "early_drop", "insert_failed"} {
		if n, ok := sums[c]; ok {
			row.Counters = append(row.Counters, &pb.NodeLimitCounter{Name: c, Value: n})
		}
	}
	into.rows = append(into.rows, row)
}

// addConntrackStats adds one CPU's counters, as ctnetlink has them: a struct
// nfgenmsg and attributes, whose numbers are big-endian.
func addConntrackStats(b []byte, to map[string]uint64) {
	const genMsg = 4
	if len(b) < genMsg {
		return
	}
	attributes(b[genMsg:], func(typ uint16, v []byte) {
		name := map[uint16]string{9: "insert_failed", 10: "drop", 11: "early_drop"}[typ] // CTA_STATS_*
		if name != "" && len(v) >= 4 {
			to[name] += uint64(binary.BigEndian.Uint32(v))
		}
	})
}

// statSums reads a file of /proc/net/stat: a line of names, and then the numbers of
// each CPU, in hex. "entries" is the table's, the same on every line.
func statSums(text string) map[string]uint64 {
	out := map[string]uint64{}
	var names []string
	for line := range strings.Lines(text) {
		f := strings.Fields(line)
		if names == nil {
			names = f
			continue
		}
		for i, s := range f[:min(len(f), len(names))] {
			n, err := strconv.ParseUint(s, 16, 64)
			switch {
			case err != nil:
			case names[i] == "entries":
				out["entries"] = n
			default:
				out[names[i]] += n
			}
		}
	}
	return out
}

var neighStat = map[string]string{"ipv4": "thread-self/net/stat/arp_cache", "ipv6": "thread-self/net/stat/ndisc_cache"}

func readNeighbours(n netnsAt, v netView, into *limitReading) (out []*neighTable) {
	for _, f := range []struct {
		name   string
		family uint8
	}{{"ipv4", 2}, {"ipv6", 10}} {
		t := &neighTable{in: n, family: f.name}
		err := v.neighbours(f.family, func(k neighbour) {
			if k.exempt() {
				t.exempt++
			} else {
				t.others++
			}
		})
		if err != nil {
			into.gap("%s: the neighbours of some network namespaces, which are in the level if they are permanent", errnoOf(err))
		}
		out = append(out, t)
		b, err := v.read(neighStat[f.name])
		if errors.Is(err, fs.ErrNotExist) {
			continue // another namespace's table has them, or there is no IPv6
		}
		from := "net." + f.name + ".neigh.default.gc_thresh3"
		t.row = &pb.NodeLimit{CeilingFrom: from}
		if sums := statSums(string(b)); err == nil {
			t.entries = sums["entries"]
			t.row.Level = &t.entries
			t.row.Counters = []*pb.NodeLimitCounter{{Name: "table_fulls", Value: sums["table_fulls"]}}
		} else {
			unread(t.row, err, "the table's entries")
		}
		b, err = v.read("sys/" + strings.ReplaceAll(from, ".", "/"))
		most, err := figure(b, err, 0)
		put(t.row, &t.row.Ceiling, most, err, from)
	}
	return out
}

// settleNeighbours makes the rows of the tables: one for each namespace that has its
// own, or the machine's, which has the entries of them all.
func (l *limitReader) settleNeighbours(tables []*neighTable, w *wanted, into *limitReading) {
	if l.neighNetns == nil {
		into.gap("whether each network namespace has a table of its own is not known")
		return
	}
	for _, t := range tables {
		if t.row == nil {
			continue
		}
		t.row.Scope, t.row.Owner = scopeNode, machine
		if exempt := t.exempt; *l.neighNetns {
			if !w.in(t.in.ino) {
				continue
			}
			t.row.Scope, t.row.Owner, t.row.NetworkNamespace = scopeNetns, t.in.owner, t.in.ino
			t.entries -= min(exempt, t.entries)
		} else {
			held := tallyBy{}
			exempt = 0
			for _, of := range tables {
				if of.family == t.family {
					exempt += of.exempt
					held.add(of.in.owner, of.others)
				}
			}
			held.consume(t.row)
			t.entries -= min(exempt, t.entries)
		}
		into.rows = append(into.rows, t.row)
	}
}

// readSockets reads one namespace's TCP sockets: the ports its connections hold, by
// where they go, and what waits for its listeners' accept().
func (l *limitReader) readSockets(n netnsAt, v netView, w *wanted, held, queues *limitReading) {
	var states uint32
	low, high, usable, rangeErr := uint16(0), uint16(0), uint64(0), error(nil)
	if held != nil {
		states = connected
		low, high, usable, rangeErr = portRange(v)
	}
	if queues != nil {
		states |= 1 << tcpListen
	}
	if states == 0 {
		return
	}
	to := map[destination]*portsHeld{}
	uncounted := 0
	err := v.sockets(states, func(s tcpSocket) {
		if s.state == tcpListen {
			owner := l.owners.of(s.cgroup)
			if !w.owns(owner) {
				return
			}
			level, most := uint64(s.queued), uint64(s.most)+1
			queues.rows = append(queues.rows, &pb.NodeLimit{
				Scope: pb.NodeLimitScope_NODE_LIMIT_SCOPE_SOCKET, NetworkNamespace: n.ino, Owner: owner,
				Level: &level, Ceiling: &most, CeilingFrom: "the listen() backlog, net.core.somaxconn at most",
				Local: s.local.String(),
			})
			return
		}
		// With no range every port counts, and the row has no ceiling.
		if p := s.local.Port(); rangeErr == nil && (p < low || p > high) {
			return
		}
		d := destination{s.local.Addr(), s.remote}
		h := to[d]
		if h == nil {
			if len(to) == maxDestinations {
				uncounted++
				return
			}
			h = &portsHeld{by: map[uint64]uint64{}}
			to[d] = h
		}
		if h.n++; s.cgroup == 0 && (s.state == tcpTimeWait || s.state == tcpFinWait2) {
			h.over++
		} else {
			h.by[s.cgroup]++
		}
	})
	if err != nil {
		why := "the TCP sockets of some network namespaces"
		if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.EOPNOTSUPP) {
			why = "the TCP sockets: this kernel has no tcp_diag, or could not load it"
		}
		for _, into := range []*limitReading{held, queues} {
			if into != nil {
				into.gap("%s: %s", errnoOf(err), why)
			}
		}
	}
	if held == nil {
		return
	}
	if uncounted > 0 {
		held.gap("a network namespace has over %d destinations: %d connections to others are not counted", maxDestinations, uncounted)
	}
	// Most have a connection or two. The first ones are all an answer can have.
	all := make([]destination, 0, len(to))
	for d := range to {
		all = append(all, d)
	}
	slices.SortFunc(all, func(a, b destination) int {
		return cmp.Or(cmp.Compare(to[b].n, to[a].n), a.from.Compare(b.from), a.to.Compare(b.to))
	})
	kept := all[:min(len(all), maxTopLimits)]
	held.cut += uint64(len(all) - len(kept))
	for _, d := range kept {
		h := to[d]
		row := &pb.NodeLimit{
			Scope: pb.NodeLimitScope_NODE_LIMIT_SCOPE_DESTINATION, NetworkNamespace: n.ino, Owner: n.owner,
			Level: &h.n, TimeWait: &h.over, CeilingFrom: "net.ipv4.ip_local_port_range, without ip_local_reserved_ports",
			Local: d.from.String(), Remote: d.to.String(),
		}
		put(row, &row.Ceiling, usable, rangeErr, "ip_local_port_range")
		by := tallyBy{}
		for cgroup, k := range h.by {
			by.add(l.owners.of(cgroup), k)
		}
		by.consume(row)
		held.rows = append(held.rows, row)
	}
}

// portRange is what the kernel picks a connection's local port from, and how many
// of those it may use.
func portRange(v netView) (low, high uint16, usable uint64, err error) {
	b, err := v.read("sys/net/ipv4/ip_local_port_range")
	from, err1 := figure(b, err, 0)
	to, err2 := figure(b, err, 1)
	if err := cmp.Or(err1, err2); err != nil {
		return 0, 0, 0, err
	}
	if from > to || to > 65535 {
		return 0, 0, 0, errors.New("no range")
	}
	low, high = uint16(from), uint16(to)
	b, err = v.read("sys/net/ipv4/ip_local_reserved_ports")
	if err != nil {
		return 0, 0, 0, err
	}
	return low, high, to - from + 1 - reservedIn(string(b), from, to), nil
}

// reservedIn counts the ports of a list like "8080,9148-9150" in a range. The
// kernel writes it sorted, with nothing twice.
func reservedIn(list string, from, to uint64) (n uint64) {
	for part := range strings.SplitSeq(strings.TrimSpace(list), ",") {
		first, last, ranged := strings.Cut(part, "-")
		if !ranged {
			last = first
		}
		a, err1 := strconv.ParseUint(first, 10, 16)
		b, err2 := strconv.ParseUint(last, 10, 16)
		if a, b = max(a, from), min(b, to); err1 == nil && err2 == nil && a <= b {
			n += b - a + 1
		}
	}
	return n
}

// connected is the states of a socket that holds a local port to somewhere: not
// CLOSE, LISTEN, nor a handshake with a listener, whose port is the listener's.
const connected = 1<<1 | 1<<2 | 1<<4 | 1<<tcpFinWait2 | 1<<tcpTimeWait | 1<<8 | 1<<9 | 1<<11

const (
	inetDiagMsg    = 72 // struct inet_diag_msg
	inetDiagInfo   = 2  // INET_DIAG_INFO: struct tcp_info
	inetDiagCgroup = 21 // INET_DIAG_CGROUP_ID
	ndMsg          = 12 // struct ndmsg
	ndaFlagsExt    = 15 // NDA_FLAGS_EXT
)

// parseSocket reads a struct inet_diag_msg and its attributes.
func parseSocket(b []byte) (s tcpSocket, ok bool) {
	if len(b) < inetDiagMsg {
		return s, false
	}
	addr := func(at []byte) netip.Addr {
		if b[0] == 2 { // AF_INET
			return netip.AddrFrom4([4]byte(at))
		}
		return netip.AddrFrom16([16]byte(at)).Unmap() // an IPv6 socket can speak IPv4
	}
	s = tcpSocket{
		state:  b[1],
		local:  netip.AddrPortFrom(addr(b[8:]), binary.BigEndian.Uint16(b[4:])),
		remote: netip.AddrPortFrom(addr(b[24:]), binary.BigEndian.Uint16(b[6:])),
		queued: binary.NativeEndian.Uint32(b[56:]), most: binary.NativeEndian.Uint32(b[60:]),
		cookie: binary.NativeEndian.Uint64(b[44:]),
	}
	attributes(b[inetDiagMsg:], func(typ uint16, v []byte) {
		if typ == inetDiagCgroup && len(v) >= 8 {
			s.cgroup = binary.NativeEndian.Uint64(v)
		}
		if typ == inetDiagInfo && len(v) >= 128 { // up to tcpi_bytes_acked, which is in it since 4.1
			s.rtt = time.Duration(binary.NativeEndian.Uint32(v[68:])) * time.Microsecond
			s.acked = binary.NativeEndian.Uint64(v[120:])
		}
	})
	return s, true
}

// tcpSockets is how many TCP sockets a namespace has, by its sockstat or sockstat6:
// the ones in use, and those in TIME_WAIT.
func tcpSockets(sockstat string) (n uint64) {
	for line := range strings.Lines(sockstat) {
		f := strings.Fields(line)
		if len(f) == 0 || f[0] != "TCP:" && f[0] != "TCP6:" {
			continue
		}
		for i := 1; i+1 < len(f); i += 2 {
			if f[i] == "inuse" || f[i] == "tw" {
				k, _ := strconv.ParseUint(f[i+1], 10, 64)
				n += k
			}
		}
	}
	return n
}

// parseNeighbour reads a struct ndmsg and its attributes.
func parseNeighbour(b []byte) (n neighbour, ok bool) {
	if len(b) < ndMsg {
		return n, false
	}
	n = neighbour{state: binary.NativeEndian.Uint16(b[8:]), flags: b[10]}
	attributes(b[ndMsg:], func(typ uint16, v []byte) {
		if typ == ndaFlagsExt && len(v) >= 4 {
			n.ext = binary.NativeEndian.Uint32(v)
		}
	})
	return n, true
}

// eachReply calls f with the body of each message of a dump's answer. done: it was
// the last.
func eachReply(b []byte, f func(body []byte)) (done bool, err error) {
	const failed, last = 2, 3 // NLMSG_ERROR, NLMSG_DONE
	for len(b) >= nlmsgHeader {
		n := int(binary.NativeEndian.Uint32(b))
		if n < nlmsgHeader || n > len(b) {
			return true, errors.New("a cut answer")
		}
		body := b[nlmsgHeader:n]
		switch binary.NativeEndian.Uint16(b[4:]) {
		case failed, last: // both begin with an errno, or 0
			if len(body) >= 4 {
				if no := int32(binary.NativeEndian.Uint32(body)); no < 0 {
					return true, syscall.Errno(-no)
				}
			}
			return true, nil
		default:
			f(body)
		}
		b = b[min(len(b), (n+3)&^3):]
	}
	return false, nil
}
