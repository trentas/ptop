package node

import (
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/trentas/ptop/internal/bpf"
	pb "github.com/trentas/ptop/pkg/streampb"
)

// Whose a dropped packet was (#232). One with a socket has its cgroup. One without, in
// a pod's network namespace, is the pod's. In the machine's, where a pod's traffic goes
// through, a packet has nothing but its addresses, and a pod's are its own.

const (
	packetDrop  = pb.NodeEventKind_NODE_EVENT_KIND_PACKET_DROP
	packetFreed = pb.NodeEventKind_NODE_EVENT_KIND_PACKET_FREED
)

// podAddrs is which pod has an address.
type podAddrs struct {
	enter func([]netnsAt, func(netnsAt, netView, error)) error
	by    map[netip.Addr][]addrClaim // the newest first
	at    time.Duration              // the last reading, since the boot
	next  time.Duration              // no other before, but for an answer
}

// addrClaim is a cgroup whose processes were in a namespace with the address: one that
// began at started, and was there at seen.
type addrClaim struct {
	cgroup        uint64 // 0: of more than one workload's
	started, seen time.Duration
}

const (
	addrClaims = 2           // of an address: a new pod can be given a gone one's
	addrKept   = time.Minute // past its last reading
	addrShare  = 100         // of the time, what the readings take at most: 1%
)

// of is the cgroup that had the address, 0 where none is known to.
func (p *podAddrs) of(a netip.Addr, at time.Duration) (cgroup uint64, ok bool) {
	for _, c := range p.by[a] {
		if c.started <= at && at <= c.seen {
			return c.cgroup, true
		}
	}
	return 0, false
}

// read asks each network namespace for its addresses.
func (p *podAddrs) read(o *owners) {
	began := time.Now()
	list, err := o.namespaces()
	if err != nil {
		return
	}
	o.mu.Lock()
	now := o.sinceBoot()
	started := map[uint32]time.Duration{}
	for ino, c := range o.netns {
		started[ino] = c.started
	}
	o.mu.Unlock()
	read := map[netip.Addr]addrClaim{}
	_ = p.enter(list[1:], func(n netnsAt, v netView, err error) {
		if err != nil {
			return
		}
		_ = v.addresses(func(a netip.Addr) {
			if a.IsLoopback() || a.IsLinkLocalUnicast() {
				return // every namespace has these
			}
			c := addrClaim{n.owner.CgroupId, started[n.ino], now}
			if was, ok := read[a]; ok && was.cgroup != c.cgroup {
				c.cgroup, c.started = 0, min(c.started, was.started)
			}
			read[a] = c
		})
	})
	if p.by == nil {
		p.by = map[netip.Addr][]addrClaim{}
	}
	for a, c := range read {
		if was := p.by[a]; len(was) > 0 && was[0].cgroup == c.cgroup {
			was[0].seen, was[0].started = now, min(was[0].started, c.started)
			continue
		}
		p.by[a] = append([]addrClaim{c}, p.by[a][:min(len(p.by[a]), addrClaims-1)]...)
	}
	for a, cs := range p.by {
		if cs = slices.DeleteFunc(cs, func(c addrClaim) bool { return now-c.seen > addrKept }); len(cs) == 0 {
			delete(p.by, a)
		} else {
			p.by[a] = cs
		}
	}
	p.at, p.next = now, now+addrShare*time.Since(began)
}

// packetOf is the cgroup of the workload whose a dropped packet was, 0 where it cannot
// be told. now has the addresses read again if they have to be, whatever it takes.
func (r *Recorder) packetOf(a *bpf.NodeAggregate, now bool) uint64 {
	o, d := r.owners, &a.Drop
	root, _ := inode(o.root)
	if a.CgroupID != 0 && a.CgroupID != root {
		return a.CgroupID
	}
	o.mu.Lock()
	machineNetns, addrs := o.machineNetns, o.machineAddrs
	o.mu.Unlock()
	if d.Netns == 0 || machineNetns == 0 {
		return 0
	}
	if d.Netns != machineNetns { // the kernel's own sockets there are in the root cgroup
		return o.inNetns(d.Netns, a.First)
	}
	switch {
	case a.CgroupID != 0:
		return root
	case a.Kind == bpf.NodePacketFreed || d.EndsLeft:
		return 0
	case !isIP(d.Protocol):
		return root
	case !d.From.IsValid():
		return 0
	}
	own := func(at netip.Addr) bool { return at.IsLoopback() || slices.Contains(addrs, at) }
	if own(d.From) {
		return root
	}
	pod := func() (uint64, bool) {
		if id, ok := r.addresses.of(d.From, a.First); ok {
			return id, true
		}
		if own(d.To) || d.ToMany {
			return root, true
		}
		return r.addresses.of(d.To, a.First)
	}
	id, ok := pod()
	// The sender can be a pod not known yet, whoever it was for. A reading after the
	// packet has all there is to know.
	if (!ok || id == root) && r.addresses.at <= a.First && (now || o.sinceBoot() >= r.addresses.next) {
		r.addresses.read(o)
		id, _ = pod()
	}
	return id
}

func isIP(protocol uint16) bool { return protocol == 0x0800 || protocol == 0x86DD }

// dropped is a dropped packet's count on the wire.
func dropped(d bpf.NodeDropCount) *pb.NodePacketDrop {
	out := &pb.NodePacketDrop{
		Reason: utf8(d.Reason), Function: utf8(d.Function), Received: d.Received, Port: uint32(d.Port), EndsOmitted: d.EndsLeft,
		Protocol: map[uint16]string{0: "", 0x0800: "ipv4", 0x86DD: "ipv6", 0x0806: "arp"}[d.Protocol],
	}
	switch {
	case isIP(d.Protocol) && (d.From.IsValid() || d.EndsLeft && d.Transport != 0):
		out.Protocol = protoName(d.Transport)
	case out.Protocol == "" && d.Protocol != 0:
		out.Protocol = fmt.Sprintf("%#04x", d.Protocol)
	}
	if d.From.IsValid() {
		out.From, out.To = d.From.String(), d.To.String()
	}
	return out
}
