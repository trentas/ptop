package bpf

import (
	"bufio"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cilium/ebpf/btf"
)

// The packets the kernel threw away (#232), as programs/nodedrop.bpf.c counts them.
// Build-tag-free: internal/node reads it in both builds.

// NodeDropCount is of a NodePacketDrop or a NodePacketFreed.
type NodeDropCount struct {
	Reason    string // the kernel's name for it, or its number
	Function  string // the kernel's, that dropped it. "": not known
	Netns     uint32 // the packet's socket's, or its interface's; 0: it had neither
	Protocol  uint16 // an ETH_P_; 0: of no network, as a unix socket's
	Transport uint8  // an IPPROTO_, of an IP packet
	Received  bool   // it had come in by an interface
	ToMany    bool   // a broadcast, a multicast, or a frame for another machine
	// From, To and Port, the one it was for, are of an IP packet whose header was read.
	// EndsLeft: they had no room.
	From, To  netip.Addr
	Port      uint16
	EndsLeft  bool
	Estimated uint64 // for how many the count stands
}

const (
	nodeDropReceived = 1
	nodeDropNoEnds   = 2
	nodeDropToMany   = 4

	// nodeDropTripNs is what a packet pays past the timed mean of the program, as
	// nodeSyscallTripNs.
	nodeDropTripNs = 8

	nodeDropsWithout = "no dropped packet is seen"
)

// These mirror struct drop_key and struct drop_val.
type nodeDropKey struct {
	CgroupID, Location  uint64
	Slot, Netns, Reason uint32
	Protocol            uint16
	Transport, Flags    uint8
	From, To            [16]byte
	Port, Kind          uint16
	_                   uint32
}
type nodeDropVal struct{ Count, Stands, First, Last uint64 }

func (k nodeDropKey) aggregate(v nodeDropVal, every time.Duration, reason func(uint32) string, function func(uint64) string) NodeAggregate {
	a := NodeAggregate{
		Interval: time.Duration(k.Slot) * every, Kind: NodePacketDrop + NodeKind(k.Kind), CgroupID: k.CgroupID,
		Count: v.Count, First: time.Duration(v.First), Last: time.Duration(v.Last),
		Drop: NodeDropCount{
			Reason: reason(k.Reason), Function: function(k.Location), Netns: k.Netns, Protocol: k.Protocol, Transport: k.Transport,
			Received: k.Flags&nodeDropReceived != 0, ToMany: k.Flags&nodeDropToMany != 0, EndsLeft: k.Flags&nodeDropNoEnds != 0,
			Port: k.Port, Estimated: v.Stands,
		},
	}
	if zero := ([16]byte{}); k.From != zero || k.To != zero {
		a.Drop.From, a.Drop.To = netip.AddrFrom16(k.From).Unmap(), netip.AddrFrom16(k.To).Unmap()
	}
	return a
}

// dropReasons are the kernel's names for why it drops a packet, by number. They are
// read from its BTF: the numbers move from one version to the next.
type dropReasons struct {
	mu     sync.Mutex // a trigger is armed while the counts are read
	names  map[uint32]string
	module func(string) (*btf.Spec, error)
	asked  map[uint32]bool // the subsystems whose module was looked for
}

// A subsystem numbers its own reasons, from its number in the high half. Its enum is in
// its module, or in the kernel where it is built in.
var dropSubsystems = []struct {
	module string // "": always the kernel's
	enums  []string
}{
	{"mac80211", []string{"mac80211_drop_reason", "___mac80211_drop_reason"}},
	{"openvswitch", []string{"ovs_drop_reason"}},
	{"", []string{"qdisc_drop_reason"}},
}

func readDropReasons(spec *btf.Spec, module func(string) (*btf.Spec, error)) *dropReasons {
	d := &dropReasons{names: map[uint32]string{}, module: module, asked: map[uint32]bool{}}
	d.read(spec, "skb_drop_reason", func(v uint32) bool { return v>>16 == 0 })
	for _, s := range dropSubsystems {
		for _, e := range s.enums {
			d.read(spec, e, ofSubsystem)
		}
	}
	return d
}

func ofSubsystem(v uint32) bool { return v>>16 != 0 }

func (d *dropReasons) read(spec *btf.Spec, enum string, ok func(uint32) bool) {
	var e *btf.Enum
	if spec == nil || spec.TypeByName(enum, &e) != nil {
		return
	}
	for _, v := range e.Values {
		n := uint32(v.Value)
		name := strings.TrimPrefix(v.Name, "SKB_DROP_REASON_")
		if name == "MAX" || strings.HasPrefix(name, "_") || !ok(n) {
			continue
		}
		if _, had := d.names[n]; !had {
			d.names[n] = strings.ToLower(name)
		}
	}
}

// number is the kernel's for a reason, and all ones where it does not have it.
func (d *dropReasons) number(name string) uint32 {
	for n, is := range d.names {
		if is == name {
			return n
		}
	}
	return ^uint32(0)
}

// has reports whether the kernel drops a packet for a reason of this name, or one it
// has no name for, of this number.
func (d *dropReasons) has(name string) bool {
	if n, err := strconv.ParseUint(name, 0, 32); err == nil {
		return d.name(uint32(n)) == name
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.number(name) == ^uint32(0) {
		d.readModules()
	}
	return d.number(name) != ^uint32(0)
}

// readModules reads the reasons of the subsystems that are modules, as far as they are
// loaded.
func (d *dropReasons) readModules() {
	if d.module == nil {
		return
	}
	for _, s := range dropSubsystems {
		if s.module == "" {
			continue
		}
		if spec, err := d.module(s.module); err == nil {
			for _, e := range s.enums {
				d.read(spec, e, ofSubsystem)
			}
		}
	}
}

func (d *dropReasons) name(n uint32) string {
	d.mu.Lock()
	defer d.mu.Unlock()
	if name, ok := d.names[n]; ok {
		return name
	}
	if sub := n >> 16; sub == 0 {
		return strconv.Itoa(int(n))
	} else if !d.asked[sub] {
		d.asked[sub] = true
		d.readModules()
		if name, ok := d.names[n]; ok {
			return name
		}
	}
	return fmt.Sprintf("%#x", n)
}

// kernelText names the functions of the kernel that addresses are in.
type kernelText struct {
	open  func() (io.ReadCloser, error)
	names map[uint64]string
}

// hidden reports whether the kernel shows ptop no addresses.
func (t *kernelText) hidden() bool {
	f, err := t.open()
	if err != nil {
		return true
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		// A per-CPU symbol is at 0 in the kernels where they come first.
		if at, kind, _, ok := symbolLine(sc.Text()); ok && (kind == 't' || kind == 'T') {
			return at == 0
		}
	}
	return true
}

func symbolLine(line string) (at uint64, kind byte, name string, ok bool) {
	addr, rest, ok := strings.Cut(line, " ")
	if !ok || len(rest) < 3 || rest[1] != ' ' {
		return 0, 0, "", false
	}
	at, err := strconv.ParseUint(addr, 16, 64)
	name, _, _ = strings.Cut(rest[2:], "\t") // a module's has its module after a tab
	return at, rest[0], name, err == nil
}

// learn reads the names of the addresses it does not have, all at once: the kernel's
// table is of 200,000 symbols, and is not kept.
func (t *kernelText) learn(at []uint64) {
	type nearest struct {
		want, sym uint64
		name      string
	}
	var ask []nearest
	for _, a := range at {
		if _, ok := t.names[a]; !ok && a != 0 {
			t.names[a] = ""
			ask = append(ask, nearest{want: a})
		}
	}
	if len(ask) == 0 {
		return
	}
	f, err := t.open()
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		at, kind, name, ok := symbolLine(sc.Text())
		if !ok || at == 0 || !slices.Contains([]byte("tTwW"), kind) {
			continue
		}
		for i := range ask {
			// Before the address: it is where the call returns to.
			if n := &ask[i]; at < n.want && at > n.sym {
				n.sym, n.name = at, name
			}
		}
	}
	for _, n := range ask {
		name, _, _ := strings.Cut(n.name, ".") // a clone the compiler made
		t.names[n.want] = name
	}
}

func (t *kernelText) name(at uint64) string { return t.names[at] }
