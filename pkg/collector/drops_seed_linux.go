//go:build linux

package collector

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"

	"github.com/trentas/ptop/internal/bpf"
)

// dropsSeed is what the target's sockets are to the program: its connections, and its ports.
func dropsSeed(sockets []SocketInfo) (conns []bpf.DropsConn, ports []bpf.DropsPort) {
	listens := map[uint16]bool{}
	for _, s := range sockets {
		if s.Family == "TCP" && s.StateNum == tcpStateLISTEN {
			listens[s.SPort] = true
			ports = append(ports, bpf.DropsPort{Port: s.SPort})
		}
	}
	for _, s := range sockets {
		peer := rawAddr(s.AF, s.DAddr)
		switch {
		case s.SPort == 0:
		case s.Family == "UDP":
			ports = append(ports, bpf.DropsPort{Port: s.SPort, UDP: true, Ephemeral: !peer.IsUnspecified()})
		case s.Family == "TCP" && s.StateNum != tcpStateLISTEN && !peer.IsUnspecified():
			conns = append(conns, bpf.DropsConn{Peer: peer, Port: s.SPort, PeerPort: s.DPort, Accepted: listens[s.SPort]})
		}
	}
	return conns, ports
}

// localAddresses reads the addresses of a network namespace from its fib_trie and if_inet6.
func localAddresses(fibTrie, ifInet6 string) []netip.Addr {
	seen := map[netip.Addr]bool{}
	var out []netip.Addr
	add := func(a netip.Addr) {
		if a.IsValid() && !a.IsLoopback() && !a.IsUnspecified() && !a.IsLinkLocalUnicast() && !seen[a] {
			seen[a] = true
			out = append(out, a)
		}
	}
	var at netip.Addr
	for line := range strings.Lines(fibTrie) {
		line = strings.TrimSpace(line)
		if s, ok := strings.CutPrefix(line, "|-- "); ok {
			at, _ = netip.ParseAddr(s)
		} else if strings.HasPrefix(line, "/32 host LOCAL") {
			add(at)
		}
	}
	for line := range strings.Lines(ifInet6) {
		f := strings.Fields(line)
		if len(f) == 0 || len(f[0]) != 32 {
			continue
		}
		var parts []string
		for i := 0; i < 32; i += 4 {
			parts = append(parts, f[0][i:i+4])
		}
		if ip := net.ParseIP(strings.Join(parts, ":")); ip != nil {
			a, _ := netip.AddrFromSlice(ip.To16())
			add(a)
		}
	}
	return out
}

// rawAddr is a SocketInfo's address. One of IPv4 has the first four bytes.
func rawAddr(family uint16, a [16]byte) netip.Addr {
	if family == 2 {
		return netip.AddrFrom4([4]byte(a[:4]))
	}
	return netip.AddrFrom16(a).Unmap()
}

// targetSockets is every TCP and UDP socket among a process's fds that is in its network
// namespace's tables, with how many sockets it has of any kind.
func targetSockets(pid int, r *SocketResolver) (found []SocketInfo, sockets, resolved int, err error) {
	dir := fmt.Sprintf("/proc/%d/fd", pid)
	fds, err := os.ReadDir(dir)
	if err != nil {
		return nil, 0, 0, err
	}
	inodes := map[uint64]bool{}
	for _, e := range fds {
		at, err := os.Readlink(dir + "/" + e.Name())
		if err != nil {
			continue
		}
		if inode, ok := extractSocketInode(at); ok && inode != 0 {
			inodes[inode] = true
		}
	}
	for inode := range inodes {
		info, ok := r.Resolve(inode)
		if !ok {
			continue
		}
		resolved++
		if info.Family == "TCP" || info.Family == "UDP" {
			found = append(found, info)
		}
	}
	return found, len(inodes), resolved, nil
}

// readLocalAddresses reads those of pid's network namespace.
func readLocalAddresses(pid int) ([]netip.Addr, error) {
	dir := fmt.Sprintf("/proc/%d/net/", pid)
	v4, err4 := os.ReadFile(dir + "fib_trie")
	v6, err6 := os.ReadFile(dir + "if_inet6")
	if errors.Is(err6, os.ErrNotExist) {
		err6 = nil // no IPv6
	}
	return localAddresses(string(v4), string(v6)), errors.Join(err4, err6)
}
