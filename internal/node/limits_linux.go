package node

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"os"
	"runtime"
	"syscall"

	"golang.org/x/sys/unix"
)

// enterNetns calls f in each network namespace, on a thread that ends with it: no
// other of ptop's is ever in one of them.
func enterNetns(list []netnsAt, f func(netnsAt, netView, error)) error {
	done := make(chan struct{})
	go func() {
		defer close(done)
		runtime.LockOSThread() // and never unlocked
		b := make([]byte, 64<<10)
		for _, n := range list {
			f(n, linuxNetns{b}, enter(n))
		}
	}()
	<-done
	return nil
}

func enter(n netnsAt) error {
	if n.pid == 0 {
		return unix.Unshare(unix.CLONE_NEWNET)
	}
	ns, err := os.Open(fmt.Sprintf("/proc/%d/ns/net", n.pid))
	if err != nil {
		return err
	}
	defer ns.Close()
	var st unix.Stat_t
	if err := unix.Fstat(int(ns.Fd()), &st); err != nil {
		return err
	}
	if uint32(st.Ino) != n.ino {
		return os.ErrNotExist // the process is another by now, or moved
	}
	return unix.Setns(int(ns.Fd()), unix.CLONE_NEWNET)
}

// linuxNetns is the namespace of the thread that uses it.
type linuxNetns struct{ buf []byte }

// read reads /proc as the thread sees it: /proc/net is the namespace of the
// process's first thread, and /proc/sys/net and /proc/thread-self/net this one's.
func (linuxNetns) read(path string) ([]byte, error) { return os.ReadFile("/proc/" + path) }

// sockets asks by the older of inet_diag's two requests, which has both families in
// one answer: the kernel walks the sockets of every namespace for each. One with
// none of its own is not asked for.
func (v linuxNetns) sockets(states uint32, each func(tcpSocket)) error {
	return v.inetDiag(states, 0, each)
}

func (v linuxNetns) roundTrips(each func(tcpSocket)) error {
	const established, closeWait = 1 << 1, 1 << 8
	return v.inetDiag(established|closeWait|1<<tcpListen, 1<<(inetDiagInfo-1), each)
}

func (v linuxNetns) inetDiag(states uint32, with uint8, each func(tcpSocket)) error {
	v4, err := v.read("thread-self/net/sockstat")
	v6, _ := v.read("thread-self/net/sockstat6") // there is none without IPv6
	if err == nil && tcpSockets(string(v4)) == 0 && tcpSockets(string(v6)) == 0 {
		return nil
	}
	const getSock = 18          // TCPDIAG_GETSOCK
	req := make([]byte, 4+48+8) // struct inet_diag_req
	req[3] = with
	binary.NativeEndian.PutUint32(req[4+48:], states)
	return v.dump(unix.NETLINK_SOCK_DIAG, getSock, req, func(b []byte) {
		if s, ok := parseSocket(b); ok {
			each(s)
		}
	})
}

func (v linuxNetns) neighbours(family uint8, each func(neighbour)) error {
	req := make([]byte, ndMsg)
	req[0] = family
	return v.dump(unix.NETLINK_ROUTE, unix.RTM_GETNEIGH, req, func(b []byte) {
		if n, ok := parseNeighbour(b); ok && b[0] == family {
			each(n)
		}
	})
}

func (v linuxNetns) conntrack(each func([]byte)) error {
	const statsCPU = 1<<8 | 4 // NFNL_SUBSYS_CTNETLINK, IPCTNL_MSG_CT_GET_STATS_CPU
	return v.dump(unix.NETLINK_NETFILTER, statsCPU, make([]byte, 4), each)
}

func (v linuxNetns) tracked(each func(flow)) error {
	const get = 1<<8 | 1 // NFNL_SUBSYS_CTNETLINK, IPCTNL_MSG_CT_GET
	return v.dump(unix.NETLINK_NETFILTER, get, make([]byte, 4), func(b []byte) {
		if f, ok := parseFlow(b); ok {
			each(f)
		}
	})
}

func (v linuxNetns) addresses(each func(netip.Addr)) error {
	return v.dump(unix.NETLINK_ROUTE, unix.RTM_GETADDR, make([]byte, ifaMsg), func(b []byte) {
		if a, ok := parseAddress(b); ok {
			each(a)
		}
	})
}

// dump asks a netlink family for all that it has of one kind.
func (v linuxNetns) dump(proto int, typ uint16, req []byte, each func([]byte)) error {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, proto)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 5})
	msg := make([]byte, nlmsgHeader, nlmsgHeader+len(req))
	binary.NativeEndian.PutUint32(msg, uint32(nlmsgHeader+len(req)))
	binary.NativeEndian.PutUint16(msg[4:], typ)
	binary.NativeEndian.PutUint16(msg[6:], unix.NLM_F_REQUEST|unix.NLM_F_DUMP)
	if err := unix.Sendto(fd, append(msg, req...), 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return err
	}
	for {
		n, _, flags, _, err := unix.Recvmsg(fd, v.buf, nil, 0)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return err
		}
		if flags&unix.MSG_TRUNC != 0 {
			return syscall.EMSGSIZE
		}
		if done, err := eachReply(v.buf[:n], each); done || err != nil {
			return err
		}
	}
}
