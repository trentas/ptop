package node

import (
	"errors"
	"net"
	"net/netip"
	"strconv"
	"time"

	"golang.org/x/sys/unix"
)

// netnsOf is the network namespace a process is in, and when it started. The start
// is read on both sides: the two are of one process.
func netnsOf(pid int) (ino uint32, started time.Duration, err error) {
	started, err = startOf(pid)
	if err != nil {
		return 0, 0, err
	}
	var st unix.Stat_t
	if err := unix.Stat("/proc/"+strconv.Itoa(pid)+"/ns/net", &st); err != nil {
		return 0, 0, err
	}
	if again, err := startOf(pid); err != nil || again != started {
		return 0, 0, errProcessGone
	}
	return uint32(st.Ino), started, nil
}

func startOf(pid int) (time.Duration, error) {
	f, err := statFields(pid)
	if err != nil {
		return 0, err
	}
	ticks, err := strconv.ParseInt(f[19], 10, 64)
	return time.Duration(ticks) * time.Second / userHZ, err
}

// machineAddrs reads the addresses of the machine's network namespace, and which
// that is.
func machineAddrs() (uint32, []netip.Addr, error) {
	ns, _, err := netnsOf(1)
	if err != nil {
		return 0, nil, err
	}
	out := []netip.Addr{}
	err = inMachineNetns(func() error {
		all, err := net.InterfaceAddrs()
		for _, a := range all {
			if n, ok := a.(*net.IPNet); ok {
				if ip, ok := netip.AddrFromSlice(n.IP); ok {
					out = append(out, ip.Unmap())
				}
			}
		}
		if err == nil && len(out) == 0 {
			err = errors.New("no interface has one")
		}
		return err
	})
	return ns, out, err
}
