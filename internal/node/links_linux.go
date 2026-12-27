package node

import (
	"encoding/binary"
	"fmt"
	"os"
	"runtime"

	"golang.org/x/sys/unix"
)

type routeSocket int

// openLinks opens a routing socket in the network namespace of the machine's
// first process. ptop's own can be a container's.
func openLinks() (linkSocket, error) {
	const own, first = "/proc/self/ns/net", "/proc/1/ns/net"
	mine, err := os.Readlink(own)
	if err != nil {
		return nil, err
	}
	theirs, err := os.Readlink(first)
	if err != nil {
		return nil, fmt.Errorf("the machine's network namespace: %w", err)
	}
	if mine == theirs {
		return openRoute()
	}
	type opened struct {
		s   linkSocket
		err error
	}
	c := make(chan opened)
	go func() {
		// The thread is in another namespace from here on. It is never
		// unlocked, and ends with the goroutine.
		runtime.LockOSThread()
		f, err := os.Open(first)
		if err == nil {
			err = unix.Setns(int(f.Fd()), unix.CLONE_NEWNET)
			_ = f.Close()
		}
		if err != nil {
			c <- opened{nil, fmt.Errorf("enter the machine's network namespace (CAP_SYS_ADMIN is probably missing): %w", err)}
			return
		}
		s, err := openRoute()
		c <- opened{s, err}
	}()
	o := <-c
	return o.s, o.err
}

func openRoute() (linkSocket, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return nil, err
	}
	_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, 1<<20)
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK, Groups: 1 << (unix.RTNLGRP_LINK - 1)}); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	return routeSocket(fd), nil
}

func (s routeSocket) Read(b []byte) (int, error) { return unix.Read(int(s), b) }
func (s routeSocket) Close() error               { return unix.Close(int(s)) }
func (s routeSocket) fd() int                    { return int(s) }

func (s routeSocket) List() error {
	b := make([]byte, nlmsgHeader+ifinfoHeader)
	binary.NativeEndian.PutUint32(b, uint32(len(b)))
	binary.NativeEndian.PutUint16(b[4:], unix.RTM_GETLINK)
	binary.NativeEndian.PutUint16(b[6:], unix.NLM_F_REQUEST|unix.NLM_F_DUMP)
	return unix.Sendto(int(s), b, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK})
}
