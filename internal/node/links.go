package node

import (
	"bytes"
	"encoding/binary"
	"errors"
	"sync"
	"syscall"

	pb "github.com/trentas/ptop/pkg/streampb"
)

const (
	linkDown  = pb.NodeHostEventClass_NODE_HOST_EVENT_CLASS_LINK_DOWN
	linkUp    = pb.NodeHostEventClass_NODE_HOST_EVENT_CLASS_LINK_UP
	clockStep = pb.NodeHostEventClass_NODE_HOST_EVENT_CLASS_CLOCK_STEP
)

// From linux/rtnetlink.h, linux/if_link.h and linux/if.h.
const (
	rtmNewLink = 16
	rtmDelLink = 17

	iflaIfname           = 3
	iflaLinkinfo         = 18
	iflaCarrierUpCount   = 47
	iflaCarrierDownCount = 48
	iflaInfoKind         = 1

	iffUp      = 0x1
	iffRunning = 0x40

	nlmsgHeader  = 16
	ifinfoHeader = 16
)

// link is a network interface, as the kernel tells of it.
type link struct {
	index      int32
	name, kind string // kind is "" for hardware
	gone       bool
	up         bool // it was brought up
	running    bool // and has a carrier
	ups, downs uint32
}

// parseLinks reads what a routing socket returned at once. The machine's own
// view alone: a bridge tells of its ports in messages of the same type, which
// do not say what kind of interface each is.
func parseLinks(b []byte) (out []link) {
	for len(b) >= nlmsgHeader {
		n := int(binary.NativeEndian.Uint32(b))
		if n < nlmsgHeader || n > len(b) {
			return out
		}
		typ, body := binary.NativeEndian.Uint16(b[4:]), b[nlmsgHeader:n]
		b = b[min(len(b), (n+3)&^3):]
		if typ != rtmNewLink && typ != rtmDelLink || len(body) < ifinfoHeader || body[0] != 0 {
			continue
		}
		flags := binary.NativeEndian.Uint32(body[8:])
		l := link{
			index: int32(binary.NativeEndian.Uint32(body[4:])), gone: typ == rtmDelLink,
			up: flags&iffUp != 0, running: flags&(iffUp|iffRunning) == iffUp|iffRunning,
		}
		attributes(body[ifinfoHeader:], func(typ uint16, v []byte) {
			switch {
			case typ == iflaIfname:
				l.name = text(v)
			case typ == iflaLinkinfo:
				attributes(v, func(typ uint16, v []byte) {
					if typ == iflaInfoKind {
						l.kind = text(v)
					}
				})
			case typ == iflaCarrierUpCount && len(v) >= 4:
				l.ups = binary.NativeEndian.Uint32(v)
			case typ == iflaCarrierDownCount && len(v) >= 4:
				l.downs = binary.NativeEndian.Uint32(v)
			}
		})
		out = append(out, l)
	}
	return out
}

func attributes(b []byte, each func(typ uint16, v []byte)) {
	for len(b) >= 4 {
		n := int(binary.NativeEndian.Uint16(b))
		if n < 4 || n > len(b) {
			return
		}
		each(binary.NativeEndian.Uint16(b[2:])&0x3fff, b[4:n]) // without the flags
		b = b[min(len(b), (n+3)&^3):]
	}
}

func text(v []byte) string {
	v, _, _ = bytes.Cut(v, []byte{0})
	return string(v)
}

// linkSocket is a routing socket in the machine's network namespace, joined to
// what it tells of links. A read waits for nothing.
type linkSocket interface {
	Read([]byte) (int, error)
	List() error // asks for every link there is
	Close() error
}

type linkChange struct {
	class pb.NodeHostEventClass
	link  link
	n     uint64
}

// linkLane follows the machine's network interfaces.
type linkLane struct {
	open func() (linkSocket, error)

	mu   sync.Mutex
	sock linkSocket
	why  string // they are not followed
	buf  []byte
	was  map[int32]link
	lost uint64
}

func newLinkLane(open func() (linkSocket, error)) *linkLane {
	return &linkLane{open: open, buf: make([]byte, 64<<10)}
}

func (l *linkLane) start() (why string) {
	l.stop()
	l.mu.Lock()
	defer l.mu.Unlock()
	s, err := l.open()
	if err == nil {
		err = s.List()
	}
	if err != nil {
		if s != nil {
			_ = s.Close()
		}
		l.why = "the network interfaces of the machine are not followed: " + err.Error()
		return l.why
	}
	l.sock, l.why, l.was = s, "", map[int32]link{}
	return ""
}

func (l *linkLane) stop() {
	l.mu.Lock()
	s := l.sock
	l.sock = nil
	l.mu.Unlock()
	if s != nil { // it waits for a read that wants mu
		_ = s.Close()
	}
}

// read returns what changed since the last time, and whether the kernel told of
// any link.
func (l *linkLane) read() (out []linkChange, told bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.sock == nil {
		return nil, false
	}
	for range 1000 {
		n, err := l.sock.Read(l.buf)
		switch {
		case errors.Is(err, syscall.EINTR):
			continue
		case errors.Is(err, syscall.ENOBUFS): // some were dropped: how it all is now is asked for
			told = true
			l.lost++
			_ = l.sock.List()
			continue
		case err != nil: // EAGAIN
			return out, told
		}
		told = true
		for _, k := range parseLinks(l.buf[:n]) {
			out = append(out, l.changed(k)...)
		}
	}
	return out, told
}

// changed compares a link with how it was. The first time one is seen says
// nothing. The kernel tells of a carrier that comes and goes once a second at
// most, and counts each time.
func (l *linkLane) changed(k link) (out []linkChange) {
	was, seen := l.was[k.index]
	if k.gone {
		delete(l.was, k.index)
		if !seen || !was.running {
			return nil
		}
		k.up, k.running, k.ups, k.downs, k.kind = false, false, was.ups, was.downs, was.kind
	} else {
		l.was[k.index] = k
	}
	if !seen || k.kind == "veth" { // a pod's, which comes and goes with it
		return nil
	}
	// A counter that went back is another interface's, of the same number.
	since := func(now, was uint32) uint64 {
		if now < was {
			return 0
		}
		return uint64(now - was)
	}
	downs, ups := since(k.downs, was.downs), since(k.ups, was.ups)
	switch {
	case was.running && !k.running:
		downs = max(downs, 1)
	case !was.running && k.running:
		ups = max(ups, 1)
	}
	if !was.up && !k.up { // a carrier nobody uses
		return nil
	}
	if downs > 0 {
		out = append(out, linkChange{linkDown, k, downs})
	}
	if ups > 0 {
		out = append(out, linkChange{linkUp, k, ups})
	}
	return out
}

func (l *linkLane) opened() linkSocket {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.sock
}

func (l *linkLane) takeLost() uint64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := l.lost
	l.lost = 0
	return n
}

func (l *linkLane) unwatched() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.why
}

// watchLinks reads what the network interfaces do until the recorder ends. A
// change has no time of its own, and each is woken for.
func (r *Recorder) watchLinks() {
	defer r.links.stop()
	for !r.stopped() {
		r.waitFor(r.links.opened(), logEvery, r.readLinks)
	}
}

// readLinks files what the interfaces did since the last time, and reports
// whether the kernel told of any.
func (r *Recorder) readLinks() bool {
	changes, told := r.links.read()
	for _, c := range changes {
		ev := &pb.NodeHostEvent{Class: c.class, Device: utf8(c.link.name)}
		if c.class == linkDown {
			taken := !c.link.up
			ev.TakenDown = &taken
		}
		at := r.clock.now()
		for range min(c.n, 100) {
			r.happened(&pb.NodeEvent{Owner: machine, Detail: &pb.NodeEvent_HostEvent{HostEvent: ev}}, at)
		}
	}
	return told
}
