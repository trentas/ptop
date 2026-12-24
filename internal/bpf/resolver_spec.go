package bpf

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// The records of resolver.bpf.c, and what its loader has to know of a Go
// program (#217). Build-tag-free, so that they are tested anywhere.

// ErrNoResolver is a target with neither a libc mapped nor a Go dialer: it has
// no function that gives a name and its addresses together.
var ErrNoResolver = errors.New("no libc is mapped, and the program has no Go dialer")

// The kinds of ResolverEvent. Mirror KIND_* in resolver.bpf.c.
const (
	ResolverLookup = 0 // a getaddrinfo that returned
	ResolverDial   = 1 // an address a Go program is about to connect to
)

// ResolverEvent is one record.
type ResolverEvent struct {
	TsNs   uint64 // a lookup's return, a dial's start: before the connect
	TookNs uint64 // a lookup's
	TGID   uint32
	TID    uint32
	RC     int32 // getaddrinfo's answer: 0, or an EAI_ code
	Kind   uint8
	// Name is what was asked for: the host, and a dial's port after it. Empty
	// where NameRead is false.
	Name     string
	NameRead bool
	Addrs    []netip.Addr // each once, in order
	Cut      bool         // there were more than were read
}

const (
	resolverNodes     = 48
	resolverHasAt     = 40
	resolverAddrAt    = resolverHasAt + resolverNodes
	resolverNameAt    = resolverAddrAt + 16*resolverNodes
	resolverNameSize  = 272
	resolverEventSize = resolverNameAt + resolverNameSize
)

// ParseResolverEvent reads a record. Nothing of it is a slice of raw.
func ParseResolverEvent(raw []byte) (ResolverEvent, error) {
	var e ResolverEvent
	if len(raw) < resolverEventSize {
		return e, fmt.Errorf("short resolver event: %d bytes", len(raw))
	}
	le := binary.LittleEndian
	e.TsNs, e.TookNs = le.Uint64(raw), le.Uint64(raw[8:])
	e.TGID, e.TID = le.Uint32(raw[16:]), le.Uint32(raw[20:])
	e.RC = int32(le.Uint32(raw[24:]))
	n := int(int16(le.Uint16(raw[28:])))
	e.Kind, e.Cut = raw[30], raw[32] != 0
	if n >= 0 && n <= resolverNameSize {
		e.Name, e.NameRead = string(raw[resolverNameAt:resolverNameAt+n]), true
	}
	seen := map[netip.Addr]bool{}
	for i := range min(int(raw[31]), resolverNodes) {
		if raw[resolverHasAt+i] == 0 {
			continue
		}
		a := netip.AddrFrom16([16]byte(raw[resolverAddrAt+16*i:])).Unmap()
		if !seen[a] {
			seen[a] = true
			e.Addrs = append(e.Addrs, a)
		}
	}
	return e, nil
}

// ResolverCounts are the program's own counters.
type ResolverCounts struct {
	RingLost    uint64 // records the ring had no room for
	DialUnknown uint64 // dials whose dialer could not be read
}

// goNetworkOffset is where net.sysDialer keeps its network string in a program
// built by a Go version ("go1.27.5"): the size of the net.Dialer before it. The
// last change was in 1.23, and a later one is told by the program itself, which
// counts the dials it cannot read. An error for a version whose functions take
// their arguments on the stack.
func goNetworkOffset(version, goarch string) (uint64, error) {
	minor := -1
	if rest, ok := strings.CutPrefix(version, "go1."); ok {
		end := 0
		for end < len(rest) && rest[end] >= '0' && rest[end] <= '9' {
			end++
		}
		if n, err := strconv.Atoi(rest[:end]); err == nil {
			minor = n
		}
	}
	oldest := 17 // the register calling convention
	if goarch == "arm64" {
		oldest = 18
	}
	switch {
	case minor == -1: // a development build
		return 144, nil
	case minor < oldest:
		return 0, fmt.Errorf("%s passes arguments on the stack", version)
	case minor <= 19:
		return 96, nil
	case minor == 20: // ControlContext
		return 104, nil
	case minor <= 22: // mptcpStatus
		return 112, nil
	}
	return 144, nil // KeepAliveConfig
}
