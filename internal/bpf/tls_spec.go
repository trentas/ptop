package bpf

import (
	"encoding/binary"
	"fmt"
)

// The TLS record's layout and constants (#55, #216), build-tag-free so the
// collector's handling of a record is tested on any OS.

// tlsMaxData mirrors TLS_MAX_DATA in programs/tls.bpf.c — the hard per-call
// capture cap and the fixed size of the event's data buffer.
const tlsMaxData = 4096

// TLS payload directions — mirror TLS_DIR_* in programs/tls.bpf.c.
const (
	TLSDirWrite uint32 = 0
	TLSDirRead  uint32 = 1
)

// TLSClassifyBytes is the cap --tls-classify copies per call (#216): the most
// the event's buffer holds. The collector counts them and emits none.
const TLSClassifyBytes = tlsMaxData - 1

// What a record says of the socket behind its call (#216) — mirrors
// TLS_SOCK_* in programs/tls.bpf.c.
const (
	TLSSockNoFD  uint8 = 0 // the library was given no fd: a BIO of its own
	TLSSockInet  uint8 = 1 // an inet socket: the endpoints are read
	TLSSockOther uint8 = 2 // the fd is no inet socket, or could not be read
)

// TLSEventRecord is the 1:1 layout of struct tls_event in programs/tls.bpf.c
// (#55). Fixed size 4168 bytes; binary.LittleEndian parses it from the ring
// buffer. Only the first Captured bytes of Data are valid.
type TLSEventRecord struct {
	TLSEventHeader
	Data [tlsMaxData]byte
}

// TLSEventHeader is the record before its data: the call, and the endpoints
// of the socket behind it, read in the kernel at the call (#216).
type TLSEventHeader struct {
	TsNs     uint64
	TGID     uint32
	PID      uint32
	FD       int32
	Dir      uint32
	Len      int32
	Captured uint32
	Family   uint16
	LPort    uint16
	RPort    uint16
	Sock     uint8
	_        uint8
	LAddr    [16]byte
	RAddr    [16]byte
}

// TLSEventHeaderSize is where a record's data starts.
const TLSEventHeaderSize = 72

const tlsEventSize = TLSEventHeaderSize + tlsMaxData

// ParseTLSHeader reads a record's header and returns the data it captured, a
// slice of raw. It copies none of the data.
func ParseTLSHeader(raw []byte) (TLSEventHeader, []byte, error) {
	var h TLSEventHeader
	if len(raw) < tlsEventSize {
		return h, nil, fmt.Errorf("short tls event: %d bytes", len(raw))
	}
	le := binary.LittleEndian
	h.TsNs = le.Uint64(raw[0:])
	h.TGID = le.Uint32(raw[8:])
	h.PID = le.Uint32(raw[12:])
	h.FD = int32(le.Uint32(raw[16:]))
	h.Dir = le.Uint32(raw[20:])
	h.Len = int32(le.Uint32(raw[24:]))
	h.Captured = le.Uint32(raw[28:])
	h.Family = le.Uint16(raw[32:])
	h.LPort = le.Uint16(raw[34:])
	h.RPort = le.Uint16(raw[36:])
	h.Sock = raw[38]
	copy(h.LAddr[:], raw[40:56])
	copy(h.RAddr[:], raw[56:72])
	n := int(h.Captured)
	if n > tlsMaxData {
		n = tlsMaxData
	}
	return h, raw[TLSEventHeaderSize : TLSEventHeaderSize+n], nil
}

// TLSLost is what the ring had no room for, by direction (TLSDir*): calls
// whose bytes went uninspected. Cumulative since the attach.
type TLSLost struct {
	Calls [2]uint64
	Bytes [2]uint64
}
