package bpf

import (
	"encoding/binary"
	"fmt"
)

// The tlsmeta record (#215), build-tag-free so what the collector does with one
// is tested on any OS.

// What a record says: TM_* in programs/tlsmeta.bpf.c.
const (
	TLSMetaBytes uint8 = 0 // handshake bytes of one direction, in order
	TLSMetaEnd   uint8 = 1 // a read failed, or the peer closed, before it was over
	TLSMetaLost  uint8 = 2 // the records could not be followed any further
	TLSMetaLate  uint8 = 3 // the first thing seen was application data
	TLSMetaHTTP  uint8 = 4 // an HTTP request in the clear; none of it is here
)

// TLSMetaEvent is one piece of a handshake. Data is whole TLS records of type
// handshake, alert and change_cipher_spec, cut where the target's calls and the
// program's chunks cut them, and never a record that carries application data.
type TLSMetaEvent struct {
	TsNs   uint64
	Sock   uint64 // the socket's inode number
	TGID   uint32
	Ret    int32 // TLSMetaEnd: the errno negated, or 0: the peer closed
	Family uint16
	RPort  uint16
	LPort  uint16
	Kind   uint8
	Send   bool
	RAddr  [16]byte
	Data   []byte // a slice of the record
}

const tlsMetaHeaderSize = 56

// ParseTLSMetaEvent reads a record. Data is a slice of raw.
func ParseTLSMetaEvent(raw []byte) (TLSMetaEvent, error) {
	var e TLSMetaEvent
	if len(raw) < tlsMetaHeaderSize {
		return e, fmt.Errorf("short tlsmeta event: %d bytes", len(raw))
	}
	le := binary.LittleEndian
	e.TsNs = le.Uint64(raw[0:])
	e.Sock = le.Uint64(raw[8:])
	e.TGID = le.Uint32(raw[16:])
	e.Ret = int32(le.Uint32(raw[20:]))
	n := int(le.Uint32(raw[24:]))
	e.Family = le.Uint16(raw[28:])
	e.RPort = binary.BigEndian.Uint16(raw[30:])
	e.LPort = le.Uint16(raw[32:])
	e.Kind = raw[34]
	e.Send = raw[35] != 0
	copy(e.RAddr[:], raw[40:56])
	if n > len(raw)-tlsMetaHeaderSize {
		return e, fmt.Errorf("tlsmeta event: %d bytes of data in %d", n, len(raw)-tlsMetaHeaderSize)
	}
	e.Data = raw[tlsMetaHeaderSize : tlsMetaHeaderSize+n]
	return e, nil
}

// TLSMetaCounts is what the program could not record, since the attach.
type TLSMetaCounts struct {
	RingLost uint64 // records the ring had no room for
	Unread   uint64 // connections whose records could not be followed
}
