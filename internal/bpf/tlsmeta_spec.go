package bpf

import (
	"encoding/binary"
	"errors"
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

	// Of tlsverify.bpf.c, with a TLSVerifyInfo: Data is empty.
	TLSMetaVerify uint8 = 5 // what the library was told of a client's handshake
	TLSMetaResult uint8 = 6 // the program asked for the verdict on one
)

// TLSVerifyInfo is what a TLS library was told of a handshake: struct tv_info in
// programs/tlsverify.bpf.h.
type TLSVerifyInfo struct {
	ID     uint64 // of the handshake, never 0
	Copy   uint64 // of the stack it was begun from; 0: none
	Lib    uint8  // TLSLib*
	Checks bool   // the library refuses a certificate it cannot verify
	Custom bool   // the program gave it a check of its own
}

const (
	TLSLibOpenSSL uint8 = 1
	TLSLibGo      uint8 = 2

	tlsVerifyInfoSize = 24
)

// TLSMetaEvent is one piece of a handshake. Data is whole TLS records of type
// handshake, alert and change_cipher_spec, cut where the target's calls and the
// program's chunks cut them, and never a record that carries application data.
type TLSMetaEvent struct {
	TsNs   uint64
	Sock   uint64 // the socket's inode number; 0: a handshake through memory has none
	TGID   uint32
	Ret    int32 // TLSMetaEnd: the errno negated, or 0: the peer closed
	Family uint16
	RPort  uint16
	LPort  uint16
	Kind   uint8
	Send   bool
	RAddr  [16]byte
	Data   []byte // a slice of the record
	Verify TLSVerifyInfo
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
	if e.Kind == TLSMetaVerify || e.Kind == TLSMetaResult {
		if n < tlsVerifyInfoSize {
			return e, fmt.Errorf("short tlsverify event: %d bytes", n)
		}
		d := e.Data
		e.Verify = TLSVerifyInfo{ID: le.Uint64(d), Copy: le.Uint64(d[8:]), Lib: d[16], Checks: d[17] != 0, Custom: d[18] != 0}
		e.Data = nil
	}
	return e, nil
}

// TLSMetaCounts is what the program could not record, since the attach.
type TLSMetaCounts struct {
	RingLost uint64 // records the ring had no room for
	Unread   uint64 // connections whose records could not be followed
}

// ErrNoTLSVerify is a target whose handshakes nothing here can read the setting
// of: no OpenSSL is mapped, and its program is not a Go one that calls crypto/tls
// as a client.
var ErrNoTLSVerify = errors.New("no libssl is mapped, and the program has no Go TLS client")
