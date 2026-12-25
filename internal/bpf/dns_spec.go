package bpf

import (
	"encoding/binary"
	"fmt"
)

// The DNS record (#237), build-tag-free so what the collector does with one is
// tested on any OS.

// What a record is — mirrors DNS_* in programs/dns.bpf.c.
const (
	DNSQuery    uint8 = 0 // a query, as the call that sends it was entered
	DNSResponse uint8 = 1 // a response, as the call that read it returned
	DNSUnsent   uint8 = 2 // the queries of this TsNs and TID were not sent
	DNSBroken   uint8 = 3 // a read of this socket failed: no answer comes on it
	DNSOpaque   uint8 = 4 // an answer was read and not understood
	DNSAnswers  uint8 = 5 // the records of the response before it, by the same thread (#217)
)

// DNSEvent is one message's header and question. An answer to A or AAAA is
// behind its response in a DNSAnswers event, for the addresses in it.
type DNSEvent struct {
	TsNs     uint64 // a query's: its call's entry; a response's: its read's return
	Sock     uint64 // the socket's inode number, for matching
	TGID     uint32
	TID      uint32
	Ret      int32 // DNSUnsent: the errno negated, or how many messages went. DNSBroken: the errno negated, or 0 where the peer closed. DNSOpaque: the answer's id, or -1
	Family   uint16
	Flags    uint16
	Addr     [16]byte // the resolver's
	ID       uint16
	ANCount  uint16
	Kind     uint8
	TCP      bool
	Index    uint8  // a query's place in its call
	Question []byte // name, type and class, as on the wire; a slice of the record
	Answers  []byte // DNSAnswers: what follows the question, cut at DNSAnswerBytes; a slice of the record
}

const (
	dnsEventSize    = 320
	dnsQuestionAt   = 57
	dnsQuestionSize = 259
	dnsAnswersSize  = 1088

	// DNSAnswerBytes is how much of an answer's records is copied.
	DNSAnswerBytes = 1024
)

// ParseDNSEvent reads a record. Question and Answers are slices of raw.
func ParseDNSEvent(raw []byte) (DNSEvent, error) {
	var e DNSEvent
	if len(raw) < dnsEventSize {
		return e, fmt.Errorf("short dns event: %d bytes", len(raw))
	}
	le := binary.LittleEndian
	e.TsNs = le.Uint64(raw[0:])
	e.Sock = le.Uint64(raw[8:])
	e.TGID = le.Uint32(raw[16:])
	e.TID = le.Uint32(raw[20:])
	e.Ret = int32(le.Uint32(raw[24:]))
	e.Family = le.Uint16(raw[28:])
	e.Flags = le.Uint16(raw[30:])
	copy(e.Addr[:], raw[32:48])
	e.ID = le.Uint16(raw[48:])
	e.ANCount = le.Uint16(raw[50:])
	n := int(le.Uint16(raw[52:]))
	e.Kind = raw[54]
	e.TCP = raw[55] != 0
	e.Index = raw[56]
	if e.Kind == DNSAnswers {
		if len(raw) < dnsAnswersSize || n > DNSAnswerBytes {
			return e, fmt.Errorf("dns event: %d bytes of answers in %d", n, len(raw))
		}
		e.Answers = raw[dnsQuestionAt : dnsQuestionAt+n]
		return e, nil
	}
	if n > dnsQuestionSize {
		return e, fmt.Errorf("dns event: a question of %d bytes", n)
	}
	e.Question = raw[dnsQuestionAt : dnsQuestionAt+n]
	return e, nil
}

// DNSCounts is what the program did not turn into a record, since the attach.
type DNSCounts struct {
	RingLost  uint64 // records the ring had no room for
	Unread    uint64 // messages on port 53 that were not understood
	Encrypted uint64 // sends to port 853
}
