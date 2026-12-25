package bpf

import (
	"encoding/binary"
	"errors"
	"fmt"
	"time"
)

// Node mode's DNS lane (#237), as programs/nodedns.bpf.c writes it.
// Build-tag-free: internal/node reads the records in both builds.

// NodeDNSLimit is how many queries a second the machine may make and every one
// be followed. Past it a part of them is, and each says how many it stands for.
const NodeDNSLimit = 1000

const nodeDNSEventSize = 16 + dnsEventSize

// NodeDNSEvent is a message of any process on the machine. Its TsNs is
// CLOCK_BOOTTIME's.
type NodeDNSEvent struct {
	DNSEvent
	CgroupID uint64 // of the process that sent or read it
	Factor   uint32 // the queries this one stands for
}

// ErrNodeDNSIdle is what NextDNS returns, about every 100ms, when the ring is
// empty: everything recorded before the call has been returned.
var ErrNodeDNSIdle = errors.New("no DNS message for now")

// parseNodeDNSEvent reads a record. Question is a slice of raw.
func parseNodeDNSEvent(raw []byte) (NodeDNSEvent, error) {
	var e NodeDNSEvent
	if len(raw) < nodeDNSEventSize {
		return e, fmt.Errorf("short node dns event: %d bytes", len(raw))
	}
	e.CgroupID = binary.LittleEndian.Uint64(raw)
	e.Factor = max(binary.LittleEndian.Uint32(raw[8:]), 1)
	var err error
	e.DNSEvent, err = ParseDNSEvent(raw[16:])
	return e, err
}

// NodeDNSCount is what a NodeAggregate of NodeDNSFailure counts.
type NodeDNSCount struct {
	Outcome  string // collector.DNSOutcome's name
	Rcode    string // for an outcome that is none of the named ones
	Errno    string // of a read that failed
	Type     string // "A", "AAAA", …
	Resolver string // its address
	Name     string // as asked
	// NameOmitted: there was no room for one more name.
	NameOmitted bool
	Estimated   uint64 // the queries that Count of them stand for
	// Decided is when the last of them was told to be one, after CLOCK_BOOTTIME's
	// start: no two are told at once.
	Decided time.Duration
}

// nodeDNSCounts mirrors struct dns_counts.
type nodeDNSCounts struct{ Lost, LeftOut, Second, Seen, Before uint64 }

// nodeDNSPoll is how often the reader reads the ring when no record woke it.
const nodeDNSPoll = 100 * time.Millisecond
