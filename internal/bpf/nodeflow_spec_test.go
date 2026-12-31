package bpf

import (
	"testing"
	"time"
	"unsafe"
)

// The kernel's structs, by their sizes: a field added on one side alone moves the rest.
func TestFlowStructsAreAsTheProgramHasThem(t *testing.T) {
	for _, c := range []struct {
		name      string
		got, want uintptr
	}{
		{"flow_key", unsafe.Sizeof(flowKey{}), 48}, {"row_key", unsafe.Sizeof(flowRowKey{}), 56}, {"flow_row", unsafe.Sizeof(flowRow{}), 40},
		{"ended_conn", unsafe.Sizeof(flowEnded{}), 96}, {"open_conn", unsafe.Sizeof(flowOpen{}), 96},
		{"nat_key", unsafe.Sizeof(flowNATKey{}), 40}, {"nat_to", unsafe.Sizeof(flowNATTo{}), 32},
	} {
		if c.got != c.want {
			t.Errorf("struct %s is %d bytes here, and %d in nodeflow.bpf.c", c.name, c.got, c.want)
		}
	}
}

func total(rows flowRows) (sent, received uint64) {
	for _, v := range rows {
		sent, received = sent+v.Sent, received+v.Received
	}
	return sent, received
}

// A connection's bytes are counted once, whichever way each reading met it.
func TestFlowBookCountsEachByteOnce(t *testing.T) {
	id := flowConnID{1, 2}
	key := flowKey{CgroupID: 7, Port: 80, Direction: NodeFlowOut}
	b := flowBook{conns: map[flowConnID]*flowConn{}, read: 50}
	filed := flowRows{}
	open := func(sent uint64) []flowOpen {
		return []flowOpen{{Conn: id, BaseSent: 100, BaseReceived: 10, Sent: sent, Received: 10, Flow: key}}
	}

	b.seen(open(150))
	b.gained(1, 100, filed, true)
	if s, _ := total(filed); s != 50 {
		t.Fatalf("%d sent, and the 100 of before the attach are not to be in it", s)
	}
	b.gained(1, 110, filed, true) // nothing new
	b.seen(open(180))
	answer := flowRows{}
	b.gained(2, 120, answer, false)
	if s, _ := total(answer); s != 30 {
		t.Errorf("an answer has %d of the interval that goes on, want 30", s)
	}
	// It ends at 200, between that look and the end of the same answer.
	end := flowEnded{Slot: 2, Last: 125, BaseSent: 100, BaseReceived: 10, Sent: 200, Received: 15, Flow: key}
	b.ended(id, end, answer, false, true)
	if s, r := total(answer); s != 50 || r != 5 {
		t.Errorf("the answer has %d and %d, want 50 and 5", s, r)
	}
	b.gained(2, 130, filed, true)
	b.ended(id, end, filed, true, false)
	if s, r := total(filed); s != 100 || r != 5 || len(b.conns) != 0 {
		t.Errorf("%d and %d filed, %d connections kept, want 100, 5 and none", s, r, len(b.conns))
	}
}

// One that ended before any reading told its bytes has only what it was at the attach.
func TestAnEndedFlowNoReadingTold(t *testing.T) {
	b := flowBook{conns: map[flowConnID]*flowConn{}, was: 50, read: 100}
	rows := flowRows{}
	b.ended(flowConnID{1, 2}, flowEnded{Slot: 1, Last: 90, BaseSent: 100, Sent: 130}, rows, true, false)
	for _, v := range rows {
		if v.Sent != 30 || v.First != 50 || v.Last != 90 {
			t.Errorf("%+v", v)
		}
	}
	b.ended(flowConnID{1, 3}, flowEnded{Slot: 9, BaseSent: 100, Sent: 100}, rows, true, false)
	if len(rows) != 1 {
		t.Errorf("one that carried nothing made a row: %v", rows)
	}
}

func TestFlowRowSaysWhatItKnows(t *testing.T) {
	v4 := func(d byte) [16]byte { return [16]byte{10: 0xff, 11: 0xff, 12: 10, 15: d} }
	row := flowRow{Sent: 1, Received: 2, Begun: 3}
	in := flowRowKey{4, flowKey{Peer: v4(9), Port: 8080, Direction: NodeFlowIn}}.flow(row, time.Second)
	if in.Peer.Addr().String() != "10.0.0.9" || in.Peer.Port() != 0 || in.Port != 8080 || in.Interval != 4*time.Second {
		t.Errorf("%+v", in)
	}
	out := flowRowKey{4, flowKey{Peer: v4(9), Port: 8080, Service: v4(1), ServicePort: 80, Direction: NodeFlowOut, Dst: NodeFlowPostNAT}}.flow(row, time.Second)
	if out.Peer.String() != "10.0.0.9:8080" || out.Service.String() != "10.0.0.1:80" || out.Port != 0 {
		t.Errorf("%+v", out)
	}
	rest := flowRowKey{4, flowKey{Direction: NodeFlowOut, Rest: 1}}.flow(row, time.Second)
	if rest.Peer.IsValid() || !rest.Rest || rest.Sent != 1 {
		t.Errorf("%+v", rest)
	}
}
