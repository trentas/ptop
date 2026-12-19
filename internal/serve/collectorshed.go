package serve

import (
	"context"
	"reflect"
	"sync/atomic"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/trentas/ptop/pkg/collector"
	pb "github.com/trentas/ptop/pkg/streampb"
)

// What the collectors shed before the stream (#272). A collector's queue is
// read by the bus, whose handlers run inline, and a value it cannot queue is
// shed and counted there (collector.Set.Shed). The hub reads the counts and
// every sink puts them on its stream as a StreamMeta, the way each sink puts
// its own drops there.

// shedPoll is how often the hub looks for new counts. A shed is reported at
// most this late, ahead of the next event after it.
const shedPoll = 500 * time.Millisecond

// shedSource is what the hub reads the sheds from: the collector Set.
type shedSource interface {
	Shed() []collector.ShedCount
}

// shedSourceOf keeps a nil Set out of the interface, where it would not be nil.
func shedSourceOf(set *collector.Set) shedSource {
	if set == nil {
		return nil
	}
	return set
}

// shedState is the hub's last reading: the counts and a version that moves
// when they change.
type shedState struct {
	ver  atomic.Uint64
	list atomic.Pointer[[]*pb.CollectorShed]
}

// shed returns the counts and their version. Version 0 means none yet.
func (h *Hub) shed() (uint64, []*pb.CollectorShed) {
	v := h.shedState.ver.Load()
	if p := h.shedState.list.Load(); p != nil {
		return v, *p
	}
	return v, nil
}

// pollShed refreshes the counts every shedPoll until ctx ends. It reads the
// Set only when some collector shed since the last look.
func (h *Hub) pollShed(ctx context.Context) {
	if h.shedSrc == nil {
		return
	}
	t := time.NewTicker(shedPoll)
	defer t.Stop()
	var gen uint64
	for {
		if g := collector.ShedGeneration(); g != gen {
			gen = g
			h.refreshShed()
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (h *Hub) refreshShed() {
	list := shedWire(h.shedSrc.Shed())
	if p := h.shedState.list.Load(); p != nil && shedEqual(*p, list) {
		return
	}
	if len(list) == 0 && h.shedState.list.Load() == nil {
		return
	}
	h.shedState.list.Store(&list)
	h.shedState.ver.Add(1)
}

func shedEqual(a, b []*pb.CollectorShed) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !proto.Equal(a[i], b[i]) {
			return false
		}
	}
	return true
}

// shedWire names each count by the payload its values would have been on the
// stream, found by mapping a zero value of the type: a table would drift from
// toEvent.
func shedWire(counts []collector.ShedCount) []*pb.CollectorShed {
	out := make([]*pb.CollectorShed, 0, len(counts))
	for _, c := range counts {
		out = append(out, &pb.CollectorShed{Probe: c.Probe, Payload: payloadName(c.Type), Count: c.Count})
	}
	return out
}

// payloadName is the Event payload field a value of t maps to, or t's own name
// when the stream does not carry it as an event.
func payloadName(t reflect.Type) string {
	if t == nil {
		return ""
	}
	if ev := toEvent(0, "", reflect.Zero(t).Interface()); ev != nil {
		m := ev.ProtoReflect()
		if fd := m.WhichOneof(m.Descriptor().Oneofs().ByName("payload")); fd != nil {
			return string(fd.Name())
		}
	}
	return t.String()
}

// shedDelta is what each probe and type shed between two readings of
// Set.Shed, keeping the ones that shed anything.
func shedDelta(from, to []collector.ShedCount) []*pb.CollectorShed {
	type key struct {
		probe string
		t     reflect.Type
	}
	base := make(map[key]uint64, len(from))
	for _, c := range from {
		base[key{c.Probe, c.Type}] = c.Count
	}
	var gained []collector.ShedCount
	for _, c := range to {
		if b := base[key{c.Probe, c.Type}]; c.Count > b {
			c.Count -= b
			gained = append(gained, c)
		}
	}
	if len(gained) == 0 {
		return nil
	}
	return shedWire(gained)
}
