package serve

import (
	"bytes"
	"context"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protojson"

	"github.com/trentas/ptop/pkg/collector"
	pb "github.com/trentas/ptop/pkg/streampb"
)

// A shed value is named by the payload it would have been on the stream, and
// a value the stream does not carry as an event by its own type.
func TestShedPayloadNames(t *testing.T) {
	for _, c := range []struct {
		t    reflect.Type
		want string
	}{
		{reflect.TypeOf(collector.FSEvent{}), "fs_event"},
		{reflect.TypeOf(collector.SecurityEvent{}), "security"},
		{reflect.TypeOf(collector.IOEBPFSnapshot{}), "io"},
		{reflect.TypeOf([]collector.LockEntry(nil)), "locks"},
		{reflect.TypeOf(collector.FDLimit{}), "collector.FDLimit"},
	} {
		if got := payloadName(c.t); got != c.want {
			t.Errorf("payloadName(%v) = %q, want %q", c.t, got, c.want)
		}
	}
}

// A report counts what was shed between the window's two readings, and
// leaves out what shed nothing in it.
func TestShedDelta(t *testing.T) {
	fs, sec := reflect.TypeOf(collector.FSEvent{}), reflect.TypeOf(collector.SecurityEvent{})
	from := []collector.ShedCount{{Probe: "io", Type: fs, Count: 10}, {Probe: "security", Type: sec, Count: 4}}
	to := []collector.ShedCount{{Probe: "io", Type: fs, Count: 25}, {Probe: "security", Type: sec, Count: 4},
		{Probe: "heap", Type: reflect.TypeOf(collector.HeapEvent{}), Count: 7}}
	got := shedDelta(from, to)
	want := []*pb.CollectorShed{{Probe: "io", Payload: "fs_event", Count: 15}, {Probe: "heap", Payload: "heap_event", Count: 7}}
	if len(got) != len(want) {
		t.Fatalf("shedDelta = %v, want %v", got, want)
	}
	for i := range want {
		if got[i].GetProbe() != want[i].GetProbe() || got[i].GetPayload() != want[i].GetPayload() || got[i].GetCount() != want[i].GetCount() {
			t.Errorf("shedDelta[%d] = %v, want %v", i, got[i], want[i])
		}
	}
	if shedDelta(to, to) != nil {
		t.Error("nothing shed between equal readings, want nil")
	}
}

type fakeShed struct {
	mu     sync.Mutex
	counts []collector.ShedCount
}

func (f *fakeShed) Shed() []collector.ShedCount {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]collector.ShedCount(nil), f.counts...)
}

// The hub's reading moves its version only when the counts change, and the
// JSONL export records them in band, ahead of the next event.
func TestHubShedReachesTheExport(t *testing.T) {
	src := &fakeShed{}
	h := &Hub{sinks: make(map[Sink]struct{}), shedSrc: src}
	h.refreshShed()
	if v, _ := h.shed(); v != 0 {
		t.Fatalf("version %d with nothing shed, want 0", v)
	}
	src.counts = []collector.ShedCount{{Probe: "io", Type: reflect.TypeOf(collector.FSEvent{}), Count: 3}}
	h.refreshShed()
	h.refreshShed() // unchanged: the version holds
	if v, list := h.shed(); v != 1 || len(list) != 1 || list[0].GetCount() != 3 {
		t.Fatalf("shed() = %d, %v, want version 1 with io fs_event 3", v, list)
	}

	var buf closeBuffer
	s, err := newJSONLSinkWriter(&buf, nil)
	if err != nil {
		t.Fatal(err)
	}
	s.watchShed(h.shed)
	s.Emit(&pb.Event{Category: pb.Category_CATEGORY_CPU, Payload: &pb.Event_Cpu{Cpu: &pb.CpuSample{}}})
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("%d lines, want the shed meta and the event:\n%s", len(lines), buf.String())
	}
	var meta pb.SubscribeResponse
	if err := protojson.Unmarshal([]byte(lines[0]), &meta); err != nil {
		t.Fatal(err)
	}
	sh := meta.GetMeta().GetShed()
	if len(sh) != 1 || sh[0].GetProbe() != "io" || sh[0].GetPayload() != "fs_event" || sh[0].GetCount() != 3 {
		t.Errorf("first line %s, want a meta with io fs_event 3", lines[0])
	}
}

// pollShed reads the source once some collector shed, and stops with its
// context.
func TestHubPollShedStops(t *testing.T) {
	h := &Hub{shedSrc: &fakeShed{}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { h.pollShed(ctx); close(done) }()
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("pollShed did not stop with its context")
	}
}

type closeBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *closeBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}
func (b *closeBuffer) Close() error { return nil }
func (b *closeBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}
