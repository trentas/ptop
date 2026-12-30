package node

import (
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/trentas/ptop/internal/bpf"
	pb "github.com/trentas/ptop/pkg/streampb"
)

// steppedClock is a wall clock a test sets.
type steppedClock struct{ by atomic.Int64 }

func (s *steppedClock) measure() (time.Time, time.Duration) {
	boot, off := measureBoot()
	return boot.Add(time.Duration(s.by.Load())), off
}

func (s *steppedClock) now() time.Time { return time.Now().Add(time.Duration(s.by.Load())) }

// step sets the clock, and gives the recorder its notice of it.
func (s *steppedClock) step(r *Recorder, by time.Duration) {
	s.by.Add(int64(by))
	r.clock.check()
}

func clockAt(eras ...era) *clock { return &clock{base: time.Unix(0, 0), eras: eras} }

func TestClockSpans(t *testing.T) {
	at := func(s int) time.Time { return time.Unix(int64(s), 0) }
	ahead := func(s int) time.Duration { return time.Duration(s) * time.Second }
	const none = -1
	// The own time is 1000 to 2000, with a step at 1500.
	on, back := clockAt(era{}, era{at(1500), ahead(100)}), clockAt(era{}, era{at(1500), ahead(-100)})
	for _, c := range []struct {
		name     string
		c        *clock
		from, to int
		want     []span
	}{
		{"no step", clockAt(era{}), 1100, 1200, []span{{at(1100), at(1200)}}},
		{"in the future", on, 1700, 2300, []span{{at(1600), at(2200)}}},
		{"no bounds", on, none, none, []span{{time.Time{}, at(2000)}}},
		{"before it", on, 1100, 1200, []span{{at(1100), at(1200)}}},
		{"after it", on, 1700, 1800, []span{{at(1600), at(1700)}}},
		{"across it", on, 1400, 1700, []span{{at(1400), at(1600)}}},
		{"stepped over", on, 1520, 1580, []span{{at(1500), at(1500)}}},
		{"from inside what was stepped over", on, 1520, 1700, []span{{at(1500), at(1600)}}},
		{"read once, set back", back, 1100, 1200, []span{{at(1100), at(1200)}}},
		{"read twice", back, 1420, 1450, []span{{at(1420), at(1450)}, {at(1520), at(1550)}}},
		{"read twice, and on", back, 1420, 1700, []span{{at(1420), at(1500)}, {at(1520), at(1800)}}},
		{"to be read again", back, 1420, 1490, []span{{at(1420), at(1490)}, {at(1520), at(1590)}}},
		{"the clock is still to read it again", clockAt(era{}, era{at(1900), ahead(-500)}), 1450, 1600, []span{{at(1450), at(1600)}, {at(1950), at(2000)}}},
		{"since, set back", back, 1420, none, []span{{at(1420), at(1500)}, {at(1520), at(2000)}}},
		{"until, set back", back, none, 1450, []span{{time.Time{}, at(1450)}, {at(1500), at(1550)}}},
	} {
		stamp := func(s int) *timestamppb.Timestamp {
			if s == none {
				return nil
			}
			return timestamppb.New(at(s))
		}
		got := c.c.spans(stamp(c.from), stamp(c.to), at(2000))
		same := len(got) == len(c.want)
		for i := range got {
			same = same && got[i].from.Equal(c.want[i].from) && got[i].to.Equal(c.want[i].to)
		}
		if !same {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

func TestClockTellsAStepFromItsError(t *testing.T) {
	boot, off := time.Unix(1000, 0), 3*time.Microsecond
	c := newClock(func() (time.Time, time.Duration) { return boot, off })
	boot = boot.Add(-3 * time.Microsecond)
	if c.check(); len(c.known()) != 1 {
		t.Error("the measurement's error was taken for a step")
	}
	boot = boot.Add(20 * time.Microsecond)
	if c.check(); len(c.known()) != 2 {
		t.Error("20µs past the error is no step")
	}
	for range 2 * maxSteps {
		boot = boot.Add(time.Second)
		c.check()
	}
	now := c.now()
	if e := c.known(); len(e) != maxSteps || !e[0].from.IsZero() || !c.wall(now).Equal(boot.Add(now.Sub(c.base))) {
		t.Errorf("%d eras, the first from %v", len(e), e[0].from)
	}
}

// The notice of a step comes late, before or after the kernel's record of who
// made it. What ran between the two has the time the clock read.
func TestAStepIsWhereItWasMade(t *testing.T) {
	for _, first := range []string{"record", "notice"} {
		var s steppedClock
		c := newClock(s.measure)
		time.Sleep(2 * time.Millisecond)
		made := c.now()
		s.by.Add(int64(-time.Hour))
		if first == "record" {
			c.setting(made)
		}
		time.Sleep(15 * time.Millisecond)
		ran := c.now()
		time.Sleep(15 * time.Millisecond)
		c.check()
		if first == "notice" {
			c.setting(made)
		}
		if got, before := c.wall(ran), c.wall(made.Add(-time.Millisecond)); before.Sub(got) < 59*time.Minute {
			t.Errorf("the %s first: %v between the step and its notice, %v before it", first, got, before)
		}
		if e := c.known(); len(e) != 2 || !e[1].from.Equal(made) {
			t.Errorf("the %s first: the step is %v after it was made", first, e[len(e)-1].from.Sub(made))
		}
	}
	// Two that may have made it say nothing of when.
	var s steppedClock
	c := newClock(s.measure)
	time.Sleep(time.Millisecond)
	c.setting(c.now())
	time.Sleep(time.Millisecond)
	c.setting(c.now())
	s.by.Add(int64(time.Hour))
	time.Sleep(time.Millisecond)
	c.check()
	if e := c.known(); len(e) != 2 || !e[1].from.Equal(c.checked) {
		t.Errorf("two records: %v, want the notice's %v", e, c.checked)
	}
}

// The clock jumps by more than the rings' age. What they hold is as old as it
// was, and keeps the time it was recorded at.
func TestAStepOfTheClockLosesNothing(t *testing.T) {
	for _, by := range []time.Duration{24 * time.Hour, -24 * time.Hour} {
		t.Run(by.String(), func(t *testing.T) {
			var c steppedClock
			r, f := testRecorder(t, Options{measure: c.measure})
			plantPod(f)
			dump(t, r, &pb.DumpRequest{})
			if _, err := r.Arm(&pb.ArmRequest{Trigger: &pb.NodeTrigger{
				Kind: pb.NodeTriggerKind_NODE_TRIGGER_KIND_EXIT, ExitCause: pb.NodeExitCause_NODE_EXIT_CAUSE_ANY,
				Scope: &pb.NodeTrigger_PodUid{PodUid: podUID}, TtlSeconds: 3600,
			}}); err != nil {
				t.Fatal(err)
			}
			// The two clocks are read one after the other: a record's time is right to
			// within what comes between, and the windows below leave room for it.
			const room = time.Millisecond
			time.Sleep(2 * room)
			began := c.now()
			f.recs <- record(bpf.NodeExec, 9)
			if _, evs := dump(t, r, &pb.DumpRequest{}); len(evs) != 1 {
				t.Fatalf("%d events before the step", len(evs))
			}
			before := c.now()
			c.step(r, by)
			after := c.now()
			f.recs <- record(bpf.NodeAccept, 9)
			h, evs := dump(t, r, &pb.DumpRequest{})
			if len(evs) != 2 || !h.Complete {
				t.Fatalf("%d events of 2, complete %v", len(evs), h.Complete)
			}
			inside := func(what string, at *timestamppb.Timestamp, from, to time.Time) {
				if a := at.AsTime(); a.Before(from.Add(-time.Millisecond)) || a.After(to.Add(time.Millisecond)) {
					t.Errorf("%s at %v, not from %v to %v", what, a, from, to)
				}
			}
			inside("the exec", evs[0].Time, began, before)
			inside("the accept", evs[1].Time, after, c.now())
			inside("the dump's end", h.To, after, c.now())
			// By the times the clock read, each is in its own window.
			for _, w := range []struct {
				from, to time.Time
				want     pb.NodeEventKind
				whole    bool
			}{
				{began.Add(-room), before.Add(room), pb.NodeEventKind_NODE_EVENT_KIND_EXEC, true},
				// Set back a day, the clock had read it before the recorder.
				{after, c.now(), pb.NodeEventKind_NODE_EVENT_KIND_ACCEPT, by > 0},
			} {
				h, evs := dump(t, r, &pb.DumpRequest{From: timestamppb.New(w.from), To: timestamppb.New(w.to)})
				if len(evs) != 1 || evs[0].Kind != w.want || h.Complete != w.whole {
					t.Errorf("%v: %d events, complete %v", w.want, len(evs), h.Complete)
				}
			}
			l := r.ListTriggers()
			if len(l.Triggers) != 1 {
				t.Fatal("the trigger's hour was over with the step")
			}
			inside("the trigger's arming", l.Triggers[0].ArmedAt, began.Add(-time.Second), before)
		})
	}
}

// A clock set back reads the same times twice. What happened between the two
// is not of the window.
func TestAWindowTheClockReadTwice(t *testing.T) {
	var c steppedClock
	r, f := testRecorder(t, Options{measure: c.measure})
	plantPod(f)
	from := c.now()
	f.recs <- record(bpf.NodeExec, 9)
	dump(t, r, &pb.DumpRequest{})
	to := c.now()
	time.Sleep(20 * time.Millisecond)
	f.recs <- record(bpf.NodeAccept, 9) // read once
	dump(t, r, &pb.DumpRequest{})
	c.step(r, from.Sub(c.now()))
	f.recs <- record(bpf.NodeConnect, 9)
	dump(t, r, &pb.DumpRequest{})
	to = maxTime(to, c.now())
	if to.Sub(from) > 15*time.Millisecond {
		t.Skip("the machine is too slow to plant this")
	}
	req := &pb.SummarizeRequest{From: timestamppb.New(from), To: timestamppb.New(to), PodUids: []string{podUID}}
	time.Sleep(time.Until(to.Add(-time.Duration(c.by.Load())))) // it is not in the future
	s, err := r.Summarize(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}
	for kind, want := range map[pb.NodeEventKind]uint64{
		pb.NodeEventKind_NODE_EVENT_KIND_EXEC:    1,
		pb.NodeEventKind_NODE_EVENT_KIND_CONNECT: 1,
		pb.NodeEventKind_NODE_EVENT_KIND_ACCEPT:  0,
	} {
		for _, k := range s.Workloads[0].Counts {
			if k.Kind == kind && (k.Count == nil || *k.Count != want) {
				t.Errorf("%v: %v, want %d", kind, k, want)
			}
		}
	}
}

func maxTime(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

// A file's time is the wall clock's. Set back, it can say less than whether the
// file came after the container.
func TestAFileIsPlacedAcrossAStep(t *testing.T) {
	at := func(s int) time.Time { return time.Unix(int64(s), 0) }
	yes, no := true, false
	back := clockAt(era{}, era{at(1500), -300 * time.Second})
	for _, c := range []struct {
		name                string
		c                   *clock
		changed, start, ran int
		want                *bool
	}{
		{"the image's", back, 900, 1400, 1600, &no},
		{"written after the step", back, 1220, 1400, 1600, nil}, // or at 1220, before the container
		{"written after it, to a container of after it", back, 1290, 1510, 1700, nil},
		{"the clock has not come to it again", back, 1290, 1400, 1550, &no},
		{"forwards", clockAt(era{}, era{at(1500), 300 * time.Second}), 1850, 1400, 1600, &yes},
	} {
		got := c.c.after(at(c.changed), at(c.start), at(c.ran))
		if (got == nil) != (c.want == nil) || got != nil && *got != *c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}

// Every time a recorder sends is turned, but a file's and a capture's report.
func TestOutwardTurnsEveryTime(t *testing.T) {
	c := clockAt(era{}, era{time.Unix(100, 0), time.Hour})
	var fill func(m protoreflect.Message, depth int)
	fill = func(m protoreflect.Message, depth int) {
		for i := range m.Descriptor().Fields().Len() {
			f := m.Descriptor().Fields().Get(i)
			if f.Message() == nil || f.IsMap() || depth > 6 {
				continue
			}
			set := func(sub protoreflect.Message) {
				if ts, ok := sub.Interface().(*timestamppb.Timestamp); ok {
					ts.Seconds = 1000
					return
				}
				fill(sub, depth+1)
			}
			if f.IsList() {
				set(m.Mutable(f).List().AppendMutable().Message())
			} else if f.ContainingOneof() == nil || f.ContainingOneof().IsSynthetic() || m.WhichOneof(f.ContainingOneof()) == nil {
				set(m.Mutable(f).Message())
			}
		}
	}
	seen, kept := 0, 0
	var look func(m protoreflect.Message, own bool)
	look = func(m protoreflect.Message, own bool) {
		m.Range(func(f protoreflect.FieldDescriptor, v protoreflect.Value) bool {
			if f.Message() == nil || f.IsMap() {
				return true
			}
			one := func(sub protoreflect.Message) {
				ts, ok := sub.Interface().(*timestamppb.Timestamp)
				if !ok {
					look(sub, own && sub.Descriptor().Name() != "CaptureReport")
					return
				}
				want := int64(1000)
				if own && f.FullName() != "ptop.v1.NodeExec.file_changed" {
					want += 3600
					seen++
				} else {
					kept++
				}
				if ts.Seconds != want {
					t.Errorf("%s is %d, want %d", f.FullName(), ts.Seconds, want)
				}
			}
			if f.IsList() {
				for i := range v.List().Len() {
					one(v.List().Get(i).Message())
				}
			} else {
				one(v.Message())
			}
			return true
		})
	}
	exec := &pb.NodeEvent{Detail: &pb.NodeEvent_Exec{Exec: &pb.NodeExec{}}}
	for _, m := range []proto.Message{exec, &pb.NodeEvent{}, &pb.DumpHeader{}, &pb.SummarizeResponse{}, &pb.ListTriggersResponse{}, &pb.NodeTriggerFire{}} {
		fill(m.ProtoReflect(), 0)
		was := proto.Clone(m)
		look(outward(c, m).ProtoReflect(), true)
		if !proto.Equal(m, was) {
			t.Errorf("%T: what others hold was changed", m)
		}
	}
	if seen < 20 || kept < 2 {
		t.Errorf("%d times turned and %d kept: the messages were not filled", seen, kept)
	}
}
