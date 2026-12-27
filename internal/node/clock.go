package node

import (
	"fmt"
	"os"
	"slices"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/trentas/ptop/pkg/streampb"
)

// maxSteps bounds the steps remembered. Past it the oldest is forgotten.
const maxSteps = 1024

// noticeLate is how late the notice of a step is worth a word.
const noticeLate = 10 * time.Millisecond

// clock is the recorder's own time: the wall clock as it read when the
// recorder started, moved on by the boot clock. The rings, the windows, the
// losses and the triggers are kept by it, so that a step of the wall clock
// neither ages what is held nor puts it in the future.
//
// Until the wall clock steps, the two are one. After, the own time is turned
// into the wall clock's as it read at that instant, on the way in and out.
type clock struct {
	base    time.Time // the machine's boot, on the own time
	measure func() (boot time.Time, off time.Duration)

	mu      sync.Mutex
	eras    []era // in order; the first goes back for ever
	erred   time.Duration
	checked time.Time   // on the own time
	steps   []step      // that nobody has taken
	since   time.Time   // the look before the one that saw the last step
	set     []time.Time // the last few times a process was about to set it
}

// step is one of the wall clock.
type step struct {
	since, at time.Time // between which it happened, on the own time
	by        time.Duration
}

// era is a time in which the wall clock did not step.
type era struct {
	from  time.Time     // on the own time
	ahead time.Duration // the wall clock's lead over the own time
}

// span is a stretch of the own time, its ends included.
type span struct{ from, to time.Time }

func newClock(measure func() (time.Time, time.Duration)) *clock {
	boot, off := measure()
	return &clock{base: boot, measure: measure, eras: []era{{}}, erred: off, checked: boot.Add(sinceBoot())}
}

// now is the own time. It has no monotonic reading: time.Since and time.Until
// do not go with it.
func (c *clock) now() time.Time { return c.base.Add(sinceBoot()) }

// check looks for a step since the last one. Both of the clocks it compares are
// slewed together, so that only a step moves one against the other, and what is
// under the two measurements' error is none.
func (c *clock) check() {
	c.mu.Lock()
	defer c.mu.Unlock()
	since := c.checked
	boot, off := c.measure()
	if boot.IsZero() {
		return
	}
	c.checked = c.now()
	ahead := boot.Sub(c.base)
	moved := ahead - c.eras[len(c.eras)-1].ahead
	if moved.Abs() <= max(off, c.erred)+time.Microsecond {
		return
	}
	c.eras, c.erred, c.since = append(c.eras, era{c.checked, ahead}), off, since
	c.place()
	if c.steps = append(c.steps, step{since, c.checked, moved}); len(c.steps) > maxSteps {
		c.steps = c.steps[1:]
	}
	if len(c.eras) > maxSteps {
		c.eras = append([]era{{ahead: c.eras[1].ahead}}, c.eras[2:]...) // others may be reading these
	}
}

// setting takes the kernel's record of a process that was about to set the wall
// clock.
func (c *clock) setting(at time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.set = append(c.set, at); len(c.set) > maxSetters {
		c.set = c.set[1:]
	}
	c.place()
}

// place puts the last step where it was made, when one record of the kernel's
// says so. The notice of a step comes after it, and what ran between the two
// would have the time of before. The caller holds mu.
func (c *clock) place() {
	last := len(c.eras) - 1
	if last == 0 || c.since.IsZero() {
		return
	}
	seen := c.eras[last].from
	var made time.Time
	for _, at := range c.set {
		if at.After(c.since) && at.Before(seen) {
			if !made.IsZero() {
				return
			}
			made = at
		}
	}
	if made.IsZero() || !made.After(c.eras[last-1].from) {
		return
	}
	c.eras = slices.Clone(c.eras) // others may be reading them
	c.eras[last].from, c.since = made, time.Time{}
	if late := seen.Sub(made); late > noticeLate {
		fmt.Fprintf(os.Stderr, "[ptop] node: a step of the wall clock was noticed %v after it was made\n", late.Round(time.Microsecond))
	}
}

// takeSteps returns the steps up to a time, once.
func (c *clock) takeSteps(to time.Time) (out []step) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for len(c.steps) > 0 && !c.steps[0].at.After(to) {
		out, c.steps = append(out, c.steps[0]), c.steps[1:]
	}
	return out
}

func (c *clock) known() []era {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.eras[:len(c.eras):len(c.eras)] // appended to, never rewritten
}

// wall is what the wall clock read at an instant of the own time.
func (c *clock) wall(at time.Time) time.Time {
	eras := c.known()
	for i := len(eras) - 1; i > 0; i-- {
		if !at.Before(eras[i].from) {
			return at.Add(eras[i].ahead)
		}
	}
	return at.Add(eras[0].ahead)
}

// spans is when the wall clock read from from to to: once, unless it was set
// back and read it twice. A bound that is absent is one of the instants, not of
// the clock: the zero time, and now. A time the clock stepped over is the
// instant of the step.
func (c *clock) spans(from, to *timestamppb.Timestamp, now time.Time) []span {
	eras := c.known()
	var out []span
	var over time.Time
	for i, e := range eras {
		s, last := span{e.from, now}, i == len(eras)-1
		if !last {
			s.to = eras[i+1].from
		}
		if from != nil {
			if at := from.AsTime().Add(-e.ahead); i == 0 || at.After(s.from) {
				s.from = at
			} else if over.IsZero() {
				over = e.from
			}
		}
		if to != nil {
			if at := to.AsTime().Add(-e.ahead); last || at.Before(s.to) {
				s.to = at
			}
		}
		if len(out) > 0 && s.to.After(now) {
			s.to = now // it was read once, which is the time that is meant
		}
		if n := len(out); s.to.Before(s.from) && len(eras) > 1 {
			continue
		} else if n > 0 && !out[n-1].to.Before(s.from) {
			out[n-1].to = s.to
		} else {
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		out = []span{{over, over}}
	}
	return out
}

// outward turns a message's own times into the wall clock's. What it is given
// is left as it is: others may hold it.
func outward[M proto.Message](c *clock, m M) M {
	if len(c.known()) == 1 {
		return m
	}
	m = proto.Clone(m).(M)
	c.turn(m.ProtoReflect())
	return m
}

func (c *clock) turn(m protoreflect.Message) {
	if _, ok := m.Interface().(*pb.CaptureReport); ok {
		return // another ptop's, by the wall clock
	}
	m.Range(func(f protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		if f.Message() == nil || f.IsMap() {
			return true
		}
		if f.IsList() {
			for i := range v.List().Len() {
				c.turnField(f, v.List().Get(i).Message())
			}
			return true
		}
		c.turnField(f, v.Message())
		return true
	})
}

// wallFields are the times that are not the recorder's own.
var wallFields = map[protoreflect.FullName]bool{
	"ptop.v1.NodeExec.file_changed": true, // an inode's
}

func (c *clock) turnField(f protoreflect.FieldDescriptor, m protoreflect.Message) {
	t, ok := m.Interface().(*timestamppb.Timestamp)
	if !ok {
		c.turn(m)
		return
	}
	if !wallFields[f.FullName()] {
		w := timestamppb.New(c.wall(t.AsTime()))
		t.Seconds, t.Nanos = w.Seconds, w.Nanos
	}
}

// after reports whether a file that ran at an instant had changed after
// another. Its time is the wall clock's, which may have read it more than once:
// nil when that leaves both.
func (c *clock) after(changed, start, ran time.Time) *bool {
	var out *bool
	for i, s := range c.spans(timestamppb.New(changed), timestamppb.New(changed), ran) {
		if i > 0 && s.from.After(ran.Add(time.Second)) {
			continue // the clock has not come to it again
		}
		is := s.from.After(start)
		if out != nil && *out != is {
			return nil
		}
		out = &is
	}
	return out
}
