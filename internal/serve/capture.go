package serve

import (
	"context"
	"errors"
	"fmt"
	"os"
	"reflect"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/trentas/ptop/internal/report"
	"github.com/trentas/ptop/pkg/collector"
	pb "github.com/trentas/ptop/pkg/streampb"
)

// The defaults of a capture, shared by `ptop --for` (#156) and the MCP capture
// tool (#187) so that the two cannot drift apart.
const (
	// MinCaptureWindow and MaxCaptureWindow bound a window. Below a second
	// most axes have not published twice, and a total needs two readings.
	// Above five minutes the stream is the right tool, and an agent that
	// forgot a unit has not asked for an hour of probes on someone's host.
	MinCaptureWindow = time.Second
	MaxCaptureWindow = 5 * time.Minute

	// CaptureHeapBudgetPct is the overhead budget a capture runs the heap
	// probe under when heap was asked for and no budget was: the capture
	// detaches the probe rather than let it cost the target more than this
	// share of its CPU.
	CaptureHeapBudgetPct = 5.0
)

// CaptureDisable is what a capture switches off. probes (comma-separated)
// names what runs, and nothing else does. Without it everything runs but heap,
// whose probe fires on every allocation, plus whatever disable named.
func CaptureDisable(probes string, disable map[string]bool) (map[string]bool, error) {
	if probes != "" {
		return collector.ParseOnly(probes)
	}
	out := map[string]bool{collector.SubsystemHeap: true}
	for name := range disable {
		out[name] = true
	}
	return out, nil
}

// ProbesActive reports whether any probe was running (active or partial,
// #210) as the window opened. Without one the report is a probe set and
// nothing else. A partial set is still a measurement: a host without
// CAP_SYS_ADMIN would otherwise fail every capture.
func ProbesActive(r *pb.CaptureReport) bool {
	for _, p := range r.GetTarget().GetProbes() {
		if running(p.GetState()) {
			return true
		}
	}
	return false
}

// running is collector.ProbeState.Running on the wire enum.
func running(s pb.ProbeState) bool {
	return s == pb.ProbeState_PROBE_STATE_ACTIVE || s == pb.ProbeState_PROBE_STATE_PARTIAL
}

// CaptureOptions tunes a Capture (#156).
type CaptureOptions struct {
	// For is how long the window runs once every probe has attached.
	For time.Duration
	// TopN and ListCap go to the report; see report.Config.
	TopN, ListCap int
	// JSONLPath, if set, also writes the window's raw events there, as --serve
	// --export does: the report is the digest, this is what it was made from.
	JSONLPath string
	// Build identifies this ptop in the report's handshake (#145).
	Build PtopBuild
	// Exited closes when the target is gone, which ends the window early. nil
	// never closes; see WatchPID.
	Exited <-chan struct{}
	// Started, if set, is closed when the window opens: after the events
	// start reaching the report, and before the window's clock runs.
	Started chan<- struct{}
}

// Capture runs one fixed window over the target feed is watching and returns
// its report (#156). The window opens once Capture is running, so the caller
// starts the feed (and with it every probe) first: attaching takes a second or
// two, and that time is not part of the window.
//
// The report is built from the events the stream would carry, through the same
// Hub that maps them for a subscriber, so a report and a stream of one capture
// agree. It ends when opts.For runs out, when ctx is cancelled (INTERRUPTED), or
// when opts.Exited closes (TARGET_EXITED). Either way the report covers what
// was observed.
func Capture(ctx context.Context, target Target, feed *collector.Feed, resolver StackResolver, opts CaptureOptions) (*pb.CaptureReport, error) {
	if opts.For <= 0 {
		return nil, fmt.Errorf("serve: capture window of %v", opts.For)
	}
	w, err := openWindow(ctx, target, feed, resolver, opts)
	if err != nil {
		return nil, err
	}
	fmt.Fprintf(os.Stderr, "[ptop] capturing %s for %v\n", target, opts.For)
	if opts.Started != nil {
		close(opts.Started)
	}

	how := pb.WindowEnd_WINDOW_END_COMPLETE
	timer := time.NewTimer(opts.For)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
		how = pb.WindowEnd_WINDOW_END_INTERRUPTED
	case <-opts.Exited:
		how = pb.WindowEnd_WINDOW_END_TARGET_EXITED
	}
	return w.close(how), nil
}

// window is one capture window over a running feed, from the moment events
// start reaching its report to the report itself. Capture runs one for a
// fixed time, and RunCommand for a command's life (#226).
type window struct {
	hub       *Hub
	b         *report.Builder
	readings  *readingWatch
	info      *pb.TargetInfo
	set       *collector.Set
	start     time.Time
	shedFrom  []collector.ShedCount
	requested time.Duration
	done      []func()
}

// openWindow attaches a report builder to a hub over feed and opens the
// window. The feed is started first, so attaching is not part of it.
func openWindow(ctx context.Context, target Target, feed *collector.Feed, resolver StackResolver, opts CaptureOptions) (*window, error) {
	if feed == nil {
		return nil, errors.New("serve: Capture needs a running feed")
	}
	buildID := ""
	if resolver != nil {
		buildID = resolver.ProcessBuildID()
	}
	hub := NewHub(target, buildID, feed.Set)
	hub.build = opts.Build.wire()
	hub.targetBuild = readTargetBuild(target)

	w := &window{
		hub:       hub,
		b:         report.New(report.Config{TopN: opts.TopN, ListCap: opts.ListCap}),
		readings:  &readingWatch{},
		set:       feed.Set,
		requested: opts.For,
	}
	hub.AddSink(w.b)
	hub.AddSink(w.readings)
	if opts.JSONLPath != "" {
		js, err := newJSONLSink(opts.JSONLPath, hub.targetInfo())
		if err != nil {
			return nil, fmt.Errorf("serve: jsonl export: %w", err)
		}
		js.watchShed(hub.shed)
		hub.AddSink(js)
		w.done = append(w.done, func() { hub.RemoveSink(js); _ = js.Close() })
		fmt.Fprintf(os.Stderr, "[ptop] also exporting events to %s\n", opts.JSONLPath)
	}

	// The probe set as the window opens. A probe that changes state during it
	// is in the report's probe_changes, in order with what it explains.
	w.info = hub.targetInfo()

	hubCtx, detach := context.WithCancel(ctx)
	w.done = append(w.done, detach)
	hub.Start(hubCtx, feed.Bus)
	w.start = time.Now()
	w.shedFrom = feed.Set.Shed()
	hub.reportProbes()
	return w, nil
}

// close ends the window and renders its report.
func (w *window) close(how pb.WindowEnd) *pb.CaptureReport {
	end := time.Now()
	w.hub.RemoveSink(w.b)
	w.hub.RemoveSink(w.readings)
	rep := w.b.Report(w.info, report.Window{Start: w.start, End: end, Requested: w.requested, How: how})
	// What the collectors shed during the window (#272): the report is built
	// from the events that reached the hub, and these never did.
	rep.Shed = shedDelta(w.shedFrom, w.set.Shed())
	for i := len(w.done) - 1; i >= 0; i-- {
		w.done[i]()
	}
	return rep
}

// readingWatch notes when each kind of periodic reading reached the hub, so
// a window can wait for the readings that follow a moment (#226).
type readingWatch struct {
	mu    sync.Mutex
	since time.Time
	floor time.Duration
	seen  map[reflect.Type]int // arrivals since `since`; a kind before it is 0
}

func (r *readingWatch) Emit(ev *pb.Event) {
	if ev == nil || isPerOccurrence(ev) {
		return
	}
	switch ev.GetPayload().(type) {
	case *pb.Event_ProbeChange, *pb.Event_Startup:
		return // sent once, not a reading that comes again
	}
	t := reflect.TypeOf(ev.GetPayload())
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.seen == nil {
		r.seen = map[reflect.Type]int{}
	}
	if r.since.IsZero() {
		r.seen[t] = 0 // a kind that publishes, counted from the mark
		return
	}
	r.seen[t]++
}

func (r *readingWatch) Close() error { return nil }

// mark starts counting arrivals from now.
func (r *readingWatch) mark() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.since = time.Now()
	if r.floor == 0 {
		r.floor = settleFloor
	}
	for t := range r.seen {
		r.seen[t] = 0
	}
}

// settleFloor is how long after the mark the kinds of reading are taken as
// known. A command that ran for less than a reading's period ended before
// any reading came, and its window would otherwise close at once, with no
// reading at all. The slowest collector publishes every second.
const settleFloor = 1500 * time.Millisecond

// settled reports whether every kind of reading has arrived twice since the
// mark, once the floor has passed. Once is not enough: a reading can be
// stamped, and published, after a moment it began reading before. The second
// began after the first was published, so after the mark.
func (r *readingWatch) settled() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.since.IsZero() || time.Since(r.since) < r.floor {
		return false
	}
	for _, n := range r.seen {
		if n < 2 {
			return false
		}
	}
	return true
}

// awaitBaselines waits out the floor, by which each axis has taken its first
// reading in the window: they publish every second or faster. One whose first
// reading is later than that (the futex collector's symbolizes its sites)
// takes it with the command running. A signal from sigs ends the wait, and is
// returned with false.
func (r *readingWatch) awaitBaselines(sigs <-chan os.Signal) (os.Signal, bool) {
	floor := time.NewTimer(settleFloor)
	defer floor.Stop()
	select {
	case sig := <-sigs:
		return sig, false
	case <-floor.C:
	}
	return nil, true
}

// settle waits until every periodic reading has been taken twice since the
// mark, for at most max.
func (r *readingWatch) settle(ctx context.Context, max time.Duration) bool {
	deadline := time.NewTimer(max)
	defer deadline.Stop()
	tick := time.NewTicker(25 * time.Millisecond)
	defer tick.Stop()
	for !r.settled() {
		select {
		case <-ctx.Done():
			return false
		case <-deadline.C:
			return false
		case <-tick.C:
		}
	}
	return true
}

// watchInterval is how often WatchPID looks. An exit is reported up to this
// late, which is what the report's duration then over-counts by.
const watchInterval = 100 * time.Millisecond

// WatchPID returns a channel closed once pid is gone: no such process, or a
// zombie, which has exited and only waits for its parent to reap it. It stops
// looking when ctx is cancelled.
func WatchPID(ctx context.Context, pid int) <-chan struct{} {
	gone := make(chan struct{})
	go func() {
		t := time.NewTicker(watchInterval)
		defer t.Stop()
		for {
			if pidGone(pid) {
				close(gone)
				return
			}
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	}()
	return gone
}

func pidGone(pid int) bool {
	if errors.Is(syscall.Kill(pid, 0), syscall.ESRCH) {
		return true
	}
	// A zombie still answers kill(0). On Linux its state says it exited; where
	// there is no /proc, the read fails and the answer is kill's.
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return false
	}
	// The state follows the command name, which is in parentheses and may
	// itself contain them: read it after the last one.
	s := string(b)
	i := strings.LastIndexByte(s, ')')
	if i < 0 || i+2 >= len(s) {
		return false
	}
	state := s[i+2]
	return state == 'Z' || state == 'X'
}
