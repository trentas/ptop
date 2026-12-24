// Package node is node mode (#214): every process on the machine, its
// security-relevant events attributed to the container and pod they ran in,
// kept in a ring in memory and sent only when a client asks for a window.
package node

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/trentas/ptop/internal/bpf"
	pb "github.com/trentas/ptop/pkg/streampb"
)

// ClassSecurityCore is the one class of events there is so far.
const ClassSecurityCore = "security-core"

// KnownClasses lists the classes --events takes.
func KnownClasses() string { return ClassSecurityCore }

// CheckClasses refuses an --events list that names anything else, or nothing.
func CheckClasses(spec string) error {
	for _, c := range strings.Split(spec, ",") {
		if c = strings.TrimSpace(c); c != ClassSecurityCore {
			return fmt.Errorf("unknown event class %q (known: %s)", c, KnownClasses())
		}
	}
	return nil
}

// MinRingBytes is the least a ring is worth having at.
const MinRingBytes = 64 << 10

const (
	DefaultRingBytes = 64 << 20
	DefaultRingAge   = 15 * time.Minute

	// lossEvery is how often the kernel's lost counters are read, and so how
	// narrow a loss is placed.
	lossEvery = time.Second
	// maxLosses bounds the losses remembered. Past it the oldest two merge.
	maxLosses = 1024
	// syncTimeout bounds a dump's wait for the records the kernel has made.
	syncTimeout = 5 * time.Second
)

// source is the kernel's side: *bpf.NodeTracer.
type source interface {
	Next() (bpf.NodeRecord, error)
	Flush() error
	Lost() map[bpf.NodeKind]uint64
	Attach(bpf.NodeHook) error
	Detach(bpf.NodeHook)
	Attached(bpf.NodeHook) bool
	Cost() (bpf.NodeCost, error)
	MapBytes() uint64
	Close() error
}

// Options bound the ring. Zero is the default.
type Options struct {
	RingBytes int
	RingAge   time.Duration
	Budget    Budget
	Build     *pb.PtopBuild

	self func() (cpu time.Duration, rss uint64, ok bool) // tests: ptop's own cost
}

// Recorder records until Close, and serves dumps meanwhile.
type Recorder struct {
	opts   Options
	src    source
	probe  *pb.ProbeInfo
	owners *owners // the read loop's

	flushed chan struct{}
	syncMu  sync.Mutex // one flush at a time
	done    chan struct{}
	stop    chan struct{}
	closing sync.Once

	mu       sync.Mutex
	ring     ring
	losses   []loss
	lost     map[bpf.NodeKind]uint64 // as last read
	lostRead time.Time
	sheds    []shed
	usage    usage  // the last readings
	dumps    int    // being sent
	dumped   bool   // one was, since the last reading
	records  uint64 // read since the start
}

// shed is a time a unit was off. A zero to: it still is.
type shed struct {
	unit     shedUnit
	from, to time.Time
	reason   pb.NodeShedReason
}

type usage struct {
	programs, ptop float64 // % of one core
	memory         uint64
	known          bool
}

type loss struct {
	after, before time.Time
	kind          bpf.NodeKind
	n             uint64
}

// Start attaches the probe and begins recording.
func Start(opts Options) (*Recorder, error) {
	tr, err := bpf.OpenNodeTracer()
	if err != nil {
		return nil, err
	}
	// After the attach: a cgroup made in between is in both the walk and the
	// ring, and none is in neither.
	own, gaps := newOwners()
	return start(tr, own, tr.Gaps, gaps, opts), nil
}

// start runs a recorder over src. missed is what the probe may not see, and
// makes it partial; unresolved is what it sees and cannot attribute.
func start(src source, own *owners, missed, unresolved []string, opts Options) *Recorder {
	if opts.RingBytes <= 0 {
		opts.RingBytes = DefaultRingBytes
	}
	if opts.RingAge <= 0 {
		opts.RingAge = DefaultRingAge
	}
	opts.Budget = opts.Budget.withDefaults()
	if opts.self == nil {
		opts.self = self
	}
	now := time.Now()
	r := &Recorder{
		opts: opts, src: src, owners: own,
		probe: &pb.ProbeInfo{
			Name: bpf.NodeProbe, State: pb.ProbeState_PROBE_STATE_ACTIVE, Source: "eBPF",
			Detail: strings.Join(append(append([]string{}, missed...), unresolved...), "; "),
		},
		flushed: make(chan struct{}, 1), done: make(chan struct{}), stop: make(chan struct{}),
		ring:     ring{maxBytes: opts.RingBytes, maxAge: opts.RingAge, since: now},
		lost:     map[bpf.NodeKind]uint64{},
		lostRead: now,
	}
	if len(missed) > 0 {
		r.probe.State = pb.ProbeState_PROBE_STATE_PARTIAL
	}
	go r.read()
	go r.watchLosses()
	go r.govern()
	return r
}

// Probe is the probe's outcome, as a dump's header carries it.
func (r *Recorder) Probe() *pb.ProbeInfo { return r.probe }

func (r *Recorder) read() {
	defer close(r.done)
	warned := false
	for {
		rec, err := r.src.Next()
		switch {
		case errors.Is(err, io.EOF):
			return
		case errors.Is(err, bpf.ErrNodeFlushed):
			select {
			case r.flushed <- struct{}{}:
			default:
			}
			continue
		case err != nil:
			if !warned {
				fmt.Fprintf(os.Stderr, "[ptop] node: reading a record: %v\n", err)
				warned = true
			}
			continue
		}
		if rec.Kind == bpf.NodeMkdir {
			if !rec.PathCut {
				r.owners.learn(rec.CgroupID, rec.Path)
			}
			continue
		}
		ev := event(rec, r.owners.of(rec.CgroupID), bootWall())
		if ev == nil {
			continue
		}
		msg, err := proto.Marshal(ev)
		if err != nil {
			continue // a string that is not UTF-8 was made valid already
		}
		r.mu.Lock()
		r.records++
		r.ring.add(ev.Time.AsTime(), msg)
		r.mu.Unlock()
	}
}

func (r *Recorder) watchLosses() {
	t := time.NewTicker(lossEvery)
	defer t.Stop()
	for {
		select {
		case <-r.stop:
			return
		case now := <-t.C:
			r.readLosses()
			r.mu.Lock()
			r.ring.expire(now) // on a quiet machine no event does it
			r.forget()
			r.mu.Unlock()
		}
	}
}

// readLosses places what the kernel's counters gained between the last
// reading and this one.
func (r *Recorder) readLosses() {
	r.mu.Lock()
	defer r.mu.Unlock()
	lost, now := r.src.Lost(), time.Now()
	for k, n := range lost {
		if gained := n - r.lost[k]; gained > 0 {
			r.losses = append(r.losses, loss{after: r.lostRead, before: now, kind: k, n: gained})
		}
		r.lost[k] = n
	}
	r.lostRead = now
	for len(r.losses) > maxLosses {
		a, b := r.losses[0], &r.losses[1]
		b.after = a.after
		if a.kind != b.kind {
			b.kind = 0
		}
		b.n += a.n
		r.losses = r.losses[1:]
	}
}

// sync waits until every record the kernel has made is in the ring.
func (r *Recorder) sync(ctx context.Context) error {
	r.syncMu.Lock()
	defer r.syncMu.Unlock()
	select { // one that arrived after its dump gave up
	case <-r.flushed:
	default:
	}
	if err := r.src.Flush(); err != nil {
		return err
	}
	select {
	case <-r.flushed:
		return nil
	case <-r.done:
		return errors.New("the recorder has stopped")
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(syncTimeout):
		return errors.New("the recorder is behind: the records the kernel holds were not read in time")
	}
}

// Dump sends a window of the ring: a header, then its events.
func (r *Recorder) Dump(ctx context.Context, req *pb.DumpRequest, send func(*pb.DumpResponse) error) error {
	r.mu.Lock()
	r.dumps++
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		r.dumps--
		r.dumped = true
		r.mu.Unlock()
	}()
	asked := time.Now()
	if err := r.sync(ctx); err != nil {
		return err
	}
	r.readLosses()

	r.mu.Lock()
	r.ring.expire(asked)
	h := &pb.DumpHeader{
		CoveredFrom: timestamppb.New(r.ring.since),
		Probe:       r.probe, Ptop: r.opts.Build,
		Ring: &pb.NodeRing{
			MaxBytes: uint64(r.ring.maxBytes), MaxAgeSeconds: uint64(r.opts.RingAge / time.Second),
			Bytes: uint64(r.ring.bytes), Events: uint64(r.ring.n),
		},
	}
	from, to := r.ring.since, asked
	if req.From != nil {
		from = req.From.AsTime()
	}
	if req.To != nil {
		to = req.To.AsTime()
	}
	h.From, h.To = timestamppb.New(from), timestamppb.New(to)
	h.Complete = !from.Before(r.ring.since) && !to.After(asked)
	for _, l := range r.losses {
		if l.before.Before(from) || l.after.After(to) {
			continue
		}
		h.Losses = append(h.Losses, &pb.NodeLoss{
			After: timestamppb.New(l.after), Before: timestamppb.New(l.before),
			Kind: eventKinds[l.kind], Records: l.n,
		})
		// A cgroup's creation is no event: losing one leaves its events
		// unresolved, and present.
		if l.kind != bpf.NodeMkdir && (l.kind == 0 || wantsKind(req, eventKinds[l.kind])) {
			h.Complete = false
		}
	}
	r.coverSheds(h, req, from, to)
	h.Budget = r.budget()
	var window [][]byte
	for at, msg := range r.ring.between(from, to) {
		if !at.Before(from) && !at.After(to) {
			window = append(window, msg)
		}
	}
	r.mu.Unlock()

	// Picked before the header goes out, which counts them.
	picked := window[:0]
	for _, msg := range window {
		var ev pb.NodeEvent
		if err := proto.Unmarshal(msg, &ev); err != nil {
			return err
		}
		if !wantsKind(req, ev.Kind) {
			continue
		}
		unresolved := ev.Owner.Attribution == pb.NodeAttribution_NODE_ATTRIBUTION_UNRESOLVED
		if unresolved {
			h.Unresolved++
		}
		if wantsOwner(req, ev.Owner) || unresolved && req.IncludeUnresolved {
			picked = append(picked, msg)
		}
	}
	h.Events = uint64(len(picked))
	if err := send(&pb.DumpResponse{Kind: &pb.DumpResponse_Header{Header: h}}); err != nil {
		return err
	}
	for _, msg := range picked {
		ev := &pb.NodeEvent{}
		if err := proto.Unmarshal(msg, ev); err != nil {
			return err
		}
		if err := send(&pb.DumpResponse{Kind: &pb.DumpResponse_Event{Event: ev}}); err != nil {
			return err
		}
	}
	return nil
}

func wantsKind(req *pb.DumpRequest, k pb.NodeEventKind) bool {
	for _, want := range req.Kinds {
		if want == k {
			return true
		}
	}
	return len(req.Kinds) == 0
}

// wantsOwner reports whether o passes both filters that are set.
func wantsOwner(req *pb.DumpRequest, o *pb.NodeOwner) bool {
	pod, container := len(req.PodUids) == 0, len(req.ContainerIds) == 0
	for _, uid := range req.PodUids {
		pod = pod || uid == o.PodUid
	}
	for _, id := range req.ContainerIds {
		container = container || o.ContainerId != "" && strings.HasPrefix(o.ContainerId, id)
	}
	return pod && container
}

// minContainerPrefix is the short id container tools print.
const minContainerPrefix = 12

// CheckRequest refuses a request that would be answered with something other
// than what it asks for.
func CheckRequest(req *pb.DumpRequest) error {
	for _, uid := range req.PodUids {
		if uid == "" {
			return errors.New("pod_uids has an empty uid")
		}
	}
	for _, id := range req.ContainerIds {
		if id == "" {
			return errors.New("container_ids has an empty id")
		}
		if len(id) < minContainerPrefix && strings.Trim(id, "0123456789abcdef") == "" {
			return fmt.Errorf("container id %q is too short to name one container: give %d characters or more", id, minContainerPrefix)
		}
	}
	for _, k := range req.Kinds {
		if _, ok := pb.NodeEventKind_name[int32(k)]; !ok || k == pb.NodeEventKind_NODE_EVENT_KIND_UNSPECIFIED {
			return fmt.Errorf("unknown event kind %d", int32(k))
		}
	}
	if req.From != nil && req.To != nil && req.To.AsTime().Before(req.From.AsTime()) {
		return errors.New("the window ends before it begins")
	}
	return nil
}

// Close detaches the probe. What was recorded is gone with it.
func (r *Recorder) Close() error {
	r.closing.Do(func() {
		close(r.stop)
		r.mu.Lock() // no reading of the counters meanwhile
		defer r.mu.Unlock()
		_ = r.src.Close()
	})
	return nil
}
