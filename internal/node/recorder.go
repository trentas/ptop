// Package node is node mode (#214): every process on the machine, its
// security-relevant events attributed to the container and pod they ran in,
// kept in a ring in memory and sent only when a client asks for a window.
package node

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/trentas/ptop/internal/bpf"
	"github.com/trentas/ptop/pkg/collector"
	pb "github.com/trentas/ptop/pkg/streampb"
)

// MinRingBytes is the least a ring is worth having at.
const MinRingBytes = 64 << 10

const (
	DefaultRingBytes        = 60 << 20
	DefaultFailureRingBytes = 16 << 20
	DefaultSyscallRingBytes = 8 << 20
	DefaultDiskRingBytes    = 4 << 20
	DefaultRingAge          = 15 * time.Minute

	// countedSettle is how long after an interval its counts are taken: a run
	// that began in it may still be counting.
	countedSettle = time.Second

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
	NextDNS() (bpf.NodeDNSEvent, error)
	DNSLeftOut() uint64
	DropsLeftOut() map[bpf.NodeKind]uint64
	HasDropReason(string) bool
	Flush() error
	Lost() map[bpf.NodeKind]uint64
	Skipped() map[bpf.NodeHook]uint64
	Missing() map[bpf.NodeHook]string
	Aggregates(done time.Duration, calls bool) (ended, open []bpf.NodeAggregate, err error)
	AggInterval() time.Duration
	SetMachineAddrs(netns uint32, addrs []netip.Addr) error
	Attach(bpf.NodeHook) error
	Detach(bpf.NodeHook)
	Attached(bpf.NodeHook) bool
	AttachLate() []bpf.NodeHook
	WatchFailures(on bool)
	WatchSyscalls(on bool)
	DiskWrites(done time.Duration, wanted bool) (ended, open []bpf.NodeDiskWrite, err error)
	SyscallArgs() bool
	Cost() (bpf.NodeCost, error)
	MapBytes() uint64
	Close() error
}

// Options bound the rings, and say what is recorded. Zero is the default.
type Options struct {
	Watch            bpf.NodeOptions // no class: the default ones
	RingBytes        int             // the security core's
	FailureRingBytes int
	SyscallRingBytes int // the failed syscalls'
	DiskRingBytes    int // the disk writes'
	RingAge          time.Duration
	Budget           Budget
	// MaxTriggers is how many may be armed at once. 0: DefaultMaxTriggers;
	// below it, none.
	// StartupWindow is how long a container's start is followed at most. 0: 2m.
	StartupWindow time.Duration
	MaxTriggers   int
	// CaptureCommand is what runs a trigger's capture, and takes ptop's flags.
	// Nil: this executable.
	CaptureCommand []string
	Build          *pb.PtopBuild

	self    func() (cpu time.Duration, rss uint64, ok bool) // tests: ptop's own cost
	measure func() (boot time.Time, off time.Duration)      // tests: the wall clock
	// tests: a detector's setting in the kernel, 0 for off
	setting func(pb.NodeHostEventClass) (value int, built bool)
	openLog func() (logFile, error)     // tests: the kernel's log
	links   func() (linkSocket, error)  // tests: the machine's network interfaces
	mounts  func() ([]byte, error)      // tests: the machine's mount table
	waits   func() (waitScanner, error) // tests: the waits of a workload's threads
	db      func(cgroup string) (dbTracer, error)
	starts  func(limit time.Duration) (startupTracer, error)
	runq    func() (t runqTracer, noQuota string, err error)
	stalls  func() (stallTracer, stallsUntold, error)
	blocks  func() (blockTracer, error)
	creds   func() (credTracer, bpf.NodeCredUntold, error)
	addrs   addrReader // tests: the machine's addresses
}

// Recorder records until Close, and serves dumps meanwhile.
type Recorder struct {
	opts   Options
	src    source
	probe  *pb.ProbeInfo
	owners *owners
	clock  *clock // every time below is by it

	dns     *dnsLane
	log     *logLane
	links   *linkLane
	flushed chan struct{}
	syncMu  sync.Mutex // one flush at a time
	done    chan struct{}
	stop    chan struct{}
	closing sync.Once
	aggErr  sync.Once
	diskErr sync.Once

	limitMu sync.Mutex // one reading of the limits at a time
	limits  *limitReader
	levels  *diskLevels

	aggMu sync.Mutex // one reading of the counted failures at a time; before mu

	mu        sync.Mutex
	rings     map[pb.NodeEventClass]*ring // of the classes recorded
	losses    []loss
	lost      map[bpf.NodeKind]uint64 // as last read
	skipped   map[bpf.NodeHook]uint64 // as last read
	leftOut   uint64                  // DNS queries, as last read
	dropsLeft map[bpf.NodeKind]uint64
	addresses podAddrs // aggMu guards it
	lostRead  time.Time
	sheds     []shed
	usage     usage  // the last readings
	dumps     int    // being sent
	dumped    bool   // one was, since the last reading
	records   uint64 // read since the start

	// The machine's own events (#239).
	detectors map[pb.NodeHostEventClass]detector
	hostSince map[bpf.NodeHook]time.Time // of the hooks attached after the start
	devicesAt time.Time                  // when the devices' names were read; watchLosses' alone
	mounts    mountTable                 // watchLosses' alone
	setters   []setter                   // of the wall clock, the last few

	// Triggers (#235). armMu is before mu: arming and disarming, whole.
	armMu        sync.Mutex
	wg           sync.WaitGroup // what fires started
	started      time.Time
	armed        []*armed
	lastTrigger  uint64
	fires        []*fire
	lastFire     uint64
	news         chan struct{}              // closed as a fire happens, or is ready
	borrowed     map[pb.NodeEventClass]bool // on for a trigger alone
	reunit       bool                       // what can be shed has changed
	room         room
	capturing    *capture
	captured     captured // by the captures that have ended
	captureShare float64  // % of a core the last one took
	captureRSS   uint64

	// Of the blocked_wait triggers. armMu guards them.
	scanner     waitScanner // nil: none is armed
	blockedNext time.Time
	addrsAt     time.Time // the machine's addresses were read
	addrsErr    sync.Once
	blockedGap  time.Duration // what the last look asks for, before the next
	// Of the limit_near ones, in the same way.
	limitNext time.Time
	limitGap  time.Duration
	// And of the latency_above ones.
	latencyNext time.Time
	latencyGap  time.Duration
	dbTimed     dbTiming
	// What the databases' programs of those take. mu guards these.
	dbSpent time.Duration
	dbBytes uint64
	dbOpen  int
	dbDrop  bool // the budget asks for them

	startups     *startups     // nil: not asked for (#243)
	interference *interference // the same (#238)
	credentials  *credentials  // the same (#225)
}

// shed is a time a unit was off. A zero to: it still is.
type shed struct {
	unit     shedUnit
	from, to time.Time
	reason   pb.NodeShedReason
}

type usage struct {
	programs, ptop float64 // % of one core
	capture        float64 // a trigger's, and its programs
	memory         uint64
	known          bool
}

// TotalRingBytes is what the rings of the classes watched hold at most.
func (o Options) TotalRingBytes() (n int) {
	if o.Watch.Core {
		n += o.RingBytes
	}
	if o.Watch.Failures {
		n += o.FailureRingBytes
	}
	if o.Watch.Syscalls {
		if n += o.SyscallRingBytes; o.SyscallRingBytes == 0 {
			n += DefaultSyscallRingBytes
		}
	}
	if o.Watch.Disk {
		if n += o.DiskRingBytes; o.DiskRingBytes == 0 {
			n += DefaultDiskRingBytes
		}
	}
	return n
}

// loss is records lost, or runs skipped, between two readings of the counters.
type loss struct {
	after, before time.Time
	// kinds may have lost them. None: losses of several kinds, merged, unless
	// they are of cgroups' creations.
	kinds   []pb.NodeEventKind
	mkdir   bool
	n       uint64
	skipped bool
	sampled bool                  // left out, to keep the pace
	host    pb.NodeHostEventClass // of the machine's own events: which, if known
	log     bool                  // lines of the kernel's log: of the classes told by it
}

// touches reports whether the loss can leave k short. A cgroup's creation is
// no event: losing one leaves its events unresolved, and present.
func (l loss) touches(k pb.NodeEventKind) bool {
	return !l.mkdir && (len(l.kinds) == 0 || slices.Contains(l.kinds, k))
}

// watched is what is recorded: with no class named, the default ones.
func watched(w bpf.NodeOptions) bpf.NodeOptions {
	if !w.Core && !w.Failures && !w.Syscalls && !w.Disk && !w.Startup && !w.Interference && !w.Credentials {
		w.Core, w.Failures, w.Disk = true, true, true
	}
	return w
}

// Start attaches the probe and begins recording.
func Start(opts Options) (*Recorder, error) {
	opts.Watch = watched(opts.Watch)
	tr, err := bpf.OpenNodeTracer(opts.Watch)
	if err != nil {
		return nil, err
	}
	// After the attach: a cgroup made in between is in both the walk and the
	// ring, and none is in neither.
	own, gaps := newOwners()
	if opts.Watch.Failures {
		own.watchOOM()
	}
	return start(tr, own, tr.Gaps, gaps, opts), nil
}

// start runs a recorder over src. missed is what the probe may not see, and
// makes it partial; unresolved is what it sees and cannot attribute.
func start(src source, own *owners, missed, unresolved []string, opts Options) *Recorder {
	opts.Watch = watched(opts.Watch)
	if opts.RingBytes <= 0 {
		opts.RingBytes = DefaultRingBytes
	}
	if opts.FailureRingBytes <= 0 {
		opts.FailureRingBytes = DefaultFailureRingBytes
	}
	if opts.SyscallRingBytes <= 0 {
		opts.SyscallRingBytes = DefaultSyscallRingBytes
	}
	if opts.DiskRingBytes <= 0 {
		opts.DiskRingBytes = DefaultDiskRingBytes
	}
	if opts.RingAge <= 0 {
		opts.RingAge = DefaultRingAge
	}
	opts.Budget = opts.Budget.withDefaults()
	if opts.MaxTriggers == 0 {
		opts.MaxTriggers = DefaultMaxTriggers
	}
	if opts.CaptureCommand == nil {
		opts.CaptureCommand = []string{"/proc/self/exe"}
	}
	if opts.self == nil {
		opts.self = self
	}
	if opts.measure == nil {
		opts.measure = measureBoot
	}
	if opts.setting == nil {
		opts.setting = kernelSetting
	}
	if opts.openLog == nil {
		opts.openLog = openKmsg
	}
	if opts.links == nil {
		opts.links = openLinks
	}
	if opts.mounts == nil {
		opts.mounts = machineMounts
	}
	if opts.addrs == nil {
		opts.addrs = machineAddrs
	}
	if opts.StartupWindow <= 0 {
		opts.StartupWindow = collector.StartupDefaultWindow
	}
	if opts.starts == nil {
		opts.starts = openStartupTracer
	}
	if opts.runq == nil {
		opts.runq = openRunqTracer
	}
	if opts.stalls == nil {
		opts.stalls = openStallTracer
	}
	if opts.blocks == nil {
		opts.blocks = openBlockTracer
	}
	if opts.creds == nil {
		opts.creds = openCredTracer
	}
	if opts.db == nil {
		opts.db = openDBTracer
	}
	if opts.waits == nil {
		opts.waits = openWaitScanner
	}
	clk := newClock(opts.measure)
	now := clk.now()
	r := &Recorder{
		opts: opts, src: src, owners: own, clock: clk,
		probe: &pb.ProbeInfo{
			Name: bpf.NodeProbe, State: pb.ProbeState_PROBE_STATE_ACTIVE, Source: "eBPF",
			Detail: strings.Join(append(append([]string{}, missed...), unresolved...), "; "),
		},
		flushed: make(chan struct{}, 1), done: make(chan struct{}), stop: make(chan struct{}),
		rings: map[pb.NodeEventClass]*ring{}, borrowed: map[pb.NodeEventClass]bool{},
		lost:      map[bpf.NodeKind]uint64{},
		skipped:   map[bpf.NodeHook]uint64{},
		dropsLeft: map[bpf.NodeKind]uint64{},
		lostRead:  now, started: now, news: make(chan struct{}),
		detectors: map[pb.NodeHostEventClass]detector{}, hostSince: map[bpf.NodeHook]time.Time{}, devicesAt: now,
		mounts: mountTable{read: opts.mounts}, limits: newLimitReader(own), levels: newDiskLevels(opts.mounts),
		addresses: podAddrs{enter: enterNetns},
	}
	r.readDetectors(now)
	r.dns = newDNSLane(src)
	r.log = newLogLane(src.AggInterval(), opts.openLog, src.Missing)
	r.links = newLinkLane(opts.links)
	if opts.Watch.Core {
		r.rings[core] = &ring{maxBytes: opts.RingBytes, maxAge: opts.RingAge, since: now}
	}
	if opts.Watch.Failures {
		r.rings[failures] = r.countedRing(failures, now)
		r.mounts.refresh()
		own.full.refresh()
		r.watchAddrs(now)
		for _, why := range []string{r.log.start(), r.links.start()} {
			if why != "" {
				missed = append(missed[:len(missed):len(missed)], why)
				r.probe.Detail = strings.TrimSuffix(why+"; "+r.probe.Detail, "; ")
			}
		}
	}
	if opts.Watch.Syscalls {
		r.rings[syscalls] = r.countedRing(syscalls, now)
	}
	if opts.Watch.Disk {
		r.rings[disks] = r.countedRing(disks, now)
	}
	if len(missed) > 0 {
		r.probe.State = pb.ProbeState_PROBE_STATE_PARTIAL
	}
	if err := watchClock(r.stop, r.clock.check); err != nil {
		fmt.Fprintf(os.Stderr, "[ptop] node: a step of the wall clock is told within a second, not at once: %v\n", err)
	}
	go r.read()
	go r.watchLosses()
	go r.watchLog()
	go r.watchLinks()
	if opts.Watch.Startup {
		r.startups = &startups{r: r, byWork: map[string][]*nodeStart{}}
		r.startups.open()
		if off := r.startups.off; off != "" {
			r.probe.State = pb.ProbeState_PROBE_STATE_PARTIAL
			r.probe.Detail = strings.TrimPrefix(r.probe.Detail+"; no container's start is followed: "+off, "; ")
		}
		r.wg.Add(1)
		go r.startups.watch()
	}
	if opts.Watch.Interference {
		r.interference = &interference{r: r}
		r.interference.open()
		for _, off := range r.interference.untold() {
			r.probe.State = pb.ProbeState_PROBE_STATE_PARTIAL
			r.probe.Detail = strings.TrimPrefix(r.probe.Detail+"; "+off, "; ")
		}
		r.wg.Add(1)
		go r.interference.watch()
	}
	if opts.Watch.Credentials {
		r.credentials = newCredentials(r)
		r.credentials.open()
		for _, off := range r.credentials.untold() {
			r.probe.State = pb.ProbeState_PROBE_STATE_PARTIAL
			r.probe.Detail = strings.TrimPrefix(r.probe.Detail+"; "+off, "; ")
		}
		r.wg.Add(1)
		go r.credentials.watch()
	}
	go r.govern()
	return r
}

// countedRing is a ring of a class whose failures are counted by interval.
func (r *Recorder) countedRing(class pb.NodeEventClass, since time.Time) *ring {
	size := r.opts.FailureRingBytes
	switch class {
	case syscalls:
		size = r.opts.SyscallRingBytes
	case disks:
		size = r.opts.DiskRingBytes
	}
	// Counted failures are filed by their last one, once their interval is
	// over.
	return &ring{maxBytes: size, maxAge: r.opts.RingAge, since: since,
		disorder: 2*r.src.AggInterval() + 2*countedSettle + collector.DNSHeldMost}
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
				r.owners.made(rec.CgroupID, rec.Path)
			}
			continue
		}
		if rec.Kind == bpf.NodeClockSet {
			r.setting(rec)
			continue
		}
		ev := event(rec, r.owners, r.clock)
		if ev == nil {
			continue
		}
		msg, err := proto.Marshal(ev)
		if err != nil {
			continue // a string that is not UTF-8 was made valid already
		}
		at := ev.Time.AsTime()
		r.mu.Lock()
		r.records++
		r.file(ev, at, msg)
		r.match(ev, at, 0)
		r.mu.Unlock()
	}
}

// takeCounted files the counted failures of the intervals that have ended, and
// returns those of the ones that have not, if they are wanted. Either can fire
// a trigger. The caller holds aggMu and mu.
func (r *Recorder) takeCounted(ended, open []bpf.NodeAggregate, wanted bool) (rest []openEvent) {
	if !r.counts() {
		return nil
	}
	boot, every := r.clock.base, r.src.AggInterval()
	for n, rows := range [][]bpf.NodeAggregate{ended, open} {
		all := cutSyscalls(rows)
		// In the order a trigger remembers them by: past one told later, one told
		// before it reads as having fired.
		slices.SortFunc(all, func(a, b countedRow) int { return cmp.Compare(newest(a.NodeAggregate), newest(b.NodeAggregate)) })
		for _, a := range all {
			last, isOpen := boot.Add(a.Last), n == 1
			waiting := r.waiting(last, newest(a.NodeAggregate))
			if a.Count == 0 || (isOpen && !wanted || a.cut) && !waiting {
				continue
			}
			ev := counted(a.NodeAggregate, every, r.owners, boot)
			msg, err := proto.Marshal(ev)
			if err != nil {
				continue
			}
			switch i, _ := kindOf(ev.Kind); {
			case a.cut:
			case isOpen:
				rest = append(rest, openEvent{event1{last, msg}, i.class})
			default:
				r.file(ev, last, msg)
			}
			if a.SyscallOmitted == 0 { // its kinds are matched one by one
				r.match(ev, last, newest(a.NodeAggregate))
			}
		}
	}
	return rest
}

// counts reports whether a class with counted failures is recorded. The caller
// holds mu.
func (r *Recorder) counts() bool { return r.rings[failures] != nil || r.rings[syscalls] != nil }

// newest tells the last failure of a row from the ones that have fired: when it
// was, or for one that took a while to tell, when it was told.
func newest(a bpf.NodeAggregate) time.Duration {
	if a.Kind == bpf.NodeDNSFailure {
		return a.DNS.Decided
	}
	return a.Last
}

// readCounted reads the counts, the kernel's and the DNS lane's. An error leaves
// rows for next time. Of the DNS lane, the intervals that have not ended are
// thousands of rows, and are read when somebody wants them; and so are the failed
// syscalls'. answer: it is for one, and not for the triggers.
func (r *Recorder) readCounted(wanted, calls, answer bool) (ended, open []bpf.NodeAggregate) {
	r.mu.Lock()
	counts := r.counts()
	r.mu.Unlock()
	if !counts {
		return nil, nil
	}
	done := sinceBoot() - countedSettle
	ended, open, err := r.src.Aggregates(done, calls)
	if err != nil {
		r.aggErr.Do(func() { fmt.Fprintf(os.Stderr, "[ptop] node: reading the counted failures: %v\n", err) })
	}
	r.placeByNetns(ended, true)
	r.placeByNetns(open, answer)
	dnsEnded, dnsOpen := r.dns.aggregates(done, wanted)
	logEnded, logOpen := r.log.aggregates(done)
	ended, open = append(append(ended, dnsEnded...), logEnded...), append(append(open, dnsOpen...), logOpen...)
	return ended, open
}

func (r *Recorder) watchLosses() {
	t := time.NewTicker(lossEvery)
	defer t.Stop()
	for {
		select {
		case <-r.stop:
			return
		case <-t.C:
			r.clock.check()
			now := r.clock.now()
			r.watchHost(now)
			r.fileSteps(now.Add(-stepSettle))
			r.watchAddrs(now)
			r.readLosses()
			r.aggMu.Lock()
			r.mu.Lock()
			watched := len(r.armed) > 0
			calls := slices.ContainsFunc(r.armed, func(a *armed) bool { return a.class() == syscalls })
			r.mu.Unlock()
			ended, open := r.readCounted(watched, calls, false)
			r.readDisks(false)
			disk := r.rings[disks] != nil
			r.mu.Lock()
			r.takeCounted(ended, open, false)
			r.aggMu.Unlock()
			for _, g := range r.rings { // on a quiet machine no event does it
				g.expire(now)
			}
			r.forget()
			r.mu.Unlock()
			if disk {
				r.levels.take(now, r.src.AggInterval(), r.opts.RingAge, false)
			}
			r.armMu.Lock()
			r.dropExpired(now)
			r.watchThrottled(now)
			r.watchBlocked(now)
			r.watchNear(now)
			r.watchLatency(now)
			r.armMu.Unlock()
		}
	}
}

// readLosses places what the kernel's counters gained between the last
// reading and this one.
func (r *Recorder) readLosses() {
	r.mu.Lock()
	defer r.mu.Unlock()
	lost, skipped, now := r.src.Lost(), r.src.Skipped(), r.clock.now()
	add := func(l loss) {
		l.after, l.before = r.lostRead, now
		if slices.Contains(l.kinds, pb.NodeEventKind_NODE_EVENT_KIND_DNS_FAILURE) {
			// A message lost now is a failure missed up to a wait later, and
			// a walk that began before it is not told any more.
			l.after, l.before = l.after.Add(-dnsBefore), now.Add(collector.DNSTimeout)
			if !l.sampled {
				r.dns.forget()
			}
		}
		r.losses = append(r.losses, l)
	}
	for k, n := range lost {
		if k == bpf.NodeClockSet { // no event of its own: who set the clock is then not known
			continue
		}
		if gained := n - r.lost[k]; gained > 0 {
			h, _ := hostOfKind(k)
			add(loss{n: gained, mkdir: k == bpf.NodeMkdir, kinds: kindsWhere(func(i kindInfo) bool { return i.of(k) }), host: h.class})
		}
		r.lost[k] = n
	}
	for h, n := range skipped {
		if h == bpf.NodeHookClockSet || h == bpf.NodeHookClockAdjust {
			continue
		}
		if n < r.skipped[h] { // a program that was loaded again counts from 0
			r.skipped[h] = 0
		}
		if gained := n - r.skipped[h]; gained > 0 {
			c, _ := hostOfHook(h)
			add(loss{n: gained, mkdir: h == bpf.NodeHookMkdir, kinds: kindsOfHooks(h), skipped: true, host: c.class})
		}
		r.skipped[h] = n
	}
	if n := r.dns.takeDropped(); n > 0 {
		r.losses = append(r.losses, loss{after: r.lostRead.Add(-dnsBefore), before: now.Add(collector.DNSTimeout), n: n,
			kinds: kindsOfHooks(bpf.NodeHookDNS)})
	}
	if n := r.src.DNSLeftOut(); n > r.leftOut {
		add(loss{n: n - r.leftOut, kinds: kindsOfHooks(bpf.NodeHookDNS), sampled: true})
		r.leftOut = n
	}
	for k, n := range r.src.DropsLeftOut() {
		if gained := n - r.dropsLeft[k]; gained > 0 {
			add(loss{n: gained, kinds: kindsWhere(func(i kindInfo) bool { return i.of(k) }), sampled: true})
		}
		r.dropsLeft[k] = n
	}
	if n := r.log.takeLost(); n > 0 {
		add(loss{n: n, kinds: []pb.NodeEventKind{nodeEvent}, log: true})
	}
	if n := r.links.takeLost(); n > 0 {
		for _, c := range []pb.NodeHostEventClass{linkDown, linkUp} {
			add(loss{kinds: []pb.NodeEventKind{nodeEvent}, host: c})
		}
	}
	r.lostRead = now
	for len(r.losses) > maxLosses {
		a, b := r.losses[0], &r.losses[1]
		b.after = a.after
		if a.mkdir != b.mkdir || !slices.Equal(a.kinds, b.kinds) {
			b.kinds, b.mkdir = nil, false
		}
		if a.host != b.host {
			b.host = 0
		}
		b.log = a.log && b.log
		b.skipped, b.sampled = a.skipped && b.skipped, a.sampled && b.sampled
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
	r.dns.flushing()
	if err := r.src.Flush(); err != nil {
		return err
	}
	late := time.After(syncTimeout)
	for _, lane := range []struct{ flushed, done chan struct{} }{{r.flushed, r.done}, {r.dns.flushed, r.dns.done}} {
		select {
		case <-lane.flushed:
		case <-lane.done:
			if lane.done == r.done {
				return errors.New("the recorder has stopped")
			}
		case <-ctx.Done():
			return ctx.Err()
		case <-late:
			return errors.New("the recorder is behind: the records the kernel holds were not read in time")
		}
	}
	return nil
}

// Dump sends a window of the rings: a header, then its events.
func (r *Recorder) Dump(ctx context.Context, req *pb.DumpRequest, send func(*pb.DumpResponse) error) error {
	defer r.answering()()
	if req.FireId != 0 {
		h, events, err := r.kept(req)
		if err != nil {
			return err
		}
		return r.sendDump(h, events, send)
	}
	of := classesOf(func(k pb.NodeEventKind) bool { return wantsKind(req, k) })
	v, err := r.window(ctx, r.asked(req.From, req.To), of, nil)
	if err != nil {
		return err
	}
	h, picked, err := r.header(v, req)
	if err != nil {
		return err
	}
	return r.sendDump(h, picked, send)
}

// header is what a dump of v says it covers, and the events it sends.
func (r *Recorder) header(v *window, req *pb.DumpRequest) (*pb.DumpHeader, []event1, error) {
	of := classesOf(func(k pb.NodeEventKind) bool { return wantsKind(req, k) })
	h := &pb.DumpHeader{
		From: timestamppb.New(v.from), To: timestamppb.New(v.to), CoveredFrom: timestamppb.New(v.covered(of)),
		Complete: true, Ptop: r.opts.Build, Ring: v.rings[core], FailureRing: v.rings[failures],
		Losses: v.wireLosses(nil), Sheds: v.wireSheds(nil), Probe: v.probe(r.probe), Budget: v.budget, RuntimeNamesVersion: runtimeNamesVersion,
		SyscallErrors: v.syscalls,
	}
	for _, i := range kinds {
		if !i.made() || !wantsKind(req, i.kind) {
			continue
		}
		if why, _ := v.status(i); why != whole {
			h.Complete = false
		}
	}
	// Picked before the header goes out, which counts them.
	picked := v.events[:0]
	for _, e := range v.events {
		var ev pb.NodeEvent
		if err := proto.Unmarshal(e.msg, &ev); err != nil {
			return nil, nil, err
		}
		if !wantsKind(req, ev.Kind) || !v.holds(&ev) {
			continue
		}
		unresolved := ev.Owner.Attribution == pb.NodeAttribution_NODE_ATTRIBUTION_UNRESOLVED
		if unresolved {
			h.Unresolved++
		}
		if wantsOwner(req, ev.Owner) || unresolved && req.IncludeUnresolved {
			picked = append(picked, e)
		}
	}
	h.Events = uint64(len(picked))
	if wantsKind(req, pb.NodeEventKind_NODE_EVENT_KIND_DNS_FAILURE) {
		for _, u := range v.undecided {
			if wantsOwner(req, u) || u.Attribution == pb.NodeAttribution_NODE_ATTRIBUTION_UNRESOLVED {
				h.Undecided++
			}
		}
	}
	h.Complete = h.Complete && h.Undecided == 0
	return h, picked, nil
}

func (r *Recorder) sendDump(h *pb.DumpHeader, picked []event1, send func(*pb.DumpResponse) error) error {
	if err := send(&pb.DumpResponse{Kind: &pb.DumpResponse_Header{Header: outward(r.clock, h)}}); err != nil {
		return err
	}
	for _, e := range picked {
		ev := &pb.NodeEvent{}
		if err := proto.Unmarshal(e.msg, ev); err != nil {
			return err
		}
		if err := send(&pb.DumpResponse{Kind: &pb.DumpResponse_Event{Event: outward(r.clock, ev)}}); err != nil {
			return err
		}
	}
	return nil
}

// wantsKind reports whether a dump sends k: with no kinds named, the security
// core's.
func wantsKind(req *pb.DumpRequest, k pb.NodeEventKind) bool {
	for _, want := range req.Kinds {
		if want == k {
			return true
		}
	}
	i, _ := kindOf(k)
	return len(req.Kinds) == 0 && i.class == core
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
	if req.FireId != 0 && (req.From != nil || req.To != nil || len(req.PodUids) > 0 || len(req.ContainerIds) > 0 || req.IncludeUnresolved) {
		return errors.New("fire_id names a window already: only kinds goes with it")
	}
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
		if i, ok := kindOf(k); !ok {
			return fmt.Errorf("unknown event kind %d", int32(k))
		} else if !i.made() {
			return fmt.Errorf("this ptop records no %s", k)
		}
	}
	return checkWindow(req.From, req.To)
}

func checkWindow(from, to *timestamppb.Timestamp) error {
	if from != nil && to != nil && to.AsTime().Before(from.AsTime()) {
		return errors.New("the window ends before it begins")
	}
	return nil
}

// Close detaches the probe. What was recorded is gone with it.
func (r *Recorder) Close() error {
	r.closing.Do(func() {
		close(r.stop)
		r.armMu.Lock()
		if r.scanner != nil {
			_ = r.scanner.Close()
			r.scanner = nil
		}
		r.mu.Lock()
		armed := r.armed
		r.mu.Unlock()
		for _, a := range armed {
			r.closeDB(a.latency, "")
		}
		r.timeDB(nil, r.clock.now())
		r.armMu.Unlock()
		r.limitMu.Lock()
		if r.limits.inotify != nil {
			_ = r.limits.inotify.Close()
			r.limits.inotify = nil
		}
		r.limitMu.Unlock()
		r.levels.close()
		r.mu.Lock() // no reading of the counters meanwhile
		_ = r.src.Close()
		r.mu.Unlock()
	})
	r.wg.Wait() // a capture ends within seconds of being told to
	return nil
}
