package serve

import (
	"context"
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"

	"google.golang.org/protobuf/proto"

	"github.com/trentas/ptop/pkg/collector"
	pb "github.com/trentas/ptop/pkg/streampb"
)

// Hub fans collector events in from many channels and out to many Sinks. One
// Hub per server instance (one target). Sinks are interchangeable consumers of
// the unified event stream: a gRPC subscriber and a JSONL writer are both just
// Sinks (see sink.go).
type Hub struct {
	target  Target
	buildID string          // target exec build-id, stamped onto every StackRef (#54)
	probes  []*pb.ProbeInfo // what became of each collector, for the handshake (#112); probesMu
	// probesMu guards probes, which a mid-capture change replaces (#154), and
	// lastDetail, the reason the last change logged.
	probesMu   sync.Mutex
	lastDetail string
	build      *pb.PtopBuild // which ptop this is, for the handshake (#145); nil = unknown
	// what the target binary is built from, for the handshake (#157); nil in
	// cgroup mode and whenever it is unknown
	targetBuild *pb.TargetBuild
	host        *pb.HostInfo // the machine, read once (#153); nil when nothing could be read
	mu          sync.Mutex
	sinks       map[Sink]struct{}

	// Execution-context identity (#60) stamped onto every outgoing envelope.
	// Updated whenever a ProcContext snapshot flows through; zero until the
	// first one is observed (and on platforms without /proc).
	identMu  sync.Mutex
	uid, gid uint32
	cgroupID uint64

	// fdLimit is the RLIMIT_NOFILE the fd collector read for the snapshot it
	// publishes next (#203); nil once that snapshot has taken it. The bus
	// drains each collector on a goroutine of its own, so it has a lock.
	fdLimitMu sync.Mutex
	fdLimit   *collector.FDLimit

	// lockTotals is what the next lock snapshot was cut from (#393), as fdLimit is
	// the next fd snapshot's.
	lockTotals atomic.Pointer[collector.LockTotals]

	// listCap is how many entries a reading's lists carry, for the handshake
	// (#393); 0 without a Set.
	listCap uint32

	// shedSrc is the running collectors, read for what they shed (#272); nil
	// when the hub has no Set.
	shedSrc   shedSource
	shedState shedState

	// modules reads the target's mapped files for a handshake (#290); nil
	// when that probe does not run.
	modules func() (collector.LoadedModules, bool)
}

// NewHub builds the hub for one target. set is the running collectors behind it,
// whose per-probe outcome goes into the handshake (#112); nil is accepted and
// yields an empty probe set, which a consumer reads as "unknown", not as "none".
func NewHub(target Target, buildID string, set *collector.Set) *Hub {
	h := &Hub{
		target:  target,
		buildID: buildID,
		probes:  probeInfos(set),
		host:    hostWire(collector.ReadHostInfo()),
		sinks:   make(map[Sink]struct{}),
		shedSrc: shedSourceOf(set),
	}
	if set != nil {
		h.listCap = uint32(set.ListCap)
		if set.Modules != nil {
			h.modules = set.Modules.Loaded
		}
	}
	return h
}

// loadedModules is the target's mapped files for a handshake, nil when there
// is no reading: never an empty list, which would say nothing is loaded.
func (h *Hub) loadedModules() *pb.LoadedModules {
	if h.modules == nil {
		return nil
	}
	m, ok := h.modules()
	if !ok {
		return nil
	}
	return toLoadedModules(m)
}

// targetInfo renders the handshake every subscriber receives before its first
// event, so a consumer knows the scope of what follows (#94), which probes
// produced it (#112), which ptop did (#145), what the target is built from
// (#157), and the machine and limits it runs under (#153). The limits are read
// per subscriber, at subscribe time.
func (h *Hub) targetInfo() *pb.TargetInfo {
	h.probesMu.Lock()
	probes := h.probes
	h.probesMu.Unlock()
	if h.target.IsTree() {
		return &pb.TargetInfo{
			Mode:       pb.TargetMode_TARGET_MODE_TREE,
			CgroupPath: h.target.CgroupPath,
			CgroupId:   h.target.CgroupID,
			Tree: &pb.TreeScope{
				Membership: h.target.Membership(),
				Command:    h.target.Command,
			},
			Probes:  probes,
			Ptop:    h.build,
			Host:    h.host,
			Limits:  targetLimits(h.target),
			ListCap: h.listCap,
		}
	}
	if h.target.IsCgroup() {
		return &pb.TargetInfo{
			Mode:       pb.TargetMode_TARGET_MODE_CGROUP,
			CgroupPath: h.target.CgroupPath,
			CgroupId:   h.target.CgroupID,
			Probes:     probes,
			Ptop:       h.build,
			Host:       h.host,
			Limits:     targetLimits(h.target),
			ListCap:    h.listCap,
		}
	}
	return &pb.TargetInfo{
		Mode:        pb.TargetMode_TARGET_MODE_PID,
		Pid:         int32(h.target.PID),
		Probes:      probes,
		Ptop:        h.build,
		TargetBuild: h.targetBuild,
		Host:        h.host,
		Limits:      targetLimits(h.target),
		Modules:     h.loadedModules(),
		ListCap:     h.listCap,
	}
}

// probeStates maps the collector package's outcome onto the wire enum. An
// unknown state becomes UNSPECIFIED rather than a guess: a consumer that treats
// "I don't know" as "active" is the failure this whole field exists to prevent.
var probeStates = map[collector.ProbeState]pb.ProbeState{
	collector.ProbeActive:      pb.ProbeState_PROBE_STATE_ACTIVE,
	collector.ProbePartial:     pb.ProbeState_PROBE_STATE_PARTIAL,
	collector.ProbeDisabled:    pb.ProbeState_PROBE_STATE_DISABLED,
	collector.ProbeFailed:      pb.ProbeState_PROBE_STATE_FAILED,
	collector.ProbeUnsupported: pb.ProbeState_PROBE_STATE_UNSUPPORTED,
}

// probeInfos renders a Set's probe outcomes for the handshake, in the sorted
// order Set.Probes guarantees.
func probeInfos(set *collector.Set) []*pb.ProbeInfo {
	sts := set.Probes()
	if len(sts) == 0 {
		return nil
	}
	out := make([]*pb.ProbeInfo, 0, len(sts))
	for _, st := range sts {
		out = append(out, probeInfo(st))
	}
	return out
}

func probeInfo(st collector.ProbeStatus) *pb.ProbeInfo {
	return &pb.ProbeInfo{Name: st.Name, State: probeStates[st.State], Source: st.Source, Detail: st.Detail, Attach: st.Attach}
}

// probeCategories maps a subsystem to the category its events carry, so a
// probe's change of state reaches the subscribers of its axis (#154).
var probeCategories = map[string]pb.Category{
	collector.SubsystemCPU:       pb.Category_CATEGORY_CPU,
	collector.SubsystemCPUProf:   pb.Category_CATEGORY_CPU,
	collector.SubsystemThreads:   pb.Category_CATEGORY_THREAD,
	collector.SubsystemMemory:    pb.Category_CATEGORY_MEMORY,
	collector.SubsystemHeap:      pb.Category_CATEGORY_MEMORY,
	collector.SubsystemSyscalls:  pb.Category_CATEGORY_SYSCALL,
	collector.SubsystemIO:        pb.Category_CATEGORY_IO,
	collector.SubsystemNetwork:   pb.Category_CATEGORY_NETWORK,
	collector.SubsystemTLS:       pb.Category_CATEGORY_NETWORK,
	collector.SubsystemDNS:       pb.Category_CATEGORY_NETWORK,
	collector.SubsystemDrops:     pb.Category_CATEGORY_NETWORK,
	collector.SubsystemDBClient:  pb.Category_CATEGORY_NETWORK,
	collector.SubsystemResolver:  pb.Category_CATEGORY_NETWORK,
	collector.SubsystemFutex:     pb.Category_CATEGORY_LOCK,
	collector.SubsystemSignals:   pb.Category_CATEGORY_SIGNAL,
	collector.SubsystemLifecycle: pb.Category_CATEGORY_PROCESS,
	collector.SubsystemSecurity:  pb.Category_CATEGORY_SECURITY,
	collector.SubsystemFD:        pb.Category_CATEGORY_FD,
	collector.SubsystemGoPause:   pb.Category_CATEGORY_THREAD,
	collector.SubsystemJVMPause:  pb.Category_CATEGORY_THREAD,
	collector.SubsystemModules:   pb.Category_CATEGORY_PROCESS,
	collector.SubsystemStartup:   pb.Category_CATEGORY_PROCESS,
}

func probeCategory(name string) pb.Category {
	if c, ok := probeCategories[name]; ok {
		return c
	}
	return pb.Category_CATEGORY_TIMELINE
}

// noteProbeChange keeps the handshake current: a subscriber that arrives after
// a probe changed state is told the state it is in now (#154). It also says so
// on stderr, the way the probe set is reported at startup.
func (h *Hub) noteProbeChange(pc collector.ProbeChange) {
	info := probeInfo(pc.Status)
	h.probesMu.Lock()
	replaced := false
	probes := make([]*pb.ProbeInfo, 0, len(h.probes)+1)
	for _, p := range h.probes {
		if p.GetName() == info.GetName() {
			p, replaced = info, true
		}
		probes = append(probes, p)
	}
	if !replaced {
		probes = append(probes, info)
	}
	h.probes = probes
	// The filter check fails a dozen probes for one reason (#199): say it once.
	detail := pc.Status.Detail
	if detail != "" && detail == h.lastDetail {
		detail = "the same reason as above"
	} else {
		h.lastDetail = detail
	}
	h.probesMu.Unlock()
	fmt.Fprintf(os.Stderr, "[ptop] ⚠ %s probe is now %s: %s\n", pc.Status.Name, pc.Status.State, detail)
}

// Start attaches the hub to the shared collector bus (#71) — the same bus the
// TUI can be reading, so `--serve --tui` runs one set of collectors for both.
// The handler runs inline on the bus's drain goroutine: it only maps and hands
// off to the sinks, which own their buffering, so it adds no queue and no
// second place for events to go missing. Detaches when ctx is cancelled.
// Non-blocking — returns immediately.
func (h *Hub) Start(ctx context.Context, bus *collector.Bus) {
	handler := bus.AddHandler(h.handle)
	go func() {
		<-ctx.Done()
		bus.RemoveHandler(handler)
	}()
	go h.pollShed(ctx)
}

// handle maps one published collector value onto the stream and broadcasts it.
func (h *Hub) handle(v interface{}) {
	// A ProcContext refreshes the cached identity before it (and every
	// subsequent event) is stamped — so the snapshot event itself carries its
	// own up-to-date uid/gid/cgroup_id.
	if pc, ok := v.(collector.ProcContext); ok {
		h.setIdent(pc)
	}
	if pc, ok := v.(collector.ProbeChange); ok {
		h.noteProbeChange(pc)
	}
	// The fd collector publishes the limit right before the snapshot it was
	// read for, and the wire carries the two as one (#203). A snapshot that
	// arrives without one has none: a limit is never carried on to a later
	// reading, which would judge that reading against an older limit.
	if l, ok := v.(collector.FDLimit); ok {
		h.fdLimitMu.Lock()
		h.fdLimit = &l
		h.fdLimitMu.Unlock()
		return
	}
	if t, ok := v.(collector.LockTotals); ok {
		h.lockTotals.Store(&t)
		return
	}
	if ev := toEvent(h.target.PID, h.buildID, v); ev != nil {
		if fds := ev.GetFds(); fds != nil {
			h.attachFDLimit(fds)
		}
		if l := ev.GetLocks(); l != nil {
			if t := h.lockTotals.Swap(nil); t != nil {
				l.TotalLocks, l.OmittedWaits, l.OmittedWaitDelta =
					proto.Uint32(uint32(t.Locks)), proto.Uint64(t.OmittedWaits), proto.Uint64(t.OmittedWaitDelta)
			}
		}
		h.stampIdent(ev)
		h.broadcast(ev)
	}
}

// attachFDLimit gives a snapshot the limit read for it, and forgets it.
func (h *Hub) attachFDLimit(fds *pb.FdSnapshot) {
	h.fdLimitMu.Lock()
	defer h.fdLimitMu.Unlock()
	if h.fdLimit != nil {
		fds.LimitSoft, fds.LimitHard = proto.Uint64(h.fdLimit.Soft), proto.Uint64(h.fdLimit.Hard)
		h.fdLimit = nil
	}
}

// setIdent updates the cached execution-context identity from a ProcContext
// snapshot (#60).
func (h *Hub) setIdent(pc collector.ProcContext) {
	h.identMu.Lock()
	h.uid, h.gid, h.cgroupID = pc.UID, pc.GID, pc.CgroupID
	h.identMu.Unlock()
}

// stampIdent writes the cached identity onto an event envelope. Values are 0
// until the first ProcContext arrives (and where /proc is unavailable).
func (h *Hub) stampIdent(ev *pb.Event) {
	h.identMu.Lock()
	ev.Uid, ev.Gid, ev.CgroupId = h.uid, h.gid, h.cgroupID
	h.identMu.Unlock()
}

// broadcast hands the event to every sink. Emit must not block (sinks own their
// buffering), so the collector drain path is never stalled by a slow consumer.
func (h *Hub) broadcast(ev *pb.Event) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for s := range h.sinks {
		s.Emit(ev)
	}
}

// AddSink registers a sink to receive subsequent events.
func (h *Hub) AddSink(s Sink) {
	h.mu.Lock()
	h.sinks[s] = struct{}{}
	h.mu.Unlock()
}

// RemoveSink stops a sink from receiving events. After it returns, broadcast no
// longer references the sink.
func (h *Hub) RemoveSink(s Sink) {
	h.mu.Lock()
	delete(h.sinks, s)
	h.mu.Unlock()
}

// subscribe registers a gRPC client (a grpcSink) with an optional category
// filter and returns it. Thin helper over AddSink used by the service.
func (h *Hub) subscribe(cats []pb.Category) *grpcSink {
	s := newGRPCSink(cats)
	h.AddSink(s)
	return s
}

func (h *Hub) unsubscribe(s *grpcSink) { h.RemoveSink(s) }

func (h *Hub) sinkCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.sinks)
}

// probeSummary is the one-line census of what is actually watching, plus a
// loud line naming every probe that was asked for and did not attach.
//
// A failure already warns at attach time, buried in whatever the collectors
// printed. The failure that matters is the one nobody read: 9 of 10 collectors
// silently dead for every capture of a service, with the resulting signatures
// indistinguishable from complete ones. Saying it once, at the moment the
// server announces itself, is the least this can do; the handshake is what
// makes it survive into the artifact.
func (h *Hub) probeSummary() []string {
	h.probesMu.Lock()
	probes := h.probes
	h.probesMu.Unlock()
	if len(probes) == 0 {
		return nil
	}
	byState := map[pb.ProbeState]int{}
	var failed, partial []string
	for _, p := range probes {
		byState[p.GetState()]++
		switch p.GetState() {
		case pb.ProbeState_PROBE_STATE_FAILED:
			failed = append(failed, fmt.Sprintf("%s (%s)", p.GetName(), p.GetDetail()))
		case pb.ProbeState_PROBE_STATE_PARTIAL:
			partial = append(partial, fmt.Sprintf("%s (%s)", p.GetName(), p.GetDetail()))
		}
	}
	lines := []string{fmt.Sprintf("[ptop] probes: %d active, %d partial, %d failed, %d disabled, %d unsupported",
		byState[pb.ProbeState_PROBE_STATE_ACTIVE],
		byState[pb.ProbeState_PROBE_STATE_PARTIAL],
		byState[pb.ProbeState_PROBE_STATE_FAILED],
		byState[pb.ProbeState_PROBE_STATE_DISABLED],
		byState[pb.ProbeState_PROBE_STATE_UNSUPPORTED])}
	if len(failed) > 0 {
		lines = append(lines, fmt.Sprintf("[ptop] \u26a0 %d collector(s) asked for but NOT attached — this stream is instrumented"+
			" less than requested, and a consumer comparing it against a fully instrumented capture will"+
			" read the missing axes as behaviour that stopped: %s", len(failed), strings.Join(failed, "; ")))
	}
	// Partial is said too (#210): its zeros are the ones that read as a target
	// that stopped, and nothing but the handshake carries it otherwise.
	if len(partial) > 0 {
		lines = append(lines, fmt.Sprintf("[ptop] \u26a0 %d collector(s) attached and cannot see every call they count — "+
			"their numbers may be short, and a zero is not proof the target did nothing: %s",
			len(partial), strings.Join(partial, "; ")))
	}
	return lines
}

// reportProbes prints the summary to stderr.
func (h *Hub) reportProbes() {
	for _, line := range h.probeSummary() {
		fmt.Fprintln(os.Stderr, line)
	}
}
