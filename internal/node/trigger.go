package node

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/trentas/ptop/internal/bpf"
	"github.com/trentas/ptop/pkg/collector"
	pb "github.com/trentas/ptop/pkg/streampb"
)

// Triggers (#235): a condition from a closed set, armed for one pod or cgroup.
// When it happens, the window around it is kept from eviction and the workload
// captured. They are evaluated on the events node mode records anyway.

const (
	DefaultMaxTriggers = 16

	maxTTL             = 14 * 24 * time.Hour
	maxFires           = 100
	maxPre             = 15 * time.Minute
	maxPost            = 5 * time.Minute
	maxCaptureSeconds  = 300
	defaultFires       = 3
	defaultFireGap     = 60
	defaultPre         = 60
	defaultPost        = 10
	defaultCaptureSecs = 30
)

// Refusal is why a trigger was not armed. Reason is one of ArmResponse's.
type Refusal struct{ Reason, Detail string }

func (r *Refusal) Error() string { return r.Reason + ": " + r.Detail }

func refuse(reason, format string, args ...any) *Refusal {
	return &Refusal{reason, fmt.Sprintf(format, args...)}
}

// supportedTriggers are the kinds evaluated.
var supportedTriggers = []pb.NodeTriggerKind{
	pb.NodeTriggerKind_NODE_TRIGGER_KIND_EXIT,
	pb.NodeTriggerKind_NODE_TRIGGER_KIND_SIGNAL_RECEIVED,
	pb.NodeTriggerKind_NODE_TRIGGER_KIND_OOM_KILL,
	pb.NodeTriggerKind_NODE_TRIGGER_KIND_CONNECT_FAILURE,
	pb.NodeTriggerKind_NODE_TRIGGER_KIND_RESET_RECEIVED,
	pb.NodeTriggerKind_NODE_TRIGGER_KIND_DNS_FAILURE,
	pb.NodeTriggerKind_NODE_TRIGGER_KIND_NODE_EVENT,
	pb.NodeTriggerKind_NODE_TRIGGER_KIND_THROTTLED,
	pb.NodeTriggerKind_NODE_TRIGGER_KIND_BLOCKED_WAIT,
	pb.NodeTriggerKind_NODE_TRIGGER_KIND_SYSCALL_ERROR,
	pb.NodeTriggerKind_NODE_TRIGGER_KIND_ACCEPT_OVERFLOW,
	pb.NodeTriggerKind_NODE_TRIGGER_KIND_LIMIT_NEAR,
	pb.NodeTriggerKind_NODE_TRIGGER_KIND_PACKET_DROP,
	pb.NodeTriggerKind_NODE_TRIGGER_KIND_LATENCY_ABOVE,
}

func unsupportedTriggers() (out []pb.NodeTriggerKind) {
	for n := range pb.NodeTriggerKind_name {
		if k := pb.NodeTriggerKind(n); n != 0 && !slices.Contains(supportedTriggers, k) {
			out = append(out, k)
		}
	}
	slices.Sort(out)
	return out
}

func triggerName(k pb.NodeTriggerKind) string {
	return strings.ToLower(strings.TrimPrefix(k.String(), "NODE_TRIGGER_KIND_"))
}

// noCause are the reasons of PACKET_FREED.
var noCause = []string{"not_specified", "queue_purge"}

// recordedSignals are the ones node.bpf.c records.
var recordedSignals = []string{
	"SIGHUP", "SIGINT", "SIGQUIT", "SIGILL", "SIGTRAP", "SIGABRT", "SIGBUS", "SIGFPE",
	"SIGKILL", "SIGSEGV", "SIGPIPE", "SIGTERM", "SIGSTOP", "SIGXCPU", "SIGXFSZ", "SIGSYS",
}

// defaultCaptureProbes are cheap on a target that is busy: none of them runs
// on every syscall, allocation or packet.
var defaultCaptureProbes = []string{
	collector.SubsystemCPU, collector.SubsystemThreads, collector.SubsystemOffCPU,
	collector.SubsystemWaits, collector.SubsystemNetwork, collector.SubsystemSignals,
}

// armed is a trigger that is waiting, or has fired as often as it may.
type armed struct {
	id          uint64
	t           *pb.NodeTrigger
	at, expires time.Time
	next        time.Time     // the cool-down's end
	counted     time.Duration // the last failure counted that fired it, on the kernel's clock
	fires       uint32
	kinds       []pb.NodeEventKind
	owner       *pb.NodeOwner
	mine        func(*pb.NodeOwner) bool
	cond        func(*pb.NodeEvent) bool
	quota       map[uint64][]bandwidth     // of a throttled one, by cgroup; armMu guards it
	waiting     *collector.LongWaitTracker // of a blocked_wait one; armMu guards it
	scan        *pb.NodeWaitScan           // its last look
	near        map[string]bool            // of a limit_near one: the ceilings a fire told of; armMu guards it
	nearScan    *pb.NodeLimitScan          // its last look
	latency     *latencyWatch              // of a latency_above one; armMu guards it
	latencyScan *pb.NodeLatencyScan        // its last look
	dbOff       string                     // why its programs are off, "" while they are on; mu guards it
}

func (a *armed) exhausted() bool { return a.fires >= a.t.MaxFires }

// waits reports whether an event of a time can fire it. Of failures counted
// together, which are read again and again, last is when the last one was.
func (a *armed) waits(at time.Time, last time.Duration) bool {
	return !a.exhausted() && at.After(a.at) && !at.Before(a.next) && at.Before(a.expires) && (last == 0 || last > a.counted)
}

// matches asks for the kind first: every event of the machine is held against every
// trigger, and most are of another kind.
func (a *armed) matches(ev *pb.NodeEvent, at time.Time, last time.Duration) bool {
	return slices.Contains(a.kinds, ev.Kind) && a.waits(at, last) && a.mine(ev.Owner) && a.cond(ev)
}

// unknownField names a field of m this ptop does not know. A client that sets
// one asks for something it would not get.
func unknownField(m proto.Message) (string, bool) {
	r := m.ProtoReflect()
	if b := r.GetUnknown(); len(b) > 0 {
		n, _, _ := protowire.ConsumeTag(b)
		return fmt.Sprintf("field %d of %s", n, r.Descriptor().Name()), true
	}
	return "", false
}

// CheckTrigger refuses what cannot be armed as asked, and fills in the
// defaults.
func CheckTrigger(req *pb.ArmRequest) (*pb.NodeTrigger, *Refusal) {
	if req.GetTrigger() == nil {
		return nil, refuse("UNKNOWN_KIND", "the request has no trigger")
	}
	t := proto.Clone(req.Trigger).(*pb.NodeTrigger)
	// Unknown fields first: a newer client's parameter would otherwise read as
	// a missing one.
	for _, m := range []proto.Message{req, t, t.Capture} {
		if m == nil || !m.ProtoReflect().IsValid() {
			continue
		}
		if f, ok := unknownField(m); ok {
			return nil, refuse("UNKNOWN_FIELD", "this ptop does not know %s", f)
		}
	}
	if _, known := pb.NodeTriggerKind_name[int32(t.Kind)]; !known || t.Kind == 0 {
		return nil, refuse("UNKNOWN_KIND", "no condition %d", int32(t.Kind))
	}
	if !slices.Contains(supportedTriggers, t.Kind) {
		return nil, refuse("UNSUPPORTED", "this ptop does not evaluate %s", triggerName(t.Kind))
	}
	if r := checkParameters(t); r != nil {
		return nil, r
	}
	switch s := t.Scope.(type) {
	case nil:
		return nil, refuse("MISSING_SCOPE", "a trigger is armed for one pod_uid or cgroup_id, or a node_event for the node")
	case *pb.NodeTrigger_CgroupId:
		if s.CgroupId == 0 {
			return nil, refuse("MISSING_SCOPE", "cgroup_id is 0")
		}
	case *pb.NodeTrigger_PodUid:
		if s.PodUid == "" {
			return nil, refuse("MISSING_SCOPE", "pod_uid is empty")
		}
	case *pb.NodeTrigger_Node:
		if !s.Node {
			return nil, refuse("MISSING_SCOPE", "node is false")
		}
	}
	if ofNode := t.Kind == pb.NodeTriggerKind_NODE_TRIGGER_KIND_NODE_EVENT; ofNode != t.GetNode() {
		if ofNode {
			return nil, refuse("INVALID_PARAMETER", "%s is the machine's: its scope is node", triggerName(t.Kind))
		}
		return nil, refuse("INVALID_PARAMETER", "%s is a workload's: its scope is a pod_uid or cgroup_id", triggerName(t.Kind))
	}
	if t.GetNode() && t.Capture != nil {
		return nil, refuse("INVALID_PARAMETER", "a node_event is no process's, and has no capture")
	}
	if t.TtlSeconds == 0 {
		return nil, refuse("MISSING_TTL", "ttl_seconds is mandatory, %d at most", int(maxTTL.Seconds()))
	}
	if t.TtlSeconds > uint32(maxTTL.Seconds()) {
		return nil, refuse("TTL_TOO_LONG", "ttl_seconds of %d is over the most, %d", t.TtlSeconds, int(maxTTL.Seconds()))
	}
	orDefault := func(p **uint32, d uint32) {
		if *p == nil {
			*p = &d
		}
	}
	if t.MaxFires == 0 {
		t.MaxFires = defaultFires
	}
	orDefault(&t.CooldownSeconds, defaultFireGap)
	orDefault(&t.PreSeconds, defaultPre)
	orDefault(&t.PostSeconds, defaultPost)
	if t.Capture != nil && t.Capture.Seconds == 0 {
		t.Capture.Seconds = defaultCaptureSecs
	}
	for _, l := range []struct {
		name    string
		is, max uint32
	}{
		{"max_fires", t.MaxFires, maxFires},
		{"pre_seconds", *t.PreSeconds, uint32(maxPre.Seconds())},
		{"post_seconds", *t.PostSeconds, uint32(maxPost.Seconds())},
		{"cooldown_seconds", *t.CooldownSeconds, uint32(maxTTL.Seconds())},
		{"capture.seconds", t.Capture.GetSeconds(), maxCaptureSeconds},
	} {
		if l.is > l.max {
			return nil, refuse("INVALID_PARAMETER", "%s of %d is over the most, %d", l.name, l.is, l.max)
		}
	}
	if t.Capture != nil {
		if len(t.Capture.Probes) == 0 {
			t.Capture.Probes = slices.Clone(defaultCaptureProbes)
		}
		for _, p := range t.Capture.Probes {
			switch {
			case !slices.Contains(collector.SubsystemNames(), p):
				return nil, refuse("INVALID_PARAMETER", "no probe %q; there are %s", p, collector.KnownSubsystems())
			case p == collector.SubsystemHeap || p == collector.SubsystemTLS:
				return nil, refuse("INVALID_PARAMETER", "a trigger's capture does not run %s", p)
			}
		}
	}
	return t, nil
}

// checkParameters checks the condition's own: those of its kind there, and no
// other's.
func checkParameters(t *pb.NodeTrigger) *Refusal {
	name := triggerName(t.Kind)
	takes := map[pb.NodeTriggerKind][]string{
		pb.NodeTriggerKind_NODE_TRIGGER_KIND_EXIT:            {"exit_cause"},
		pb.NodeTriggerKind_NODE_TRIGGER_KIND_SIGNAL_RECEIVED: {"signal"},
		pb.NodeTriggerKind_NODE_TRIGGER_KIND_CONNECT_FAILURE: {"connect_failure"},
		pb.NodeTriggerKind_NODE_TRIGGER_KIND_RESET_RECEIVED:  {"reset_phase"},
		pb.NodeTriggerKind_NODE_TRIGGER_KIND_DNS_FAILURE:     {"dns_failure"},
		pb.NodeTriggerKind_NODE_TRIGGER_KIND_NODE_EVENT:      {"host_class"},
		pb.NodeTriggerKind_NODE_TRIGGER_KIND_THROTTLED:       {"throttled_percent"},
		pb.NodeTriggerKind_NODE_TRIGGER_KIND_BLOCKED_WAIT:    {"blocked_wait", "blocked_seconds"},
		pb.NodeTriggerKind_NODE_TRIGGER_KIND_SYSCALL_ERROR:   {"syscall_errno", "syscall_family"},
		pb.NodeTriggerKind_NODE_TRIGGER_KIND_ACCEPT_OVERFLOW: {"listen_port"},
		pb.NodeTriggerKind_NODE_TRIGGER_KIND_LIMIT_NEAR:      {"limit", "limit_percent"},
		pb.NodeTriggerKind_NODE_TRIGGER_KIND_PACKET_DROP:     {"drop_reason"},
		pb.NodeTriggerKind_NODE_TRIGGER_KIND_LATENCY_ABOVE:   {"latency_axis", "latency_ms"},
	}[t.Kind]
	exitSignal := t.Kind == pb.NodeTriggerKind_NODE_TRIGGER_KIND_EXIT && t.ExitCause == pb.NodeExitCause_NODE_EXIT_CAUSE_SIGNAL
	for _, p := range []struct {
		name       string
		set, known bool
	}{
		{"exit_cause", t.ExitCause != 0, pb.NodeExitCause_name[int32(t.ExitCause)] != ""},
		{"signal", t.Signal != "", slices.Contains(recordedSignals, t.Signal)},
		{"connect_failure", t.ConnectFailure != 0, pb.NodeConnectFailureKind_name[int32(t.ConnectFailure)] != ""},
		{"reset_phase", t.ResetPhase != 0, pb.NodeResetPhase_name[int32(t.ResetPhase)] != ""},
		{"dns_failure", t.DnsFailure != 0, pb.NodeDnsFailureKind_name[int32(t.DnsFailure)] != ""},
		{"host_class", t.HostClass != 0, pb.NodeHostEventClass_name[int32(t.HostClass)] != ""},
		{"throttled_percent", t.ThrottledPercent != 0, t.ThrottledPercent <= 100},
		{"blocked_wait", t.BlockedWait != 0, pb.NodeBlockedWaitKind_name[int32(t.BlockedWait)] != ""},
		{"blocked_seconds", t.BlockedSeconds != 0, t.BlockedSeconds <= maxBlockedSecs},
		{"syscall_errno", t.SyscallErrno != "", collector.KnownErrno(t.SyscallErrno)},
		{"syscall_family", t.SyscallFamily != 0, pb.NodeSyscallFamily_name[int32(t.SyscallFamily)] != ""},
		{"listen_port", t.ListenPort != 0, t.ListenPort <= 65535},
		{"limit", t.Limit != 0, slices.Contains(limitResources, t.Limit)},
		{"limit_percent", t.LimitPercent != 0, t.LimitPercent <= 100},
		{"latency_axis", t.LatencyAxis != 0, pb.NodeLatencyAxis_name[int32(t.LatencyAxis)] != ""},
		{"latency_ms", t.LatencyMs != 0, t.LatencyMs <= maxLatencyMs},
		{"drop_reason", t.DropReason != "", !slices.Contains(noCause, t.DropReason)},
	} {
		wanted := slices.Contains(takes, p.name)
		switch {
		case wanted && !p.set && p.name != "listen_port" && p.name != "drop_reason":
			return refuse("MISSING_PARAMETER", "%s needs %s", name, p.name)
		case p.set && !wanted && !(p.name == "signal" && exitSignal):
			return refuse("UNEXPECTED_PARAMETER", "%s takes no %s", name, p.name)
		case p.set && !p.known && p.name == "signal":
			return refuse("INVALID_PARAMETER", "signal %q is not recorded; those that are: %s", t.Signal, strings.Join(recordedSignals, ", "))
		case p.set && !p.known && p.name == "drop_reason":
			return refuse("INVALID_PARAMETER", "%s says no cause: the kernel lets go of packets with it that are not lost (PACKET_FREED)", t.DropReason)
		case p.set && !p.known:
			return refuse("INVALID_PARAMETER", "%s has no such value", p.name)
		}
	}
	return nil
}

// condition is what of an event t waits for, and the kinds that carry it.
func condition(t *pb.NodeTrigger) (kinds []pb.NodeEventKind, cond func(*pb.NodeEvent) bool) {
	switch t.Kind {
	case pb.NodeTriggerKind_NODE_TRIGGER_KIND_EXIT:
		return []pb.NodeEventKind{pb.NodeEventKind_NODE_EVENT_KIND_EXIT}, func(ev *pb.NodeEvent) bool {
			x := ev.GetExit()
			s := x.GetStatus()
			signal, code := s.GetSignal() != "", s != nil && s.Status != nil && *s.Status != 0
			switch t.ExitCause {
			case pb.NodeExitCause_NODE_EXIT_CAUSE_SIGNAL:
				return signal && (t.Signal == "" || s.Signal == t.Signal)
			case pb.NodeExitCause_NODE_EXIT_CAUSE_OOM:
				return x.GetOomKilled()
			case pb.NodeExitCause_NODE_EXIT_CAUSE_NONZERO:
				return code
			}
			return signal || code || x.GetOomKilled()
		}
	case pb.NodeTriggerKind_NODE_TRIGGER_KIND_SIGNAL_RECEIVED:
		return []pb.NodeEventKind{pb.NodeEventKind_NODE_EVENT_KIND_SIGNAL},
			func(ev *pb.NodeEvent) bool { return ev.GetSignal().GetSignal() == t.Signal }
	case pb.NodeTriggerKind_NODE_TRIGGER_KIND_OOM_KILL:
		return []pb.NodeEventKind{pb.NodeEventKind_NODE_EVENT_KIND_OOM_KILL}, func(*pb.NodeEvent) bool { return true }
	case pb.NodeTriggerKind_NODE_TRIGGER_KIND_CONNECT_FAILURE:
		reasons := map[pb.NodeConnectFailureKind][]string{
			pb.NodeConnectFailureKind_NODE_CONNECT_FAILURE_KIND_ANY:         {"refused", "timeout", "unreachable", "reset"},
			pb.NodeConnectFailureKind_NODE_CONNECT_FAILURE_KIND_REFUSED:     {"refused"},
			pb.NodeConnectFailureKind_NODE_CONNECT_FAILURE_KIND_TIMEOUT:     {"timeout"},
			pb.NodeConnectFailureKind_NODE_CONNECT_FAILURE_KIND_UNREACHABLE: {"unreachable"},
			pb.NodeConnectFailureKind_NODE_CONNECT_FAILURE_KIND_RESET:       {"reset"},
		}[t.ConnectFailure]
		return []pb.NodeEventKind{pb.NodeEventKind_NODE_EVENT_KIND_CONNECT_FAILURE},
			func(ev *pb.NodeEvent) bool { return slices.Contains(reasons, ev.GetConnectionFailure().GetReason()) }
	case pb.NodeTriggerKind_NODE_TRIGGER_KIND_DNS_FAILURE:
		any := t.DnsFailure == pb.NodeDnsFailureKind_NODE_DNS_FAILURE_KIND_ANY
		outcome := strings.ToLower(strings.TrimPrefix(t.DnsFailure.String(), "NODE_DNS_FAILURE_KIND_"))
		return []pb.NodeEventKind{pb.NodeEventKind_NODE_EVENT_KIND_DNS_FAILURE},
			func(ev *pb.NodeEvent) bool { return any || ev.GetDnsFailure().GetOutcome() == outcome }
	case pb.NodeTriggerKind_NODE_TRIGGER_KIND_ACCEPT_OVERFLOW:
		return []pb.NodeEventKind{pb.NodeEventKind_NODE_EVENT_KIND_ACCEPT_OVERFLOW},
			func(ev *pb.NodeEvent) bool {
				return t.ListenPort == 0 || ev.GetInbound().GetLocalPort() == t.ListenPort
			}
	case pb.NodeTriggerKind_NODE_TRIGGER_KIND_PACKET_DROP:
		return []pb.NodeEventKind{packetDrop},
			func(ev *pb.NodeEvent) bool {
				return t.DropReason == "" || ev.GetPacketDrop().GetReason() == t.DropReason
			}
	case pb.NodeTriggerKind_NODE_TRIGGER_KIND_SYSCALL_ERROR:
		return []pb.NodeEventKind{pb.NodeEventKind_NODE_EVENT_KIND_SYSCALL_ERROR}, syscallFailed(t)
	case pb.NodeTriggerKind_NODE_TRIGGER_KIND_THROTTLED, pb.NodeTriggerKind_NODE_TRIGGER_KIND_BLOCKED_WAIT,
		pb.NodeTriggerKind_NODE_TRIGGER_KIND_LIMIT_NEAR, pb.NodeTriggerKind_NODE_TRIGGER_KIND_LATENCY_ABOVE:
		return nil, nil // no event: watchThrottled, watchBlocked, watchNear and watchLatency measure them
	case pb.NodeTriggerKind_NODE_TRIGGER_KIND_NODE_EVENT:
		return []pb.NodeEventKind{nodeEvent}, func(ev *pb.NodeEvent) bool { return ev.GetHostEvent().GetClass() == t.HostClass }
	}
	// A reset: one that answered a SYN is a connect that failed.
	kind := pb.NodeEventKind_NODE_EVENT_KIND_RESET
	if t.ResetPhase == pb.NodeResetPhase_NODE_RESET_PHASE_HANDSHAKE {
		kind = pb.NodeEventKind_NODE_EVENT_KIND_CONNECT_FAILURE
	}
	idle := t.ResetPhase == pb.NodeResetPhase_NODE_RESET_PHASE_AFTER_IDLE
	return []pb.NodeEventKind{kind}, func(ev *pb.NodeEvent) bool {
		f := ev.GetConnectionFailure()
		return f.GetReason() == "reset" && (!idle || f.GetAfterIdle())
	}
}

// Arm starts waiting for a condition.
func (r *Recorder) Arm(req *pb.ArmRequest) (uint64, error) {
	t, no := CheckTrigger(req)
	if no != nil {
		return 0, no
	}
	a := &armed{t: t}
	a.kinds, a.cond = condition(t)
	if no := r.scope(a); no != nil {
		return 0, no
	}
	r.armMu.Lock()
	defer r.armMu.Unlock()
	r.dropExpired(r.clock.now())
	r.mu.Lock()
	class := a.class()
	n, off := len(r.armed), class != 0 && r.rings[class] == nil
	r.mu.Unlock()
	if n >= r.opts.MaxTriggers {
		return 0, refuse("TOO_MANY_TRIGGERS", "%d are armed, the most this ptop takes", n)
	}
	if off {
		if !t.EnableCollectors {
			return 0, refuse("COLLECTOR_OFF", "%s needs the %s class, which --events leaves out", triggerName(t.Kind), classNames[class])
		}
		if no := r.lend(class); no != nil {
			return 0, no
		}
	}
	if t.Kind == pb.NodeTriggerKind_NODE_TRIGGER_KIND_THROTTLED {
		if no := r.checkThrottled(a); no != nil {
			return 0, no
		}
	}
	if t.Kind == pb.NodeTriggerKind_NODE_TRIGGER_KIND_BLOCKED_WAIT {
		if no := r.checkBlocked(a); no != nil {
			return 0, no
		}
	}
	if t.Kind == pb.NodeTriggerKind_NODE_TRIGGER_KIND_LIMIT_NEAR {
		if no := r.checkNear(a); no != nil {
			return 0, no
		}
	}
	missing := r.src.Missing()
	r.mu.Lock()
	why, detail := r.untold(a, missing)
	r.mu.Unlock()
	if why != whole {
		r.takeBack()
		return 0, refuse("UNSUPPORTED_KERNEL", "%s", detail)
	}
	if t.DropReason != "" && !r.src.HasDropReason(t.DropReason) {
		r.takeBack()
		return 0, refuse("INVALID_PARAMETER", "this kernel drops no packet for a reason %q", t.DropReason)
	}
	if t.Kind == pb.NodeTriggerKind_NODE_TRIGGER_KIND_LATENCY_ABOVE { // last: it loads programs
		if no := r.checkLatency(a); no != nil {
			return 0, no
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.lastTrigger++
	a.id, a.at = r.lastTrigger, r.clock.now()
	a.expires = a.at.Add(time.Duration(t.TtlSeconds) * time.Second)
	r.armed = append(r.armed, a)
	return a.id, nil
}

// untold says why what a trigger waits for would not be seen as things are now.
// The caller holds mu.
func (r *Recorder) untold(a *armed, missing map[bpf.NodeHook]string) (pb.NodeCountAbsence, string) {
	if a.t.GetNode() {
		return r.hostNow(a.t.HostClass, missing)
	}
	for _, k := range a.kinds {
		i, _ := kindOf(k)
		if why, gone := missing[i.hook]; gone {
			return unsupported, why
		}
	}
	return whole, ""
}

// scope resolves whose events a trigger waits for. A workload that is not on
// the node is refused: a mistyped one would wait in silence.
func (r *Recorder) scope(a *armed) *Refusal {
	resolved := func(o *pb.NodeOwner) bool {
		return o.Attribution != pb.NodeAttribution_NODE_ATTRIBUTION_UNRESOLVED
	}
	if a.t.GetNode() {
		a.owner, a.mine = machine, func(*pb.NodeOwner) bool { return true }
		return nil
	}
	if uid := a.t.GetPodUid(); uid != "" {
		a.mine = func(o *pb.NodeOwner) bool { return o.PodUid == uid && resolved(o) }
		o := r.owners.find(a.mine)
		if o == nil {
			r.owners.refresh()
			o = r.owners.find(a.mine)
		}
		if o == nil {
			return refuse("INVALID_PARAMETER", "no cgroup on this node is of a pod %s", uid)
		}
		a.owner = podOf(o)
		return nil
	}
	id := a.t.GetCgroupId()
	o := r.owners.of(id)
	if o.CgroupPath == "" {
		return refuse("INVALID_PARAMETER", "no cgroup on this node has the id %d", id)
	}
	below := strings.TrimSuffix(o.CgroupPath, "/") + "/"
	a.owner = o
	a.mine = func(o *pb.NodeOwner) bool { return o.CgroupId == id || strings.HasPrefix(o.CgroupPath, below) }
	return nil
}

// Disarm removes a trigger. What it kept stays.
func (r *Recorder) Disarm(id uint64) bool {
	r.armMu.Lock()
	defer r.armMu.Unlock()
	return r.removeArmed(func(a *armed) bool { return a.id == id })
}

// dropExpired removes the triggers whose time is over. The caller holds armMu.
func (r *Recorder) dropExpired(now time.Time) {
	r.removeArmed(func(a *armed) bool { return !now.Before(a.expires) })
}

func (r *Recorder) removeArmed(gone func(*armed) bool) bool {
	r.mu.Lock()
	n := len(r.armed)
	var went []*armed
	r.armed = slices.DeleteFunc(r.armed, func(a *armed) bool {
		if !gone(a) {
			return false
		}
		went = append(went, a)
		return true
	})
	removed := len(r.armed) < n
	r.mu.Unlock()
	for _, a := range went {
		r.closeDB(a.latency, "")
	}
	if removed {
		r.takeBack()
		r.dropScanner()
	}
	return removed
}

// ListTriggers says what is armed.
func (r *Recorder) ListTriggers() *pb.ListTriggersResponse {
	r.armMu.Lock()
	r.dropExpired(r.clock.now())
	r.armMu.Unlock()
	missing := r.src.Missing()
	r.mu.Lock()
	defer r.mu.Unlock()
	out := &pb.ListTriggersResponse{
		RecorderStarted: timestamppb.New(r.started), MaxTriggers: uint32(r.opts.MaxTriggers),
		Supported: supportedTriggers, Unsupported: unsupportedTriggers(),
	}
	for _, a := range r.armed {
		s := &pb.NodeTriggerStatus{
			TriggerId: a.id, Trigger: a.t, ArmedAt: timestamppb.New(a.at), ExpiresAt: timestamppb.New(a.expires),
			Fires: a.fires, Exhausted: a.exhausted(), WaitScan: a.scan, LimitScan: a.nearScan, LatencyScan: a.latencyScan,
		}
		if a.dbOff != "" && !a.exhausted() {
			s.NotWatched, s.NotWatchedDetail = wasShed, a.dbOff
		}
		if why, detail := r.untold(a, missing); why != whole {
			s.NotWatched, s.NotWatchedDetail = why, detail
		}
		for _, k := range a.kinds {
			for _, h := range r.sheds {
				if h.to.IsZero() && slices.Contains(h.unit.kinds, k) {
					s.NotWatched, s.NotWatchedDetail = wasShed, "to stay within the budget"
				}
			}
		}
		out.Triggers = append(out.Triggers, s)
	}
	return outward(r.clock, out)
}

// class is the one a trigger's condition needs, 0 for one that needs none.
func (a *armed) class() pb.NodeEventClass {
	if len(a.kinds) == 0 {
		return 0
	}
	i, _ := kindOf(a.kinds[0])
	return i.class
}

// lend turns a class on for a trigger, and takeBack off again once none is left
// that keeps it. The caller of both holds armMu.
func (r *Recorder) lend(class pb.NodeEventClass) *Refusal {
	r.mu.Lock()
	level, added := r.room.level, r.countedRing(class, r.clock.now())
	bytes := added.maxBytes
	for _, g := range r.rings {
		bytes += g.maxBytes
	}
	r.mu.Unlock()
	if level > 0 {
		return refuse("BUDGET", "node mode is over its CPU budget already, and has stopped watching some events")
	}
	if err := CheckMemory(bytes, r.opts.Budget.MaxMemoryBytes); err != nil {
		return refuse("BUDGET", "with the %s class on, %v", classNames[class], err)
	}
	if class == syscalls {
		r.src.WatchSyscalls(true)
	} else {
		r.owners.watchOOM()
		r.dns.clear()
		_, _ = r.log.start(), r.links.start() // why not is in each answer
		r.src.WatchFailures(true)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	added.since = r.clock.now()
	r.rings[class] = added
	r.borrowed[class], r.reunit = true, true
	return nil
}

func (r *Recorder) takeBack() {
	r.mu.Lock()
	var back []pb.NodeEventClass
	for class := range r.borrowed {
		// Every syscall pays for its class, so another's trigger does not keep it.
		if class == syscalls && !slices.ContainsFunc(r.armed, func(a *armed) bool { return a.class() == class }) || len(r.armed) == 0 {
			back = append(back, class)
			delete(r.borrowed, class)
			delete(r.rings, class)
			r.reunit = true
		}
	}
	r.mu.Unlock()
	for _, class := range back {
		if class == syscalls {
			r.src.WatchSyscalls(false)
			continue
		}
		r.src.WatchFailures(false)
		r.log.stop()
		r.links.stop()
	}
}
