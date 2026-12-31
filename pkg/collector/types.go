package collector

import (
	"time"

	"github.com/trentas/ptop/pkg/symbol"
)

// ─── CPU ─────────────────────────────────────────────────────────────────────

type CpuSample struct {
	UsagePct  float64
	Timestamp time.Time
}

// CPUSite is one function the sampler caught the target executing, with how
// many samples landed there (#125).
//
// This is a SELF-TIME profile: the site is the LEAF of the captured stack, the
// function actually running, not an application frame found by walking past
// machinery the way HeapCallSite is. On this axis the machinery is where the
// time went, and a consumer that wants cumulative attribution has StackID.
//
// Entries are folded by FUNCTION, not by address: samples land anywhere in a
// function's body, so folding by instruction pointer would shatter one hot
// function into dozens of one-sample entries and make the top-N meaningless.
// A frame that symbolized to no function folds by MODULE instead ("the time is
// in libfoo.so, function unknown"), which keeps the list readable without
// inventing an identity.
type CPUSite struct {
	// Addr is the instruction pointer of the DOMINANT sample in this bucket —
	// representative, not exhaustive. Line is that sample's line, so it is the
	// HOTTEST line inside Func rather than the function's declaration.
	Addr    uint64 `json:"addr"`
	AddrHex string `json:"addr_hex"` // "0x…" raw-address fallback
	Func    string `json:"func"`     // resolved function name ("" when only the module resolved)
	File    string `json:"file"`     // source file ("" when the module carries no line info)
	Line    int    `json:"line"`     // hottest line within Func (0 if unknown)
	Module  string `json:"module"`   // backing module basename ("" if unresolved)
	Offset  uint64 `json:"offset"`   // module-relative offset — comparable across runs/ASLR
	StackID int32  `json:"stack_id"` // the dominant sample's stack (<0 none); resolves to full frames

	// Samples is how many samples landed in this function during the window,
	// and SharePct its share of CPUProfile.TotalSamples.
	//
	// The count travels with the share deliberately. A share alone cannot be
	// refused: a process at 2.5% of a core draws ~150 samples a minute, enough
	// for a rough top-N and NOT enough to assert that a function went from 12%
	// to 18%. Without the count a consumer reports sampling noise as a
	// behavioural regression.
	Samples  uint64  `json:"samples"`
	SharePct float64 `json:"share_pct"`

	// KernelSamples is how many of Samples caught the CPU in kernel mode: a
	// syscall, a fault or an interrupt taken on the target's behalf, credited
	// to this user frame because kernel frames are not named (#152). "This
	// function's 40% is 35 points of syscall" reads here.
	KernelSamples uint64 `json:"kernel_samples"`

	// State is how much of the leaf was named (#221).
	State symbol.State `json:"state"`

	// Stack is the dominant sample's stack, leaf first, unwound from a copy of
	// the target's stack (#221): who called Func. At most CPUSiteStackFrames
	// frames; StackDepth is how many it had, and StackEnd how it ended.
	Stack      []symbol.Frame  `json:"stack,omitempty"`
	StackDepth int             `json:"stack_depth"`
	StackEnd   symbol.StackEnd `json:"stack_end"`
}

// CPUSiteStackFrames is the most frames a site's stack carries on the stream.
// The rest are one ResolveStack away.
const CPUSiteStackFrames = 32

// SymbolStateCounts counts samples by their leaf's state (#221). They sum to
// the profile's TotalSamples.
type SymbolStateCounts struct {
	Symbolized   uint64 `json:"symbolized"`
	FunctionOnly uint64 `json:"function_only"`
	ModuleOffset uint64 `json:"module_offset"`
	// Includes the samples with no stack at all (StackEndCounts.NotCaptured).
	Unresolved uint64 `json:"unresolved"`
}

// StackEndCounts counts samples by how their stack ended (#221). They sum to
// the profile's TotalSamples.
type StackEndCounts struct {
	Complete uint64 `json:"complete"`
	Depth    uint64 `json:"depth"`
	Copy     uint64 `json:"copy"`
	Lost     uint64 `json:"lost"`
	// NotCaptured: counted, with no stack: the ring had no room for it.
	NotCaptured uint64 `json:"not_captured"`
	// FramePointers: the kernel's frame-pointer walk, where the kernel has no
	// bpf_task_pt_regs, for a sample in kernel mode. Its end is not known.
	FramePointers uint64 `json:"frame_pointers"`
}

// CPUProfile is the periodic per-function CPU attribution snapshot (#125) —
// the WHERE axis, published beside CpuSample's HOW MUCH and never merged into
// it. CpuSample is exact, scheduler-accounted nanoseconds; this is an estimate
// from samples, and the two answer different questions (see cpuprof.bpf.c).
//
// A consumer wanting time-in-function multiplies SharePct by the on-CPU time
// itself — and inherits this axis's sampling uncertainty by doing so, which is
// why ptop does not do that multiplication anywhere.
// StackScopeUser: a profile whose sites are user frames only (#152).
const StackScopeUser = "user"

type CPUProfile struct {
	Timestamp time.Time `json:"timestamp"`
	Sites     []CPUSite `json:"sites"`

	// TotalSamples is every sample that caught the target on-CPU in this
	// window, INCLUDING the unresolved ones. It is the denominator of every
	// SharePct and the ruler a consumer uses to decide what the profile can
	// carry.
	TotalSamples uint64 `json:"total_samples"`

	// UnresolvedSamples is the samples whose leaf could not be established at
	// all — no stack was captured, or nothing symbolized the address. They are
	// counted here instead of taking a slot in Sites, so a blind axis says it
	// is blind rather than ranking the few stacks that happened to resolve.
	//
	// NOT a frame-pointer problem, contrary to the obvious guess: a perf
	// sample's leaf comes from the interrupted register state rather than from
	// unwinding, so it resolves either way. A stack without frame pointers
	// costs the callers, which the unwinder now recovers (#221), not this
	// ranking.
	//
	// Because they are in TotalSamples but not in Sites, the SharePct values
	// sum to LESS than 100 and the shortfall is exactly the blind fraction.
	UnresolvedSamples uint64 `json:"unresolved_samples"`

	// StackScope says what a site can be (#152): StackScopeUser, every one
	// of them a user frame, time in the kernel folded into the frame that
	// entered it. KernelSamples is how much of TotalSamples that is, with each
	// site's own share in CPUSite.KernelSamples.
	StackScope    string `json:"stack_scope"`
	KernelSamples uint64 `json:"kernel_samples"`

	// WindowMs is the wall time this window covers. Sites are per-window, not
	// cumulative: a share over the whole capture hides a regression that
	// started a minute ago.
	WindowMs uint64 `json:"window_ms"`

	// SampleRateHz is what the kernel ACTUALLY delivered, per CPU, measured
	// over this window; RequestedRateHz is what was asked for. #108 measured
	// them diverging by 10-20% on a lightly loaded host — in freq mode the
	// period is re-derived at scheduler ticks, which do not run on an idle
	// CPU. Nothing here divides by the requested rate; it is published so the
	// gap is visible rather than assumed away.
	SampleRateHz    float64 `json:"sample_rate_hz"`
	RequestedRateHz float64 `json:"requested_rate_hz"`

	// TotalSites is how many distinct functions this window saw before Sites
	// was cut to the largest few, and OmittedSamples the volume the cut left
	// out. Equal counts mean the list is a census and a function's absence
	// means it took no samples; otherwise OmittedSamples bounds what any one
	// missing function can account for. Same contract as HeapStats (#109).
	TotalSites     uint32 `json:"total_sites"`
	OmittedSamples uint64 `json:"omitted_samples"`

	// LeafStates and StackEnds are the samples by how much of their leaf was
	// named and by how their stack ended (#221). Each sums to TotalSamples.
	LeafStates SymbolStateCounts `json:"leaf_states"`
	StackEnds  StackEndCounts    `json:"stack_ends"`
}

// ─── Syscalls ─────────────────────────────────────────────────────────────────

// SyscallEvent is one syscall's row of the syscalls snapshot, which the eBPF
// collector publishes as []SyscallEvent, busiest first.
//
// Count and LatencyNs cover the SAME calls — every call that returned since the
// collector attached — so LatencyNs/Count is the mean time per call, and the
// difference between two snapshots gives both for the interval between them.
// A call is counted when it returns: one still blocked at snapshot time is in
// neither field yet, and exit/exit_group, which never return, never appear.
//
// LatencyNs is wall-clock time from entry to return, blocking included. An idle
// event loop's epoll_pwait has a large mean, and that is a wait, not a slow
// syscall. It is summed across threads, so it can exceed the elapsed time:
// eight threads parked in futex for a second add eight seconds (#139).
type SyscallEvent struct {
	Name      string
	Count     uint64
	LatencyNs uint64 // summed over the Count calls, not per call
	// FdClasses splits a read or write by the class of fd it hit (#176):
	// "anon" (eventfd, epoll, timerfd, signalfd), "socket", "pipe", "file",
	// "char", "other". Empty for any other syscall, and from a source that
	// does not classify. They split Count and LatencyNs, never add to them.
	FdClasses []FdClassStat
	// Errors is how many of the Count calls returned an errno (#242), counted
	// at the final result: a call the kernel re-ran after a signal is one call.
	Errors uint64
	// Failures splits Errors by errno and target class. Every key the kernel
	// holds is here, uncut; UnkeyedErrors is what its 1,024 keys had no room
	// for. Read in that order, so Errors >= the Failures' sum + UnkeyedErrors,
	// short only of calls that failed between the two reads.
	Failures      []SyscallFailure
	UnkeyedErrors uint64
}

// FdClassStat is a read or write's calls on one class of fd.
type FdClassStat struct {
	Class     string
	Count     uint64
	LatencyNs uint64
}

// SyscallFailure is one kind of failure of a syscall: an errno, and what the
// call was made on.
type SyscallFailure struct {
	Errno     int
	ErrnoName string // the kernel's name for it, "errno_<n>" for a number it does not name
	// Family is what the call acts on: "fd", "path", "process", "memory" or
	// "other".
	Family string
	// Class is the target class within the family: an fd's class ("anon",
	// "socket", "pipe", "file", "char", "other", "unknown"), "process",
	// "memory", or "unclassified" where this lane cannot tell (a path needs the
	// mounted-volume recognition of #245).
	Class string
	// Nonblock: the fd was O_NONBLOCK when the call failed. The fd family only.
	Nonblock bool
	// Verdict is table ExpectedErrorsVersion's.
	Verdict ErrorExpectation
	Count   uint64
	// First and Last bound the key's failures since attach.
	First, Last time.Time
	// NetworkKind is the network probe's kind for the same failure, seen from
	// the connection (#236): "refused", "reset", "timeout", "unreachable", or
	// "" when it counts none. One event, two views: never add the two.
	NetworkKind string
}

// ErrorExpectation is what the table of expected errors says of a failure.
type ErrorExpectation int

const (
	// ErrorUndetermined: the table's answer needs a class this lane does not
	// give, such as ENOENT on an open, expected under a search directory and
	// a finding in a mounted volume.
	ErrorUndetermined ErrorExpectation = iota
	ErrorUnexpected
	ErrorExpected
)

// ─── Network ─────────────────────────────────────────────────────────────────

// NetConn is one of the target's connections. A listening socket is not one,
// and no lane publishes it here (#195): the fd list has the listeners.
type NetConn struct {
	// FD is the target's descriptor for the socket, and one only when FDKnown
	// is set: the macOS lane reads the fd table, the eBPF lane follows sockets
	// in the kernel and never sees one. Unset, FD is 0 because nothing is
	// known, and 0 is a real descriptor (#195).
	FD      int
	FDKnown bool
	Type    string // "TCP" | "UDP" | "UNIX"
	// Local and Remote are the two endpoints, "ip:port" or "[ip6]:port".
	// Remote names the peer; the pair names the connection, so two
	// connections to one peer differ in Local (#195).
	Local  string
	Remote string
	// State is the kernel's TCP state name ("ESTABLISHED", "SYN_SENT",
	// "CLOSE_WAIT", ...); empty for UDP and UNIX.
	State string
	// Dir is a display hint: which way most bytes went (→ sent, ← received,
	// ↔ neither). It is not who opened the connection, and it moves with the
	// byte ratio. Origin is that.
	Dir string
	// Origin is who opened the connection: ConnOriginConnected,
	// ConnOriginAccepted, or "" when nothing saw the open (#195). "" is
	// unknown, never a guess either way.
	Origin string
	// Names is what the process that opened the connection had resolved to the
	// peer's address, the latest first, and NameState how they are to be read
	// (ConnName*, #217). At most four. eBPF lane only.
	Names     []string
	NameState string
	// LatencyMs is the handshake RTT, and a measurement only when RTTMeasured
	// is set. Unset, it is 0 because nothing was timed — an accepted
	// connection, one older than the capture, or a source with no RTT at all —
	// and must not be read as a 0ms handshake.
	LatencyMs   float64
	RTTMeasured bool
	// SRTTMs is the kernel's smoothed round trip for the connection, read at
	// the target's last sampled send or receive on it (#229), and a reading
	// only where SRTTMeasured. eBPF lane only.
	SRTTMs       float64
	SRTTMeasured bool
	TxBytes      uint64
	RxBytes      uint64
	// Preexisting marks a connection that was already open when the capture
	// started (#142). Its handshake was never observable; its byte counters
	// start at the attach like every other connection's, so a zero is a
	// connection that moved nothing while watched.
	Preexisting bool
	// NetWindows is the socket's windows and queues at the reading (#229),
	// and the time its data waited on the peer's window.
	NetWindows
	// SendBacklog is what the connection held back at the target's last send.
	SendBacklog
}

// SendBacklog is what a connection had written and not sent at the target's
// last send on it, or at a retransmit since (#249): what a small request waits
// behind when a large one was written before it. BacklogRead says it was read:
// not before the target's first send since the attach. eBPF lane only.
//
// NetWindows.UnsentBytes is the same count at the reading, every 500ms, which
// a burst comes and goes between. This one is of the send, and has its age.
//
// Which side of the send it is of is the byte lane's: what the send left
// behind it where the bytes come from sock:sock_send_length (6.4+), what it
// found before it at the kprobe on tcp_sendmsg. The probe's caveat says which.
type SendBacklog struct {
	BacklogRead bool
	// NotSentBytes is tcp_info's notsent_bytes. WmemQueuedBytes is the memory of
	// everything queued to send, what is not acknowledged included, with the
	// kernel's own overhead: sk_wmem_queued, the w of ss -m.
	NotSentBytes    uint64
	WmemQueuedBytes uint64
	// BacklogAgeMs is how long before the reading it was read. A connection
	// whose target stopped writing keeps its last value, and this grows.
	BacklogAgeMs float64
}

// NetWindows is which side of a connection stopped reading (#229). The socket
// state is read from the target's own fd when the collector reads, by an
// iterator linked to the target (pid mode, 6.1+): WindowsRead says it was.
// The times need the kernel's tick, measured, so each has its own presence.
// eBPF lane only.
type NetWindows struct {
	WindowsRead bool
	// UnreadBytes: what the peer sent that the target has not read.
	// UnsentBytes: what the target wrote that is not sent yet.
	UnreadBytes uint64
	UnsentBytes uint64
	// RecvWindow: what the target's receive window still lets the peer send;
	// 0 is full, the peer cannot send until the target reads. SendWindow: the
	// window the peer last offered; 0 is the peer's full.
	RecvWindow uint32
	SendWindow uint32
	// RecvFullMs: how long the target's window has been full, since the last
	// data received, which filled it. SendWaitMs: how long the target's data
	// has been waiting on the peer's window (the kernel's rwnd chronograph).
	// Each only while it holds.
	RecvFullMs  float64
	RecvFull    bool
	SendWaitMs  float64
	SendWaiting bool
	// RwndLimitedMs: the time the target's data waited on the peer's window
	// since the capture, up to the reading: tcp_info's rwnd_limited, less
	// what it held before. A connection whose open the probe did not see
	// (older than the capture) counts from its first sampled send or
	// receive, and has none before it.
	RwndLimitedMs float64
	RwndMeasured  bool
}

// The values of NetConn.Origin (#195).
const (
	// ConnOriginConnected: the target called connect() on the socket.
	ConnOriginConnected = "connected"
	// ConnOriginAccepted: the target accept()ed it, or, for a connection open
	// before the capture, its local endpoint is one the target listens on.
	ConnOriginAccepted = "accepted"
)

// NetThroughputSample is the target's network volume: monotonic byte totals
// since the collector attached, and the rate over the last interval (#128).
//
// It exists because the connection list cannot carry this. A connection is
// dropped from the list the moment it closes — correctly, it is not active —
// and its bytes left with it, so the totals summed over a snapshot SAWTOOTHED
// back to zero every time a transfer finished. Measured on a loopback workload:
// 0 → 2.5MB → 0 → 3.3MB → 0. A typical HTTP connection lives under a second, so
// for anything speaking HTTP most of the bytes were visible only while in
// flight and then vanished, which reads as traffic stopping rather than as a
// connection closing.
//
// These totals only grow. A closed connection's final bytes are counted once
// and stay counted.
type NetThroughputSample struct {
	// TxBytes and RxBytes are cumulative since Start, across every connection
	// the target has had — including the ones that have since closed.
	TxBytes uint64 `json:"tx_bytes"`
	RxBytes uint64 `json:"rx_bytes"`

	// TxBytesPerS and RxBytesPerS are the rate over the interval between the
	// last two observations. Derived here rather than by each consumer: the
	// derivation needs the closed connections, which are exactly what the
	// published list does not have.
	TxBytesPerS float64 `json:"tx_bytes_per_s"`
	RxBytesPerS float64 `json:"rx_bytes_per_s"`

	// DroppedConnections is how many connections the kernel could not record
	// because its connection map was full, cumulative since attach (#133).
	//
	// Non-zero means the network axis is blind to that many connections —
	// neither a row nor their bytes, since the byte counters hang off the same
	// entry. It rides here because this is the only periodic network payload,
	// and because a volume figure that silently omits connections is exactly
	// the kind of number this field exists to qualify: zero is the difference
	// between a total and a total known to be complete.
	DroppedConnections uint64 `json:"dropped_connections"`

	// PeerIdle is each peer's idle histograms, cumulative since Start (#236).
	// eBPF lane only.
	PeerIdle []PeerIdle `json:"peer_idle,omitempty"`
	// PeerIdleLost is how many idle samples the kernel had no room for,
	// cumulative.
	PeerIdleLost uint64 `json:"peer_idle_lost,omitempty"`
	// SkippedRuns is how many runs of the probe's programs the kernel
	// skipped, by the event each hooks, cumulative (#236). What an event
	// counts is short by at most its number. Only events that skipped a run
	// have a key. eBPF lane only.
	SkippedRuns map[string]uint64 `json:"skipped_runs,omitempty"`
	// PeerHealth is each peer's connections, cumulative since Start (#229);
	// AcceptPorts the connections the target accepted, by local port. The
	// samples and accepts the kernel had no room for are counted, cumulative.
	// eBPF lane only.
	PeerHealth      []PeerHealth `json:"peer_health,omitempty"`
	AcceptPorts     []AcceptPort `json:"accept_ports,omitempty"`
	PeerHealthLost  uint64       `json:"peer_health_lost,omitempty"`
	AcceptPortsLost uint64       `json:"accept_ports_lost,omitempty"`
	// InboundLost is how much of what never reached accept is of a port the
	// kernel had no room for, cumulative (#236).
	InboundLost uint64 `json:"inbound_lost,omitempty"`
	// NoListener is the connects to a port nobody listened on, in the target's
	// network namespace, cumulative since Start (#236): nil when not measured.
	// eBPF lane only.
	NoListener *NoListener `json:"no_listener,omitempty"`
	// TickNs is the kernel's tick (a jiffy) as measured, 0 until it is
	// (#229). PeerHealth's RwndTicks are in ticks. eBPF lane only.
	TickNs float64 `json:"tick_ns,omitempty"`

	Timestamp time.Time `json:"timestamp"`
}

// PeerIdleBuckets is how many buckets a PeerIdle histogram has: 0 is under one
// second, b >= 1 is [2^(b-1), 2^b) seconds, and the last is open-ended.
const PeerIdleBuckets = 16

// PeerIdle is how long connections to one peer had been quiet before a send,
// split by what followed it (#236): Reset, sends a reset answered within a
// second; Answered, sends a received byte answered, from one second of silence
// up. Peer is the remote address, without a port.
type PeerIdle struct {
	Peer     string                  `json:"peer"`
	Reset    [PeerIdleBuckets]uint64 `json:"reset"`
	Answered [PeerIdleBuckets]uint64 `json:"answered"`
}

// PeerHealthBuckets is how many buckets each PeerHealth histogram has. A
// time's (Connect, Lifetime, RTT) bucket i counts [2^i, 2^(i+1)) µs, bucket 0
// also under 1 µs, the last everything longer. A count's (Bytes, Requests)
// bucket 0 counts 0, bucket b >= 1 [2^(b-1), 2^b), the last open-ended.
const PeerHealthBuckets = 32

// PeerHealth is one peer's connections, cumulative since Start (#229). Peer
// is the remote address, without a port. Origin is ConnOriginConnected for
// the connections the target was seen to connect(), or "" for the ones older
// than the capture that sit on none of its listeners, whose record carries
// round trips alone. A connection the target accepted is a caller, and in no
// record.
type PeerHealth struct {
	Peer   string `json:"peer"`
	Origin string `json:"origin,omitempty"`
	// Opened is the handshakes completed; Connect their lengths.
	Opened       uint64                    `json:"opened"`
	ConnectSumNs uint64                    `json:"connect_sum_ns"`
	Connect      [PeerHealthBuckets]uint64 `json:"connect"`
	// Closed is the connections the target was seen to open, closed, each
	// once in Lifetime, Bytes (sent + received) and Requests (bursts of
	// sends, which a received byte ends).
	Closed   uint64                    `json:"closed"`
	Lifetime [PeerHealthBuckets]uint64 `json:"lifetime"`
	Bytes    [PeerHealthBuckets]uint64 `json:"bytes"`
	Requests [PeerHealthBuckets]uint64 `json:"requests"`
	// The kernel's smoothed round trip, sampled at the sends and receives
	// (at most every 100ms per connection) and at the close.
	RTTSamples uint64                    `json:"rtt_samples"`
	RTTSumUs   uint64                    `json:"rtt_sum_us"`
	RTT        [PeerHealthBuckets]uint64 `json:"rtt"`
	// RwndTicks is the time the target's data waited on the peer's window,
	// in kernel ticks (NetThroughputSample.TickNs), counted at the samples:
	// a wait still open counts when the connection next sends, receives or
	// closes. RwndConns is the connections the target opened that waited at
	// all, counted at their close.
	RwndTicks uint64 `json:"rwnd_ticks"`
	RwndConns uint64 `json:"rwnd_conns"`
	// Names is what the target resolved to this address since the attach, at
	// most four of TotalNames, in order (#217). Not which of them the
	// connections were for.
	Names      []string `json:"names,omitempty"`
	TotalNames int      `json:"total_names,omitempty"`
}

// AcceptPort is what came to one local port of the target's, cumulative since
// Start: the connections it accepted (#229), and what it never got to accept
// (#236). Each of the latter is nil when it was not measured.
type AcceptPort struct {
	Port     uint16 `json:"port"`
	Accepted uint64 `json:"accepted"`
	// QueueFullSYN and QueueFullACK are the packets the kernel dropped because
	// the listener's accept queue was full: SYNs, and handshakes' last ACKs,
	// whose clients take themselves for connected. Packets, not clients: each
	// retry is one more.
	QueueFullSYN *uint64 `json:"queue_full_syn,omitempty"`
	QueueFullACK *uint64 `json:"queue_full_ack,omitempty"`
	// Late is the handshakes that were not over when the kernel repeated the
	// SYN-ACK, about a second in, each counted once. LateAnswered, those of them
	// whose client had answered by then. LateCompleted, those that completed
	// after: the rest are given up, or still waited for.
	Late          *uint64 `json:"late,omitempty"`
	LateAnswered  *uint64 `json:"late_answered,omitempty"`
	LateCompleted *uint64 `json:"late_completed,omitempty"`
}

// Where the client of a refused connect is (NoListenerPort.Client).
const (
	// ClientHost: at one of the machine's own addresses.
	ClientHost = "host"
	// ClientItself: in the target's own network namespace, where that is not the
	// machine's.
	ClientItself = "itself"
	ClientOther  = "other"
)

// NoListener is the connects the kernel refused because nobody listened on the
// port (#236). No socket exists for one, so nothing says it was meant for the
// target: they are those that came to the network namespace the target is in,
// whichever of its processes they were for.
type NoListener struct {
	// Total is exact, the ports with no room for a row included (Unkept).
	Total  uint64           `json:"total"`
	Unkept uint64           `json:"unkept,omitempty"`
	Ports  []NoListenerPort `json:"ports,omitempty"`
}

// NoListenerPort is the refused connects to one port, from one place.
type NoListenerPort struct {
	Port   uint16 `json:"port"`
	Client string `json:"client,omitempty"` // Client*; "" when not known
	// TargetListened: the target had listened on this port since Start, so it
	// closed, or listens at another address.
	TargetListened bool   `json:"target_listened"`
	Count          uint64 `json:"count"`
}

// NetError is a kernel-observed failure of one of the target's TCP
// connections (#56, #236), correlated to it by its 4-tuple. The kinds and the
// fields are NetErrorEvent's in proto/event.proto: "refused", "timeout",
// "unreachable", "abandoned", "reset", "error", "reset_sent", "retransmit",
// "synack_retransmit". Retransmits is the connection's running count at the
// event, or a repeated SYN-ACK's request's.
type NetError struct {
	Timestamp   time.Time
	Kind        string
	Phase       string // "handshake" | "established" | "after_idle"
	Remote      string // peer host:port
	Local       string // the target's end, host:port
	Retransmits uint32
	// DetailMs is since the SYN in the handshake, since establishment after
	// it; 0 when the probe did not see that moment.
	DetailMs float64
	Errno    string // the errno the kernel recorded on the socket; "" none
	Reason   string // reset_sent only: why the kernel sent it
	// IdleMs is since a byte last moved either way; nil when the silence has
	// no start the probe saw.
	IdleMs *float64
	// SendGapMs is the silence before a send nothing had answered; nil when
	// none was unanswered, or its silence has no known start.
	SendGapMs *float64
	// AfterSend: a reset within a second of that send, which it answered.
	AfterSend bool
	// Names and NameState are NetConn's, of the connection that failed (#217).
	Names     []string
	NameState string
}

// TLSPayload is plaintext observed around a TLS call (#55), captured via libssl
// uprobes before encryption (Dir "write") or after decryption (Dir "read") — so
// you can inspect a process's own encrypted traffic without a MITM proxy. FD is
// the owning socket (−1 if unknown). Len is the call's plaintext byte count;
// Data holds up to the configured cap of those bytes and is EMPTY unless
// --tls-bytes was set (the metadata-only default). Emitted only by the eBPF TLS
// collector when --tls is passed; never simulated. Privacy-sensitive: Data may
// contain credentials/PII.
type TLSPayload struct {
	Timestamp time.Time
	Dir       string // "write" (pre-encryption) | "read" (post-decryption)
	FD        int
	Len       int    // plaintext byte count for the call
	Data      []byte // captured plaintext (≤ cap; empty in metadata-only mode)
}

// TLSHandshakes is how the target negotiated TLS since the attach (#215), read
// from the handshakes' own records at the calls that carry them, whatever
// library wrote them. No byte of a record is here: names, enumerations and
// sizes. Every handshake whose first record was seen is in one row, pending or
// untracked: Handshakes is their sum.
type TLSHandshakes struct {
	Timestamp  time.Time
	Handshakes uint64
	Rows       []TLSHandshakeRow
	Pending    uint64 // begun and not over
	Untracked  uint64 // no room for a row, or for the handshake
	// NotSeen is the TLS connections first seen past their handshake: older
	// than the capture, usually.
	NotSeen uint64

	// HTTP is the connections on which the target sent an HTTP request in the
	// clear to an address that is not private, by remote. HTTPPrivate is those
	// to private ones, HTTPUntracked those past the rows' cap.
	HTTP          []PlaintextHTTPRow
	HTTPPrivate   uint64
	HTTPUntracked uint64

	// RingLost is records the kernel had no room for. Known is false when the
	// count could not be read.
	RingLost    uint64
	KernelKnown bool
}

// PlaintextHTTPRow is the connections to one remote that carried an HTTP
// request in the clear.
type PlaintextHTTPRow struct {
	Remote      string
	Connections uint64
}

// TLSRole is which side of the handshake the target was.
type TLSRole uint8

const (
	TLSRoleUnknown TLSRole = iota
	TLSClient
	TLSServer
)

// TLSOutcome is what became of a handshake.
type TLSOutcome uint8

const (
	TLSOutcomeUnknown TLSOutcome = iota
	TLSNegotiated                // both sides agreed on what the row says
	TLSAlerted                   // a fatal alert, in the clear, ended it: Alert
	TLSClosed                    // the peer closed, or a read failed, first
	TLSUnanswered                // nothing more came for TLSHandshakeTimeout
	TLSUnread                    // its records could not be followed
)

// TLSHandshakeKey is what the handshakes of one row have in common. A number is
// 0 where the handshake did not say it in the clear, and that is unknown, not
// none: TLS 1.3 encrypts the certificate and the signature.
type TLSHandshakeKey struct {
	Role      TLSRole
	Remote    string // "ip:port", where the target was the client
	LocalPort uint16 // the port it was called on, where it was the server
	SNI       string // the name the client asked for; empty: it named none
	Outcome   TLSOutcome
	Version   uint16 // as on the wire: 0x0304 is TLS 1.3
	Cipher    uint16
	Group     uint16 // the key exchange's
	DHBits    uint16 // a finite-field exchange of TLS 1.2 or before: its prime's size
	Signature uint16 // the scheme the server signed the exchange with
	CertKey   string // the server certificate's key: "rsa", "ecdsa", "ed25519"
	CertBits  uint16
	Resumed   bool // of an earlier session: no certificate was sent
	ECH       bool // the client offered an encrypted name: SNI may be a cover
	Alert     uint8
	AlertSent bool // by the target; false: by its peer
}

// TLSHandshakeRow counts the handshakes of one key.
type TLSHandshakeRow struct {
	TLSHandshakeKey
	Count uint64
}

// TLSClassification is what --tls-classify counted in the target's TLS
// plaintext (#216), cumulative since the attach: per destination and
// direction, how many values of each class, and how many bytes were read and
// left unread. A count is a floor. Never a byte of the text: no field holds
// one, and the only string built from the call is the peer's address, read
// from the kernel's socket.
type TLSClassification struct {
	Timestamp time.Time
	// ClassifiersVersion names the rules (TLSClassifiersVersion): two counts
	// compare only under one version.
	ClassifiersVersion int
	Destinations       []TLSDestination
	// LostCalls and LostBytes are calls the ring had no room for, by
	// direction (write, read): never inspected, their destination unknown.
	// LostKnown is false when the kernel's count could not be read.
	LostCalls [2]uint64
	LostBytes [2]uint64
	LostKnown bool
}

// TLSDestKind says how a destination is named.
type TLSDestKind uint8

const (
	TLSDestUnspecified TLSDestKind = iota
	// TLSDestRemote: a connection on no listener of the target's, named by
	// its peer's address and port.
	TLSDestRemote
	// TLSDestAccepted: accepted on one of the target's listeners, named by
	// the listener's port. A caller's address is personal data too, and one
	// row per caller would fill the table.
	TLSDestAccepted
	// TLSDestNoFD: the library was given no fd (a BIO of its own: curl,
	// Node), so the socket is not known.
	TLSDestNoFD
	// TLSDestNotInet: the fd is no inet socket, or could not be read.
	TLSDestNotInet
	// TLSDestOverflow: past the cap of destinations, folded into one row.
	TLSDestOverflow
)

var tlsDestKindNames = [...]string{"unspecified", "remote", "accepted", "no_fd", "not_inet", "overflow"}

func (k TLSDestKind) String() string {
	if int(k) < len(tlsDestKindNames) {
		return tlsDestKindNames[k]
	}
	return "unknown"
}

// MarshalText names the kind in a JSON export.
func (k TLSDestKind) MarshalText() ([]byte, error) { return []byte(k.String()), nil }

// TLSDestination is one destination in one direction.
type TLSDestination struct {
	Kind      TLSDestKind
	Remote    string // "ip:port", TLSDestRemote only
	LocalPort uint16 // TLSDestAccepted only
	Dir       string // "write" | "read"
	Calls     uint64
	// BytesInspected were classified. BytesSkipped are the calls' bytes past
	// the per-call cap, never read.
	BytesInspected uint64
	BytesSkipped   uint64
	Counts         []TLSClassCount // classes counted at least once
}

// TLSClassCount is how many values of one class a destination saw.
type TLSClassCount struct {
	Class DataClass
	Count uint64
}

// ─── Memory ───────────────────────────────────────────────────────────────────

// MemStats is the process's memory, every second. None of it is the heap,
// which only the heap probe sees (HeapStats): each field is named for what it
// measures (#205).
type MemStats struct {
	RSSBytes uint64
	// AnonBytes is the anonymous memory resident (RssAnon): the heap, the
	// stacks and every private mapping the process has touched. AnonKnown is
	// false where nothing reads it (macOS).
	AnonBytes uint64
	AnonKnown bool
	// DataBytes is the data segment (VmData): every private writable mapping
	// at its VIRTUAL size. Go and the JVM reserve address space up front, so on
	// them it is mostly reservation. DataKnown is false on macOS.
	DataBytes uint64
	DataKnown bool
	// PageFaults is cumulative since the process started, as the kernel
	// counts them (minflt + majflt), on every lane.
	PageFaults uint64
	// FaultsPerS is the rate of PageFaults. A fault is the first touch of a
	// page, not an allocation: an allocator reusing freed memory faults
	// nothing, and a mapped file being read faults a lot.
	FaultsPerS uint64
	// MapCallsPerS is mmap and brk calls a second, counted on the eBPF lane
	// only (MapCallsKnown).
	MapCallsPerS  uint64
	MapCallsKnown bool

	// Deprecated: HeapBytes was never the heap. It is DataBytes, under the
	// name the mockup gave it, and still carries that value (#205).
	HeapBytes uint64
	// Deprecated: AllocsPerS was never allocations. It is FaultsPerS on
	// /proc and macOS and MapCallsPerS on eBPF, and still carries that
	// value (#205).
	AllocsPerS uint64
}

// ─── Heap allocations (eBPF libc malloc/free pairing — #53) ───────────────────

// HeapEvent is a single allocation or free observed via libc uprobes.
// Op is "malloc"|"calloc"|"realloc"|"free". LifetimeMs is set on free
// (free.ts − alloc.ts). CallSite is the application call-site address (raw
// instruction pointer; the aggregate HeapCallSite carries the symbolized form).
// StackID is the kernel stack-map id of the captured stack (<0 when the walk
// failed), resolvable to full frames out-of-band. Large flags allocations ≥ 128KB.
type HeapEvent struct {
	Op         string
	Size       uint64
	Addr       uint64
	LifetimeMs float64
	CallSite   uint64
	StackID    int32
	Large      bool

	// WeightCount/WeightBytes are how many allocations, and how many bytes,
	// this event stands for. On the libc lane, and on the Go lane with
	// sampling off, they are always 1 and Size. With Go-lane sampling on
	// (#108) an event is one SAMPLED allocation carrying everything allocated
	// since the previous sample, so summing Size over events undercounts and
	// counting events undercounts — sum these instead.
	WeightCount uint64
	WeightBytes uint64
}

// HeapCallSite aggregates the currently-live allocations attributed to one
// application call site (by the alloc-site stack, so a free decrements the site
// it was allocated from).
//
// CallSite is the raw instruction pointer; Func/File/Line/Module/Offset are its
// symbolization (#54). Func is "" when the address can't be resolved to a
// function (stripped non-Go module — Module+Offset still locate it); File/Line
// come from the Go line table, or from DWARF for C/C++ built with debug info; they
// stay empty for a module with neither. AddrHex
// is the raw-address fallback ("0x…", or "unknown" when the stack walk failed).
type HeapCallSite struct {
	CallSite      uint64  // raw application instruction pointer
	AddrHex       string  // "0x…" raw-address fallback ("unknown" when unresolved)
	Func          string  // resolved function name ("" if unresolved)
	File          string  // source file ("" when the module carries no line info)
	Line          int     // source line (0 if unknown)
	Module        string  // backing module basename ("" if unresolved)
	Offset        uint64  // module-relative offset of the call site
	StackID       int32   // kernel stack-map id (<0 unknown); resolves to full frames
	LiveBytes     uint64  // bytes still live from this site (0 when unmeasured — see HeapStats.LiveMeasured)
	AllocBytes    uint64  // total bytes ever allocated from this site
	AllocCount    uint64  // total allocations ever from this site
	AvgLifetimeMs float64 // mean lifetime of freed allocations from this site (0 when unmeasured)
	Suspected     bool    // has live allocations older than the leak threshold

	// StackEnd is how that stack ended, and StackCopies how many copies of the
	// target's stack showed it (#221). 0 copies: it is the kernel's
	// frame-pointer walk, and past a frame that keeps none the callers are not
	// to be trusted.
	StackEnd    symbol.StackEnd
	StackCopies uint64
}

// HeapStats is the periodic snapshot of heap behavior. LiveHeapBytes and
// SuspectedLeakBytes derive from the kernel's live set, which LRU-evicts under
// pressure — so both UNDERCOUNT on alloc-heavy targets (see heap.bpf.c); never
// presented as exact. AllocRate is allocations per second over the last window.
type HeapStats struct {
	Timestamp          time.Time
	LiveHeapBytes      uint64
	AllocRate          float64
	AllocBytesRate     float64
	TopCallSites       []HeapCallSite
	SuspectedLeakBytes uint64

	// Lane names the mechanism that produced this snapshot: HeapLaneLibc
	// (uprobes on the libc allocator) or HeapLaneGo (a uprobe on
	// runtime.mallocgc). Diagnostic — LiveMeasured is the field to branch on.
	Lane string

	// LiveMeasured reports whether LiveHeapBytes, LiveBytes,
	// SuspectedLeakBytes and AvgLifetimeMs mean anything in this snapshot.
	//
	// False on the Go lane, where nothing frees at an observable point (the GC
	// sweeper reclaims spans in bulk, asynchronously, naming no object), so
	// those fields carry 0 as "not measured", NOT as "measured, and zero". A
	// consumer that diffs deploys must branch on this: reading an unmeasured 0
	// against a libc-lane baseline would report a total collapse of the live
	// heap where nothing changed at all.
	LiveMeasured bool

	// SampleBytes is the Go lane's stack-sampling rate: bytes of allocation
	// between recorded samples. 0 means every allocation was recorded, which
	// is always the case on the libc lane.
	//
	// Non-zero says the PER-SITE split in TopCallSites is an estimate
	// proportional to bytes, not a census. AllocRate/AllocBytesRate and the
	// totals stay exact either way — a sampled allocation is credited with
	// everything allocated since the previous sample, so nothing is discarded.
	// See goalloc.bpf.c for why the probe cannot afford to run in full (#108).
	SampleBytes uint64

	// TotalCallSites is how many distinct application call sites this snapshot
	// aggregated, before TopCallSites was cut to the largest few. Equal to
	// len(TopCallSites) when nothing was dropped — which is the only state in
	// which the list is a census and a site's absence from it means the site
	// allocated nothing.
	//
	// Counted AFTER stacks reaching one call site are folded together, so it is
	// in the same unit as the list a consumer receives (#109).
	TotalCallSites uint32

	// OmittedAllocCount, OmittedAllocBytes and OmittedLiveBytes are the volume
	// carried by the call sites that did not fit in TopCallSites — zero when
	// TotalCallSites == len(TopCallSites).
	//
	// They exist so absence can be read rather than guessed. A consumer diffing
	// two deploys sees a site drop out of the list and cannot tell "it stopped
	// allocating" from "it stopped being reported"; the two call for opposite
	// responses, and reading the first where the second is true reports the
	// largest regression such an engine can express, over nothing at all
	// (sunnysystems/witness#69). These bound what any one missing site can
	// account for: a site absent from the list did strictly less than this.
	OmittedAllocCount uint64
	OmittedAllocBytes uint64
	OmittedLiveBytes  uint64
}

// Heap collection lanes — see HeapStats.Lane.
const (
	HeapLaneLibc = "libc" // uprobes on malloc/calloc/realloc/free
	HeapLaneGo   = "go"   // uprobe on runtime.mallocgc
)

// ─── Threads ─────────────────────────────────────────────────────────────────

type ThreadInfo struct {
	TID     int
	Name    string
	State   string // "running" | "blocked" | "sleeping"
	CPUPct  float64
	Waiting string // name of the blocking lock/syscall, empty if none
	// CtxSwitches: total context switches for the thread within the current
	// window (interval between collector publishes). Only populated when the
	// eBPF threads collector is active; via /proc this stays zero.
	CtxSwitches uint64
	// OffCpuPct: % of the window the thread spent switched out asleep (S, D,
	// T…), from the switch-out to the wakeup (#151): waiting on a lock, I/O,
	// a timer, a child, or for work to arrive. The kernel does not tell a
	// stall from idleness; Waiting and the futex and I/O axes say on what. A
	// sleep still going on when the window closes counts in the window it
	// happened in (#150). eBPF-only; 0 via /proc.
	OffCpuPct float64
	// RunqWaitPct: % of the window the thread was runnable but not on a CPU,
	// after a wakeup (#151) or a preemption (#150), until it was switched in —
	// saturation, where OffCpuPct is waiting on something else. RunqLatency
	// has the same waits by length. eBPF-only; 0 via /proc.
	//
	// CPUPct + OffCpuPct + RunqWaitPct is 100% for a thread the tracer knew
	// for the whole window. Less is a thread that did not exist for all of
	// it, or whose first slice the tracer had not seen yet.
	RunqWaitPct float64
}

// RunqLatency is every wait for a CPU the target's threads finished since the
// threads tracer attached (#151), by length, cumulative: Buckets[i] counts the
// waits of [2^i, 2^(i+1)) µs, Buckets[0] also those under 1 µs, the last
// everything longer. eBPF-only.
type RunqLatency struct {
	Timestamp time.Time
	Buckets   []uint64
	Count     uint64
	SumNs     uint64
}

// GoPauses is every stop-the-world a Go target finished since the tracer
// attached (#175), from the start of stopTheWorldWithSema to the start of
// startTheWorldWithSema, cumulative: Buckets[i] counts the pauses of
// [2^i, 2^(i+1)) µs, Buckets[0] also those under 1 µs, the last everything
// longer. Go targets only; eBPF-only.
type GoPauses struct {
	Timestamp time.Time
	Count     uint64
	SumNs     uint64
	Buckets   []uint64
}

// PauseHistogram is a cumulative count of pauses by length, the shape GoPauses
// carries inline: Buckets[i] counts the pauses of [2^i, 2^(i+1)) µs,
// Buckets[0] also those under 1 µs, the last everything longer. SumNs over a
// window's wall time is the share of it the target spent stopped.
type PauseHistogram struct {
	Count   uint64
	SumNs   uint64
	Buckets []uint64
}

// JVMPauses is every stop-the-world a HotSpot JVM finished since the tracer
// attached (#189), cumulative, in two lanes. A lane that did not attach is nil,
// never a zero histogram: the probe set's caveat says why.
//
//   - Safepoints: every safepoint, GC or not, from the entry of
//     SafepointSynchronize::begin() (reaching the safepoint included) to the
//     entry of ::end(). The twin of GoPauses.
//   - GC: every collection, between HotSpot's own hotspot:gc__begin and
//     gc__end probes. Each lies inside a safepoint, so it says which of them
//     were collections.
//
// HotSpot targets only; eBPF-only.
type JVMPauses struct {
	Timestamp  time.Time
	Safepoints *PauseHistogram
	GC         *PauseHistogram
}

// OffCPU is where the target's threads spent their time asleep, by what they
// waited on and where (#228). Cumulative since the probe started, like
// GoPauses: a consumer differences two readings for a window.
//
// Asleep is the threads probe's off-CPU: from the switch-out of a sleeping
// thread to its wakeup. Run-queue time, preemption included, is never in it.
// The reasons add up to it: a wait still open at the reading counts up to the
// reading (SumNs), and is counted (Count) and in a histogram only once it
// ends.
//
// What this cannot say: an idle wait and a blocked request look the same. A
// worker parked in epoll_wait for work is a long poll wait. Normalising by the
// load is the consumer's, with Threads beside it.
type OffCPU struct {
	Timestamp time.Time
	// Threads the target has at the reading.
	Threads int
	// One entry per reason with any time, in OffCPUReason order.
	Reasons []OffCPUReasonStat
	// Sites ranked by time, cut to the list cap. A futex wait has no site here:
	// the futex probe has those, and the lock reason here is the total only.
	Sites []OffCPUSite
	// TotalSites is every site before the cut; the omitted ones held
	// OmittedCount waits and OmittedNs.
	TotalSites   int
	OmittedCount uint64
	OmittedNs    uint64
	// Partial is true when some waits that were due a site have none: the
	// kernel's stack walk failed or the stack map refused it (StackLost*), or
	// the site table was full (SiteOverflow*), and no copy of their stack
	// (#221) named them. Their time is still in their reason.
	Partial           bool
	StackLostCount    uint64
	StackLostNs       uint64
	SiteOverflowCount uint64
	SiteOverflowNs    uint64
}

// OffCPUReasonStat is one reason's waits. SinceAttachNs is the part of SumNs
// read from /proc: threads asleep since before the probe attached, which the
// kernel never saw go to sleep, so it has neither a histogram nor a site for
// them.
type OffCPUReasonStat struct {
	Reason        OffCPUReason
	Count         uint64
	SumNs         uint64
	Buckets       []uint64 // log2(µs), as RunqLatency; waits that ended
	SinceAttachNs uint64
}

// OffCPUSite is one place the target waited, for one reason: the first frame
// of the user stack past the syscall wrappers and the runtime (pickOffCPUSite),
// and the syscall it slept in. Frame fields are empty when the stack held
// nothing else; StackID still resolves the whole stack.
type OffCPUSite struct {
	Reason  OffCPUReason
	Syscall string // "" for a page fault
	FDClass string // the fd a read or write waited on: "socket", "file", "pipe"…; "" otherwise
	StackID int32  // the dominant stack of the site, for ResolveStack
	Addr    uint64
	Func    string
	File    string
	Line    int
	Module  string
	Offset  uint64
	Count   uint64
	SumNs   uint64

	// StackEnd is how that stack ended, and StackCopies how many copies of the
	// target's stack showed it (#221). 0 copies: it is the kernel's
	// frame-pointer walk, and past a frame that keeps none the callers are not
	// to be trusted.
	StackEnd    symbol.StackEnd
	StackCopies uint64
}

// ─── Waits (#244) ────────────────────────────────────────────────────────────

// Waits is the target's threads blocked right now, at least Threshold long,
// and what each waits for (#244). A snapshot, not a total: each reading
// stands alone, and the report keeps the last one.
//
// OffCPU (#228) charges a wait when it ends, and a hang is a wait that does
// not end. This is the other half: the open waits, and who holds the lock a
// thread waits on. A thread waiting for a CPU is not blocked and is never
// here.
//
// A wait that began before the tracer attached has a lower bound for its
// length, the time since the attach (SinceAttach). It is read the same way
// as the others otherwise: the registers come from a task iterator, and the
// stack and the futex word from the target's memory.
type Waits struct {
	Timestamp   time.Time
	ThresholdNs uint64
	Threads     int // the target's threads
	// Blocked is every thread asleep at least ThresholdNs, longest first, cut
	// at the list cap; BlockedTotal counts them all.
	Blocked      []BlockedThread
	BlockedTotal int
	// Locks is what the blocked threads' futex waits are on, those with a
	// known owner first, cut at the list cap; LocksTotal counts them all.
	Locks      []WaitLock
	LocksTotal int
	// Cycles are chains of known owners that come back to where they began:
	// a deadlock. Only a cycle whose every owner is known is one.
	Cycles []WaitCycle
	// Roots are the waits at the end of each chain of known owners, with how
	// many blocked threads sit behind each, most first.
	Roots []RootWait
	// Pending is the target's TCP connections where one side sent last and
	// nothing has answered for at least ThresholdNs, longest first, cut at
	// the list cap; PendingTotal counts them all. It is the view for a
	// runtime that parks no thread per request: a stuck request is a
	// connection there, not a thread.
	Pending      []PendingConnection
	PendingTotal int
	Coverage     WaitsCoverage
}

// WaitKind is what a thread waits on. Everything but the futex kinds follows
// the offcpu reasons (#228), so the two never disagree.
type WaitKind int

const (
	WaitKindUnknown           WaitKind = iota
	WaitKindLock                       // a lock: a mutex, an rwlock, a runtime lock
	WaitKindCondition                  // a condition variable, a semaphore, a join, a parked runtime thread: shaped like idle
	WaitKindFutexUnclassified          // a futex wait the stack does not name
	WaitKindSocket
	WaitKindPoll // shaped like idle
	WaitKindDisk
	WaitKindSleep
	WaitKindFault
	WaitKindOther
)

var waitKindNames = [...]string{"unknown", "lock", "condition", "futex_unclassified", "socket", "poll", "disk", "sleep", "fault", "other"}

func (k WaitKind) String() string {
	if int(k) < len(waitKindNames) {
		return waitKindNames[k]
	}
	return "unknown"
}

// WaitFrame is one frame of a blocked thread's user stack.
type WaitFrame struct {
	Addr    uint64
	Func    string
	File    string
	Line    int
	Module  string
	Offset  uint64
	BuildID string
}

// BlockedThread is one thread asleep at least the threshold.
type BlockedThread struct {
	TID             int // in ptop's pid namespace, as /proc/<pid>/task names it
	Name            string
	WaitedNs        uint64
	SinceAttach     bool // asleep since before the tracer attached: WaitedNs is a lower bound
	Kind            WaitKind
	Syscall         string // "" outside a syscall (a page fault)
	FDClass         string // the fd a read, write or socket call waits on
	Direction       string // a socket wait: "read", "write", "connect" or "accept"
	Device          string // a disk wait on an fd: the file's device, "major:minor"
	Uninterruptible bool
	Stopped         bool
	IOWait          bool
	LockID          int // the WaitLock its futex wait is on; 0 for none
	// Socket is the TCP socket a socket wait is on; nil for any other wait,
	// a socket that is not TCP, or a snapshot without the socket list.
	Socket *WaitSocket
	Stack  []WaitFrame
}

// WaitSocket is one TCP socket of the target as the kernel keeps it at the
// snapshot (#244). The ages come from the kernel's own stamps, the ones
// tcp_info reports, kept in ticks of its clock (jiffies). AgesKnown is false
// when the tick's length has not been measured yet.
type WaitSocket struct {
	FD     int
	Local  string
	Remote string
	State  string // "ESTABLISHED", "CLOSE_WAIT"…
	// Origin is ConnOriginAccepted when the socket's local endpoint is one
	// the target listens on, ConnOriginConnected otherwise (#195's rule). A
	// listener closed since the accept reads connected.
	Origin        string
	AgesKnown     bool
	SentAgoNs     uint64 // since the last data segment sent, retransmissions included
	ReceivedAgoNs uint64 // since the last data segment received
	AckedAgoNs    uint64 // since the peer last acknowledged anything
	UnackedBytes  uint32 // sent and not acknowledged
	UnsentBytes   uint32 // written by the target and not sent yet: the peer's window, or the congestion window
	UnreadBytes   uint32 // received and not read by the target yet
	Retransmits   int    // retransmission timeouts since the peer last acknowledged new data
}

// PendingKind is which side of a connection sent last.
type PendingKind int

const (
	PendingUnknown PendingKind = iota
	// PendingSentWithoutReply: the target sent last and nothing came back.
	// Acknowledged, the peer's kernel has the data and its application has
	// not answered; not acknowledged, the network or the peer is gone.
	PendingSentWithoutReply
	// PendingReceivedWithoutReply: a connection the target accepted, where
	// the peer sent last and the target has not answered: a request it
	// holds.
	PendingReceivedWithoutReply
)

var pendingKindNames = [...]string{"unknown", "sent_without_reply", "received_without_reply"}

func (k PendingKind) String() string {
	if int(k) < len(pendingKindNames) {
		return pendingKindNames[k]
	}
	return "unknown"
}

// PendingConnection is one connection waiting on an answer.
type PendingConnection struct {
	Kind PendingKind
	// WaitedNs is how long it has waited. Sent without reply and
	// acknowledged: since the last data sent. Not acknowledged: since the
	// peer last acknowledged anything, which is how long it has been silent.
	// Received without reply: since the last data received.
	WaitedNs uint64
	// Acknowledged: everything the target sent was acknowledged. Only for
	// PendingSentWithoutReply.
	Acknowledged bool
	Socket       WaitSocket
	// Threads are the blocked threads waiting on its fd, in ptop's pid
	// namespace.
	Threads []int
}

// LockFlavor is what a futex word is, as the stack says.
type LockFlavor int

const (
	LockFlavorUnknown   LockFlavor = iota
	LockFlavorMutex                // a pthread mutex
	LockFlavorPI                   // a priority-inheritance futex: the word holds the owner
	LockFlavorRWLock               // a pthread rwlock
	LockFlavorInternal             // a libc-internal lock (stdio, malloc)
	LockFlavorCondition            // a condition variable, a semaphore, a join, a barrier
	LockFlavorGoRuntime            // the Go runtime's own futex: a runtime lock or a parked thread
)

var lockFlavorNames = [...]string{"unknown", "mutex", "pi", "rwlock", "internal", "condition", "go_runtime"}

func (f LockFlavor) String() string {
	if int(f) < len(lockFlavorNames) {
		return lockFlavorNames[f]
	}
	return "unknown"
}

// OwnerUnknown says why a lock has no owner. The owner is read, never
// guessed: a wrong one names an innocent thread, so unknown is the default.
type OwnerUnknown int

const (
	OwnerKnown            OwnerUnknown = iota
	OwnerNotALock                      // a condition: nothing owns it
	OwnerRuntimeLock                   // the Go runtime stores no owner
	OwnerNotRecorded                   // the lock does not record one (rwlock readers, libc-internal locks, an elided mutex, musl's normal mutex), or it was released as it was read
	OwnerStaleTID                      // the recorded owner is not a live thread of the target: it exited holding it, or the lock is shared with another process
	OwnerUnsymbolized                  // the stack does not say which libc primitive this is
	OwnerNotRecognized                 // a futex the stack names no primitive for (a raw futex), or a mutex in a libc the stack does not name
	OwnerMemoryUnreadable              // the target's memory could not be read
)

var ownerUnknownNames = [...]string{"", "not_a_lock", "runtime_lock", "not_recorded", "stale_tid", "unsymbolized", "not_recognized", "memory_unreadable"}

func (o OwnerUnknown) String() string {
	if int(o) < len(ownerUnknownNames) {
		return ownerUnknownNames[o]
	}
	return "unknown"
}

// WaitLock is one futex word blocked threads wait on. ID is an ordinal inside
// the snapshot: the word's address never leaves the collector.
type WaitLock struct {
	ID       int
	Flavor   LockFlavor
	OwnerTID int // 0 when unknown
	Unknown  OwnerUnknown
	Waiters  []int // tids, in ptop's namespace
}

// WaitCycle is a deadlock: each thread waits on a lock the next one holds,
// and the last one's is held by the first.
type WaitCycle struct {
	Edges []WaitEdge
}

// WaitEdge is one thread waiting on a lock with a known owner.
type WaitEdge struct {
	TID      int
	Name     string
	LockID   int
	OwnerTID int
}

// RootWait is where a chain of known owners ends: the owner that is not
// itself waiting on a lock with a known owner, and what it is doing instead.
type RootWait struct {
	TID         int
	Name        string
	Running     bool // on a CPU or runnable: a long critical section, not a wait
	Kind        WaitKind
	Syscall     string
	WaitedNs    uint64
	SinceAttach bool
	Behind      int // blocked threads whose chain ends here
	Stack       []WaitFrame
}

// WaitsCoverage says what the snapshot could read.
type WaitsCoverage struct {
	// MemoryReadable: the target's memory was readable, so stacks were walked
	// and futex words read. Reading it is a ptrace-attach access
	// (/proc/<pid>/mem): CAP_SYS_PTRACE, or the target's own user where Yama
	// allows it.
	MemoryReadable bool
	MemoryError    string
	// SocketsRead: the target's TCP sockets were read, so socket waits carry
	// their socket and Pending is a measurement. SocketsError says why not:
	// the list needs a kernel that links an iterator to one process (6.1+).
	SocketsRead  bool
	SocketsError string
}

// ─── Locks (futex) ───────────────────────────────────────────────────────────

// LockEntry describes a contended futex: cumulative WAITs and WAKEs observed
// on the uaddr (virtual address of the futex word), plus average call
// latency, the last waiter/waker and the call site that blocked on it.
//
// UAddr is a pointer into the live process address space, so it identifies the
// lock only for THIS run: ASLR and arena reuse hand the same logical lock a
// different address next time, and a freed address to an unrelated lock. The
// call site below (#89) is the identity that survives that — compare locks
// across runs by Module+Offset or Func/File:Line, never by UAddr.
type LockEntry struct {
	UAddr       uint64
	Waiters     uint64  // cumulative wait_count
	Wakers      uint64  // cumulative wake_count
	WaitDelta   uint64  // new waits in the current window
	LatencyMs   float64 // average latency per call (waits + wakes)
	LastWaitTID int
	LastWakeTID int

	// Acquire/contention call site (#89), symbolized like HeapCallSite: the
	// application frame that blocked on this futex. When a lock is taken from
	// several places this is the DOMINANT site of the window (most waits).
	// eBPF-only, and only in pid mode — a cgroup subtree spans processes with
	// no single memory map to symbolize against, so these stay zero there.
	//
	// Func/File/Line/Module/Offset are also zero when the contention stack held
	// no application frame at all (#107) — notably in a Go target, where
	// sync.Mutex parks a goroutine and only the scheduler reaches a futex, so
	// every stack is runtime-internal. UAddr is then the only thing telling two
	// locks apart, and reporting the syscall wrapper's name instead would give
	// every lock in the process the same one.
	CallSite uint64 // raw instruction pointer (0 when the stack walk failed)
	Func     string // resolved function name ("" if unresolved)
	File     string // source file ("" when the module carries no line info)
	Line     int    // source line (0 if unknown)
	Module   string // backing module basename ("" if unresolved)
	Offset   uint64 // module-relative offset — comparable across runs/ASLR
	StackID  int32  // the site's stack (<0 unknown); resolves to full frames

	// StackEnd is how that stack ended, and StackCopies how many copies of the
	// target's stack showed it (#221). 0 copies: it is the kernel's
	// frame-pointer walk, and past a frame that keeps none the callers are not
	// to be trusted.
	StackEnd    symbol.StackEnd
	StackCopies uint64
}

// ─── I/O ─────────────────────────────────────────────────────────────────────

// IOWaitSample is the time the process's threads spent blocked on synchronous
// block I/O during the last interval, as a percentage of wall time summed over
// the threads, like CPU. On Linux it is each thread's delayacct_blkio_ticks
// (field 42 of /proc/<pid>/task/<tid>/stat); with delay accounting off there
// is no sample at all (#204).
type IOWaitSample struct {
	Pct       float64
	Timestamp time.Time
}

// IOThroughputSample is the snapshot of process I/O throughput in the last
// interval. ReadBytesPerS/WriteBytesPerS are instantaneous rates at the
// storage layer; everything else is CUMULATIVE since the process started (same
// semantics as /proc/<pid>/io). Computed by the collector reading
// /proc/<pid>/io, or proc_pid_rusage on macOS.
//
// Two layers, and they answer different questions. ReadBytes/WriteBytes are
// what every read and write call moved (rchar/wchar: files, sockets, pipes,
// ttys, page-cache hits included). DiskReadBytes/DiskWriteBytes are what
// reached the storage layer (read_bytes/write_bytes). A process re-reading a
// cached file reads gigabytes and 0 from disk, and so does one writing to
// tmpfs, so neither layer stands in for the other.
type IOThroughputSample struct {
	ReadBytesPerS  float64 // storage layer
	WriteBytesPerS float64 // storage layer
	ReadOps        uint64
	WriteOps       uint64
	ReadBytes      uint64 // every read call: rchar
	WriteBytes     uint64 // every write call: wchar
	DiskReadBytes  uint64 // storage layer: read_bytes
	DiskWriteBytes uint64 // storage layer: write_bytes
	// SyscallCounts says ReadOps, WriteOps, ReadBytes and WriteBytes were
	// measured. libproc has no per-process syscall counters, so on macOS they
	// are 0 and this is false: a consumer must read them as unmeasured.
	SyscallCounts bool
	Timestamp     time.Time
}

type IOEvent struct {
	Op        string // "read" | "write" | "fsync" | "openat" | "stat"
	Path      string
	Bytes     uint64
	LatencyMs float64
	FD        int
}

// FSEvent is a kernel-observed filesystem *semantic* event (#57): a permission
// denial on open/openat ("denied"), a delete ("deleted"), or a rename
// ("renamed"), captured with the real path(s). Op carries the semantic verb;
// Errno/Err carry the syscall result (0/"" on success — deletes and renames are
// emitted on success too, denials only on EACCES/EPERM). NewPath is the rename
// destination, "" otherwise. Emitted only by the eBPF io collector (never
// simulated); paths are kernel-truncated to 255 bytes.
type FSEvent struct {
	Timestamp time.Time
	Op        string // "denied" | "deleted" | "renamed"
	Path      string
	NewPath   string // rename destination; "" otherwise
	Errno     int32  // 0 on success; positive errno (EACCES=13, EPERM=1, …)
	Err       string // "EACCES" | "EPERM" | "ENOENT" | "" …
}

type IOFileStats struct {
	Path      string
	Type      string // "db" | "log" | "cfg" | "tmp" | "proc"
	Reads     uint64
	Writes    uint64
	Bytes     uint64
	LatencyMs float64
	Fsyncs    uint64
}

// IOStats is the TUI's I/O state. The rates and the totals have the meanings
// IOThroughputSample gives them: the totals are cumulative since the process
// started.
type IOStats struct {
	ReadBytesPerS  float64
	WriteBytesPerS float64
	ReadOps        uint64
	WriteOps       uint64
	ReadBytes      uint64
	WriteBytes     uint64
	DiskReadBytes  uint64
	DiskWriteBytes uint64
	Fsyncs         uint64
	Opens          uint64
	IOWaitPct      float64
	TopFiles       []IOFileStats
	LatencyBuckets []LatencyBucket
}

type LatencyBucket struct {
	Label string
	Read  float64
	Write float64
}

// ─── File Descriptors ────────────────────────────────────────────────────────

// FDEvent is a granular event from the FD stream (openat/close/dup2/...).
// Unlike the []FDEntry snapshot which is the full current state, FDEvent
// is a change notification — used to feed the F6 ▸ FD Events panel.
type FDEvent struct {
	Timestamp time.Time
	Message   string
}

// FDEntry is one open descriptor.
//
// Bytes and Active come from the fd's file offset, so they mean something only
// where PosKnown says there is one: a regular file or a block device on Linux.
// A socket's or a pipe's offset never moves, and macOS exposes none, so there
// Bytes is 0 and Active false because nothing measured them.
type FDEntry struct {
	FD    int
	Type  string // "file" | "socket" | "pipe" | "epoll" | "timer" | "event" | "other"
	Desc  string // full path or remote address
	Flags string // "O_RDONLY" | "O_WRONLY" | "O_RDWR"
	// Bytes is the file offset: how far reads and writes through this fd have
	// moved it. pread, pwrite and mmap move nothing, so it is not a byte count.
	Bytes uint64
	// AgeMs is how long ptop has seen the fd open; for a Preexisting one, a
	// lower bound on its age.
	AgeMs  int64
	Active bool // the offset moved since the previous poll
	// PosKnown says the fd has an offset, and Bytes and Active are readings.
	PosKnown bool
	// Preexisting marks an fd already open when the collector first looked.
	Preexisting bool
}

// ─── Signals (#58) ─────────────────────────────────────────────────────────

// SignalEvent is a signal DELIVERED TO the target, captured at kernel
// generation time (signal:signal_generate) — including who sent it. Signal is
// the symbolic name ("SIGPIPE"); SenderPID/SenderComm identify the sending
// process (for kernel-generated signals like SIGSEGV the sender is the target
// itself). TargetTID is the receiving thread. Code is si_code (SI_USER,
// SI_KERNEL, …) — a root-cause hint; Result is the kernel's TRACE_SIGNAL_*
// disposition (delivered/ignored/blocked). Emitted only by the eBPF signal
// collector (never simulated).
//
// Sender says who sent it, decided by si_code first (#241). The probe runs in
// whatever task is current when the signal is generated, and for a signal the
// kernel raises (an OOM kill, a timer, a tty) that task is not the sender:
// it is whichever task's allocation or interrupt happened to run. So for
// SignalSenderKernel, SenderPID, SenderComm and SenderCgroupID are empty.
type SignalEvent struct {
	Timestamp  time.Time
	Signal     string // "SIGPIPE", "SIGTERM", … (or "SIG<n>" for the unnamed)
	Signo      int32
	SenderPID  int32
	SenderComm string
	TargetTID  int32
	Code       int32 // si_code
	Result     int32 // TRACE_SIGNAL_* disposition
	Sender     SignalSender
	// SenderCgroupID is the sending process's cgroup id: the inode of its
	// cgroup v2 directory. Only for SignalSenderProcess and SignalSenderSelf.
	SenderCgroupID uint64
}

// SignalSender is who sent a signal, as a closed set.
type SignalSender string

const (
	// SignalSenderKernel: si_code says the kernel raised it (SI_KERNEL, a
	// timer, async I/O, a POLL_* band). The current task is not the sender.
	SignalSenderKernel SignalSender = "kernel"
	// SignalSenderSelf: a fault the target's own instruction raised (SIGSEGV,
	// SIGBUS, SIGFPE, SIGILL, SIGTRAP, SIGSYS with a fault code), or a
	// process signal the target's own process sent.
	SignalSenderSelf SignalSender = "self"
	// SignalSenderProcess: another process sent it (kill, tgkill,
	// sigqueue), or a child's exit raised SIGCHLD. Splitting this into the
	// container runtime, the same pod, another workload and the host needs to
	// know the pods, which node mode (#214) brings.
	SignalSenderProcess SignalSender = "process"
)

// ─── Execution context (#60) ─────────────────────────────────────────────────

// ProcContext is the target's container/execution context, read from /proc and
// published periodically (and once at start). UID/GID are the real user/group.
// The *NS fields are namespace inode numbers (from /proc/<pid>/ns/*) — equal
// across processes sharing a namespace, so they identify container/sandbox
// membership. CgroupID is the inode of the cgroup directory (matches
// bpf_get_current_cgroup_id() on cgroup v2); Cgroup is its path. Container is a
// best-effort id derived from the cgroup path ("docker:<12hex>",
// "containerd:…", "kubepods:…", "libpod:…", "lxc:…"), or "" when the target is
// not in a recognized container. Linux-only (namespaces/cgroups don't exist on
// macOS — the collector simply doesn't start there).
type ProcContext struct {
	Timestamp time.Time
	UID       uint32
	GID       uint32
	PIDNS     uint64
	NetNS     uint64
	MntNS     uint64
	UserNS    uint64
	CgroupNS  uint64
	IPCNS     uint64
	UTSNS     uint64
	CgroupID  uint64
	Cgroup    string // cgroup path
	Container string // derived container id; "" if none
	// StartTime is when the process started: /proc/<pid>/stat's starttime
	// past the host's boot. Zero when it could not be read.
	StartTime time.Time
}

// ─── Exec lineage (#60) ──────────────────────────────────────────────────────

// ProcLifecycleEvent is an exec-lineage event reconstructing the process tree
// the target spawns: a fork/clone ("fork"), an execve ("exec"), or a task exit
// ("exit"). PID is the subject (the child for fork, the task itself for
// exec/exit); PPID is the parent (set for fork, 0 otherwise). Comm is the
// subject's command name; Filename is the executed path (exec only, "" else).
// The eBPF collector seeds a tracked set with the target and grows it on each
// fork, so the whole descendant subtree is captured — including clone/thread
// creation (which surfaces as "fork"). Emitted only by the eBPF proc collector
// (never simulated).
//
// An exit is a task's, thread or process (#241). TGID is the process the
// exiting task belonged to, and ProcessExit marks the exit of its last
// thread. Only a process exit carries Exit: what the parent's wait() reads.
type ProcLifecycleEvent struct {
	Timestamp   time.Time
	Kind        string // "fork" | "exec" | "exit"
	PID         int32
	PPID        int32
	Comm        string
	Filename    string // executed path (exec only; "" otherwise)
	TGID        int32  // exit only
	ProcessExit bool   // exit only: the last thread of TGID
	Exit        *ExitStatus
}

// ExitStatus is how a process ended, as its parent's wait() reads it.
type ExitStatus struct {
	// Exited is true when the process called exit; Status is the code it
	// passed. Otherwise a signal killed it.
	Exited     bool
	Status     int32
	Signal     string // "SIGKILL", …; "" when Exited
	Signo      int32
	CoreDumped bool
	// The grace window: TermSeen when a SIGTERM was sent to the process
	// before it exited, TermToExit how long it then took, and KilledAfterTerm
	// when a SIGKILL followed the SIGTERM.
	TermSeen        bool
	TermToExit      time.Duration
	KilledAfterTerm bool
	// LastThreadDerived: the kernel has no group_dead in its exit tracepoint
	// (before 6.16), so the last thread was derived from the thread count.
	LastThreadDerived bool
	// GraceWaits is what the process's threads waited on between the SIGTERM
	// and the exit (#241). Only the target's own exit has it, with the offcpu
	// probe on: offcpu follows the target process alone.
	GraceWaits *GraceWaits
}

// GraceWaits is where a process's threads were asleep while it was meant to
// shut down: from its first SIGTERM to its exit, by off-CPU reason (#228).
// The offcpu probe is read when the SIGTERM's record arrives and again at the
// exit, and the difference is the window's.
type GraceWaits struct {
	// MarkLag is how long after the SIGTERM the first reading was taken. A
	// wait in that gap is in no reason.
	MarkLag time.Duration
	// Threads the process had at the first reading.
	Threads int
	// Reasons with any time in the window, most time first. A wait open at
	// the first reading counts from it.
	Reasons []GraceReason
	// Unseen is the threads asleep at the first reading that the kernel never
	// saw go to sleep: asleep since before the probe attached. The time they
	// slept on from the reading is in no reason; a later sleep of theirs is.
	Unseen []GraceUnseen
}

// GraceReason is one reason's waits in the window: those that ended in it,
// which is every one, since the process ended them all, and their time
// within it.
type GraceReason struct {
	Reason OffCPUReason
	Count  uint64
	SumNs  uint64
}

// GraceUnseen is how many threads asleep since before the attach waited for
// one reason at the first reading, read from /proc.
type GraceUnseen struct {
	Reason  OffCPUReason
	Threads int
}

// LoadedModules is every file the target has executable mappings of, sampled
// or not, and the ones it unmapped during the capture (#290). The whole
// inventory each time: a consumer keeps the last.
type LoadedModules struct {
	Timestamp time.Time
	// Modules are the mapped ones by path, then the unmapped ones by path.
	Modules []LoadedModule
	// Omitted is how many the inventory had no room for (maxModules), unmapped
	// ones first.
	Omitted  uint32
	Packages PackageSources
}

// LoadedModule is one file mapped executable. Never its contents.
type LoadedModule struct {
	Path string // from the root of the target's mount namespace
	// BuildID is the GNU build-id of the image in memory, empty when the file
	// has none. Meaningless unless BuildIDKnown.
	BuildID      string
	BuildIDKnown bool
	// Deleted: no name leads to the mapped file any more. It was removed, or
	// replaced by a rename, and the target still runs the old one.
	Deleted bool
	// AtAttach: mapped when ptop first looked. Otherwise the target mapped it
	// after MappedAfter and by MappedBy, which are equal where the security
	// probe saw the call that did.
	AtAttach    bool
	MappedAfter time.Time
	MappedBy    time.Time
	// UnmappedBy is when a reading first found it gone; zero while mapped.
	UnmappedBy time.Time
	// Package owns the file, by the target's own database; nil when none says
	// so, and for a file already deleted when ptop first saw it: the database
	// then describes its replacement.
	Package *ModulePackage
}

// ModulePackage is an installed package, as its database names it.
type ModulePackage struct {
	Type    PackageDBType
	Name    string
	Version string
	Arch    string
}

// PackageSources is what the packages were read from, so a module without one
// can be told from a database that was not read.
type PackageSources struct {
	DBs []PackageDB // the databases found in the target's root
	// The distribution, from the root's os-release.
	DistroID      string
	DistroVersion string
	Err           string // why the root could not be opened
}

// PackageDB is one package database and whether it was read.
type PackageDB struct {
	Type PackageDBType
	Read bool
	Err  string
}

// DNSOutcome is what became of one DNS query (#237).
type DNSOutcome uint8

const (
	DNSUnspecified DNSOutcome = iota
	DNSAnswered               // NOERROR, with at least one record
	DNSNoData                 // NOERROR, with none: the name exists, without this type
	DNSNXDomain               // the name does not exist
	DNSServFail
	DNSRefused
	DNSOtherError  // any other response code: Detail
	DNSTruncated   // the answer did not fit in UDP: the target asks again over TCP
	DNSTimedOut    // no response was read within the wait
	DNSSocketError // the send or the read failed: Detail
	DNSSuperseded  // asked of several resolvers at once, and another answered
	DNSUnread      // an answer came, and ptop could not read it
	dnsOutcomes
)

var dnsOutcomeNames = [...]string{"unspecified", "answered", "no_data", "nxdomain", "servfail", "refused",
	"other_error", "truncated", "timeout", "socket_error", "superseded", "unread"}

func (o DNSOutcome) String() string {
	if int(o) < len(dnsOutcomeNames) {
		return dnsOutcomeNames[o]
	}
	return "unknown"
}

// MarshalText names the outcome in a JSON export.
func (o DNSOutcome) MarshalText() ([]byte, error) { return []byte(o.String()), nil }

// Failure says whether the names of such queries are listed.
func (o DNSOutcome) Failure() bool {
	switch o {
	case DNSNXDomain, DNSServFail, DNSRefused, DNSOtherError, DNSTimedOut, DNSSocketError:
		return true
	}
	return false
}

// DNS is the target's DNS on port 53, UDP and TCP, cumulative since the attach
// (#237), read at the calls that carry it. Every send is a query and has one
// outcome: Queries is the Rows' counts, plus Pending and Untracked. A query
// sent again is another, counted in Retransmits.
//
// No address from an answer is in it, and none was read: of the answers, only
// their number. The only addresses are the resolvers'.
//
// Not seen: DNS over HTTPS, a resolver on another port, a lookup answered by a
// cache in the process or asked of a daemon over a unix socket (nscd), and a
// socket driven by io_uring. DNS over TLS is counted, in Encrypted.
type DNS struct {
	Timestamp  time.Time
	TimeoutNs  uint64 // the wait after which a query timed out
	Queries    uint64
	TCPQueries uint64 // of Queries
	Pending    uint64 // no answer yet, within the wait
	Untracked  uint64 // sent past the cap of queries waiting: no outcome

	// The same question sent again with no answer to the last one: with the
	// same id, or after a second or more. RetransmitGaps is a histogram of the
	// time between the two, by dnsLog2: a library's own timeout is its peak.
	Retransmits        uint64
	RetransmitGaps     []uint64
	RetransmitGapSumNs uint64

	Rows     []DNSRow // by count
	Failures []DNSFailure
	Search   []DNSSearch // by type

	// What was asked (#217). The names by queries, the zones by the names new
	// to them. Omitted counts the queries of the ones not listed; Overflowed
	// says there were more than are kept, so that Total is a floor.
	Names              []DNSAsked
	TotalNames         int
	OmittedNameQueries uint64
	NamesOverflowed    bool
	Zones              []DNSZone
	TotalZones         int
	OmittedZoneQueries uint64
	ZonesOverflowed    bool

	LateAnswers uint64 // read after the wait: their queries timed out
	Unmatched   uint64 // answers to no query seen, older than the attach

	// What was not read. KernelKnown is false when the program's own counts
	// could not be: RingLost and Encrypted are then unknown.
	KernelKnown bool
	RingLost    uint64 // messages the ring had no room for: a query of them is missing, an answer's reads as a timeout
	Unread      uint64 // messages on port 53 that are no query or answer ptop can read
	Encrypted   uint64 // sends to port 853 (DNS over TLS): nothing in the clear
}

// DNSRow is the queries of one type, to one resolver, with one outcome.
type DNSRow struct {
	Resolver string // "" with QType "": the rows past the cap
	QType    string
	Outcome  DNSOutcome
	Detail   string // the response code's name, or the errno's
	Count    uint64
	// Of an NXDOMAIN row's Count, the ones that were steps of a search list: another
	// form of the name was asked next, and existed. The rest are failures.
	SearchPath uint64
	// From the send to the read of the response, by dnsLog2. LatencyCount is
	// under Count where one answer came for two sends of one id: which of them
	// it answers is not known.
	LatencyBuckets []uint64
	LatencyCount   uint64
	LatencySumNs   uint64
}

// DNSFailure is the names of one kind of failure, by failures.
type DNSFailure struct {
	Outcome        DNSOutcome
	Names          []DNSName
	TotalNames     int
	OmittedQueries uint64 // of names not listed
	Overflowed     bool   // more names than are kept: TotalNames is a floor
}

// DNSName is a name asked for, in lower case. A reverse lookup's name holds an
// address, and reads "*.in-addr.arpa".
type DNSName struct {
	Name       string
	Count      uint64
	SearchPath uint64 // of Count, as DNSRow's
}

func (n DNSName) failures() uint64 { return n.Count - n.SearchPath }

// DNSAsked is a name the target asked for, as DNSName shows one.
type DNSAsked struct {
	Name     string
	Count    uint64
	Answered uint64 // with records
}

// DNSZone is what the target asked of one registered domain (#217), by the
// public suffix list. The names under it are not in it.
type DNSZone struct {
	Zone    string
	Queries uint64
	// NewNames is the names it had not asked for since the attach. Untold is
	// the queries of which that is not known: too many names are remembered.
	NewNames uint64
	Untold   uint64
	// SubdomainBytes is the length of what is in front of the zone, over the
	// queries: what they can carry out.
	SubdomainBytes   uint64
	LongestSubdomain int
	// EntropyMillibits sums, over NewNames, the entropy of that part, in
	// thousandths of a bit a character.
	EntropyMillibits uint64
}

// DNSSearch is the lookups of one type that walked a search list to a name
// that exists. Buckets[i] counts those that took i+1 names that do not, the
// last those that took more.
type DNSSearch struct {
	QType      string
	Lookups    uint64
	Expansions uint64
	Buckets    []uint64
}

// ConfigReads is what the target opened in the volumes the kubelet manages
// for it (ConfigMap, Secret, projected), and whether it opened them again
// after the kubelet replaced them (#245). A snapshot: each reading stands
// alone, and a consumer keeps the last.
type ConfigReads struct {
	Timestamp time.Time
	Volumes   []ConfigVolume
}

// ConfigVolume is one kubelet-managed volume the target mounts.
type ConfigVolume struct {
	Name       string // the volume's name in the pod spec
	Kind       ConfigKind
	PodUID     string
	MountPoint string // in the target's mount namespace
	// SubPath: the mount is bound to one file, and never follows a swap.
	SubPath bool
	// ObservedFrom is when the watch began. A replacement before it is
	// unknown, never absent.
	ObservedFrom time.Time
	// Replacements seen since then. The last one happened after
	// ReplacedAfter and by ReplacedBy: the swap is seen by polling.
	Replacements  int
	ReplacedAfter time.Time
	ReplacedBy    time.Time
	// Files are the volume's keys and whatever else the target opened in it,
	// the opened ones first, cut at the list cap. TotalFiles counts them all,
	// and OmittedOpens is the opens of the ones cut.
	Files        []ConfigFile
	TotalFiles   int
	OmittedOpens uint64
}

// ConfigFile is one file of a volume: its name (the key the manifest wrote),
// its opens since the watch began, and its fact. Nothing about its content.
type ConfigFile struct {
	Name      string
	Opens     uint64
	FirstOpen time.Time // zero when not opened
	LastOpen  time.Time
	Fact      ConfigFact
	// Removed: opened, and no longer in the volume.
	Removed bool
}

// LifecycleLost is what the lifecycle probe could not record since it
// attached (#226), cumulative, published every second: records its ring had
// no room for, and tasks its tracked set had no room for. A process tree forks
// in storms, and a count that is short says so here.
type LifecycleLost struct {
	Timestamp time.Time
	RingLost  uint64
	Untracked uint64
}

// OOMKill is a task of the target's subtree the OOM killer chose (#241).
// The current task when the kernel chooses is whichever task's allocation
// ran out, so nothing here comes from it.
type OOMKill struct {
	Timestamp time.Time
	PID       int32 // the victim, as the kernel numbers it (global)
	Comm      string
	// Scope is whose limit was reached, from memory.events.local: the
	// counter of the cgroup whose limit it was rises before the kill.
	Scope       OOMScope
	LimitCgroup string // the cgroup whose limit was reached; "" for OOMScopeGlobal
	LimitBytes  uint64 // its memory.max; 0 when "max" or unread
	// GroupKill: memory.oom.group is set between the victim's cgroup and the
	// limit's, so the kernel killed every process in that cgroup.
	GroupKill bool
	// Victim is the victim's own memory, as the kernel's event carries it
	// from 6.9. Nil before that.
	Victim *OOMVictimMemory
	// Cgroup is memory.stat of the limit's cgroup (the victim's own for a
	// global OOM), read after the kill: tmpfs and memory-backed volumes are
	// shmem charged there, and they are in no process's RSS.
	Cgroup *OOMCgroupMemory
}

// OOMScope is whose memory limit an OOM kill enforced.
type OOMScope string

const (
	OOMScopeUnknown OOMScope = ""
	// OOMScopeCgroup: the victim's own cgroup's limit (a container's, under
	// Kubernetes).
	OOMScopeCgroup OOMScope = "cgroup"
	// OOMScopeAncestor: an ancestor cgroup's limit (a pod's, under
	// Kubernetes, or a slice's).
	OOMScopeAncestor OOMScope = "ancestor"
	// OOMScopeGlobal: no cgroup limit was reached; the machine ran out.
	OOMScopeGlobal OOMScope = "global"
)

// OOMVictimMemory is the victim's memory as the oom:mark_victim event gives
// it, in kB.
type OOMVictimMemory struct {
	TotalVMKB, AnonRSSKB, FileRSSKB, ShmemRSSKB, PgTablesKB uint64
	OOMScoreAdj                                             int32
	UID                                                     uint32
}

// OOMCgroupMemory is a cgroup's memory.stat, in bytes.
type OOMCgroupMemory struct {
	Cgroup                           string
	AnonBytes, FileBytes, ShmemBytes uint64
}

// ─── Security (#59) ──────────────────────────────────────────────────────────

// SecurityEvent surfaces a kernel security-relevant action on the target. Kind
// is "exec-map" (a runtime mmap/mprotect that set PROT_EXEC — code mapped
// executable after start: dlopen, JIT, or RWX injection) or "lsm-decision" (a
// SELinux AVC denial, best-effort; absent where the hook isn't exposed).
//
// For exec-map: Op is "mmap"|"mprotect"; Addr/Len/Prot describe the mapping
// (Prot is the PROT_* bitmask); WriteExec flags simultaneous write+exec (W^X)
// and Anon a non-file-backed mapping (mmap only) — the higher-signal cases. The
// Func/File/Line/Module/Offset/AddrHex fields are the symbolized originating
// application call site (#54; Func "" and Offset = raw address when unresolved,
// AddrHex "unknown" when the stack walk failed). For lsm-decision: Detail
// carries the human summary and the mapping/call-site fields are zero. Emitted
// only by the eBPF security collector (never simulated).
type SecurityEvent struct {
	Timestamp time.Time
	Kind      string // "exec-map" | "lsm-decision"
	Op        string // "mmap" | "mprotect" (exec-map); "" for lsm
	Addr      uint64
	Len       uint64
	Prot      uint32
	WriteExec bool
	Anon      bool
	Detail    string
	// Symbolized originating call site (exec-map only):
	CallSite uint64
	Func     string
	File     string
	Line     int
	Module   string
	Offset   uint64
	AddrHex  string
	// StackEnd is how the call's stack ended (#221): FRAME_POINTERS where it is
	// the kernel's walk and not an unwound copy.
	StackEnd symbol.StackEnd
}

// ─── Timeline ────────────────────────────────────────────────────────────────

type TimelineEvent struct {
	Timestamp time.Time
	Category  string // "syscall"|"net"|"mem"|"cpu"|"lock"|"io"|"fd"|"sig"|"proc"|"sec"
	Message   string
}

// ─── Collector interface ─────────────────────────────────────────────────────

// Collector is implemented by each collection subsystem.
// Subscribe returns a channel of typed messages (CpuSample, SyscallEvent, etc).
// The Bubbletea model selects on all channels via tea.Cmd.
type Collector interface {
	Start(pid int) error
	Stop()
	Subscribe() <-chan interface{}
}

// CgroupTargeter is implemented by collectors that can observe every process in
// a cgroup subtree instead of a single pid (#94) — spec being a cgroup path or
// a container id. The in-kernel filter matches the subtree, so processes that
// fork or exec inside it are covered without being named.
//
// Not every collector can: anything that reads /proc/<pid>/... for its data
// (thread enumeration, RSS) or attaches uprobes into one address space (heap,
// TLS) is bound to a single process, and deliberately does not implement this.
// Some that do implement it lose a pid-shaped detail — see each StartCgroup.
type CgroupTargeter interface {
	Collector
	StartCgroup(spec string) error
}

// TLSVerification is whether the target's TLS clients verify the server's
// certificate, cumulative since the attach (#215): what the library was told, read
// as each handshake began. The handshakes are those of TLSHandshakes the target
// made as a client:
//
//	Handshakes = the rows' with a Remote + NotRead + Pending + Untracked
type TLSVerification struct {
	Timestamp time.Time
	// OpenSSL and Go say which of the two is watched. The handshakes of another
	// library are in NotRead.
	OpenSSL, Go bool

	Handshakes uint64
	Rows       []TLSVerifyRow // the ones that verify nothing first, then most first
	NotRead    uint64         // made by no call that is watched
	Pending    uint64
	Untracked  uint64 // no room for a row
}

// TLSLibrary is what made a handshake: bpf.TLSLib*.
type TLSLibrary uint8

const (
	TLSLibraryOpenSSL TLSLibrary = 1
	TLSLibraryGo      TLSLibrary = 2 // crypto/tls
)

// TLSVerifyKey is what a row's handshakes agree in.
type TLSVerifyKey struct {
	Library TLSLibrary
	// Checked: the library refuses a certificate it cannot verify. Whether the
	// name in it is compared too is not said: OpenSSL is told that apart.
	Checked bool
	// CustomCheck: the program gave the library a check of its own that it runs,
	// which can take what the library would refuse, or refuse what it would take.
	// Of OpenSSL, only with Checked: a callback changes nothing without it.
	CustomCheck bool
	Remote      string // "ip:port"; empty: a handshake through memory
	SNI         string
}

type TLSVerifyRow struct {
	TLSVerifyKey
	Count uint64
	// ResultRead is the handshakes whose verdict the program asked OpenSSL for.
	// What it did with it is not known.
	ResultRead uint64
	// Sites is where the handshakes that are not Checked, or have a CustomCheck,
	// were begun, by stack copies: Copies of the Count have one.
	Sites        []TLSVerifySite
	OmittedSites int
	Copies       uint64
}

// TLSVerifySite is one call that begins handshakes.
type TLSVerifySite struct {
	Count     uint64
	Site      symbol.Frame // the first frame that is not the TLS library's
	SiteKnown bool
	Stack     []symbol.Frame // leaf first, 32 at most
	// StackDepth is how many frames there were, and StackEnd how they ended.
	StackDepth int
	StackEnd   symbol.StackEnd
}

// Resolver is what the target asked its resolver for, cumulative since the
// attach (#217): the calls to getaddrinfo of its libc, and the names a Go
// program dialled. An address asked for by its number is in no count.
type Resolver struct {
	Timestamp time.Time
	// LibC and Go say which of the two is watched. The counts of the other are
	// not measurements.
	LibC, Go bool

	Lookups  uint64 // getaddrinfo calls that returned
	LookupNs uint64 // the time in them, summed
	Failed   uint64 // of Lookups
	Failures []ResolverFailure
	// Dials is the addresses a Go program began to connect to for a name: one
	// name can take several, and none says whether it answered.
	Dials uint64

	Names            []ResolverName // the most asked for first
	TotalNames       int
	OmittedNameCalls uint64 // calls and dials of the names not listed
	NamesOverflowed  bool   // names past the bound were counted together

	Unread uint64 // calls whose name could not be read
	// KernelKnown: the two below were read.
	KernelKnown bool
	RingLost    uint64 // calls and dials the ring had no room for
	DialUnknown uint64 // dials whose dialer is laid out in no way ptop knows
}

// ResolverFailure is getaddrinfo's calls that ended in one EAI_ code.
type ResolverFailure struct {
	Code  string
	Count uint64
}

// ResolverName is one name, as the program wrote it, in lower case.
type ResolverName struct {
	Name   string
	Count  uint64 // calls and dials
	Failed uint64 // of the calls
}

// PacketDrops is the target's packets that the kernel threw away, and why, cumulative
// since the attach (#232). It is of its TCP and UDP sockets.
type PacketDrops struct {
	Timestamp time.Time
	Rows      []PacketDropRow // those with a cause first, then the most first

	// Packets of the target's that had no room for a row: in no count above.
	Lost, FreedLost uint64
	// Packets of the whole machine's that were not looked at, as a CPU dropped too many:
	// one in 16 stood for them, and a row that has one is Estimated.
	LeftOut, FreedLeftOut uint64
	// UntrackedSockets is the ports and addresses of the target's there was no room for,
	// and SkippedRuns the runs of the probe's programs that the kernel skipped.
	UntrackedSockets, SkippedRuns uint64
}

// PacketDropRole is what a dropped packet had to do with the target.
type PacketDropRole uint8

const (
	PacketDropReceived     PacketDropRole = iota + 1 // it was for the target
	PacketDropSent                                   // the target sent it
	PacketDropUnattributed                           // in the target's network namespace, of no socket that is known
)

// PacketDropRow is the packets dropped for one reason, by one function of the kernel's.
type PacketDropRow struct {
	Role PacketDropRole
	// Freed: the kernel let go of them and gave no cause ("not_specified", "queue_purge").
	// A connection that closes well does so, and an older kernel says no more of a loss.
	Freed     bool
	Reason    string // the running kernel's name for it, or its number
	Function  string // "": not known
	Protocol  string // "tcp", "udp"; of nobody's, any other
	Count     uint64
	Estimated uint64 // for how many Count stands: itself, but in a flood
	// Peers are the other ends with the most, of those with a cause.
	Peers            []PacketDropPeer
	TotalPeers       int
	OmittedPeerDrops uint64 // of Count, those of the peers not listed
	PeerUnknown      uint64 // of Count, those whose other end had no room
}

// PacketDropPeer is one other end. Port is its own, or with OwnPort the target's: the one
// that was asked for, whoever asked.
type PacketDropPeer struct {
	Address          string
	Port             uint16 // 0: not read
	OwnPort          bool
	Count, Estimated uint64
}

// DBClients is the databases the target is a client of, and how long each takes to answer,
// cumulative since the attach (#230). It is of TCP: a database on a Unix socket is in none.
type DBClients struct {
	Timestamp        time.Time
	Peers            []DBClientPeer // the most exchanges first
	TotalPeers       int
	OmittedExchanges uint64 // of the servers not listed
	// LostConnections is those there was no room for, and SkippedRuns the runs of the
	// probe's programs that the kernel skipped.
	LostConnections, SkippedRuns uint64
}

// DBDetectedBy is what told that a server is a database, the surest first.
type DBDetectedBy uint8

const (
	DBDetectedByProtocol DBDetectedBy = iota + 1 // the first bytes the target sent it
	DBDetectedByConfig                           // --db-peer
	DBDetectedByPort
)

// DBClientBuckets is how many buckets a histogram of DBClientPeer's has: i counts
// [2^i, 2^(i+1)) µs, 0 those under 1 too, and the last all above.
const DBClientBuckets = 32

// DBClientPeer is one server. An exchange is the last send of a request to the first bytes
// that came for it. What the protocol says of it, as one query being several exchanges, is
// not known: no byte after a connection's first ones is read.
type DBClientPeer struct {
	Address    string
	Port       uint16
	Kind       string // "postgresql", "mysql", or as --db-peer has it
	DetectedBy DBDetectedBy

	Connections uint64
	// UnprovenConnections were known by the port or by --db-peer alone, and
	// OlderConnections were in use before the capture, when their first bytes had gone.
	UnprovenConnections, OlderConnections uint64
	// Open is the connections there are now, Waiting those with a request out, and
	// LongestWaitNs how long the one that waits the longest has. None is in Exchanges yet.
	Open, Waiting int
	LongestWaitNs uint64

	Exchanges uint64
	// Answer is until the answer came to this machine: the server's time and the way there
	// and back. Unread is how long it then lay there before the target read it.
	AnswerSumNs, UnreadSumNs uint64
	Answer, Unread           [DBClientBuckets]uint64
	// Estimated is how many had the two told apart to a tick of the kernel's (1 to 10ms),
	// and not to a µs.
	Estimated uint64
	// Overlapped is the exchanges that had a second send before the answer: several requests
	// at once, or one in pieces. Early is those of them whose answer had to be to an
	// earlier send, so several requests were out, and no time is one request's. The first
	// four of a TLS connection are not judged: they are Setup.
	Overlapped, Early, Setup uint64
	Failed                   uint64 // connections that broke with a request out
	TxBytes, RxBytes         uint64
	// RTT is the kernel's smoothed round trip, read at an exchange, at most every 100ms of a
	// connection.
	RTTSamples, RTTSumUs uint64
	RTT                  [DBClientBuckets]uint64
}

// Startup is one start of a program (#243): `ptop -- <command>`, from the
// command's exec to the first connection a listener of its tree takes, or its
// exit, or the end of the time allowed. Published once, when the window ends.
//
// The times are of every thread of the tree, idle ones included. The first
// accept is a handshake the kernel completed on a listener of the tree: what a
// client sees, and not that the program is ready.
type Startup struct {
	End        StartupEnd
	Duration   time.Duration // from the exec to the end
	Limit      time.Duration
	Milestones []StartupMilestone // in order; the last is the end's, but for StartupDeadline
	Phases     []StartupPhase     // from each milestone to the next: their Walls add up to Duration
	Total      StartupTime

	Dependencies        []StartupDependency // by Waited, then Connecting
	OmittedDependencies int

	NoAccept StartupNoAccept // why there is no first accept; 0 where there is one
	Exit     *ExitStatus     // with StartupExited

	Threads         uint64
	Execs           uint64
	SelfConnections uint64 // its listeners took from the tree itself: they do not end the window
	Lost            StartupLost
}

// StartupEnd is why a start's window ended.
type StartupEnd uint8

// The wire's values: TestStartupEnumsMatchTheWire holds them.
const (
	StartupAccepted StartupEnd = iota + 1
	StartupDeadline
	StartupExited
)

// StartupNoAccept is why nobody was accepted.
type StartupNoAccept uint8

const (
	StartupNoListener   StartupNoAccept = iota + 1 // nothing listened
	StartupNoConnection                            // it listened, and nobody outside the tree connected
)

// StartupMilestoneKind is what a milestone is.
type StartupMilestoneKind uint8

const (
	StartupMilestoneExec StartupMilestoneKind = iota + 1 // of the command's own process
	StartupMilestoneFirstDNS
	StartupMilestoneFirstConnect
	StartupMilestoneListen // the first on a port
	StartupMilestoneFirstAccept
	StartupMilestoneExit
)

// StartupMilestone is a moment of a start, from its first exec.
type StartupMilestone struct {
	Kind   StartupMilestoneKind
	Offset time.Duration
	PID    int // global; 0 on a first accept, which no process of the tree runs
	Comm   string
	Port   uint16
}

// StartupPhase is the time from Milestones[Milestone] to the next.
type StartupPhase struct {
	Milestone int
	Wall      time.Duration
	Time      StartupTime
	Peers     []StartupPeerWait // Time.Network by address
}

// StartupPeerWait is thread time asleep on one address.
type StartupPeerWait struct {
	Address string
	Wait    time.Duration
}

// StartupTime is thread time in ns, each instant of each thread in one
// category.
type StartupTime struct {
	OnCPU               uint64
	Runnable            uint64 // waiting for a CPU
	Sleeping            uint64 // a timer
	Network             uint64
	NetworkUnattributed uint64 // of Network: no address to name
	Disk                uint64
	Other               StartupOther
	Unclassified        uint64
}

// Sum is the threads' whole time.
func (t StartupTime) Sum() uint64 {
	return t.OnCPU + t.Runnable + t.Sleeping + t.Network + t.Disk + t.Other.Sum() + t.Unclassified
}

// StartupOther is the rest of StartupTime, by what it was.
type StartupOther struct {
	Lock        uint64
	Poll        uint64 // several fds: an event loop
	Fault       uint64
	Accept      uint64 // a listener with nobody calling
	Child       uint64
	LocalSocket uint64
	Other       uint64
}

// Sum is all of it.
func (o StartupOther) Sum() uint64 {
	return o.Lock + o.Poll + o.Fault + o.Accept + o.Child + o.LocalSocket + o.Other
}

// StartupDependency is an address the tree connected to, or waited on.
type StartupDependency struct {
	Address  string
	Protocol string // "tcp" or "udp"

	Attempts, Established, Refused, TimedOut, Unreachable uint64
	Abandoned                                             uint64 // closed by the tree while it connected
	Failed                                                uint64 // any other error
	Pending                                               uint64 // no result yet at the end
	Reset                                                 uint64 // of Established
	Retries                                               uint64 // made after one that failed

	Connecting  time.Duration // the attempts' own, whatever the threads did meanwhile
	Waited      time.Duration // thread time asleep on it
	FirstOffset time.Duration
}

// StartupLost is what found no room.
type StartupLost struct{ Threads, Dependencies, Milestones, Listens uint64 }
