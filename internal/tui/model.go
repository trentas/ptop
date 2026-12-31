package tui

import (
	"context"
	"debug/buildinfo"
	"fmt"
	"math"
	"math/rand"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/trentas/ptop/pkg/collector"
	"github.com/trentas/ptop/pkg/symbol"
)

// simInterval defines the granularity of the simulation. TickMsg fires at FPS
// (5/s by default) to keep the clock fluid, but the sim only advances when
// this interval elapses. 700ms is the sweet-spot from the React mockup and
// produces visible changes without the "everything jumping" effect.
const simInterval = 700 * time.Millisecond

// topRefreshInterval defines when the top-syscalls/top-files list is
// reordered. Between refreshes, same rows with updated counts — avoids
// visual churn every tick.
const topRefreshInterval = 4 * time.Second

// ─── Tabs ────────────────────────────────────────────────────────────────────

const (
	TabOverview = iota
	TabSyscalls
	TabNetwork
	TabThreads
	TabIO
	TabFD
	TabTimeline
	TabDNS
	TabCount
)

// InputMode describes which modal input is active (if any).
type InputMode int

const (
	InputModeNone InputMode = iota
	InputModeFilter
)

var tabNames = []string{
	"F1 Overview",
	"F2 Syscalls",
	"F3 Network",
	"F4 Threads",
	"F5 I/O",
	"F6 FD",
	"F7 Timeline",
	"F8 DNS/TLS",
}

// ─── Config ──────────────────────────────────────────────────────────────────

// Config comes from main via CLI flags.
type Config struct {
	PID    int
	FPS    int
	NoEBPF bool
	Export bool
	// TLS payload capture (#55) — opt-in, stream/export-only (no live panel).
	TLS         bool
	TLSMaxBytes int
	// TLSClassify (#216): counts by class and destination, never the text;
	// stream/export-only too.
	TLSClassify bool
	// Disable names subsystems not to collect; see collector.SetConfig.
	Disable map[string]bool
	// HeapSampleBytes is the Go allocation lane's sampling rate; see
	// collector.SetConfig.
	HeapSampleBytes uint64

	// OverheadBudgetPct: see collector.SetConfig.OverheadBudgetPct (#154).
	OverheadBudgetPct float64
	DBPeers           []collector.DBPeer // --db-peer (#230)
	DB                bool               // --enable db (#213)
	DBBudgetPct       float64

	// CPUProfHz is the CPU attribution axis's per-CPU sampling rate; see
	// collector.SetConfig.CPUProfHz. 0 takes the default.
	CPUProfHz int
	// Symbols names the optional off-ELF symbol sources (#119); see
	// collector.SetConfig.
	Symbols symbol.Options

	// Feed, when set, is an already-running Set plus the Bus fanning it out
	// (#71) — how `--serve --tui` drives the TUI and the gRPC stream from ONE
	// set of collectors. The model then does not own it: Close leaves the
	// collectors running for whoever started them. Nil (the default) makes the
	// model start and own its own feed, exactly as before.
	Feed *collector.Feed
}

// ─── Bubbletea messages ──────────────────────────────────────────────────────

type TickMsg time.Time
type FDMsg []collector.FDEntry
type FDLimitMsg collector.FDLimit
type CpuMsg collector.CpuSample
type ThreadsMsg []collector.ThreadInfo
type MemMsg collector.MemStats
type HeapMsg collector.HeapStats

// CPUProfileMsg carries one window of per-function CPU attribution (#125).
// Separate from CpuMsg on purpose: one is exact scheduler-accounted time, the
// other an estimate from samples, and the panel presents them as such.
type CPUProfileMsg collector.CPUProfile

// NetThroughputMsg carries the target's network volume and rate (#128).
type NetThroughputMsg collector.NetThroughputSample
type IOWaitMsg collector.IOWaitSample
type IOThroughputMsg collector.IOThroughputSample
type TimelineMsg collector.TimelineEvent

// ProbeChangeMsg is a probe changing state mid-capture: detached by its
// budget (#154), or failed by the filter check (#199).
type ProbeChangeMsg collector.ProbeChange
type FDEventMsg collector.FDEvent
type SyscallsMsg []collector.SyscallEvent
type IOEBPFMsg collector.IOEBPFSnapshot
type FSEventMsg collector.FSEvent
type NetMsg []collector.NetConn
type NetErrorMsg collector.NetError
type SignalMsg collector.SignalEvent
type TLSPayloadMsg collector.TLSPayload
type TLSClassificationMsg collector.TLSClassification
type ProcContextMsg collector.ProcContext
type ProcLifecycleMsg collector.ProcLifecycleEvent
type SecurityMsg collector.SecurityEvent
type LockGraphMsg []collector.LockEntry

// WaitsMsg is the threads blocked right now (#244); OffCPUMsg the cumulative
// totals of where asleep time went (#228).
type WaitsMsg collector.Waits
type OffCPUMsg collector.OffCPU

// HostMsg is the machine and the target's cgroup (#153, #151, #273);
// RunqLatencyMsg the waits for a CPU; the other two a runtime's own stops
// (#175, #189). All but the first are cumulative.
type HostMsg collector.HostSample
type RunqLatencyMsg collector.RunqLatency
type GoPausesMsg collector.GoPauses
type JVMPausesMsg collector.JVMPauses

// CaptureCostMsg is what the probes cost the target (#154), LifecycleLostMsg
// what the lifecycle probe could not record (#226).
type CaptureCostMsg collector.CaptureCost
type LifecycleLostMsg collector.LifecycleLost

// DNSMsg is what became of the queries on port 53 (#237), ResolverMsg the calls
// that asked for a name (#217). Both cumulative.
type DNSMsg collector.DNS
type ResolverMsg collector.Resolver

// PacketDropsMsg is the target's packets that the kernel threw away (#232).
type PacketDropsMsg collector.PacketDrops

// CPUDemandMsg is the CPU used in each enforcement period (#223).
type CPUDemandMsg collector.CPUDemand

// DBClientsMsg is how long the target's databases take to answer (#230).
type DBClientsMsg collector.DBClients

// DBStatementsMsg is the statements the target, a database server, runs (#213).
type DBStatementsMsg collector.DBStatements

// TLSHandshakesMsg is how the target negotiates TLS, TLSVerificationMsg whether
// its clients verify the certificate (#215). Both cumulative.
type TLSHandshakesMsg collector.TLSHandshakes
type TLSVerificationMsg collector.TLSVerification

// ModulesMsg is the files mapped executable (#290), ConfigReadsMsg the mounted
// config files the target opened (#245). Each is the whole of it.
type ModulesMsg collector.LoadedModules
type ConfigReadsMsg collector.ConfigReads

// exportTickMsg fires periodically when continuous export is ON.
type exportTickMsg time.Time

// clearToastMsg clears the temporary toast/status from the statusbar after N seconds.
type clearToastMsg struct{}

// ─── Model ───────────────────────────────────────────────────────────────────

type Model struct {
	cfg Config

	// Identification
	ProcessName string
	Runtime     string
	// StartedAt is when this TUI started, not the target: the export's
	// uptime_ms. The header's uptime is the target's (ProcCtx.StartTime).
	StartedAt time.Time

	// Collected data
	CPUHistory []float64
	NetTxHist  []float64 // network throughput trend, bytes/s (#128)
	NetRxHist  []float64
	// NetThroughput is the last published sample: monotonic byte totals plus
	// the current rate (#128). Kept because the TOTALS are the diffable part
	// and cannot be recovered from the rate histories the panel draws.
	NetThroughput collector.NetThroughputSample
	SyscallCounts map[string]uint64
	SyscallLatNs  map[string]uint64 // latency summed over the same calls (#139); a missing name was not timed, which is not fast
	// SyscallRows is the last reading as published, for what the two maps do
	// not carry: the calls that failed (#242) and the split by class of fd
	// (#176). nil: no source counted failures, which is not "none failed".
	SyscallRows    []collector.SyscallEvent
	NetConns       []collector.NetConn
	NetErrors      []collector.NetError // eBPF RST/retransmit anomalies (#56), newest-first
	MemStats       collector.MemStats
	HeapStats      collector.HeapStats // eBPF malloc/free pairing (#53); empty without eBPF
	CPUSites       cpuSiteWindow       // rolling window of CPU attribution profiles (#125)
	HeapLiveHist   []float64           // live-heap bytes history for the F1 sparkline
	Threads        []collector.ThreadInfo
	IOStats        collector.IOStats
	FSEvents       []collector.FSEvent // eBPF fs semantics (#57): denials/deletes/renames, newest-first
	IOReadHist     []float64
	IOWriteHist    []float64
	FDs            []collector.FDEntry
	FDLimit        *collector.FDLimit // the target's RLIMIT_NOFILE; nil while unknown (macOS, unreadable)
	FDCountHistory []float64
	FDEvents       []collector.FDEvent
	Timeline       []collector.TimelineEvent
	Signals        []collector.SignalEvent        // eBPF signals delivered to the target (#58), newest-first
	TLSPayloads    []collector.TLSPayload         // eBPF TLS payloads (#55), newest-first; stream/export-only, no live panel
	TLSClassified  *collector.TLSClassification   // --tls-classify's latest reading (#216); export-only, no live panel
	ProcCtx        collector.ProcContext          // /proc namespace/cgroup/identity context (#60); zero value until first sample (or on macOS)
	ProcEvents     []collector.ProcLifecycleEvent // eBPF exec lineage (#60): fork/exec/exit, newest-first
	SecurityEvents []collector.SecurityEvent      // eBPF security (#59): exec-maps + LSM denials, newest-first
	LockGraph      []collector.LockEntry
	Waits          *collector.Waits  // the last snapshot of blocked threads (#244); nil: none taken
	OffCPU         *collector.OffCPU // the last cumulative reading (#228), for the export; nil: none taken
	OffCPUWin      offCPUWindow      // its recent steps, for F4

	// What held the target back (#329, #330), as the last readings of each:
	// held.go turns them into the CPU panel's lines.
	HostTrail    trail[collector.HostSample]
	PaceFirstNs  float64 // the session's first pace; 0: none measured yet
	RunqTrail    trail[collector.PauseHistogram]
	GoTrail      trail[collector.PauseHistogram]
	JVMSafeTrail trail[collector.PauseHistogram]
	JVMGCTrail   trail[collector.PauseHistogram]
	JVMSeen      bool // a reading came; the next two are lanes it had not
	JVMSafeOff   bool
	JVMGCOff     bool

	// What the capture costs, and what its probes lost (#334): cost.go.
	Cost          captureCost
	IOLost        collector.IORingLost
	LifecycleLost collector.LifecycleLost

	// F3's table by peer (#328), and whether it is the one shown.
	PeerTrail trail[peerReading]
	showPeers bool

	// F8 (#331): view_dns.go.
	DNSTrail    trail[collector.DNS]
	Resolver    *collector.Resolver    // nil: no reading yet
	PacketDrops *collector.PacketDrops // nil: no reading yet
	CPUDemand   *collector.CPUDemand   // nil: no reading yet
	DBClients   *collector.DBClients   // nil: no reading yet
	DBStmts     *collector.DBStatements

	// F8's other half (#332): view_tls.go.
	TLSTrail  trail[collector.TLSHandshakes]
	TLSVerify *collector.TLSVerification // nil: no reading yet
	showTLS   bool

	// F6's other half (#333): view_files.go. nil: no reading yet.
	Modules   *collector.LoadedModules
	Configs   *collector.ConfigReads
	showFiles bool

	// UI state
	ActiveTab int
	FDFilter  string
	Paused    bool
	Width     int
	Height    int

	// Toast: temporary message in the statusbar (e.g. "snapshot saved to /tmp/xxx").
	// Empty when no toast is active. clearToastMsg clears it after 2s.
	toast string

	// Continuous export ('e' key or --export flag):
	// when exportFile != nil, exportTickMsg schedules the next JSONL write.
	exportFile *os.File

	// Filter: substring applied to view lists (FD/threads/syscalls).
	// inputMode is InputModeFilter while the user is typing — inputBuf
	// is what's being composed. On Enter, becomes filter; on Esc, discarded.
	filter    string
	inputMode InputMode
	inputBuf  string

	// showHelp: when true, View() renders an overlay with keybindings over
	// the content. Closed by `?`, `esc` or `q`. Arrows/PgUp/PgDn scroll
	// when the overlay doesn't fit in the available height.
	showHelp   bool
	helpScroll int

	// Collectors: the source-priority selection + lifecycle lives in
	// collector.Set, shared with the headless gRPC server (#51). Never nil
	// after NewModel — an empty Set (PID <= 0) leaves every Mock* true.
	collectors *collector.Set

	// The model is one consumer of the collector bus (#71), never a direct
	// reader of a collector channel: a collector hands out a single shared
	// channel, so reading one directly would steal events from the gRPC stream
	// and the JSONL export. busSub is its bounded queue — falling behind drops
	// values (counted) instead of stalling the collectors.
	//
	// ownsFeed says whether Close stops the collectors: false when the feed was
	// handed in (--serve --tui), true when the model started it.
	feed     *collector.Feed
	busSub   *collector.Subscription
	ownsFeed bool
	stopFeed context.CancelFunc

	// Simulation
	rng                *rand.Rand
	tickN              int
	usingMockFDs       bool
	usingMockCPU       bool
	usingMockThreads   bool
	usingMockMem       bool
	usingMockIOWait    bool
	ioWaitOff          string // why the iowait lane did not start (#204)
	usingMockIOThrough bool
	// ioSyscalls says the throughput source measured the syscall layer
	// (IOThroughputSample.SyscallCounts): false until its first sample, and
	// always on macOS.
	ioSyscalls        bool
	usingMockSyscalls bool
	usingMockIOFiles  bool
	usingMockNet      bool
	lastSimAt         time.Time

	// demo: nothing real is attached, so every panel is simulated. With a real
	// target nothing is: a subsystem with no source shows why (noSource). The
	// simulation used to run per subsystem beside real collectors, and its
	// timeline and fd events never stopped, so invented paths sat between real
	// events in the stream and in the export (#149).
	demo bool

	// probes is the Set's probe set by name, from startup and kept current by
	// ProbeChangeMsg: why each subsystem that has no source has none.
	// noSource reads its reasons from here.
	probes map[string]collector.ProbeStatus

	// Sources: indicate where the real data came from ("eBPF" | "/proc" | "" for mock).
	// Shown in the help overlay (?) for debugging and visibility.
	cpuSource       string
	syscallsSource  string
	ioFilesSource   string
	netSource       string
	threadsSource   string
	memSource       string
	heapSource      string
	cpuProfSource   string
	offCPUSource    string
	dnsSource       string
	resolverSource  string
	dropsSource     string
	cpuDemandSource string
	dbSource        string
	dbClientSource  string
	tlsMetaSource   string
	tlsVerifySource string
	waitsSource     string
	locksSource     string
	signalsSource   string
	tlsSource       string
	contextSource   string
	lifecycleSource string
	securitySource  string
	modulesSource   string

	// Stable caches to avoid visual reordering between ticks.
	// topSyscallNames is recomputed every `topRefreshInterval`; between refreshes
	// we render the same list (alphabetically sorted) with updated counts.
	topSyscallNames []string
	topFilesPaths   []string
	lastTopRefresh  time.Time

	// IO maxima with slow decay — avoids rescaling sparklines every tick.
	ioMaxRead  float64
	netMaxTx   float64
	netMaxRx   float64
	ioMaxWrite float64

	// render memoizes the last frame so View() stays cheap on the high-rate
	// collector messages. See renderState.
	render *renderState
}

// renderState memoizes rendered frames for the FPS-bounded render loop.
// bubbletea calls View() once per message (its eventLoop does
// `renderer.write(model.View())` after every Update), so without this the full
// lipgloss layout is rebuilt on every collector publish (~20+/s) even though
// the terminal only repaints at the framerate. It is a pointer field so the
// value-copied Model shares one cache across Update/View calls: data messages
// just mutate state (commit stays false → View returns the cached frame), while
// the FPS TickMsg, key presses and resizes set commit=true to force a fresh
// render. Worst-case staleness of a data update is one frame (1/FPS).
type renderState struct {
	frame  string // last fully-rendered frame
	commit bool   // when true, View() rebuilds; otherwise it returns `frame`
}

// ─── Construction ────────────────────────────────────────────────────────────

func NewModel(cfg Config) Model {
	m := Model{
		cfg:         cfg,
		ProcessName: printable(detectProcessName(cfg.PID)),
		// Runtime is the inspected process's language/runtime badge, best-effort
		// detected from the executable (Go build info / interpreter basename).
		// Empty when unknown — the header omits the badge rather than guess.
		Runtime:       printable(detectRuntime(cfg.PID)), // the target's file says it
		StartedAt:     time.Now(),
		ActiveTab:     TabOverview,
		FDFilter:      "all",
		SyscallCounts: make(map[string]uint64),
		SyscallLatNs:  make(map[string]uint64),
		rng:           rand.New(rand.NewSource(time.Now().UnixNano())),
		render:        &renderState{},
		Timeline:      make([]collector.TimelineEvent, 0, 120),
		FDEvents:      make([]collector.FDEvent, 0, historyLen),
	}

	// Source-priority selection + collector lifecycle live in collector.Set,
	// shared with the headless gRPC server (#51) so the wiring isn't
	// duplicated. PID <= 0 yields an empty Set: every Mock* stays true and the
	// model simulates everything. eBPF start failures are logged to stderr by
	// the Set (before the alt-screen) and fall back to /proc where possible.
	//
	// A caller can hand in a feed it already started (--serve --tui, #71); the
	// model then shares those collectors instead of starting a second set that
	// would fight the first for the same eBPF programs.
	if cfg.Feed != nil {
		m.feed = cfg.Feed
	} else {
		ctx, cancel := context.WithCancel(context.Background())
		m.stopFeed = cancel
		m.ownsFeed = true
		m.feed = collector.StartFeed(ctx, collector.SetConfig{
			PID: cfg.PID, NoEBPF: cfg.NoEBPF, TLS: cfg.TLS, TLSMaxBytes: cfg.TLSMaxBytes, TLSClassify: cfg.TLSClassify,
			Disable: cfg.Disable, HeapSampleBytes: cfg.HeapSampleBytes, OverheadBudgetPct: cfg.OverheadBudgetPct, DBPeers: cfg.DBPeers, DB: cfg.DB, DBBudgetPct: cfg.DBBudgetPct,
			CPUProfHz: cfg.CPUProfHz,
			Symbols:   cfg.Symbols,
		})
	}
	m.collectors = m.feed.Set
	m.busSub = m.feed.Bus.Subscribe(busQueue)

	// Mirror the Set's source labels + mock state into the model fields the
	// help overlay (?) reads. Source "" means no real source started → mock.
	m.cpuSource = m.collectors.Sources.CPU
	m.threadsSource = m.collectors.Sources.Threads
	m.memSource = m.collectors.Sources.Mem
	m.heapSource = m.collectors.Sources.Heap
	m.cpuProfSource = m.collectors.Sources.CPUProf
	m.offCPUSource = m.collectors.Sources.OffCPU
	m.dnsSource = m.collectors.Sources.DNS
	m.resolverSource = m.collectors.Sources.Resolver
	m.dropsSource = m.collectors.Sources.Drops
	m.cpuDemandSource = m.collectors.Sources.CPUDemand
	m.dbClientSource = m.collectors.Sources.DBClient
	m.dbSource = m.collectors.Sources.DB
	m.tlsMetaSource = m.collectors.Sources.TLSMeta
	m.tlsVerifySource = m.collectors.Sources.TLSVerify
	m.waitsSource = m.collectors.Sources.Waits
	m.syscallsSource = m.collectors.Sources.Syscalls
	m.ioFilesSource = m.collectors.Sources.IOFiles
	m.netSource = m.collectors.Sources.Net
	m.locksSource = m.collectors.Sources.Locks
	m.signalsSource = m.collectors.Sources.Signals
	m.tlsSource = m.collectors.Sources.TLS
	m.contextSource = m.collectors.Sources.Context
	m.lifecycleSource = m.collectors.Sources.Lifecycle
	m.securitySource = m.collectors.Sources.Security
	m.modulesSource = m.collectors.Sources.Modules

	m.usingMockFDs = m.collectors.MockFDs()
	m.usingMockCPU = m.collectors.MockCPU()
	m.usingMockThreads = m.collectors.MockThreads()
	m.usingMockMem = m.collectors.MockMem()
	m.usingMockIOWait = m.collectors.MockIOWait()
	m.ioWaitOff = m.collectors.IOWaitOff()
	m.usingMockIOThrough = m.collectors.MockIOThroughput()
	m.usingMockSyscalls = m.collectors.MockSyscalls()
	m.usingMockIOFiles = m.collectors.MockIOFiles()
	m.usingMockNet = m.collectors.MockNet()
	m.demo = len(m.collectors.Collectors()) == 0
	m.probes = make(map[string]collector.ProbeStatus)
	for _, st := range m.collectors.Probes() {
		m.probes[st.Name] = printableValue(st).(collector.ProbeStatus)
	}
	if m.demo {
		m.seedMockData()
	}

	// --export: open the JSONL file right away. If it fails, just warn
	// (doesn't block launch — user can still use the TUI normally).
	if cfg.Export {
		if f, err := openExportFile(); err == nil {
			m.exportFile = f
			m.toast = fmt.Sprintf("✓ export: %s", AbsPath(f.Name()))
		} else {
			fmt.Fprintf(os.Stderr, "warning: --export failed: %v\n", err)
		}
	}

	return m
}

// ─── Init / Update / View ────────────────────────────────────────────────────

func (m Model) Init() tea.Cmd {
	// One consumer for every collector: the bus fans them out (#71), so the
	// model no longer arms a waiter per collector — and no longer competes with
	// the gRPC stream / JSONL export for the same channels.
	cmds := []tea.Cmd{tick(m.cfg.FPS), m.waitBus()}
	if m.exportFile != nil {
		cmds = append(cmds, exportTick())
	}
	if m.toast != "" {
		cmds = append(cmds, clearToastAfter(toastTTL))
	}
	return tea.Batch(cmds...)
}

func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	// Pause stops the DISPLAY, and until now it stopped only the simulation —
	// with real collectors attached, `p` drew a PAUSED badge over a screen that
	// went on changing, which is the one thing a pause must not do.
	//
	// The values are still DRAINED, never left in the bus. The queue is bounded
	// and a consumer that stops reading makes the collector shed its own
	// snapshots (#121); under --serve --tui the gRPC hub shares that bus, so a
	// paused TUI would throttle every subscriber. What pause skips is applying
	// them, so the frame being read stays put and resumes at the present rather
	// than replaying a backlog.
	if bv, ok := msg.(busValueMsg); ok {
		if m.Paused {
			return m, m.waitBus()
		}
		msg = bv.inner
	}

	switch v := msg.(type) {

	case tea.WindowSizeMsg:
		m.Width = v.Width
		m.Height = v.Height
		m.render.commit = true // layout reflow — render now
		return m, nil

	case tea.KeyMsg:
		next, cmd := m.handleKey(v)
		next.render.commit = true // user input — render now for responsiveness
		return next, cmd

	case TickMsg:
		// The FPS heartbeat. This is the ONLY periodic render trigger: data
		// messages (CpuMsg, NetMsg, …) just mutate state and leave the frame
		// cached, so the full lipgloss layout is rebuilt at most FPS times/s
		// instead of once per collector publish. The clock/uptime stay smooth
		// because this fires at FPS; the simulation still only advances every
		// simInterval to avoid the "everything jumping" effect. When the frame
		// is identical, bubbletea detects an empty diff and doesn't repaint.
		if !m.Paused && time.Since(m.lastSimAt) >= simInterval {
			m.tick()
			m.lastSimAt = time.Now()
		}
		m.render.commit = true
		return m, tick(m.cfg.FPS)

	case busClosedMsg:
		// The feed ended (shutdown). Nothing left to consume; the last state
		// stays on screen until the program exits.
		return m, nil

	case FDMsg:
		m.FDs = []collector.FDEntry(v)
		m.usingMockFDs = false
		m.FDCountHistory = appendCapped(m.FDCountHistory, float64(len(m.FDs)), historyLen)
		return m, m.waitBus()

	case FDLimitMsg:
		lim := collector.FDLimit(v)
		m.FDLimit = &lim
		return m, m.waitBus()

	case TimelineMsg:
		m = m.addTimeline(collector.TimelineEvent(v))
		return m, m.waitBus()

	case ProbeChangeMsg:
		m = m.applyProbeChange(collector.ProbeChange(v))
		return m, m.waitBus()

	case FDEventMsg:
		m.FDEvents = append([]collector.FDEvent{collector.FDEvent(v)}, m.FDEvents...)
		if len(m.FDEvents) > 60 {
			m.FDEvents = m.FDEvents[:60]
		}
		return m, m.waitBus()

	case CpuMsg:
		s := collector.CpuSample(v)
		m.CPUHistory = appendCapped(m.CPUHistory, s.UsagePct, historyLen)
		m.usingMockCPU = false
		return m, m.waitBus()

	case ThreadsMsg:
		m.Threads = []collector.ThreadInfo(v)
		m.usingMockThreads = false
		return m, m.waitBus()

	case MemMsg:
		m.MemStats = collector.MemStats(v)
		m.usingMockMem = false
		return m, m.waitBus()

	case CPUProfileMsg:
		m.CPUSites.add(collector.CPUProfile(v))
		return m, m.waitBus()

	case HeapMsg:
		m.HeapStats = collector.HeapStats(v)
		// The sparkline plots whatever the lane measures, matching the
		// headline value beside it (see renderMemHeap): the live set where
		// frees are observable, allocation throughput where they are not.
		trend := float64(m.HeapStats.LiveHeapBytes)
		if !heapLiveShown(m.HeapStats) {
			trend = m.HeapStats.AllocBytesRate
		}
		m.HeapLiveHist = appendCapped(m.HeapLiveHist, trend, historyLen)
		return m, m.waitBus()

	case IOWaitMsg:
		m.IOStats.IOWaitPct = collector.IOWaitSample(v).Pct
		m.usingMockIOWait = false
		return m, m.waitBus()

	case clearToastMsg:
		m.toast = ""
		return m, nil

	case exportTickMsg:
		// Continuous export: writes one JSONL line per tick. If the write fails,
		// closes the file and shows an error toast — doesn't hang the TUI.
		//
		// While paused the model holds readings from whenever the operator
		// pressed `p`, so writing them again would stamp them with the current
		// time and assert measurements that were never taken. A gap in the file
		// is readable; repeated frozen samples look like a process that stopped
		// changing. The tick stays scheduled so export resumes on its own.
		if m.Paused {
			return m, exportTick()
		}
		if m.exportFile != nil {
			if err := writeSnapshotLine(m.exportFile, m); err != nil {
				_ = m.exportFile.Close()
				m.exportFile = nil
				m.toast = fmt.Sprintf("⚠ export: %v", err)
				return m, clearToastAfter(toastTTL)
			}
			return m, exportTick()
		}
		return m, nil

	case SyscallsMsg:
		// Full snapshot of the syscall_count map coming from the eBPF tracer.
		// We overwrite the entire counts: the tracer keeps the per-pid cumulative.
		counts := make(map[string]uint64, len(v))
		lat := make(map[string]uint64, len(v))
		for _, s := range v {
			counts[s.Name] += s.Count
			lat[s.Name] += s.LatencyNs
		}
		m.SyscallCounts, m.SyscallLatNs = counts, lat
		m.SyscallRows = append([]collector.SyscallEvent{}, v...)
		m.usingMockSyscalls = false
		return m, m.waitBus()

	case NetMsg:
		m.NetConns = []collector.NetConn(v)
		m.usingMockNet = false
		return m, m.waitBus()

	case NetThroughputMsg:
		m.NetThroughput = collector.NetThroughputSample(v)
		m = m.applyPeers(m.NetThroughput)
		// Published, not derived (#128). The trend cannot be recovered from
		// NetConns: a connection leaves that list the moment it closes and its
		// bytes leave with it, so a total summed here sawtoothed back to zero
		// every time a transfer finished. Only the collector sees the closed
		// connections.
		m.recordNetThroughput(v.TxBytesPerS, v.RxBytesPerS)
		return m, m.waitBus()

	case NetErrorMsg:
		// Real kernel network error (#56) — record it for the F3 Anomalies
		// panel (newest-first, capped) and surface it in the net timeline feed
		// (F3 events / F7). Only the real eBPF collector emits these.
		ne := collector.NetError(v)
		m.usingMockNet = false
		m.NetErrors = append([]collector.NetError{ne}, m.NetErrors...)
		if len(m.NetErrors) > 40 {
			m.NetErrors = m.NetErrors[:40]
		}
		m.Timeline = append([]collector.TimelineEvent{{
			Timestamp: ne.Timestamp,
			Category:  "net",
			Message:   netErrorMessage(ne),
		}}, m.Timeline...)
		if len(m.Timeline) > 120 {
			m.Timeline = m.Timeline[:120]
		}
		return m, m.waitBus()

	case SignalMsg:
		// Real signal delivered to the target (#58) — record it (newest-first,
		// capped, for export) and surface it in the unified timeline under the
		// "sig" category (F7). Only the real eBPF collector emits these.
		se := collector.SignalEvent(v)
		m.Signals = append([]collector.SignalEvent{se}, m.Signals...)
		if len(m.Signals) > 40 {
			m.Signals = m.Signals[:40]
		}
		m.Timeline = append([]collector.TimelineEvent{{
			Timestamp: se.Timestamp,
			Category:  "sig",
			Message:   signalMessage(se),
		}}, m.Timeline...)
		if len(m.Timeline) > 120 {
			m.Timeline = m.Timeline[:120]
		}
		return m, m.waitBus()

	case TLSPayloadMsg:
		// Real TLS payload (#55). Stream/export-only — there is no live panel
		// (plaintext in an interactive view is a privacy footgun), but we retain
		// a capped, newest-first buffer so `--tls --export` includes it in the
		// snapshot. Plaintext bytes are present only when --tls-bytes was set.
		p := collector.TLSPayload(v)
		m.TLSPayloads = append([]collector.TLSPayload{p}, m.TLSPayloads...)
		if len(m.TLSPayloads) > 40 {
			m.TLSPayloads = m.TLSPayloads[:40]
		}
		return m, m.waitBus()

	case TLSClassificationMsg:
		// --tls-classify's counts (#216): cumulative, so the latest reading
		// is all the export needs.
		c := collector.TLSClassification(v)
		m.TLSClassified = &c
		return m, m.waitBus()

	case ProcContextMsg:
		// Execution/container context refresh (#60). We keep only the latest
		// snapshot — the header shows the container badge; the full context is
		// in the export and the stream. Never simulated.
		m.ProcCtx = collector.ProcContext(v)
		return m, m.waitBus()

	case ProcLifecycleMsg:
		// Real exec-lineage event (#60) — fork/exec/exit in the target's
		// subtree. Record it (newest-first, capped, for export) and surface it
		// in the unified timeline under the "proc" category (F7). Only the real
		// eBPF collector emits these.
		pe := collector.ProcLifecycleEvent(v)
		m.ProcEvents = append([]collector.ProcLifecycleEvent{pe}, m.ProcEvents...)
		if len(m.ProcEvents) > 40 {
			m.ProcEvents = m.ProcEvents[:40]
		}
		m.Timeline = append([]collector.TimelineEvent{{
			Timestamp: pe.Timestamp,
			Category:  "proc",
			Message:   procLifecycleMessage(pe),
		}}, m.Timeline...)
		if len(m.Timeline) > 120 {
			m.Timeline = m.Timeline[:120]
		}
		return m, m.waitBus()

	case SecurityMsg:
		// Real security event (#59) — a runtime PROT_EXEC mapping or an LSM
		// denial. Record it (newest-first, capped, for export) and surface it in
		// the unified timeline under the "sec" category (F7). Only the real eBPF
		// collector emits these.
		sev := collector.SecurityEvent(v)
		m.SecurityEvents = append([]collector.SecurityEvent{sev}, m.SecurityEvents...)
		if len(m.SecurityEvents) > 40 {
			m.SecurityEvents = m.SecurityEvents[:40]
		}
		m.Timeline = append([]collector.TimelineEvent{{
			Timestamp: sev.Timestamp,
			Category:  "sec",
			Message:   securityMessage(sev),
		}}, m.Timeline...)
		if len(m.Timeline) > 120 {
			m.Timeline = m.Timeline[:120]
		}
		return m, m.waitBus()

	case LockGraphMsg:
		m.LockGraph = []collector.LockEntry(v)
		return m, m.waitBus()

	case WaitsMsg:
		w := collector.Waits(v)
		m.Waits = &w
		return m, m.waitBus()

	case OffCPUMsg:
		o := collector.OffCPU(v)
		m.OffCPU = &o
		m.OffCPUWin = m.OffCPUWin.add(o)
		return m, m.waitBus()

	case HostMsg:
		return m.applyHost(collector.HostSample(v)), m.waitBus()

	case RunqLatencyMsg:
		m.RunqTrail = m.RunqTrail.add(v.Timestamp, collector.PauseHistogram{Count: v.Count, SumNs: v.SumNs, Buckets: v.Buckets})
		return m, m.waitBus()

	case GoPausesMsg:
		return m.applyGoPauses(collector.GoPauses(v)), m.waitBus()

	case CaptureCostMsg:
		m.Cost = m.Cost.add(collector.CaptureCost(v))
		return m, m.waitBus()

	case DNSMsg:
		return m.applyDNS(collector.DNS(v)), m.waitBus()

	case ModulesMsg:
		return m.applyModules(collector.LoadedModules(v)), m.waitBus()

	case ConfigReadsMsg:
		return m.applyConfigs(collector.ConfigReads(v)), m.waitBus()

	case TLSHandshakesMsg:
		m.TLSTrail = m.TLSTrail.add(v.Timestamp, collector.TLSHandshakes(v))
		return m, m.waitBus()

	case TLSVerificationMsg:
		t := collector.TLSVerification(v)
		m.TLSVerify = &t
		return m, m.waitBus()

	case CPUDemandMsg:
		d := collector.CPUDemand(v)
		m.CPUDemand = &d
		return m, m.waitBus()

	case PacketDropsMsg:
		d := collector.PacketDrops(v)
		m.PacketDrops = &d
		return m, m.waitBus()

	case DBStatementsMsg:
		d := collector.DBStatements(v)
		m.DBStmts = &d
		return m, m.waitBus()

	case DBClientsMsg:
		d := collector.DBClients(v)
		m.DBClients = &d
		return m, m.waitBus()

	case ResolverMsg:
		r := collector.Resolver(v)
		m.Resolver = &r
		return m, m.waitBus()

	case LifecycleLostMsg:
		m.LifecycleLost = collector.LifecycleLost(v)
		return m, m.waitBus()

	case JVMPausesMsg:
		return m.applyJVMPauses(collector.JVMPauses(v)), m.waitBus()

	case IOEBPFMsg:
		s := collector.IOEBPFSnapshot(v)
		m.IOStats.TopFiles, m.IOLost = s.TopFiles, s.RingLost
		// Buckets now come from the current window (read+write counts of this interval).
		// We merge with existing labels to preserve order.
		if len(s.Buckets) == len(m.IOStats.LatencyBuckets) {
			for i, b := range s.Buckets {
				m.IOStats.LatencyBuckets[i].Read = b.Read
				m.IOStats.LatencyBuckets[i].Write = b.Write
			}
		} else if len(s.Buckets) > 0 {
			m.IOStats.LatencyBuckets = s.Buckets
		}
		m.usingMockIOFiles = false
		return m, m.waitBus()

	case FSEventMsg:
		// Real kernel filesystem event (#57) — record it for the F5 Anomalies
		// panel (denials, newest-first, capped) and surface every fs event in
		// the I/O timeline feed (F5 events / F7). Only the real eBPF io collector
		// emits these, so a fs event also proves the io-files source is real.
		fe := collector.FSEvent(v)
		m.usingMockIOFiles = false
		m.FSEvents = append([]collector.FSEvent{fe}, m.FSEvents...)
		if len(m.FSEvents) > 40 {
			m.FSEvents = m.FSEvents[:40]
		}
		m.Timeline = append([]collector.TimelineEvent{{
			Timestamp: fe.Timestamp,
			Category:  "io",
			Message:   fsEventMessage(fe),
		}}, m.Timeline...)
		if len(m.Timeline) > 120 {
			m.Timeline = m.Timeline[:120]
		}
		return m, m.waitBus()

	case IOThroughputMsg:
		s := collector.IOThroughputSample(v)
		m.IOStats.ReadBytesPerS = s.ReadBytesPerS
		m.IOStats.WriteBytesPerS = s.WriteBytesPerS
		m.IOStats.ReadOps = s.ReadOps
		m.IOStats.WriteOps = s.WriteOps
		m.IOStats.ReadBytes = s.ReadBytes
		m.IOStats.WriteBytes = s.WriteBytes
		m.IOStats.DiskReadBytes = s.DiskReadBytes
		m.IOStats.DiskWriteBytes = s.DiskWriteBytes
		m.ioSyscalls = s.SyscallCounts
		m.IOReadHist = appendCapped(m.IOReadHist, s.ReadBytesPerS, historyLen)
		m.IOWriteHist = appendCapped(m.IOWriteHist, s.WriteBytesPerS, historyLen)
		m.ioMaxRead = math.Max(m.ioMaxRead*0.97, s.ReadBytesPerS)
		m.ioMaxWrite = math.Max(m.ioMaxWrite*0.97, s.WriteBytesPerS)
		if m.ioMaxRead < 100*1024 {
			m.ioMaxRead = 100 * 1024
		}
		if m.ioMaxWrite < 100*1024 {
			m.ioMaxWrite = 100 * 1024
		}
		m.usingMockIOThrough = false
		return m, m.waitBus()
	}
	return m, nil
}

// historyLen is how many readings each sparkline series keeps.
//
// 240 and not 60 because a braille cell now carries two samples, so a chart w
// columns wide draws the last 2w readings: at the old 60 a wide panel ran out
// of history and drew into half its own width. At roughly one reading a second
// this is four minutes of trend, in the same space that used to hold one.
const historyLen = 240

func (m Model) View() string {
	// Frame memoization: bubbletea calls View() once per message, but only the
	// FPS TickMsg, key presses and resizes ask for a fresh render (commit). On
	// the high-rate collector messages commit stays false, so we return the
	// last frame and skip the entire lipgloss layout (StringWidth, color
	// conversion, ~MBs of allocation). See renderState.
	if m.render != nil && !m.render.commit && m.render.frame != "" {
		return m.render.frame
	}

	out := m.renderFrame()

	if m.render != nil {
		m.render.frame = out
		m.render.commit = false
	}
	return out
}

// renderFrame builds the full frame from the current state. Pure (no caching);
// View() owns the memoization.
func (m Model) renderFrame() string {
	if m.Width == 0 || m.Height == 0 {
		return "starting..."
	}

	// Decided before any chrome exists. A view only learns the CONTENT area, so
	// a view-level check happens after the header, tab bar and status bar have
	// already been drawn into a terminal that cannot hold them.
	if tooSmall(m.Width, m.Height) {
		return renderTooSmall(m.Width, m.Height)
	}

	header := renderHeader(m)
	tabbar := renderTabBar(m)

	// Statusbar is replaced by the input box when inputMode == filter
	var statusbar string
	if m.inputMode == InputModeFilter {
		statusbar = renderFilterInput(m, m.Width)
	} else {
		statusbar = renderStatusBar(m)
	}

	chromeH := lipgloss.Height(header) + lipgloss.Height(tabbar) + lipgloss.Height(statusbar)
	contentH := m.Height - chromeH
	if contentH < 4 {
		contentH = 4
	}
	contentW := m.Width

	// Help overlay takes priority over the view content
	if m.showHelp {
		overlay := renderHelpOverlayWithStatus(m, contentW, contentH)
		return header + "\n" + tabbar + "\n" + overlay + "\n" + statusbar
	}

	var content string
	switch m.ActiveTab {
	case TabSyscalls:
		content = renderSyscallsView(m, contentW, contentH)
	case TabNetwork:
		content = renderNetworkView(m, contentW, contentH)
	case TabThreads:
		content = renderThreadsView(m, contentW, contentH)
	case TabIO:
		content = renderIOView(m, contentW, contentH)
	case TabFD:
		if m.showFiles {
			content = renderFilesView(m, contentW, contentH)
		} else {
			content = renderFDView(m, contentW, contentH)
		}
	case TabTimeline:
		content = renderTimelineView(m, contentW, contentH)
	case TabDNS:
		if m.showTLS {
			content = renderTLSView(m, contentW, contentH)
		} else {
			content = renderDNSView(m, contentW, contentH)
		}
	default:
		content = renderOverviewView(m, contentW, contentH)
	}

	// Ensures exact height for the content (lipgloss will truncate if it exceeds)
	contentBox := lipgloss.NewStyle().
		Width(contentW).
		Height(contentH).
		MaxHeight(contentH).
		Background(ColorBG).
		Render(content)

	return header + "\n" + tabbar + "\n" + contentBox + "\n" + statusbar
}

// recordNetThroughput appends one tx/rx reading and rescales the chart.
//
// The maximum decays rather than tracking the window's peak exactly, for the
// same reason the I/O panel's does: a single burst would otherwise rescale the
// whole chart and flatten everything around it, and then un-flatten it a
// second later. The floor keeps an idle link from drawing its own noise as a
// full-height chart.
func (m *Model) recordNetThroughput(tx, rx float64) {
	m.NetTxHist = appendCapped(m.NetTxHist, tx, historyLen)
	m.NetRxHist = appendCapped(m.NetRxHist, rx, historyLen)

	const decayPerTick = 0.97
	const floorBytesPerSec = 10 * 1024
	m.netMaxTx = math.Max(m.netMaxTx*decayPerTick, tx)
	m.netMaxRx = math.Max(m.netMaxRx*decayPerTick, rx)
	if m.netMaxTx < floorBytesPerSec {
		m.netMaxTx = floorBytesPerSec
	}
	if m.netMaxRx < floorBytesPerSec {
		m.netMaxRx = floorBytesPerSec
	}
}

// ─── Simulation ──────────────────────────────────────────────────────────────

var simSyscalls = []string{
	"epoll_wait", "read", "write", "futex", "recvmsg", "sendmsg",
	"openat", "close", "mmap", "munmap", "brk", "nanosleep",
	"stat", "fstat", "poll", "select", "clock_gettime", "getpid",
}

var simTimelineMessages = map[string][]string{
	"syscall": {
		"openat /etc/config.json",
		"read fd=7 (socket)",
		"write fd=1 (stdout)",
		"futex WAIT mutex-A",
	},
	"net": {
		"TCP SYN → 10.0.1.5:5432",
		"recv 4096B from :5432",
		"send 128B to :443",
	},
	"mem": {
		"mmap 4096B ANON",
		"page fault addr=0x7fff…",
		"brk +8192B",
	},
	"cpu": {
		"preempted after 12ms",
		"migrated core 2→5",
		"voluntary yield",
	},
	"lock": {
		"mutex-A acquired thr=1",
		"mutex-A released",
		"RWlock read thr=3",
	},
	"io": {
		"read /data/db/index.db 4096B 0.8ms",
		"write /var/log/app/api.log 512B",
		"fsync /data/db/wal.db-shm 18ms ⚠",
		"stat /proc/self/status ×12 (polling?)",
	},
	"fd": {
		"openat → fd=15 /tmp/tmpXXXX",
		"close fd=11",
		"dup2 fd=4 → fd=16",
		"fcntl fd=6 O_NONBLOCK",
		"read fd=4 2048B (db)",
		"write fd=7 512B (log)",
	},
}

var simCategories = []string{"syscall", "net", "mem", "cpu", "lock", "io", "fd"}

// simSyscallRows is the demo's failed calls.
func simSyscallRows(now time.Time) []collector.SyscallEvent {
	fail := func(errno, class string, nonblock bool, v collector.ErrorExpectation, n uint64, ago time.Duration, net string) collector.SyscallFailure {
		return collector.SyscallFailure{ErrnoName: errno, Class: class, Nonblock: nonblock, Verdict: v,
			Count: n, Last: now.Add(-ago), NetworkKind: net}
	}
	row := func(name string, fails ...collector.SyscallFailure) collector.SyscallEvent {
		e := collector.SyscallEvent{Name: name, Failures: fails}
		for _, f := range fails {
			e.Errors += f.Count
		}
		e.Count = e.Errors
		return e
	}
	return []collector.SyscallEvent{
		row("read", fail("EAGAIN", "socket", true, collector.ErrorExpected, 41, time.Second, "")),
		row("openat", fail("ENOENT", "unclassified", false, collector.ErrorUndetermined, 6, 4*time.Second, "")),
		row("sendmsg", fail("ECONNRESET", "socket", false, collector.ErrorUnexpected, 3, 9*time.Second, "reset")),
	}
}

// simWaits is the demo's blocked threads: worker-1 behind the lock main holds,
// a request with no reply, and two threads shaped like idle.
func simWaits(now time.Time) *collector.Waits {
	frame := func(fn, file string, line int) []collector.WaitFrame {
		return []collector.WaitFrame{{Func: fn, File: file, Line: line, Module: "app"}}
	}
	peer := collector.WaitSocket{FD: 4, Remote: "10.0.1.5:5432", State: "ESTABLISHED", AgesKnown: true, UnsentBytes: 48 << 10}
	return &collector.Waits{
		Timestamp: now, ThresholdNs: 5e9, Threads: 5, BlockedTotal: 3,
		Blocked: []collector.BlockedThread{
			{TID: 5, Name: "http-pool", WaitedNs: 192e9, SinceAttach: true, Kind: collector.WaitKindPoll, Syscall: "epoll_wait"},
			{TID: 4, Name: "gc", WaitedNs: 48e9, Kind: collector.WaitKindSleep, Syscall: "nanosleep"},
			{TID: 2, Name: "worker-1", WaitedNs: 12.4e9, Kind: collector.WaitKindLock, Syscall: "futex", LockID: 1, Stack: frame("pool_acquire", "pool.c", 88)},
		},
		Locks: []collector.WaitLock{{ID: 1, Flavor: collector.LockFlavorMutex, OwnerTID: 1, Waiters: []int{2}}}, LocksTotal: 1,
		Roots:   []collector.RootWait{{TID: 1, Name: "main", Running: true, Behind: 1}},
		Pending: []collector.PendingConnection{{Kind: collector.PendingSentWithoutReply, WaitedNs: 7.1e9, Socket: peer}}, PendingTotal: 1,
		Coverage: collector.WaitsCoverage{MemoryReadable: true, SocketsRead: true},
	}
}

// simOffCPU adds the demo's off-CPU reading for at: totals that grow with time.
func (m *Model) simOffCPU(at time.Time) {
	up := at.Sub(m.StartedAt).Seconds() + 60
	o := collector.OffCPU{Timestamp: at, Threads: 5}
	for _, s := range []struct {
		reason    collector.OffCPUReason
		call, fd  string
		fn, file  string
		line      int
		perS, len float64 // asleep per second of wall time, and one wait's length
	}{
		{collector.OffCPUPoll, "epoll_wait", "", "", "", 0, 1.0, 0.2},
		{collector.OffCPULock, "futex", "", "", "", 0, 0.9, 0.01},
		{collector.OffCPUSleep, "nanosleep", "", "gc_run", "gc.c", 41, 0.8, 0.1},
		{collector.OffCPUNet, "read", "socket", "db_query", "db.c", 212, 0.5, 0.042},
		{collector.OffCPUDisk, "fsync", "", "wal_sync", "wal.c", 97, 0.1, 0.018},
	} {
		n, ns := uint64(up*s.perS/s.len), uint64(up*s.perS*1e9)
		o.Reasons = append(o.Reasons, collector.OffCPUReasonStat{Reason: s.reason, Count: n, SumNs: ns})
		if s.reason != collector.OffCPULock {
			o.Sites = append(o.Sites, collector.OffCPUSite{Reason: s.reason, Syscall: s.call, FDClass: s.fd,
				Func: s.fn, File: s.file, Line: s.line, Count: n, SumNs: ns})
		}
	}
	o.TotalSites = len(o.Sites)
	m.OffCPU, m.OffCPUWin = &o, m.OffCPUWin.add(o)
}

// simHost adds the demo's reading of what held it back, for at: a limit of half
// a CPU that throttles it, and a Go runtime that collects twice a second.
func (m *Model) simHost(at time.Time) {
	up := at.Sub(m.StartedAt).Seconds() + 60
	*m = m.applyHost(collector.HostSample{
		Timestamp: at, StealKnown: true, StealPct: 0.2,
		Limits:     collector.CgroupLimits{Cgroup: "/app.slice", CPUMax: "50000 100000", MemoryMax: "536870912"},
		Throttling: &collector.CPUThrottling{NrPeriods: uint64(up * 10), NrThrottled: uint64(up * 3), ThrottledUsec: uint64(up * 84e3)},
		Pressure:   collector.CgroupPressure{CPU: &collector.Pressure{Some: collector.PressureStall{Avg10: 12}}},
		Pace:       &collector.HostPace{LoopNsMedian: 16450, CPUsMeasured: 8, CPUsEligible: 8},
	})
	m.Cost = m.Cost.add(collector.CaptureCost{Timestamp: at, PtopKnown: true, PtopCPUPct: 2.1,
		Probes: []collector.ProbeCost{{Probe: collector.SubsystemHeap, EstimatePct: 0.2, TargetSharePct: 0.6, TargetShareKnown: true}}})
	m.simPeers(at, up)
	m.simDNS(at, up)
	m.simTLS(at, up)
	m.simFiles(at)
	n := uint64(up * 2)
	*m = m.applyGoPauses(collector.GoPauses{Timestamp: at, Count: n, SumNs: n * 90e3, Buckets: []uint64{0, 0, 0, 0, 0, 0, n, 0}})
}

// simPeers adds the demo's two peers: a database whose connections are kept and
// whose window shuts, and an API the target opens a connection per request to.
func (m *Model) simPeers(at time.Time, up float64) {
	n, calls := uint64(up*40), uint64(up*6)
	db := collector.PeerHealth{Peer: "10.0.1.5", Origin: collector.ConnOriginConnected, Opened: 1, RTTSamples: n, RwndTicks: uint64(up * 9),
		Names: []string{"db.internal"}, TotalNames: 1}
	db.RTT[9] = n
	api := collector.PeerHealth{Peer: "203.0.113.7", Origin: collector.ConnOriginConnected, Opened: calls, Closed: calls, RTTSamples: calls,
		Names: []string{"api.example.com", "cdn.example.com"}, TotalNames: 2}
	api.RTT[13], api.Connect[13], api.Lifetime[15], api.Requests[1] = calls, calls, calls, calls
	m.NetThroughput = collector.NetThroughputSample{Timestamp: at, TickNs: 4e6, PeerHealth: []collector.PeerHealth{db, api},
		AcceptPorts: []collector.AcceptPort{{Port: 443, Accepted: uint64(up * 3)}}}
	*m = m.applyPeers(m.NetThroughput)
}

// seedMockData fills every panel for the demo, so it does not start empty. It
// runs only when nothing real is attached (Model.demo): with a real target a
// subsystem that has no source shows why instead of invented data (#149).
func (m *Model) seedMockData() {
	r := m.rng

	// CPU history
	m.CPUHistory = make([]float64, historyLen)
	for i := range m.CPUHistory {
		m.CPUHistory[i] = 5 + r.Float64()*30
	}

	// Syscalls
	for _, name := range simSyscalls {
		m.SyscallCounts[name] = uint64(r.Intn(200))
	}
	m.SyscallRows = simSyscallRows(time.Now())
	for _, row := range m.SyscallRows {
		m.SyscallCounts[row.Name] += row.Count
	}

	// Net
	m.NetConns = []collector.NetConn{
		{FD: 4, Type: "TCP", Remote: "10.0.1.5:5432", State: "WAIT", Dir: "→", Origin: collector.ConnOriginConnected, LatencyMs: 42, RTTMeasured: true, TxBytes: 12000, RxBytes: 88000,
			NetWindows: collector.NetWindows{WindowsRead: true, RecvWindow: 65536, UnsentBytes: 48 << 10, SendWaitMs: 2300, SendWaiting: true}},
		{FD: 3, Type: "TCP", Remote: "10.0.0.1:443", State: "ESTABLISHED", Dir: "↔", Origin: collector.ConnOriginAccepted, LatencyMs: 8, RTTMeasured: true, TxBytes: 480000, RxBytes: 500000,
			NetWindows: collector.NetWindows{WindowsRead: true, RecvWindow: 65536, SendWindow: 65536}},
		{FD: 5, Type: "UNIX", Remote: "/var/run/docker.sock", State: "ESTABLISHED", Dir: "→", LatencyMs: 1, RTTMeasured: true, TxBytes: 22000, RxBytes: 22000},
	}

	// Memory
	m.MemStats = collector.MemStats{
		RSSBytes:   148 * (1 << 20),
		AnonBytes:  92 * (1 << 20),
		AnonKnown:  true,
		PageFaults: 14,
		FaultsPerS: 320,
	}

	// Threads
	m.Threads = []collector.ThreadInfo{
		{TID: 1, Name: "main", State: "running", CPUPct: 34},
		{TID: 2, Name: "worker-1", State: "blocked", Waiting: "mutex-A"},
		{TID: 3, Name: "worker-2", State: "running", CPUPct: 18},
		{TID: 4, Name: "gc", State: "sleeping", Waiting: "nanosleep"},
		{TID: 5, Name: "http-pool", State: "blocked", Waiting: "epoll_wait"},
	}

	m.Waits = simWaits(time.Now())
	for i := offCPUWindowSteps; i >= 0; i-- {
		m.simOffCPU(time.Now().Add(-time.Duration(i) * time.Second))
		m.simHost(time.Now().Add(-time.Duration(i) * time.Second))
	}

	// I/O history
	m.IOReadHist = make([]float64, historyLen)
	m.IOWriteHist = make([]float64, historyLen)
	for i := range m.IOReadHist {
		m.IOReadHist[i] = r.Float64() * 800 * 1024
		m.IOWriteHist[i] = r.Float64() * 400 * 1024
	}

	// I/O totals + top files + buckets
	m.IOStats = collector.IOStats{
		ReadBytesPerS:  450 * 1024,
		WriteBytesPerS: 220 * 1024,
		ReadOps:        2400,
		WriteOps:       1200,
		ReadBytes:      96 << 20,
		WriteBytes:     41 << 20,
		DiskReadBytes:  12 << 20,
		DiskWriteBytes: 38 << 20,
		Fsyncs:         18,
		Opens:          42,
		IOWaitPct:      4.2,
		TopFiles: []collector.IOFileStats{
			{Path: "/data/db/index.db", Type: "db", Reads: 240, Writes: 120, Bytes: 88120, LatencyMs: 1.2, Fsyncs: 18},
			{Path: "/var/log/app/api.log", Type: "log", Reads: 0, Writes: 380, Bytes: 32100, LatencyMs: 0.3, Fsyncs: 0},
			{Path: "/etc/config/settings.json", Type: "cfg", Reads: 44, Writes: 0, Bytes: 4096, LatencyMs: 0.2, Fsyncs: 0},
			{Path: "/tmp/cache/sessions.bin", Type: "tmp", Reads: 88, Writes: 64, Bytes: 61000, LatencyMs: 0.8, Fsyncs: 2},
			{Path: "/data/db/wal.db-shm", Type: "db", Reads: 120, Writes: 200, Bytes: 20480, LatencyMs: 4.1, Fsyncs: 34},
			{Path: "/proc/self/status", Type: "proc", Reads: 480, Writes: 0, Bytes: 512, LatencyMs: 0.05, Fsyncs: 0},
		},
		LatencyBuckets: []collector.LatencyBucket{
			{Label: "<0.1ms", Read: 42, Write: 28},
			{Label: "0.1-1ms", Read: 31, Write: 19},
			{Label: "1-5ms", Read: 14, Write: 22},
			{Label: "5-20ms", Read: 8, Write: 11},
			{Label: ">20ms", Read: 3, Write: 6},
		},
	}

	// FDs
	m.FDs = []collector.FDEntry{
		{FD: 0, Type: "pipe", Desc: "stdin", Flags: "O_RDONLY", AgeMs: 3820 * 1000},
		{FD: 1, Type: "pipe", Desc: "stdout", Flags: "O_WRONLY", Bytes: 142300, AgeMs: 3820 * 1000, Active: true},
		{FD: 2, Type: "pipe", Desc: "stderr", Flags: "O_WRONLY", Bytes: 1200, AgeMs: 3820 * 1000},
		{FD: 3, Type: "socket", Desc: "TCP 10.0.0.1:443", Flags: "O_RDWR", Bytes: 980400, AgeMs: 3790 * 1000, Active: true},
		{FD: 4, Type: "socket", Desc: "TCP 10.0.1.5:5432", Flags: "O_RDWR", Bytes: 2340100, AgeMs: 3750 * 1000, Active: true},
		{FD: 5, Type: "socket", Desc: "UNIX /var/run/docker.sock", Flags: "O_RDWR", Bytes: 44200, AgeMs: 3700 * 1000},
		{FD: 6, Type: "file", Desc: "/data/db/index.db", Flags: "O_RDWR", Bytes: 8812400, AgeMs: 3650 * 1000, Active: true},
		{FD: 7, Type: "file", Desc: "/var/log/app/api.log", Flags: "O_WRONLY", Bytes: 3210000, AgeMs: 3600 * 1000, Active: true},
		{FD: 8, Type: "file", Desc: "/etc/config/settings.json", Flags: "O_RDONLY", Bytes: 4096, AgeMs: 3400 * 1000},
		{FD: 9, Type: "epoll", Desc: "epoll fd (5 watches)", Flags: "O_RDWR", AgeMs: 3820 * 1000, Active: true},
		{FD: 10, Type: "timer", Desc: "timerfd interval=100ms", Flags: "O_RDONLY", AgeMs: 3500 * 1000, Active: true},
		{FD: 11, Type: "file", Desc: "/tmp/cache/sessions.bin", Flags: "O_RDWR", Bytes: 610000, AgeMs: 1200 * 1000},
		{FD: 12, Type: "socket", Desc: "TCP 10.0.2.1:6379", Flags: "O_RDWR", Bytes: 220000, AgeMs: 800 * 1000, Active: true},
		{FD: 13, Type: "pipe", Desc: "[pipe:anon] worker→main", Flags: "O_RDWR", Bytes: 88200, AgeMs: 600 * 1000},
		{FD: 14, Type: "file", Desc: "/proc/self/status", Flags: "O_RDONLY", Bytes: 512, AgeMs: 12 * 1000},
	}
	for i := range m.FDs {
		// As the /proc collector reports them: a regular file has an offset,
		// and everything open at the first look predates it.
		m.FDs[i].PosKnown = m.FDs[i].Type == "file" && !strings.HasPrefix(m.FDs[i].Desc, "/proc/")
		m.FDs[i].Preexisting = true
	}
	m.FDLimit = &collector.FDLimit{Soft: 1024, Hard: 524288}

	// FD count history
	m.FDCountHistory = make([]float64, historyLen)
	for i := range m.FDCountHistory {
		m.FDCountHistory[i] = float64(len(m.FDs)) + r.Float64()*4 - 2
	}

	// Timeline (seeded empty — gets filled by tick)
	m.Timeline = make([]collector.TimelineEvent, 0, 120)
	m.FDEvents = make([]collector.FDEvent, 0, historyLen)

	// Initialize stable caches and decaying maxima
	m.refreshTopN()
	m.lastTopRefresh = time.Now()
	m.lastSimAt = time.Now()

	// Estimate initial maxima from the seeded history
	for _, v := range m.IOReadHist {
		if v > m.ioMaxRead {
			m.ioMaxRead = v
		}
	}
	for _, v := range m.IOWriteHist {
		if v > m.ioMaxWrite {
			m.ioMaxWrite = v
		}
	}

	// Pre-populate with a few events so the UI doesn't start empty
	for i := 0; i < 12; i++ {
		m.pushTimeline()
		m.maybePushFDEvent()
	}
}

// ioKnown says which IOStats fields beside throughput hold anything: the
// syscall layer once a sample says it was measured (never on macOS), fsyncs
// and opens only in the demo, since no collector counts them, and iowait when
// its collector runs (#149).
func (m Model) ioKnown() ioKnown {
	through := m.has(srcIOThroughput)
	return ioKnown{
		Throughput: through,
		Syscalls:   through && (m.ioSyscalls || m.demo),
		Counters:   m.demo,
		IOWait:     m.has(srcIOWait),
	}
}

// refreshTopN recomputes which syscalls/files appear in the top — in
// alphabetical order so that visual position doesn't change between refreshes.
// Counts keep updating every tick; only the set+order is frozen.
func (m *Model) refreshTopN() {
	all := sortedSyscalls(m.SyscallCounts)
	if len(all) > 8 {
		all = all[:8]
	}
	names := make([]string, 0, len(all))
	for _, s := range all {
		names = append(names, s.name)
	}
	sort.Strings(names)
	m.topSyscallNames = names

	files := append([]collector.IOFileStats{}, m.IOStats.TopFiles...)
	sort.Slice(files, func(i, j int) bool {
		return files[i].Reads+files[i].Writes > files[j].Reads+files[j].Writes
	})
	if len(files) > 8 {
		files = files[:8]
	}
	paths := make([]string, 0, len(files))
	for _, f := range files {
		paths = append(paths, f.Path)
	}
	sort.Strings(paths)
	m.topFilesPaths = paths
}

// tick runs every simInterval while not paused. It advances the demo
// simulation, and only the demo: with a real target nothing is simulated, and
// a subsystem with no source says so instead (#149). The stable top-N order is
// refreshed in both.
func (m *Model) tick() {
	m.tickN++
	if m.demo {
		m.simulate()
	}

	// Top-N: reorder rarely to avoid visual reordering every tick
	if time.Since(m.lastTopRefresh) >= topRefreshInterval {
		m.refreshTopN()
		m.lastTopRefresh = time.Now()
	}
}

// simulate advances the demo by one step.
func (m *Model) simulate() {
	r := m.rng
	m.Waits = simWaits(time.Now())
	m.simOffCPU(time.Now())
	m.simHost(time.Now())

	// CPU — only simulates if the real collector isn't running.
	// When real, the field is fed via CpuMsg.
	if m.usingMockCPU {
		prev := 20.0
		if len(m.CPUHistory) > 0 {
			prev = m.CPUHistory[len(m.CPUHistory)-1]
		}
		delta := (r.Float64()*2 - 0.9) * 12
		cpu := clamp(prev+delta, 0, 100)
		m.CPUHistory = appendCapped(m.CPUHistory, cpu, historyLen)
	}

	// Syscalls — only simulates if the eBPF tracer isn't running.
	if m.usingMockSyscalls {
		for i := 0; i < 3; i++ {
			k := simSyscalls[r.Intn(len(simSyscalls))]
			m.SyscallCounts[k] += uint64(r.Intn(20))
		}
	}

	// Memory — only simulates if the real collector isn't running
	if m.usingMockMem {
		if r.Float64() > 0.7 {
			m.MemStats.RSSBytes += uint64(r.Intn(2 << 20))
		}
		m.MemStats.AnonBytes = uint64(clamp(float64(m.MemStats.AnonBytes)+(r.Float64()-0.5)*3*(1<<20), 60*(1<<20), 256*(1<<20)))
		if r.Float64() > 0.8 {
			m.MemStats.PageFaults++
		}
		m.MemStats.FaultsPerS = uint64(clamp(float64(m.MemStats.FaultsPerS)+r.Float64()*8-3, 50, 2000))
	}

	// Network — latency jitter + oscillating state. We only simulate when
	// the eBPF network collector isn't running.
	if m.usingMockNet {
		for i := range m.NetConns {
			c := &m.NetConns[i]
			c.LatencyMs = clamp(c.LatencyMs+(r.Float64()-0.5)*5, 1, 200)
			if i == 0 && r.Float64() > 0.7 {
				if c.State == "WAIT" {
					c.State = "RECV"
				} else {
					c.State = "WAIT"
				}
			}
		}
	}

	// Threads — only simulates if the real collector isn't running
	if m.usingMockThreads {
		states := []string{"running", "blocked", "sleeping"}
		for i := range m.Threads {
			t := &m.Threads[i]
			if t.State == "running" {
				t.CPUPct = clamp(t.CPUPct+(r.Float64()-0.5)*8, 0, 99)
			} else {
				t.CPUPct = 0
			}
			if r.Float64() > 0.95 {
				t.State = states[r.Intn(len(states))]
			}
		}
	}

	// I/O throughput — only simulates if the real collector isn't running
	if m.usingMockIOThrough {
		nr := r.Float64() * 1200 * 1024
		if r.Float64() > 0.85 {
			nr += 2000 * 1024
		}
		nw := r.Float64() * 600 * 1024
		if r.Float64() > 0.9 {
			nw += 1500 * 1024
		}
		m.IOReadHist = appendCapped(m.IOReadHist, nr, historyLen)
		m.IOWriteHist = appendCapped(m.IOWriteHist, nw, historyLen)
		m.IOStats.ReadBytesPerS = nr
		m.IOStats.WriteBytesPerS = nw

		// "Decay" maximum: grows at the peak instant and drops 3% per tick.
		// This avoids harsh sparkline rescaling whenever an isolated high value
		// appears and then disappears.
		const decayPerTick = 0.97
		m.ioMaxRead = math.Max(m.ioMaxRead*decayPerTick, nr)
		m.ioMaxWrite = math.Max(m.ioMaxWrite*decayPerTick, nw)
		if m.ioMaxRead < 100*1024 { // visual floor: 100KB/s
			m.ioMaxRead = 100 * 1024
		}
		if m.ioMaxWrite < 100*1024 {
			m.ioMaxWrite = 100 * 1024
		}
		m.IOStats.ReadOps += uint64(r.Intn(12))
		m.IOStats.WriteOps += uint64(r.Intn(6))
		// The rates are the disk's; the syscall layer moves at least as much
		// here, since the demo has no mmap or readahead to make it less.
		m.IOStats.DiskReadBytes += uint64(nr)
		m.IOStats.DiskWriteBytes += uint64(nw)
		m.IOStats.ReadBytes += uint64(nr * 3)
		m.IOStats.WriteBytes += uint64(nw)
	}
	if r.Float64() > 0.8 {
		m.IOStats.Fsyncs++
	}
	if r.Float64() > 0.7 {
		m.IOStats.Opens++
	}
	if m.usingMockIOWait {
		m.IOStats.IOWaitPct = clamp(m.IOStats.IOWaitPct+(r.Float64()-0.5)*2, 0, 40)
	}

	// TopFiles + LatencyBuckets only simulate when the eBPF io collector
	// isn't running — when running, IOEBPFMsg replaces these fields.
	if m.usingMockIOFiles {
		for i := range m.IOStats.TopFiles {
			f := &m.IOStats.TopFiles[i]
			if r.Float64() > 0.4 {
				f.Reads += uint64(r.Intn(8))
			}
			if r.Float64() > 0.6 {
				f.Writes += uint64(r.Intn(4))
			}
			f.Bytes += uint64(r.Intn(512))
			f.LatencyMs = clamp(f.LatencyMs+(r.Float64()-0.5)*0.4, 0.05, 50)
			if f.Type == "db" && r.Float64() > 0.7 {
				f.Fsyncs++
			}
		}
		for i := range m.IOStats.LatencyBuckets {
			b := &m.IOStats.LatencyBuckets[i]
			bias := 1.0
			if i == 0 {
				bias = 2.0
			}
			b.Read = clamp(b.Read+(r.Float64()-0.4)*2*bias, 1, 1000)
			b.Write = clamp(b.Write+(r.Float64()-0.4)*2*bias, 1, 1000)
		}
	}

	// FDs — we only simulate when there's no real collector plugged in
	if m.usingMockFDs {
		m.simulateFDs()
	}

	// Timeline + FD events — pushes 1 each tick (on average)
	if r.Float64() > 0.3 {
		m.pushTimeline()
	}
	if r.Float64() > 0.5 {
		m.maybePushFDEvent()
	}
}

func (m *Model) simulateFDs() {
	r := m.rng

	// Update age + bytes
	for i := range m.FDs {
		f := &m.FDs[i]
		f.AgeMs += int64(time.Second / time.Duration(maxInt(m.cfg.FPS, 1)) / time.Millisecond)
		if !f.PosKnown {
			continue
		}
		if f.Active {
			f.Bytes += uint64(r.Intn(4096))
		}
		if r.Float64() > 0.75 {
			f.Active = !f.Active
		}
	}

	// Occasionally open a new FD
	if r.Float64() > 0.85 && len(m.FDs) < 22 {
		types := []string{"file", "socket", "pipe"}
		descs := []string{
			fmt.Sprintf("/tmp/tmp_%04d", r.Intn(9999)),
			fmt.Sprintf("TCP 10.0.3.%d:8080", r.Intn(255)),
			"[pipe:anon]",
		}
		idx := r.Intn(len(types))
		nextFD := 0
		for _, f := range m.FDs {
			if f.FD > nextFD {
				nextFD = f.FD
			}
		}
		m.FDs = append(m.FDs, collector.FDEntry{
			FD: nextFD + 1, Type: types[idx], Desc: descs[idx],
			Flags: "O_RDWR", AgeMs: 0,
			Active: types[idx] == "file", PosKnown: types[idx] == "file",
		})
	}

	// Occasionally close a disposable FD (fd > 10)
	if r.Float64() > 0.88 && len(m.FDs) > 8 {
		victims := []int{}
		for i, f := range m.FDs {
			if f.FD > 10 {
				victims = append(victims, i)
			}
		}
		if len(victims) > 0 {
			i := victims[r.Intn(len(victims))]
			m.FDs = append(m.FDs[:i], m.FDs[i+1:]...)
		}
	}

	m.FDCountHistory = appendCapped(m.FDCountHistory, float64(len(m.FDs)), historyLen)
}

func (m *Model) pushTimeline() {
	r := m.rng
	cat := simCategories[r.Intn(len(simCategories))]
	msgs := simTimelineMessages[cat]
	msg := msgs[r.Intn(len(msgs))]
	ev := collector.TimelineEvent{
		Timestamp: time.Now(),
		Category:  cat,
		Message:   msg,
	}
	// prepend (most recent first)
	m.Timeline = append([]collector.TimelineEvent{ev}, m.Timeline...)
	if len(m.Timeline) > 120 {
		m.Timeline = m.Timeline[:120]
	}
}

func (m *Model) maybePushFDEvent() {
	r := m.rng
	templates := []func() string{
		func() string { return fmt.Sprintf("openat fd=%d /tmp/tmp_%04d", r.Intn(20)+3, r.Intn(9999)) },
		func() string { return fmt.Sprintf("close fd=%d", r.Intn(15)+3) },
		func() string {
			return fmt.Sprintf("dup2 fd=%d → fd=%d", r.Intn(8)+3, r.Intn(8)+12)
		},
		func() string { return fmt.Sprintf("read fd=%d %dB", r.Intn(8)+3, r.Intn(4096)) },
		func() string { return fmt.Sprintf("write fd=%d %dB", r.Intn(8)+3, r.Intn(1024)) },
		func() string { return fmt.Sprintf("fcntl fd=%d F_SETFL O_NONBLOCK", r.Intn(8)+3) },
	}
	t := templates[r.Intn(len(templates))]
	m.FDEvents = append([]collector.FDEvent{{Timestamp: time.Now(), Message: t()}}, m.FDEvents...)
	if len(m.FDEvents) > 60 {
		m.FDEvents = m.FDEvents[:60]
	}
}

// ─── Helpers ─────────────────────────────────────────────────────────────────

func tick(fps int) tea.Cmd {
	if fps <= 0 {
		fps = 5
	}
	d := time.Second / time.Duration(fps)
	return tea.Tick(d, func(t time.Time) tea.Msg { return TickMsg(t) })
}

// exportInterval defines how frequently continuous export writes a
// JSONL line. simInterval (700ms) would be too noisy — 2s is a
// compromise between granularity and generated file size.
const exportInterval = 2 * time.Second

func exportTick() tea.Cmd {
	return tea.Tick(exportInterval, func(t time.Time) tea.Msg { return exportTickMsg(t) })
}

// toastTTL is how long the temporary statusbar message stays visible.
const toastTTL = 2 * time.Second

func clearToastAfter(d time.Duration) tea.Cmd {
	return tea.Tick(d, func(time.Time) tea.Msg { return clearToastMsg{} })
}

// Close releases resources opened by the model: the export file and the
// collectors (which stops any eBPF tracers so they don't linger after exit).
// main.go calls this after p.Run() returns to ensure flush.
func (m Model) Close() {
	if m.exportFile != nil {
		_ = m.exportFile.Close()
	}
	if m.busSub != nil {
		m.busSub.Close()
	}
	// Only stop what we started: under --serve --tui the collectors belong to
	// the server, and quitting the TUI must not take the stream down with it.
	if !m.ownsFeed {
		return
	}
	if m.stopFeed != nil {
		m.stopFeed()
	}
	m.feed.Stop()
}

// busQueue bounds the model's queue on the collector bus. Deep enough to ride
// out a render, small enough that a stalled TUI sheds events instead of hoarding
// them: the newest state is what a live view wants, not a backlog.
const busQueue = 256

// busClosedMsg says the feed is finished (the bus subscription was closed at
// shutdown). The model stops consuming; the render keeps working on the last
// state it had.
type busClosedMsg struct{}

// waitBus is the model's ONLY collector consumer (#71): it takes the next value
// off the bus subscription and turns it into the tea.Msg the Update switch
// already knows. Every collector case re-arms it, so exactly one read is in
// flight at a time.
//
// Values the TUI has no panel for are skipped here rather than delivered and
// ignored — that is what keeps the per-allocation HeapEvent flood (#53) from
// waking Update thousands of times a second for a panel that only renders the
// periodic HeapStats aggregate.
func (m Model) waitBus() tea.Cmd {
	sub := m.busSub
	if sub == nil {
		return nil
	}
	return func() tea.Msg {
		for v := range sub.C() {
			if msg := busMsg(v); msg != nil {
				return busValueMsg{inner: msg}
			}
		}
		return busClosedMsg{}
	}
}

// busValueMsg envelopes everything that arrives from the collector bus.
//
// It exists so pause has ONE place to stop the display, rather than a check in
// each of the twenty-odd collector cases — a list that would silently fall out
// of date the first time an axis was added. Unwrapped at the top of Update.
type busValueMsg struct{ inner tea.Msg }

// busMsg maps a published collector value onto the model's message type, or nil
// when the TUI has nothing to do with it. This is the whole demux: the value's
// own type says what it is, so it no longer matters which collector produced it
// (a TimelineEvent from the fd collector and one from futex are the same event
// to the timeline, and CpuSample means the same whether eBPF or /proc sent it).
// Its text is made printable here, so no view has to.
func busMsg(v interface{}) tea.Msg {
	switch t := printableValue(v).(type) {
	case []collector.FDEntry:
		return FDMsg(t)
	case collector.FDLimit:
		return FDLimitMsg(t)
	case collector.FDEvent:
		return FDEventMsg(t)
	case collector.TimelineEvent:
		return TimelineMsg(t)
	case collector.ProbeChange:
		return ProbeChangeMsg(t)
	case collector.CpuSample:
		return CpuMsg(t)
	case []collector.ThreadInfo:
		return ThreadsMsg(t)
	case collector.MemStats:
		return MemMsg(t)
	case collector.HeapStats:
		return HeapMsg(t)
	case collector.CPUProfile:
		return CPUProfileMsg(t)
	case collector.NetThroughputSample:
		return NetThroughputMsg(t)
	case collector.IOWaitSample:
		return IOWaitMsg(t)
	case collector.IOThroughputSample:
		return IOThroughputMsg(t)
	case []collector.SyscallEvent:
		return SyscallsMsg(t)
	case collector.IOEBPFSnapshot:
		return IOEBPFMsg(t)
	case collector.FSEvent:
		return FSEventMsg(t)
	case []collector.NetConn:
		return NetMsg(t)
	case collector.NetError:
		return NetErrorMsg(t)
	case []collector.LockEntry:
		return LockGraphMsg(t)
	case collector.Waits:
		return WaitsMsg(t)
	case collector.OffCPU:
		return OffCPUMsg(t)
	case collector.HostSample:
		return HostMsg(t)
	case collector.RunqLatency:
		return RunqLatencyMsg(t)
	case collector.GoPauses:
		return GoPausesMsg(t)
	case collector.JVMPauses:
		return JVMPausesMsg(t)
	case collector.CaptureCost:
		return CaptureCostMsg(t)
	case collector.LifecycleLost:
		return LifecycleLostMsg(t)
	case collector.DNS:
		return DNSMsg(t)
	case collector.PacketDrops:
		return PacketDropsMsg(t)
	case collector.CPUDemand:
		return CPUDemandMsg(t)
	case collector.DBClients:
		return DBClientsMsg(t)
	case collector.DBStatements:
		return DBStatementsMsg(t)
	case collector.Resolver:
		return ResolverMsg(t)
	case collector.TLSHandshakes:
		return TLSHandshakesMsg(t)
	case collector.TLSVerification:
		return TLSVerificationMsg(t)
	case collector.LoadedModules:
		return ModulesMsg(t)
	case collector.ConfigReads:
		return ConfigReadsMsg(t)
	case collector.SignalEvent:
		return SignalMsg(t)
	case collector.TLSPayload:
		return TLSPayloadMsg(t)
	case collector.TLSClassification:
		return TLSClassificationMsg(t)
	case collector.ProcContext:
		return ProcContextMsg(t)
	case collector.ProcLifecycleEvent:
		return ProcLifecycleMsg(t)
	case collector.OOMKill:
		return TimelineMsg(collector.TimelineEvent{Timestamp: t.Timestamp, Category: "proc", Message: oomKillMessage(t)})
	case collector.SecurityEvent:
		return SecurityMsg(t)
	}
	// collector.HeapEvent lands here: the F1 panel renders the aggregate, and
	// waking Update per allocation would be a render storm for nothing.
	return nil
}

func appendCapped(s []float64, v float64, capN int) []float64 {
	s = append(s, v)
	if len(s) > capN {
		s = s[len(s)-capN:]
	}
	return s
}

func clamp(v, lo, hi float64) float64 {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

// detectProcessName resolves the short process name (~16 chars). The
// per-OS lookup lives in process_name_{linux,darwin}.go so this stays
// free of build tags. Empty / failure returns "(?)" so the header
// clearly signals "we couldn't identify the process".
func detectProcessName(pid int) string {
	if pid <= 0 {
		return "(?)"
	}
	name := strings.TrimSpace(osProcessName(pid))
	if name == "" {
		return "(?)"
	}
	return name
}

// detectRuntime best-effort identifies the inspected process's language or
// runtime for the header badge. It resolves the executable path (per-OS, via
// osExePath in process_path_{linux,darwin}.go), reads embedded Go build info,
// and otherwise guesses from the binary basename. Returns "" when unknown —
// the header omits the badge rather than ever showing a mock value.
func detectRuntime(pid int) string {
	if pid <= 0 {
		return ""
	}
	exe := osExePath(pid)
	if exe == "" {
		return ""
	}
	if bi, err := buildinfo.ReadFile(exe); err == nil && bi.GoVersion != "" {
		return formatGoVersion(bi.GoVersion)
	}
	return runtimeFromBasename(filepath.Base(exe))
}

// formatGoVersion turns a runtime version string like "go1.22.3" into the
// badge form "Go 1.22" (major.minor — patch is noise in a status badge).
func formatGoVersion(v string) string {
	v = strings.TrimPrefix(v, "go")
	if parts := strings.Split(v, "."); len(parts) >= 2 {
		return "Go " + parts[0] + "." + parts[1]
	}
	return "Go " + v
}

// runtimeFromBasename maps a known interpreter/executable name to a label.
// Unknown names return "" so the badge stays hidden.
func runtimeFromBasename(base string) string {
	switch base = strings.ToLower(base); {
	case strings.HasPrefix(base, "python"):
		return "Python"
	case base == "node" || base == "nodejs":
		return "Node.js"
	case base == "deno":
		return "Deno"
	case base == "bun":
		return "Bun"
	case base == "java":
		return "JVM"
	case base == "ruby":
		return "Ruby"
	case base == "perl":
		return "Perl"
	default:
		return ""
	}
}

// addTimeline prepends an event: most recent on top, capped at 120 (the same
// limit the simulation uses).
func (m Model) addTimeline(ev collector.TimelineEvent) Model {
	m.Timeline = append([]collector.TimelineEvent{ev}, m.Timeline...)
	if len(m.Timeline) > 120 {
		m.Timeline = m.Timeline[:120]
	}
	return m
}

// applyProbeChange records a probe's change of state mid-capture and puts it on
// the timeline. A probe that stopped is a subsystem with no source from then
// on, so its panel says why instead of freezing on its last reading (#154).
// One the filter check failed (#199) never had a reading worth showing: its
// zeros were the filter, so what it fed the model goes too.
func (m Model) applyProbeChange(pc collector.ProbeChange) Model {
	st := pc.Status
	if m.probes == nil {
		m.probes = make(map[string]collector.ProbeStatus)
	}
	m.probes[st.Name] = st
	m = m.addTimeline(collector.TimelineEvent{Timestamp: pc.Timestamp, Category: probeTimelineCategory(st.Name),
		Message: fmt.Sprintf("%s probe %s: %s", st.Name, st.State, st.Detail)})

	off := !st.State.Running()
	if !off && !(st.Name == collector.SubsystemIO && st.Source != "eBPF") {
		return m
	}
	switch st.Name {
	case collector.SubsystemCPU:
		m.usingMockCPU, m.cpuSource, m.CPUHistory = true, "", nil
	case collector.SubsystemCPUProf:
		m.cpuProfSource, m.CPUSites = "", cpuSiteWindow{}
	case collector.SubsystemOffCPU:
		m.offCPUSource, m.OffCPU, m.OffCPUWin = "", nil, offCPUWindow{}
	case collector.SubsystemDNS:
		m.dnsSource, m.DNSTrail = "", trail[collector.DNS]{}
	case collector.SubsystemModules:
		m.modulesSource, m.Modules = "", nil
	case collector.SubsystemDrops:
		m.dropsSource, m.PacketDrops = "", nil
	case collector.SubsystemDBClient:
		m.dbClientSource, m.DBClients = "", nil
	case collector.SubsystemDB:
		m.dbSource, m.DBStmts = "", nil
	case collector.SubsystemResolver:
		m.resolverSource, m.Resolver = "", nil
	case collector.SubsystemTLSMeta:
		m.tlsMetaSource, m.TLSTrail = "", trail[collector.TLSHandshakes]{}
	case collector.SubsystemTLSVerify:
		m.tlsVerifySource, m.TLSVerify = "", nil
	case collector.SubsystemWaits:
		m.waitsSource, m.Waits = "", nil
	case collector.SubsystemThreads:
		m.usingMockThreads, m.threadsSource, m.Threads = true, "", nil
		m.RunqTrail = trail[collector.PauseHistogram]{}
	case collector.SubsystemGoPause:
		m.GoTrail = trail[collector.PauseHistogram]{}
	case collector.SubsystemJVMPause:
		m.JVMSeen, m.JVMSafeTrail, m.JVMGCTrail = false, trail[collector.PauseHistogram]{}, trail[collector.PauseHistogram]{}
	case collector.SubsystemMemory:
		m.usingMockMem, m.memSource, m.MemStats = true, "", collector.MemStats{}
	case collector.SubsystemHeap:
		// Detached by its budget, the heap keeps what it measured: the panel
		// shows it, and the overlay says the probe is off. Failed, it goes.
		if st.State == collector.ProbeFailed {
			m.heapSource, m.HeapStats, m.HeapLiveHist = "", collector.HeapStats{}, nil
		}
	case collector.SubsystemSyscalls:
		m.usingMockSyscalls, m.syscallsSource, m.SyscallCounts, m.SyscallRows = true, "", nil, nil
	case collector.SubsystemIO:
		m.usingMockIOFiles, m.ioFilesSource = true, ""
		m.IOStats.TopFiles, m.IOStats.LatencyBuckets, m.IOLost, m.Configs = nil, nil, collector.IORingLost{}, nil
	case collector.SubsystemNetwork:
		m.usingMockNet, m.netSource, m.NetConns, m.NetThroughput = true, "", nil, collector.NetThroughputSample{}
		m.PeerTrail = trail[peerReading]{}
	case collector.SubsystemFutex:
		m.locksSource, m.LockGraph = "", nil
	case collector.SubsystemSecurity:
		m.securitySource = ""
	case collector.SubsystemTLS:
		m.tlsSource = ""
	}
	return m
}

// probeTimelineCategory is the timeline category of a probe's own events.
func probeTimelineCategory(name string) string {
	switch name {
	case collector.SubsystemCPU, collector.SubsystemCPUProf, collector.SubsystemThreads,
		collector.SubsystemGoPause, collector.SubsystemJVMPause:
		return "cpu"
	case collector.SubsystemMemory, collector.SubsystemHeap:
		return "mem"
	case collector.SubsystemSyscalls:
		return "syscall"
	case collector.SubsystemIO:
		return "io"
	case collector.SubsystemNetwork, collector.SubsystemTLS:
		return "net"
	case collector.SubsystemFutex:
		return "lock"
	case collector.SubsystemSecurity:
		return "sec"
	case collector.SubsystemSignals:
		return "sig"
	case collector.SubsystemLifecycle:
		return "proc"
	case collector.SubsystemFD:
		return "fd"
	}
	return "proc"
}
