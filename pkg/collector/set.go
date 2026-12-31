package collector

import (
	"cmp"
	"errors"
	"fmt"
	"os"
	"reflect"
	"runtime"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/trentas/ptop/internal/bpf"
	"github.com/trentas/ptop/pkg/symbol"
)

// SetConfig parameterizes which collectors a Set starts.
type SetConfig struct {
	PID    int
	NoEBPF bool // degraded mode: skip eBPF, use /proc (or libproc on macOS) only

	// Cgroup, when set, targets every process in that cgroup subtree instead of
	// one PID (#94) — a cgroup path or a container id. It takes precedence over
	// PID and starts a deliberately smaller set of collectors; see NewSet.
	Cgroup string

	// Tree, with Cgroup, targets a command's tree (#226): Cgroup is the
	// cgroup ptop created for a command it has not started yet. The cgroup
	// scope's collectors run, plus the lifecycle probe, which follows a tree
	// from its root's exec (bpf.OpenProcTracerTree).
	Tree bool

	// TreeMembers, with Tree and no Cgroup, follows the command's tree in
	// the kernel instead (#226), where ptop could not make it a cgroup: the
	// lifecycle probe keeps the members and every other probe filters on
	// them. internal/serve's RunCommand makes it (bpf.NewTreeMembers) and
	// starts the command; anything else leaves it nil.
	TreeMembers *bpf.TreeMembers

	// TLS opts into pre-encryption payload capture via libssl uprobes (#55) —
	// OFF by default (privacy). TLSMaxBytes caps the plaintext copied per call
	// (0 = metadata only: direction/fd/byte count, no payload bytes).
	TLS         bool
	TLSMaxBytes int

	// TLSClassify counts personal data and secrets in the target's TLS
	// plaintext, per destination, and emits none of it (#216): the same
	// uprobes as TLS, another collector. The caller refuses it beside TLS.
	TLSClassify bool

	// Disable names subsystems to skip entirely, keyed by the constants in
	// disable.go. Nil starts everything the platform supports. See disable.go
	// for why this exists — chiefly that probe costs differ by orders of
	// magnitude, and the expensive one is nameable.
	Disable map[string]bool

	// HeapSampleBytes is the Go allocation lane's stack-sampling rate: bytes
	// allocated between recorded samples (#108).
	//
	// 0 takes bpf.GoAllocDefaultSampleBytes. The zero value has to be the
	// cheap configuration, not the exhaustive one: recording every allocation
	// costs a large multiple of the TARGET's own CPU time, and a caller that
	// simply did not fill this field must not get that by omission. Ask for it
	// explicitly with HeapSampleEveryAllocation.
	HeapSampleBytes uint64

	// OverheadBudgetPct, when > 0, detaches the heap probe once its estimated
	// cost stays above this share of the target's own CPU for three windows
	// in a row, and says so mid-stream (#154). 0 is off.
	OverheadBudgetPct float64

	// WaitsThreshold is how long a thread must have been asleep to count as
	// blocked in the waits snapshot (#244). 0 takes WaitsDefaultThreshold.
	WaitsThreshold time.Duration

	// StartupWindow is how long a command's start is followed at most (#243).
	// 0 takes StartupDefaultWindow; StartupMaxWindow is the most.
	StartupWindow time.Duration

	// CPUProfHz is the per-CPU sampling rate of the CPU attribution axis
	// (#125), in Hz. 0 takes bpf.CPUProfDefaultHz — see NormalizeCPUProfHz for
	// why the default is 99 and not 100.
	CPUProfHz int

	// Symbols names the optional symbol sources consulted after the mapped ELF
	// (#119): a local symbol bundle, and debuginfod when the operator opted in.
	// The zero value resolves from the target's own images alone, which is the
	// default everywhere — a collector does not reach the network because a
	// binary happened to be stripped.
	Symbols symbol.Options

	// DBPeers is the servers the user says are databases, beside those that are known by
	// their protocol or their port (#230).
	DBPeers []DBPeer

	// DB opts into the statements a database server runs, by template (#213). Off by
	// default: ptop reads their text to make the templates, and its probes cost the server.
	DB bool

	// DBBudgetPct is OverheadBudgetPct for the db probe. 0 takes DBDefaultBudgetPct, and
	// under 0 it is never detached.
	DBBudgetPct float64

	// ListCap is how many entries the CPU profile, the heap snapshot and the
	// lock list carry per reading. 0 takes DefaultListCap.
	//
	// The stream keeps those lists short, and each says what it cut. A consumer
	// that sums or differences many readings (the capture report, #156) needs
	// them long: a site cut from one reading is missing from that reading's
	// figure, and the sum is then a lower bound rather than a count.
	ListCap int
}

// DefaultListCap is how many entries a per-site list carries per reading when
// SetConfig.ListCap is 0.
const DefaultListCap = 8

// HeapSampleEveryAllocation is the HeapSampleBytes value that records every
// allocation rather than sampling: a rate of one byte, which any allocation
// crosses immediately (mallocgc calls of size 0 are dropped before this). Exact
// per call site, and on an allocation-heavy target a different program from the
// one being observed — see bench/ for what it costs.
const HeapSampleEveryAllocation uint64 = 1

// heapSampleBytes resolves the configured rate, filling in the default for the
// zero value.
// cpuProfHz resolves the configured CPU sampling rate, filling in the default.
// The warning (a rate clamped, or one high enough to be worth naming) goes to
// stderr here rather than being swallowed, since the flag layer is not the only
// caller — an embedder setting SetConfig deserves the same notice.
func cpuProfHz(cfg SetConfig) int {
	hz, warn := bpf.NormalizeCPUProfHz(cfg.CPUProfHz)
	if warn != "" {
		fmt.Fprintln(os.Stderr, warn)
	}
	return hz
}

func heapSampleBytes(cfg SetConfig) uint64 {
	if cfg.HeapSampleBytes == 0 {
		return bpf.GoAllocDefaultSampleBytes
	}
	return cfg.HeapSampleBytes
}

// Sources records where each subsystem's real data came from. The value is
// one of "eBPF", SourceProc, or SourceNetworkRich — or "" when no real source
// started for that subsystem (the consumer then falls back to mock data).
// These strings surface in the TUI's "?" help overlay; never lie about them.
type Sources struct {
	CPU       string
	CPUProf   string
	Threads   string
	OffCPU    string
	DNS       string
	Drops     string
	DBClient  string
	Resolver  string
	TLSMeta   string
	TLSVerify string
	Waits     string
	Mem       string
	Heap      string
	Syscalls  string
	IOFiles   string
	Net       string
	Locks     string
	Signals   string
	TLS       string
	Context   string
	Lifecycle string
	Security  string
	Modules   string
	Startup   string
	CPUDemand string
	DB        string
}

// Set owns the live collectors for a single target PID, chosen by the
// source-priority rules (eBPF → /proc/libproc → mock). It is the single place
// that wires collector construction + lifecycle, so the TUI and the headless
// gRPC server (#51) consume the same selection logic instead of duplicating it.
type Set struct {
	FD                *FDCollector
	CPUProc           *CPUCollector
	CPUEBPF           *CPUEBPFCollector
	CPUProfEBPF       *CPUProfEBPFCollector
	GoPauseEBPF       *GoPauseEBPFCollector
	JVMPauseEBPF      *JVMPauseEBPFCollector
	ThreadsProc       *ThreadsCollector
	ThreadsEBPF       *ThreadsEBPFCollector
	OffCPUEBPF        *OffCPUEBPFCollector    // where asleep time went (#228)
	CPUDemand         *CPUDemandCollector     // the CPU of each enforcement period (#223)
	DropsEBPF         *DropsEBPFCollector     // its packets that the kernel threw away (#232)
	DBClientEBPF      *DBClientEBPFCollector  // how long its databases take to answer (#230)
	DBEBPF            *DBEBPFCollector        // the statements a database server runs (#213)
	DNSEBPF           *DNSEBPFCollector       // the queries sent and what became of each (#237)
	ResolverEBPF      *ResolverEBPFCollector  // the names the target's resolver was asked for (#217)
	WaitsEBPF         *WaitsEBPFCollector     // the threads blocked right now (#244)
	StartupEBPF       *StartupEBPFCollector   // a command's start (#243)
	TLSMetaEBPF       *TLSMetaEBPFCollector   // the TLS handshakes made (#215)
	TLSVerifyEBPF     *TLSVerifyEBPFCollector // whether they verify the certificate (#215)
	MemProc           *MemCollector
	MemEBPF           *MemEBPFCollector
	HeapEBPF          *HeapEBPFCollector
	IOWait            *IOWaitCollector
	IOThroughput      *IOThroughputCollector
	SyscallsEBPF      *SyscallsEBPFCollector
	IOEBPF            *IOEBPFCollector
	NetworkEBPF       *NetworkEBPFCollector
	FutexEBPF         *FutexEBPFCollector
	SignalEBPF        *SignalEBPFCollector
	TLSEBPF           *TLSEBPFCollector
	TLSClassifyEBPF   *TLSClassifyCollector // --tls-classify (#216)
	ProcContext       *ProcContextCollector
	Host              *HostCollector // host steal + the target cgroup's limits (#153)
	Cost              *CostCollector // what the capture costs, every second (#154)
	ProcLifecycleEBPF *ProcLifecycleEBPFCollector
	SecurityEBPF      *SecurityEBPFCollector
	// FilterCheck grades the target filter against /proc while the capture
	// runs (#199). Context, like Cost: it has no --disable name.
	FilterCheck *FilterCheckCollector
	Modules     *ModulesCollector // the files mapped executable (#290)

	Sources Sources

	// ioWaitOff is why the iowait lane did not start when io was asked for:
	// most often, the kernel does not account the wait (#204).
	ioWaitOff string
	// ioThroughputOff is why the throughput lane did not start, likewise.
	ioThroughputOff string

	// filterBlind is set once the filter check failed the target filter. The
	// bus drops whatever the probes behind it publish from then on (heldBack).
	filterBlind atomic.Bool

	// probes records what became of every subsystem — including the ones that
	// produced nothing, and why. Read it through Probes().
	probes probeLog
}

// Probes reports every collector this Set tried to run and what became of it,
// sorted by name (#112).
//
// Sources answers "where did this number come from" for the TUI; this answers
// "was anything watching at all", which is the question a consumer diffing two
// captures has to settle before it compares them. An empty slice means nothing
// was attempted (PID <= 0).
func (s *Set) Probes() []ProbeStatus {
	if s == nil {
		return nil
	}
	return s.probes.statuses()
}

// NewSet starts the collectors for cfg.PID following the per-subsystem source
// priority and returns the populated Set. A PID <= 0 yields an empty Set (no
// collector started, every Mock* true) — the consumer simulates everything.
//
// eBPF start failures are logged to stderr (before any alt-screen) via
// warnEBPFFailure; the corresponding /proc fallback is then attempted. Each
// collector that fails to start is left nil.
func NewSet(cfg SetConfig) *Set {
	s := &Set{}
	if cfg.Cgroup != "" || cfg.TreeMembers != nil {
		s.startCgroup(cfg)
		return s
	}
	if cfg.PID <= 0 {
		return s
	}

	// One source shared by every collector that symbolizes, so a stripped
	// module is looked up once for the target rather than once per collector.
	// nil unless cfg.Symbols configures something.
	syms := symbol.NewDebuginfod(cfg.Symbols)

	if s.enabled(cfg, SubsystemFD) {
		if c := NewFDCollector(); c.Start(cfg.PID) == nil {
			s.FD = c
			s.probes.active(SubsystemFD, SourceProc)
		} else {
			s.probes.unsupported(SubsystemFD, "FD collector unavailable for this target")
			if !cfg.NoEBPF {
				fmt.Fprintf(os.Stderr, "warning: FD collector unavailable\n")
			}
		}
	}

	// The files the target has mapped executable (#290), from /proc. Started
	// early: its first reading runs beside the eBPF loads below.
	if s.enabled(cfg, SubsystemModules) {
		if c := NewModulesCollector(); runtime.GOOS != "linux" {
			s.probes.unsupported(SubsystemModules, c.Start(cfg.PID).Error())
		} else if err := c.Start(cfg.PID); err != nil {
			fmt.Fprintf(os.Stderr, "warning: modules collector unavailable: %v\n", err)
			s.probes.failed(SubsystemModules, err, true)
		} else {
			s.Modules = c
			s.Sources.Modules = SourceProc
			s.probes.active(SubsystemModules, SourceProc)
		}
	}

	// CPU: eBPF (the target's on-CPU time, from sched_switch) first, /proc
	// polling of utime+stime as fallback.
	if s.enabled(cfg, SubsystemCPU) {
		if !cfg.NoEBPF {
			c := NewCPUEBPFCollector()
			if err := c.Start(cfg.PID); err == nil {
				s.CPUEBPF = c
				s.Sources.CPU = "eBPF"
				s.probes.active(SubsystemCPU, "eBPF")
			} else {
				warnEBPFFailure("cpu", err)
				s.probes.failed(SubsystemCPU, err, bpf.Available)
			}
		}
		if s.CPUEBPF == nil {
			if c := NewCPUCollector(); c.Start(cfg.PID) == nil {
				s.CPUProc = c
				s.Sources.CPU = SourceProc
				s.probes.active(SubsystemCPU, SourceProc)
			}
		}
	}

	// The threads and offcpu probes share one threads tracer (#228): offcpu is
	// the threads program's switch path plus a classifier it tail-calls. It is
	// opened with the classifier when offcpu will run, so the classifier is in
	// place before the first switch it should see.
	threads := newThreadsShare(bpf.ThreadsOptions{OffCPU: !cfg.NoEBPF && !cfg.off(SubsystemOffCPU)})

	// Threads: eBPF (sched_switch → real-time CPU% + ctx switches) preferred,
	// /proc as fallback.
	if s.enabled(cfg, SubsystemThreads) {
		if !cfg.NoEBPF {
			c := newThreadsEBPFCollector(threads)
			if err := c.Start(cfg.PID); err == nil {
				s.ThreadsEBPF = c
				s.Sources.Threads = "eBPF"
				s.probes.active(SubsystemThreads, "eBPF")
			} else {
				warnEBPFFailure("threads", err)
				s.probes.failed(SubsystemThreads, err, bpf.Available)
			}
		}
		if s.ThreadsEBPF == nil {
			if c := NewThreadsCollector(); c.Start(cfg.PID) == nil {
				s.ThreadsProc = c
				s.Sources.Threads = SourceProc
				s.probes.active(SubsystemThreads, SourceProc)
			}
		}
	}

	// Memory: eBPF (real allocs/s + page faults via kprobe) preferred, /proc
	// (accumulated minflt+majflt) as fallback.
	//
	// --disable memory takes BOTH lanes, RSS included. That is the flag's
	// contract rather than an oversight: it exists so an operator can be certain
	// which probes are running, and a subsystem that keeps reporting through its
	// cheaper lane after being switched off makes that certainty worthless. The
	// memory view then simulates, exactly as every other disabled subsystem's does.
	if s.enabled(cfg, SubsystemMemory) {
		if !cfg.NoEBPF {
			c := NewMemEBPFCollector()
			if err := c.Start(cfg.PID); err == nil {
				s.MemEBPF = c
				s.Sources.Mem = "eBPF"
				s.probes.active(SubsystemMemory, "eBPF")
			} else {
				warnEBPFFailure("memory", err)
				s.probes.failed(SubsystemMemory, err, bpf.Available)
			}
		}
		if s.MemEBPF == nil {
			if c := NewMemCollector(); c.Start(cfg.PID) == nil {
				s.MemProc = c
				s.Sources.Mem = SourceProc
				s.probes.active(SubsystemMemory, SourceProc)
			}
		}
	}

	// iowait% and throughput come from /proc and publish under CATEGORY_IO
	// alongside the eBPF per-file view, so io is active on /proc whenever they
	// start and the richer lane did not. Recorded after the eBPF block below,
	// which gets first claim on the status.
	//
	// They are not a fallback for that view — they run beside it — but they are
	// still io, so they answer to --disable io just as it does.
	if s.enabled(cfg, SubsystemIO) {
		c := NewIOWaitCollector()
		if err := c.Start(cfg.PID); err == nil {
			s.IOWait = c
		} else {
			s.ioWaitOff = err.Error()
		}
		c2 := NewIOThroughputCollector()
		if err := c2.Start(cfg.PID); err == nil {
			s.IOThroughput = c2
		} else {
			s.ioThroughputOff = err.Error()
		}
	}

	// Execution/container context (#60): namespace + cgroup + uid/gid from
	// /proc. Pure /proc (no eBPF, no caps), so it starts even in --no-ebpf mode;
	// the !linux stub fails Start (ns/cgroup are Linux-only), leaving it nil.
	if c := NewProcContextCollector(); c.Start(cfg.PID) == nil {
		s.ProcContext = c
		s.Sources.Context = SourceProc
	}
	s.startCPUDemand(cfg, func(c *CPUDemandCollector) error { return c.Start(cfg.PID) })

	// Host context (#153): steal and the target cgroup's limits, from /proc and
	// /sys. Context, like the above, not a probe: nothing to --disable.
	if c := NewHostCollector(); c.Start(cfg.PID) == nil {
		s.Host = c
	}

	// eBPF-only subsystems: only with -tags=ebpf, kernel >= 5.8 and
	// CAP_BPF/CAP_PERFMON. No /proc fallback — they stay mock otherwise.
	//
	// Each goes through startEBPF so "disabled" and "failed to attach" are
	// handled the same way everywhere: a disabled subsystem is silent (it was
	// asked for), a failed one warns.
	if cfg.NoEBPF {
		// Degraded mode skips these entirely, so nothing below records them.
		// Saying so is the whole point: an eBPF-only subsystem is silent here by
		// the operator's choice, not because the target was quiet.
		for _, name := range ebpfOnlySubsystems {
			s.probes.disabled(name, "--no-ebpf")
		}
	}
	if !cfg.NoEBPF {
		startEBPF := func(name string, c ebpfStarter, onOK func()) {
			if cfg.off(name) {
				s.probes.disabled(name, "--disable "+name)
				return
			}
			if err := c.Start(cfg.PID); err != nil {
				// A probe that only applies to one runtime is unsupported on any
				// other, which is a fact about the target, not a failure (#175).
				if errors.Is(err, bpf.ErrNotGo) {
					s.probes.unsupported(name, "the target is not a Go program")
					return
				}
				if errors.Is(err, bpf.ErrNotJVM) {
					s.probes.unsupported(name, "the target is not a JVM (no libjvm.so mapped)")
					return
				}
				if errors.Is(err, bpf.ErrNoDatabase) {
					s.probes.unsupported(name, noDatabase(err))
					return
				}
				if errors.Is(err, bpf.ErrNoTLSVerify) {
					s.probes.unsupported(name, bpf.ErrNoTLSVerify.Error())
					return
				}
				if errors.Is(err, bpf.ErrNoResolver) {
					s.probes.unsupported(name, bpf.ErrNoResolver.Error())
					return
				}
				if errors.Is(err, bpf.ErrNoDropReason) {
					s.probes.unsupported(name, bpf.ErrNoDropReason.Error())
					return
				}
				// Nor can it run on a kernel older than what its program calls.
				if errors.Is(err, bpf.ErrKernelTooOld) {
					s.probes.unsupported(name, bpf.ErrKernelTooOld.Error())
					return
				}
				warnEBPFFailure(name, err)
				s.probes.failed(name, err, bpf.Available)
				return
			}
			s.markActive(name, c)
			onOK()
		}

		c := NewSyscallsEBPFCollector()
		startEBPF(SubsystemSyscalls, c, func() {
			s.SyscallsEBPF = c
			s.Sources.Syscalls = "eBPF"
		})

		c2 := NewIOEBPFCollector()
		c2.SetListCap(cfg.ListCap)
		startEBPF(SubsystemIO, c2, func() {
			s.IOEBPF = c2
			s.Sources.IOFiles = "eBPF"
		})

		// What the target's processes resolve names its connections (#217).
		names := newConnNames()
		c3 := NewNetworkEBPFCollector()
		c3.names = names
		startEBPF(SubsystemNetwork, c3, func() {
			s.NetworkEBPF = c3
			s.Sources.Net = SourceNetworkRich
		})

		// The packets of its that the kernel threw away, and why (#232).
		c19 := NewDropsEBPFCollector()
		c19.SetListCap(cfg.ListCap)
		startEBPF(SubsystemDrops, c19, func() {
			s.DropsEBPF = c19
			s.Sources.Drops = "eBPF"
		})

		// How long the databases it is a client of take to answer (#230).
		c20 := NewDBClientEBPFCollector(cfg.DBPeers)
		c20.SetListCap(cfg.ListCap)
		startEBPF(SubsystemDBClient, c20, func() {
			s.DBClientEBPF = c20
			s.Sources.DBClient = "eBPF"
		})

		// The statements it runs, where it is a database server (#213).
		if cfg.DB {
			c21 := NewDBEBPFCollector()
			c21.SetListCap(cfg.ListCap)
			startEBPF(SubsystemDB, c21, func() {
				s.DBEBPF = c21
				s.Sources.DB = "eBPF"
			})
		} else {
			s.probes.disabled(SubsystemDB, dbNotEnabled)
		}

		// The DNS queries the target sends and what became of each (#237), at
		// the system calls that carry them.
		c15 := NewDNSEBPFCollector()
		c15.names = names
		c15.SetListCap(cfg.ListCap)
		startEBPF(SubsystemDNS, c15, func() {
			s.DNSEBPF = c15
			s.Sources.DNS = "eBPF"
		})

		// The names it asked its resolver for, those never on port 53 included
		// (#217). Unsupported on a target with no libc and no Go dialer.
		c16 := NewResolverEBPFCollector()
		c16.names = names
		c16.SetListCap(cfg.ListCap)
		startEBPF(SubsystemResolver, c16, func() {
			s.ResolverEBPF = c16
			s.Sources.Resolver = "eBPF"
		})

		// A process that is running already has no start to follow (#243).
		if s.enabled(cfg, SubsystemStartup) {
			s.probes.unsupported(SubsystemStartup, startupNeedsCommand)
		}

		// How the target negotiates TLS (#215), from the handshakes' records.
		c17 := NewTLSMetaEBPFCollector()
		startEBPF(SubsystemTLSMeta, c17, func() {
			s.TLSMetaEBPF = c17
			s.Sources.TLSMeta = "eBPF"
		})
		// And whether it verifies who answers, at the library (#215). What it
		// counts is tlsmeta's handshakes.
		if s.TLSMetaEBPF == nil && s.enabled(cfg, SubsystemTLSVerify) {
			s.probes.unsupported(SubsystemTLSVerify, "the tlsmeta probe, whose handshakes it is about, does not run")
		} else {
			c18 := NewTLSVerifyEBPFCollector(c17, syms)
			startEBPF(SubsystemTLSVerify, c18, func() {
				s.TLSVerifyEBPF = c18
				s.Sources.TLSVerify = "eBPF"
			})
		}

		// CPU attribution (#125): WHERE the target's CPU time goes, sampled,
		// beside the exact nanoseconds the cpu subsystem publishes. Its own
		// subsystem because it is its own probe with its own cost — and because
		// an operator switching off one must not lose the other.
		c10 := NewCPUProfEBPFCollector(cpuProfHz(cfg), syms)
		c10.SetListCap(cfg.ListCap)
		startEBPF(SubsystemCPUProf, c10, func() {
			s.CPUProfEBPF = c10
			s.Sources.CPUProf = "eBPF"
		})

		// Stop-the-world pauses of a Go target (#175): two entry uprobes on the
		// runtime's own stop and restart, so the pause is exact. Unsupported on
		// any other runtime.
		c11 := NewGoPauseEBPFCollector()
		startEBPF(SubsystemGoPause, c11, func() {
			s.GoPauseEBPF = c11
		})

		// Its twin on a HotSpot JVM (#189): safepoints through uprobes on
		// SafepointSynchronize::begin/end, collections through HotSpot's own
		// gc__begin/gc__end probes. Unsupported on any other runtime.
		c12 := NewJVMPauseEBPFCollector()
		startEBPF(SubsystemJVMPause, c12, func() {
			s.JVMPauseEBPF = c12
		})

		c4 := NewFutexEBPFCollector(syms)
		c4.SetListCap(cfg.ListCap)
		startEBPF(SubsystemFutex, c4, func() {
			s.FutexEBPF = c4
			s.Sources.Locks = "eBPF"
		})

		// Where the target's asleep time went (#228): the threads tracer's
		// switch path, shared with the threads probe, charging each sleep to
		// what it waited on and where.
		c13 := newOffCPUEBPFCollector(threads, syms)
		c13.SetListCap(cfg.ListCap)
		startEBPF(SubsystemOffCPU, c13, func() {
			s.OffCPUEBPF = c13
			s.Sources.OffCPU = "eBPF"
		})

		// The threads blocked right now and who holds what they wait on
		// (#244): a task iterator for the registers, the shared threads
		// tracer for when each wait began, the target's memory for stacks
		// and owners.
		c14 := newWaitsEBPFCollector(threads, syms)
		c14.SetListCap(cfg.ListCap)
		c14.SetThreshold(cfg.WaitsThreshold)
		startEBPF(SubsystemWaits, c14, func() {
			s.WaitsEBPF = c14
			s.Sources.Waits = "eBPF"
		})

		// Heap allocation tracking augments the memory subsystem: libc
		// malloc/free pairing, or runtime.mallocgc on a Go target. No /proc
		// fallback and no simulation — absent unless eBPF can attach.
		//
		// This is also the expensive one, by a wide margin: its probe fires
		// once per allocation, where the others fire on comparatively rare
		// kernel events. It is the subsystem --disable exists for.
		c5 := NewHeapEBPFCollector(heapSampleBytes(cfg), syms)
		c5.SetListCap(cfg.ListCap)
		startEBPF(SubsystemHeap, c5, func() {
			s.HeapEBPF = c5
			s.Sources.Heap = "eBPF"
		})

		// Signals delivered to the target with their origin (#58).
		c6 := NewSignalEBPFCollector()
		startEBPF(SubsystemSignals, c6, func() {
			s.SignalEBPF = c6
			s.Sources.Signals = "eBPF"
		})

		// Exec lineage: fork/exec/exit across the target's descendant subtree (#60).
		c8 := NewProcLifecycleEBPFCollector()
		startEBPF(SubsystemLifecycle, c8, func() {
			s.ProcLifecycleEBPF = c8
			s.Sources.Lifecycle = "eBPF"
		})
		// What the target waited on between its SIGTERM and its exit (#241):
		// offcpu read at the one and at the other.
		if s.ProcLifecycleEBPF != nil && s.OffCPUEBPF != nil {
			s.ProcLifecycleEBPF.graceFrom(s.OffCPUEBPF, s.filterBlind.Load)
		}

		// Security: runtime PROT_EXEC mappings + best-effort SELinux LSM
		// denials (#59).
		c9 := NewSecurityEBPFCollector(syms)
		if s.Modules != nil {
			c9.OnFileExec(s.Modules.NoteFileExec)
		}
		startEBPF(SubsystemSecurity, c9, func() {
			s.SecurityEBPF = c9
			s.Sources.Security = "eBPF"
		})

		// TLS payload capture (#55) — OFF unless explicitly opted in (--tls),
		// because it observes plaintext.
		switch {
		case cfg.TLSClassify:
			// Counts only (#216): the collector holds no TLSPayload path.
			c7 := NewTLSClassifyCollector()
			startEBPF(SubsystemTLS, c7, func() {
				s.TLSClassifyEBPF = c7
				s.Sources.TLS = "eBPF"
				s.probes.caveat(SubsystemTLS, "--tls-classify: counts by class and destination, never the text")
			})
		case cfg.TLS:
			c7 := NewTLSEBPFCollector(cfg.TLSMaxBytes)
			startEBPF(SubsystemTLS, c7, func() {
				s.TLSEBPF = c7
				s.Sources.TLS = "eBPF"
			})
		default:
			s.probes.disabled(SubsystemTLS, "not opted in (--tls, --tls-classify); payload capture observes plaintext")
		}
	}

	if s.IOWait != nil || s.IOThroughput != nil {
		s.probes.active(SubsystemIO, SourceProc)
	}
	if note := s.ioWaitNote(); note != "" {
		s.probes.caveat(SubsystemIO, note)
	}
	// With no lane at all, the probe's record is the eBPF lane's (its attach
	// error, or --no-ebpf), which says nothing of the /proc lanes. Before
	// #204 iowait nearly always started; with delay accounting off by
	// default, a target whose /proc/<pid>/io is another user's has none.
	if s.enabled(cfg, SubsystemIO) && s.IOWait == nil && s.IOThroughput == nil && s.IOEBPF == nil {
		s.probes.note(SubsystemIO, s.ioProcOff())
	}

	s.startCost(cfg)
	s.startFilterCheck(cfg)
	return s
}

// startCost starts the capture's own cost reading (#154): the heap probe's
// estimate when it runs, and ptop's CPU always. Context, not a probe: nothing
// to --disable.
func (s *Set) startCost(cfg SetConfig) {
	sources := map[string]CostSource{}
	if s.HeapEBPF != nil {
		sources[SubsystemHeap] = s.HeapEBPF
	}
	if s.DBEBPF != nil {
		sources[SubsystemDB] = s.DBEBPF
	}
	c := NewCostCollector(sources).WithBudget(cfg.OverheadBudgetPct, s.detach)
	c.budgets = map[string]float64{SubsystemDB: cmp.Or(cfg.DBBudgetPct, DBDefaultBudgetPct)}
	if sys := s.SyscallsEBPF; sys != nil {
		c.WithTrampolines(func() (TrampolineSyscalls, bool) {
			if s.filterBlind.Load() {
				return TrampolineSyscalls{}, false // a filter that matches nothing counts nothing (#199)
			}
			return sys.Trampolines()
		})
	}
	pid := cfg.PID
	if cfg.Cgroup != "" || cfg.TreeMembers != nil {
		pid = 0
	}
	if c.Start(pid) == nil {
		s.Cost = c
	}
}

// DBDefaultBudgetPct is the budget the db probe runs under when no --overhead-budget is given: it
// is on somebody's database. TPC-B is at 4 to 6%, and a server of nothing but short SELECTs over
// 10 (docs/design/db.md).
const DBDefaultBudgetPct = 10.0

const dbNotEnabled = "not opted in (--enable db): it reads the text of the statements the server runs, to make templates with no literal"

// noDatabase is what the target is instead of a server the db probe knows.
func noDatabase(err error) string { return strings.TrimPrefix(err.Error(), "db eBPF: ") }

// detach stops a running probe mid-capture and records why in the probe set,
// so a handshake taken after it says disabled (#154). The db probe first goes on
// without what its statements wait on, and says partial (#213).
func (s *Set) detach(name, reason string) (ProbeStatus, error) {
	st := ProbeStatus{Name: name, State: ProbeDisabled, Detail: "detached by " + reason}
	switch {
	case name == SubsystemHeap && s.HeapEBPF != nil:
		s.HeapEBPF.Stop()
	case name == SubsystemDB && s.DBEBPF != nil:
		if s.DBEBPF.ShedWaits() {
			st, _ = s.probes.get(name)
			st.State, st.Detail = ProbePartial, joinNotes(st.Detail, "what the statements wait on is no longer seen: its probes were detached by "+reason)
			break
		}
		s.DBEBPF.Stop()
	default:
		return st, fmt.Errorf("no running %s probe to detach", name)
	}
	s.probes.transition(st)
	return st, nil
}

func joinNotes(a, b string) string {
	if a == "" {
		return b
	}
	return a + "; " + b
}

// startFilterCheck grades the target filter while the capture runs (#199). The
// witness is the cpu probe's program, or the threads probe's when cpu is not on
// eBPF; the evidence is the target's context switches as /proc counts them.
// With neither probe on eBPF there is no program to read the filter through,
// and no check.
func (s *Set) startFilterCheck(cfg SetConfig) {
	var w filterWitness
	var name string
	switch {
	case s.CPUEBPF != nil:
		w, name = s.CPUEBPF, SubsystemCPU
	case s.ThreadsEBPF != nil:
		w, name = s.ThreadsEBPF, SubsystemThreads
	default:
		return
	}
	// A tree followed in the kernel has no evidence outside its filter: its
	// members are the kernel's global pids, which ptop's /proc may not
	// number. Nor is it a filter that crosses a namespace (#193, #197): the
	// kernel matches the pids it wrote.
	if cfg.TreeMembers != nil {
		return
	}
	pid := cfg.PID
	scope := fmt.Sprintf("pid %d's threads", pid)
	evidence := func() (map[int]uint64, error) { return pidThreadSwitches(pid) }
	if cfg.Cgroup != "" {
		// The cgroup the operator named, resolved here and not through the
		// filter: the evidence must not share what it is checking.
		dir, _, err := bpf.ResolveCgroupSpec(cfg.Cgroup)
		if err != nil {
			return
		}
		pid = 0
		scope = "the threads of cgroup " + dir
		evidence = func() (map[int]uint64, error) { return cgroupThreadSwitches(dir) }
	}
	c := newFilterCheck(w, name, scope, evidence, s.failFilter)
	if c.Start(pid) == nil {
		s.FilterCheck = c
	}
}

// failFilter is what the filter check does when the filter matches nothing
// (#199): every active eBPF probe behind it fails, with detail saying so, and
// the bus withholds what they publish from then on. It returns one ProbeChange
// per probe it failed.
//
// The collectors keep running rather than stop: most of them cannot be stopped
// safely while their loops run, and a program whose filter matches nothing
// costs the target nothing. The heap probe is the exception, stopped like
// --overhead-budget stops it, because its uprobe traps land on the target's
// threads whatever the filter says. io stays active when its /proc lane runs
// (iowait and throughput), with the reason it lost the rest.
func (s *Set) failFilter(detail string) []ProbeChange {
	s.filterBlind.Store(true)
	if s.Cost != nil {
		s.Cost.forget(SubsystemHeap) // before the stop, so no estimate reads a closed probe
		s.Cost.forget(SubsystemDB)
	}
	now := time.Now()
	var changes []ProbeChange
	for _, name := range filterSubsystems {
		st, ok := s.probes.get(name)
		if !ok || !st.State.Running() || st.Source != "eBPF" {
			continue
		}
		next := ProbeStatus{Name: name, State: ProbeFailed, Detail: detail}
		if name == SubsystemIO && (s.IOWait != nil || s.IOThroughput != nil) {
			next = ProbeStatus{Name: name, State: ProbeActive, Source: SourceProc,
				Detail: s.ioProcLanes() + " only, from /proc: the per-file eBPF lane is withheld. " + detail}
			if note := s.ioWaitNote(); note != "" {
				next.Detail += "; " + note
			}
		}
		s.probes.transition(next)
		changes = append(changes, ProbeChange{Timestamp: now, Status: next})
	}
	if s.HeapEBPF != nil {
		s.HeapEBPF.Stop()
	}
	if s.DBEBPF != nil {
		s.DBEBPF.Stop()
	}
	return changes
}

// ioProcLanes names the /proc lanes of io that run.
func (s *Set) ioProcLanes() string {
	switch {
	case s.IOWait != nil && s.IOThroughput != nil:
		return "iowait and throughput"
	case s.IOWait != nil:
		return "iowait"
	}
	return "throughput"
}

// ioWaitNote is what the io probe has to say about its iowait lane: why it
// has none, or what the one it has cannot see (#204). Without it, an iowait of
// 0 from a kernel that accounts nothing reads as a process that never waited.
func (s *Set) ioWaitNote() string {
	if s.IOWait == nil {
		if s.ioWaitOff == "" {
			return ""
		}
		return "no iowait: " + s.ioWaitOff
	}
	if cv, ok := any(s.IOWait).(caveated); ok {
		if note := cv.Caveat(); note != "" {
			return "iowait: " + note
		}
	}
	return ""
}

// ioProcOff is why neither /proc lane of io runs.
func (s *Set) ioProcOff() string {
	var parts []string
	if s.ioWaitOff != "" {
		parts = append(parts, "no iowait: "+s.ioWaitOff)
	}
	if s.ioThroughputOff != "" {
		parts = append(parts, "no throughput: "+s.ioThroughputOff)
	}
	return strings.Join(parts, "; ")
}

// IOWaitOff is why the iowait lane is not running although io was asked for,
// empty when it runs or io was switched off.
func (s *Set) IOWaitOff() string { return s.ioWaitOff }

// heldBack is a collector behind the target filter. The bus drops what it
// publishes once the filter check has failed the filter (#199).
type heldBack struct {
	Collector
	blind *atomic.Bool
}

func (h heldBack) Withheld() bool { return h.blind.Load() }

// enabled reports whether a subsystem should be started, recording it as
// disabled when it should not.
//
// Every subsystem goes through this one call instead of testing cfg.off at each
// lane, because per-lane testing is precisely how --disable came to be honoured
// by some lanes and ignored by others (#113): memory consulted it nowhere,
// threads and io only on their eBPF lane, and cgroup mode not at all. A flag
// that validates its input and then does nothing is worse than no flag —
// ParseDisable rejects a typo so that nobody measures a configuration other
// than the one they report.
func (s *Set) enabled(cfg SetConfig, name string) bool {
	if cfg.off(name) {
		s.probes.disabled(name, "--disable "+name)
		return false
	}
	return true
}

// ebpfStarter is the shape every eBPF collector shares: attach to a pid, or
// explain why not.
type ebpfStarter interface {
	Start(pid int) error
}

// caveated is an eBPF collector that can attach and still not see everything it
// is meant to (#140): the network probe whose bootstrap could not seed the
// connections that predate the capture. Optional, so a collector without such a
// gap — and the stub and darwin builds — implement nothing.
type caveated interface {
	Caveat() string
}

// partialCoverage is an eBPF collector that attached and has evidence it does
// not see every call it counts (#210): an attach point that did not attach, or
// a kprobe, whose coverage no host can prove. A probe with gaps is PARTIAL,
// never ACTIVE: its zeros would otherwise read as measurements of a target
// that did nothing.
type partialCoverage interface {
	CoverageGaps() []string
}

// uprobeAttached is an eBPF collector whose programs are uprobes: it says
// which path they took (#218), since the capability each needs differs.
type uprobeAttached interface {
	UprobeAttach() string
}

// markActive records an eBPF probe as active, with the collector's caveat when
// it has one. Without the caveat an attached probe that missed part of its
// subject reads exactly like one that saw all of it, and its zeros read as
// measurements.
func (s *Set) markActive(name string, c any) {
	s.probes.active(name, "eBPF")
	if cv, ok := c.(caveated); ok {
		if note := cv.Caveat(); note != "" {
			s.probes.caveat(name, note)
		}
	}
	if pc, ok := c.(partialCoverage); ok {
		s.probes.partial(name, pc.CoverageGaps())
	}
	if ua, ok := c.(uprobeAttached); ok {
		s.probes.attach(name, ua.UprobeAttach())
	}
}

// startCPUDemand starts the CPU of each enforcement period (#223), which needs a cgroup
// and no eBPF.
func (s *Set) startCPUDemand(cfg SetConfig, start func(*CPUDemandCollector) error) {
	if !s.enabled(cfg, SubsystemCPUDemand) {
		return
	}
	c := NewCPUDemandCollector()
	err := start(c)
	var never errCPUDemandUnsupported
	switch {
	case err == nil:
		s.CPUDemand = c
		s.Sources.CPUDemand = SourceProc
		s.probes.active(SubsystemCPUDemand, SourceProc)
		if note := c.Caveat(); note != "" {
			s.probes.caveat(SubsystemCPUDemand, note)
		}
	case errors.As(err, &never), runtime.GOOS != "linux":
		s.probes.unsupported(SubsystemCPUDemand, err.Error())
	default:
		fmt.Fprintf(os.Stderr, "warning: cpudemand collector unavailable: %v\n", err)
		s.probes.failed(SubsystemCPUDemand, err, true)
	}
}

// startCgroup starts the collectors that can observe a whole cgroup subtree
// (#94). It is deliberately a smaller set than PID mode, and the omissions are
// structural rather than unfinished work:
//
//   - memory and threads read /proc/<pid>/statm and /proc/<pid>/task for RSS
//     and thread enumeration — a subtree has no single pid to read;
//   - heap and TLS attach uprobes into one process's mapped libc/libssl;
//   - signals and exec lineage filter on a global pid of their own.
//
// Of the ones that do start, io loses top-file paths and security loses
// symbolized call sites (both need /proc/<pid>), and network skips its /proc
// bootstrap of pre-existing connections. Each StartCgroup documents its own
// degradation.
//
// There is no /proc fallback and nothing is simulated here: cgroup targeting is
// an in-kernel filter, so without eBPF there is simply nothing to start.
func (s *Set) startCgroup(cfg SetConfig) {
	// The omissions are reported, not merely skipped: "this scope cannot observe
	// heap" and "heap was switched off" reach a consumer as the same silence
	// otherwise, and only the second is something an operator can undo.
	unsupported := cgroupUnsupported
	if cfg.Tree {
		unsupported = treeUnsupported()
	}
	for name, why := range unsupported {
		s.probes.unsupported(name, why)
	}
	// The target cgroup's limits and host steal need no eBPF, only the path the
	// spec resolves to (#153). A tree followed in the kernel runs where ptop
	// does, so its limits and its CPUs are ptop's.
	host := NewHostCollector()
	hostErr := error(nil)
	if cfg.TreeMembers != nil {
		hostErr = host.Start(os.Getpid())
	} else {
		hostErr = host.StartCgroup(cfg.Cgroup)
	}
	if hostErr == nil {
		s.Host = host
	}
	s.startCPUDemand(cfg, func(c *CPUDemandCollector) error {
		if cfg.TreeMembers != nil {
			return errCPUDemandUnsupported("the command has no cgroup of its own, and ptop's has other processes in it")
		}
		return c.StartCgroup(cfg.Cgroup)
	})

	if cfg.NoEBPF {
		fmt.Fprintln(os.Stderr, "warning: --cgroup targeting needs eBPF; nothing started in --no-ebpf mode")
		for _, name := range cgroupSubsystems {
			s.probes.disabled(name, "--no-ebpf (cgroup targeting is an in-kernel filter: without eBPF there is nothing to start)")
		}
		return
	}

	if c := NewCPUEBPFCollector(); s.startCgroupCollector(SubsystemCPU, c, cfg) {
		s.CPUEBPF = c
		s.Sources.CPU = "eBPF"
	}
	if c := NewSyscallsEBPFCollector(); s.startCgroupCollector(SubsystemSyscalls, c, cfg) {
		s.SyscallsEBPF = c
		s.Sources.Syscalls = "eBPF"
	}
	if c := NewIOEBPFCollector(); s.startCgroupCollector(SubsystemIO, c, cfg) {
		s.IOEBPF = c
		s.Sources.IOFiles = "eBPF"
	}
	names := newConnNames() // what the processes resolve names their connections (#217)
	network := NewNetworkEBPFCollector()
	network.names = names
	if c := network; s.startCgroupCollector(SubsystemNetwork, c, cfg) {
		s.NetworkEBPF = c
		s.Sources.Net = SourceNetworkRich
	}
	drops := NewDropsEBPFCollector()
	drops.SetListCap(cfg.ListCap)
	if s.startCgroupCollector(SubsystemDrops, drops, cfg) {
		s.DropsEBPF = drops
		s.Sources.Drops = "eBPF"
	}
	db := NewDBClientEBPFCollector(cfg.DBPeers)
	db.SetListCap(cfg.ListCap)
	if s.startCgroupCollector(SubsystemDBClient, db, cfg) {
		s.DBClientEBPF = db
		s.Sources.DBClient = "eBPF"
	}
	if cfg.DB {
		served := NewDBEBPFCollector()
		served.SetListCap(cfg.ListCap)
		if s.startCgroupCollector(SubsystemDB, served, cfg) {
			s.DBEBPF = served
			s.Sources.DB = "eBPF"
		}
	} else {
		s.probes.disabled(SubsystemDB, dbNotEnabled)
	}
	dns := NewDNSEBPFCollector()
	dns.names = names
	dns.SetListCap(cfg.ListCap)
	if s.startCgroupCollector(SubsystemDNS, dns, cfg) {
		s.DNSEBPF = dns
		s.Sources.DNS = "eBPF"
	}
	tm := NewTLSMetaEBPFCollector()
	if s.startCgroupCollector(SubsystemTLSMeta, tm, cfg) {
		s.TLSMetaEBPF = tm
		s.Sources.TLSMeta = "eBPF"
	}
	// nil symbol source on both of these: cgroup mode symbolizes nothing at all
	// (a subtree has no single memory map to resolve against), so there is
	// nothing for an off-ELF source to supplement.
	futex := NewFutexEBPFCollector(nil)
	futex.SetListCap(cfg.ListCap)
	if s.startCgroupCollector(SubsystemFutex, futex, cfg) {
		s.FutexEBPF = futex
		s.Sources.Locks = "eBPF"
	}
	if c := NewSecurityEBPFCollector(nil); s.startCgroupCollector(SubsystemSecurity, c, cfg) {
		s.SecurityEBPF = c
		s.Sources.Security = "eBPF"
	}
	// A command's tree has a root, which a subtree named by its cgroup does
	// not: its exec is the first thing the probe sees, and every fork, exec
	// and exit after it is inside the cgroup (#226).
	if cfg.Tree && s.enabled(cfg, SubsystemLifecycle) {
		c := NewProcLifecycleEBPFCollector()
		start := func() error { return c.StartTree(cfg.Cgroup) }
		if cfg.TreeMembers != nil {
			start = func() error { return c.StartTreeTracked(cfg.TreeMembers) }
		}
		if err := start(); err != nil {
			warnEBPFFailure(SubsystemLifecycle, err)
			s.probes.failed(SubsystemLifecycle, err, bpf.Available)
		} else {
			s.ProcLifecycleEBPF = c
			s.Sources.Lifecycle = "eBPF"
			s.markActive(SubsystemLifecycle, c)
		}
	}
	// After the lifecycle probe: in a tree the kernel follows, that one takes
	// the command in at the exec this one begins at (bpf.OpenStartupTracer).
	if cfg.Tree {
		startup := NewStartupEBPFCollector(startupWindow(cfg))
		startup.SetListCap(cfg.ListCap)
		if s.startCgroupCollector(SubsystemStartup, startup, cfg) {
			s.StartupEBPF = startup
			s.Sources.Startup = "eBPF"
		}
	}
	// No heap probe over a subtree, but ptop's own CPU is still worth saying.
	s.startCost(cfg)
	s.startFilterCheck(cfg)
}

// treeStarter is a population collector that starts on a command's tree
// followed in the kernel (#226), as on a cgroup: every one startCgroup runs.
type treeStarter interface {
	startTree(bpf.Target) error
}

// startCgroupCollector starts c against a cgroup subtree, honouring --disable and
// reporting a failure — and a probe status — the same way PID mode does.
func (s *Set) startCgroupCollector(name string, c CgroupTargeter, cfg SetConfig) bool {
	if !s.enabled(cfg, name) {
		return false
	}
	start := func() error { return c.StartCgroup(cfg.Cgroup) }
	if cfg.TreeMembers != nil {
		start = func() error {
			ts, ok := c.(treeStarter)
			if !ok {
				return fmt.Errorf("%s cannot follow a tree in the kernel", name)
			}
			return ts.startTree(bpf.TargetTree(cfg.TreeMembers))
		}
	}
	if err := start(); err != nil {
		if errors.Is(err, bpf.ErrKernelTooOld) {
			s.probes.unsupported(name, bpf.ErrKernelTooOld.Error())
			return false
		}
		if errors.Is(err, bpf.ErrNoDatabase) {
			s.probes.unsupported(name, noDatabase(err))
			return false
		}
		if errors.Is(err, bpf.ErrNoDropReason) {
			s.probes.unsupported(name, bpf.ErrNoDropReason.Error())
			return false
		}
		warnEBPFFailure(name, err)
		s.probes.failed(name, err, bpf.Available)
		return false
	}
	s.markActive(name, c)
	return true
}

// Stop stops every started collector. It is idempotent and safe to call on a
// Set with nil fields (PID <= 0, or collectors that never started). Required
// by the headless server, which must release eBPF tracers on shutdown; the TUI
// wires it into Model.Close() so tracers don't linger after exit.
func (s *Set) Stop() {
	if s == nil {
		return
	}
	// First: the check reads the cpu and threads probes, whose Stop does not
	// wait for a reader.
	if s.FilterCheck != nil {
		s.FilterCheck.Stop()
	}
	if s.FD != nil {
		s.FD.Stop()
	}
	if s.CPUProc != nil {
		s.CPUProc.Stop()
	}
	if s.CPUEBPF != nil {
		s.CPUEBPF.Stop()
	}
	if s.ThreadsProc != nil {
		s.ThreadsProc.Stop()
	}
	if s.ThreadsEBPF != nil {
		s.ThreadsEBPF.Stop()
	}
	if s.OffCPUEBPF != nil {
		s.OffCPUEBPF.Stop()
	}
	if s.WaitsEBPF != nil {
		s.WaitsEBPF.Stop()
	}
	if s.MemProc != nil {
		s.MemProc.Stop()
	}
	if s.MemEBPF != nil {
		s.MemEBPF.Stop()
	}
	if s.CPUProfEBPF != nil {
		s.CPUProfEBPF.Stop()
		s.CPUProfEBPF = nil
	}
	if s.HeapEBPF != nil {
		s.HeapEBPF.Stop()
	}
	if s.IOWait != nil {
		s.IOWait.Stop()
	}
	if s.IOThroughput != nil {
		s.IOThroughput.Stop()
	}
	if s.SyscallsEBPF != nil {
		s.SyscallsEBPF.Stop()
	}
	if s.IOEBPF != nil {
		s.IOEBPF.Stop()
	}
	if s.NetworkEBPF != nil {
		s.NetworkEBPF.Stop()
	}
	if s.FutexEBPF != nil {
		s.FutexEBPF.Stop()
	}
	if s.DNSEBPF != nil {
		s.DNSEBPF.Stop()
	}
	if s.DropsEBPF != nil {
		s.DropsEBPF.Stop()
	}
	if s.CPUDemand != nil {
		s.CPUDemand.Stop()
	}
	if s.DBClientEBPF != nil {
		s.DBClientEBPF.Stop()
	}
	if s.DBEBPF != nil {
		s.DBEBPF.Stop()
	}
	if s.ResolverEBPF != nil {
		s.ResolverEBPF.Stop()
	}
	if s.TLSVerifyEBPF != nil { // before tlsmeta: it counts with it
		s.TLSVerifyEBPF.Stop()
	}
	if s.TLSMetaEBPF != nil {
		s.TLSMetaEBPF.Stop()
	}
	if s.SignalEBPF != nil {
		s.SignalEBPF.Stop()
	}
	if s.TLSEBPF != nil {
		s.TLSEBPF.Stop()
	}
	if s.TLSClassifyEBPF != nil {
		s.TLSClassifyEBPF.Stop()
	}
	if s.ProcContext != nil {
		s.ProcContext.Stop()
	}
	if s.Host != nil {
		s.Host.Stop()
	}
	if s.Cost != nil {
		s.Cost.Stop()
	}
	if s.StartupEBPF != nil {
		s.StartupEBPF.Stop()
	}
	if s.ProcLifecycleEBPF != nil {
		s.ProcLifecycleEBPF.Stop()
	}
	if s.SecurityEBPF != nil {
		s.SecurityEBPF.Stop()
	}
	if s.Modules != nil {
		s.Modules.Stop()
	}
	s.forgetShed()
}

// Collectors returns every started collector as a Collector. Used by consumers
// that fan-in all subscriptions generically (the headless gRPC server). Nil
// fields are skipped — appending a typed-nil pointer would yield a non-nil
// interface, so the explicit checks matter.
func (s *Set) Collectors() []Collector {
	if s == nil {
		return nil
	}
	var cs []Collector
	add := func(c Collector, ok bool) {
		if ok {
			cs = append(cs, c)
		}
	}
	// The probes behind the shared target filter (filterSubsystems): what they
	// publish is dropped once the filter check fails it (#199).
	held := func(c Collector, ok bool) {
		if ok {
			cs = append(cs, heldBack{c, &s.filterBlind})
		}
	}
	add(s.FD, s.FD != nil)
	add(s.CPUProc, s.CPUProc != nil)
	held(s.CPUEBPF, s.CPUEBPF != nil)
	add(s.ThreadsProc, s.ThreadsProc != nil)
	held(s.ThreadsEBPF, s.ThreadsEBPF != nil)
	held(s.OffCPUEBPF, s.OffCPUEBPF != nil)
	held(s.WaitsEBPF, s.WaitsEBPF != nil)
	add(s.MemProc, s.MemProc != nil)
	held(s.MemEBPF, s.MemEBPF != nil)
	held(s.HeapEBPF, s.HeapEBPF != nil)
	held(s.CPUProfEBPF, s.CPUProfEBPF != nil)
	held(s.GoPauseEBPF, s.GoPauseEBPF != nil)
	held(s.JVMPauseEBPF, s.JVMPauseEBPF != nil)
	add(s.IOWait, s.IOWait != nil)
	add(s.IOThroughput, s.IOThroughput != nil)
	held(s.SyscallsEBPF, s.SyscallsEBPF != nil)
	held(s.IOEBPF, s.IOEBPF != nil)
	held(s.NetworkEBPF, s.NetworkEBPF != nil)
	held(s.FutexEBPF, s.FutexEBPF != nil)
	held(s.DNSEBPF, s.DNSEBPF != nil)
	held(s.DropsEBPF, s.DropsEBPF != nil)
	held(s.DBClientEBPF, s.DBClientEBPF != nil)
	held(s.DBEBPF, s.DBEBPF != nil)
	held(s.ResolverEBPF, s.ResolverEBPF != nil)
	held(s.StartupEBPF, s.StartupEBPF != nil)
	held(s.TLSMetaEBPF, s.TLSMetaEBPF != nil)
	held(s.TLSVerifyEBPF, s.TLSVerifyEBPF != nil)
	add(s.SignalEBPF, s.SignalEBPF != nil)
	held(s.TLSEBPF, s.TLSEBPF != nil)
	held(s.TLSClassifyEBPF, s.TLSClassifyEBPF != nil)
	add(s.ProcContext, s.ProcContext != nil)
	add(s.Host, s.Host != nil)
	add(s.Cost, s.Cost != nil)
	add(s.FilterCheck, s.FilterCheck != nil)
	add(s.Modules, s.Modules != nil)
	add(s.CPUDemand, s.CPUDemand != nil)
	add(s.ProcLifecycleEBPF, s.ProcLifecycleEBPF != nil)
	held(s.SecurityEBPF, s.SecurityEBPF != nil)
	return cs
}

// namedCollector is a started collector with the probe it serves.
type namedCollector struct {
	probe string
	c     Collector
}

// named returns every started collector with its probe's name: the Subsystem*
// name, or the context collectors' own. Nil fields are skipped, as in
// Collectors.
func (s *Set) named() []namedCollector {
	var out []namedCollector
	add := func(probe string, c Collector, ok bool) {
		if ok {
			out = append(out, namedCollector{probe, c})
		}
	}
	add(SubsystemFD, s.FD, s.FD != nil)
	add(SubsystemCPU, s.CPUProc, s.CPUProc != nil)
	add(SubsystemCPU, s.CPUEBPF, s.CPUEBPF != nil)
	add(SubsystemThreads, s.ThreadsProc, s.ThreadsProc != nil)
	add(SubsystemThreads, s.ThreadsEBPF, s.ThreadsEBPF != nil)
	add(SubsystemOffCPU, s.OffCPUEBPF, s.OffCPUEBPF != nil)
	add(SubsystemWaits, s.WaitsEBPF, s.WaitsEBPF != nil)
	add(SubsystemMemory, s.MemProc, s.MemProc != nil)
	add(SubsystemMemory, s.MemEBPF, s.MemEBPF != nil)
	add(SubsystemHeap, s.HeapEBPF, s.HeapEBPF != nil)
	add(SubsystemCPUProf, s.CPUProfEBPF, s.CPUProfEBPF != nil)
	add(SubsystemGoPause, s.GoPauseEBPF, s.GoPauseEBPF != nil)
	add(SubsystemJVMPause, s.JVMPauseEBPF, s.JVMPauseEBPF != nil)
	add(SubsystemIO, s.IOWait, s.IOWait != nil)
	add(SubsystemIO, s.IOThroughput, s.IOThroughput != nil)
	add(SubsystemIO, s.IOEBPF, s.IOEBPF != nil)
	add(SubsystemSyscalls, s.SyscallsEBPF, s.SyscallsEBPF != nil)
	add(SubsystemNetwork, s.NetworkEBPF, s.NetworkEBPF != nil)
	add(SubsystemFutex, s.FutexEBPF, s.FutexEBPF != nil)
	add(SubsystemDNS, s.DNSEBPF, s.DNSEBPF != nil)
	add(SubsystemDrops, s.DropsEBPF, s.DropsEBPF != nil)
	add(SubsystemDBClient, s.DBClientEBPF, s.DBClientEBPF != nil)
	add(SubsystemDB, s.DBEBPF, s.DBEBPF != nil)
	add(SubsystemResolver, s.ResolverEBPF, s.ResolverEBPF != nil)
	add(SubsystemStartup, s.StartupEBPF, s.StartupEBPF != nil)
	add(SubsystemTLSMeta, s.TLSMetaEBPF, s.TLSMetaEBPF != nil)
	add(SubsystemTLSVerify, s.TLSVerifyEBPF, s.TLSVerifyEBPF != nil)
	add(SubsystemSignals, s.SignalEBPF, s.SignalEBPF != nil)
	add(SubsystemTLS, s.TLSEBPF, s.TLSEBPF != nil)
	add(SubsystemTLS, s.TLSClassifyEBPF, s.TLSClassifyEBPF != nil)
	add(SubsystemLifecycle, s.ProcLifecycleEBPF, s.ProcLifecycleEBPF != nil)
	add(SubsystemSecurity, s.SecurityEBPF, s.SecurityEBPF != nil)
	add(SubsystemModules, s.Modules, s.Modules != nil)
	add(SubsystemCPUDemand, s.CPUDemand, s.CPUDemand != nil)
	add("context", s.ProcContext, s.ProcContext != nil)
	add("host", s.Host, s.Host != nil)
	add("cost", s.Cost, s.Cost != nil)
	add("filtercheck", s.FilterCheck, s.FilterCheck != nil)
	return out
}

// Shed is what the Set's collectors shed from their own queues, by probe and
// value type, cumulative since they started (#272), in a stable order. A
// collector sheds when the one reading its channel falls behind: the bus,
// whose handlers run inline, so a slow handler is what fills it.
func (s *Set) Shed() []ShedCount {
	if s == nil {
		return nil
	}
	by := make(map[string]map[reflect.Type]uint64)
	for _, n := range s.named() {
		ch := n.c.Subscribe()
		if ch == nil {
			continue
		}
		m := by[n.probe]
		if m == nil {
			m = make(map[reflect.Type]uint64)
			by[n.probe] = m
		}
		shedOf(ch, m)
	}
	var out []ShedCount
	for probe, m := range by {
		for t, n := range m {
			out = append(out, ShedCount{Probe: probe, Type: t, Count: n})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Probe != out[j].Probe {
			return out[i].Probe < out[j].Probe
		}
		return out[i].Type.String() < out[j].Type.String()
	})
	return out
}

// forgetShed drops the tallies of every collector's channel, once the Set has
// stopped.
func (s *Set) forgetShed() {
	for _, n := range s.named() {
		if ch := n.c.Subscribe(); ch != nil {
			forgetShed(ch)
		}
	}
}

// Mock* report whether a subsystem has no real collector and must be
// simulated. They derive purely from which collectors started.

func (s *Set) MockFDs() bool          { return s.FD == nil }
func (s *Set) MockCPU() bool          { return s.CPUEBPF == nil && s.CPUProc == nil }
func (s *Set) MockThreads() bool      { return s.ThreadsEBPF == nil && s.ThreadsProc == nil }
func (s *Set) MockMem() bool          { return s.MemEBPF == nil && s.MemProc == nil }
func (s *Set) MockHeap() bool         { return s.HeapEBPF == nil }
func (s *Set) MockCPUProf() bool      { return s.CPUProfEBPF == nil }
func (s *Set) MockIOWait() bool       { return s.IOWait == nil }
func (s *Set) MockIOThroughput() bool { return s.IOThroughput == nil }
func (s *Set) MockSyscalls() bool     { return s.SyscallsEBPF == nil }
func (s *Set) MockIOFiles() bool      { return s.IOEBPF == nil }
func (s *Set) MockNet() bool          { return s.NetworkEBPF == nil }
func (s *Set) MockContext() bool      { return s.ProcContext == nil }

// warnEBPFFailure reports an eBPF collector start failure to stderr, but only
// when this binary actually embeds eBPF (-tags=ebpf). Without it, the failure
// is expected and silent — the /proc fallback handles it.
func warnEBPFFailure(name string, err error) {
	if !bpf.Available {
		return
	}
	fmt.Fprintf(os.Stderr, "warning: eBPF %s collector unavailable: %v\n", name, err)
}
