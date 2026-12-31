// Package report builds the capture report of `ptop --for` (#156): one fixed
// window over one target, digested into a CaptureReport an agent can read
// whole.
//
// A Builder consumes the stream's own events, the ones a gRPC subscriber and
// the JSONL export receive, so every number in a report is one the stream
// carried too. It has the shape of a serve.Sink. Emit aggregates in place,
// so nothing queues and nothing is shed on the way in.
//
// The rules every section follows are documented on CaptureReport in
// proto/report.proto. The two that shape this code:
//
//   - A total is the difference between an axis's first reading in the window
//     and its last. The first reading is the baseline, so a counter that was
//     already running when the window opened is not credited to it.
//   - A per-window figure (a CPU profile, the io histogram) is summed over
//     every reading after the first. The first reading's window began before
//     the report did, and leaving it out makes those figures cover the same
//     span as the totals.
package report

import (
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/trentas/ptop/pkg/collector"
	pb "github.com/trentas/ptop/pkg/streampb"
)

const (
	// DefaultTopN is how many entries a list carries unless asked otherwise.
	DefaultTopN = 10
	// MaxTopN bounds --top: past it a report stops fitting the context window
	// it exists for.
	MaxTopN = 50
	// CollectorListCap is the SetConfig.ListCap a capture runs its collectors
	// with. A report sums lists that each reading cuts, so a site cut from one
	// reading is missing from that reading's share of the sum. At 8, the
	// stream's cut, a busy target truncates most readings; past MaxTopN the
	// report keeps room for every site that could reach its own list.
	CollectorListCap = 64
)

// Config tunes a Builder.
type Config struct {
	// TopN is the most entries any list carries. 0 takes DefaultTopN.
	TopN int
	// ListCap is the collectors' SetConfig.ListCap: how many locks one reading
	// carries. The lock list says nothing of what it cut, so a reading that
	// long counts as truncated. 0 takes collector.DefaultListCap.
	ListCap int
}

// Window is when the capture ran, as the caller timed it, and how it ended.
type Window struct {
	Start, End time.Time
	Requested  time.Duration
	How        pb.WindowEnd
}

// Builder aggregates one window's events into a CaptureReport. It is safe for
// concurrent use.
type Builder struct {
	mu      sync.Mutex
	topN    int
	listCap int

	changes   []*pb.ProbeTransition
	retracted map[string]bool // probes whose readings a change took back (#199)
	context   *pb.ProcContext

	host    hostAgg
	cost    costAgg
	cpu     series
	prof    profAgg
	threads threadsAgg
	runq    histAgg
	pauses  histAgg
	jvmSP   histAgg // a JVM's safepoints (#189)
	jvmGC   histAgg // and its collections
	offcpu  offCPUAgg
	waits   waitsAgg
	config  configAgg
	mem     memAgg
	heap    heapAgg
	sys     sysAgg
	io      ioAgg
	fs      fsAgg
	net     netAgg
	netErr  counts[*pb.NetErrorCount]
	locks   lockAgg
	signals counts[*pb.SignalCount]
	life    lifeAgg
	sec     counts[*pb.SecurityCount]
	fds     fdAgg
	tls     tlsAgg // --tls-classify (#216)
	modules modulesAgg
	dns     dnsAgg       // #237
	resolve resolverAgg  // #217
	drops   dropsAgg     // #232
	demand  cpuDemandAgg // #223
	db      dbClientAgg  // #230
	served  dbStatementAgg
	startup *pb.Startup  // sent once
	tlsMeta tlsMetaAgg   // #215
	verify  tlsVerifyAgg // #215
}

// New returns an empty Builder.
func New(cfg Config) *Builder {
	b := &Builder{topN: cfg.TopN, listCap: cfg.ListCap}
	if b.topN <= 0 {
		b.topN = DefaultTopN
	}
	if b.listCap <= 0 {
		b.listCap = collector.DefaultListCap
	}
	return b
}

// Close satisfies serve.Sink. There is nothing to flush.
func (b *Builder) Close() error { return nil }

// Emit folds one stream event into the report.
func (b *Builder) Emit(ev *pb.Event) {
	if ev == nil {
		return
	}
	ts := ev.GetTsUnixNano()
	b.mu.Lock()
	defer b.mu.Unlock()

	if name := payloadProbe(ev.GetPayload()); name != "" && b.retracted[name] {
		return // sent before the change took effect, and arriving after it
	}
	switch p := ev.GetPayload().(type) {
	case *pb.Event_ProbeChange:
		b.changes = append(b.changes, &pb.ProbeTransition{TsUnixNano: ts, Probe: p.ProbeChange})
		if retracts(p.ProbeChange) {
			b.retract(p.ProbeChange.GetName())
		}
	case *pb.Event_ProcContext:
		b.context = p.ProcContext
	case *pb.Event_Host:
		b.host.add(ts, p.Host)
	case *pb.Event_CaptureCost:
		b.cost.add(p.CaptureCost)
	case *pb.Event_Cpu:
		b.cpu.add(p.Cpu.GetUsagePct())
	case *pb.Event_CpuProfile:
		b.prof.add(ts, p.CpuProfile)
	case *pb.Event_Threads:
		b.threads.add(p.Threads)
	case *pb.Event_RunqLatency:
		b.runq.add(ts, p.RunqLatency.GetCount(), p.RunqLatency.GetSumNs(), p.RunqLatency.GetBuckets())
	case *pb.Event_GoPauses:
		b.pauses.add(ts, p.GoPauses.GetCount(), p.GoPauses.GetSumNs(), p.GoPauses.GetBuckets())
	case *pb.Event_JvmPauses:
		// A lane that did not attach is absent from every reading, so its
		// section stays absent rather than reading as no pause.
		if h := p.JvmPauses.GetSafepoints(); h != nil {
			b.jvmSP.add(ts, h.GetCount(), h.GetSumNs(), h.GetBuckets())
		}
		if h := p.JvmPauses.GetGc(); h != nil {
			b.jvmGC.add(ts, h.GetCount(), h.GetSumNs(), h.GetBuckets())
		}
	case *pb.Event_OffCpu:
		b.offcpu.add(ts, p.OffCpu)
	case *pb.Event_Dns:
		b.dns.add(ts, p.Dns)
	case *pb.Event_PacketDrops:
		b.drops.add(ts, p.PacketDrops)
	case *pb.Event_CpuDemand:
		b.demand.add(ts, p.CpuDemand)
	case *pb.Event_DbClients:
		b.db.add(ts, p.DbClients)
	case *pb.Event_DbStatements:
		b.served.add(ts, p.DbStatements)
	case *pb.Event_Resolver:
		b.resolve.add(ts, p.Resolver)
	case *pb.Event_Startup:
		b.startup = p.Startup
	case *pb.Event_TlsHandshakes:
		b.tlsMeta.add(ts, p.TlsHandshakes)
	case *pb.Event_TlsVerification:
		b.verify.add(ts, p.TlsVerification)
	case *pb.Event_Waits:
		b.waits.add(ts, p.Waits)
	case *pb.Event_ConfigReads:
		b.config.add(ts, p.ConfigReads)
	case *pb.Event_TlsClassification:
		b.tls.add(ts, p.TlsClassification)
	case *pb.Event_LoadedModules:
		b.modules.add(ts, p.LoadedModules)
	case *pb.Event_Memory:
		b.mem.add(ts, p.Memory)
	case *pb.Event_Heap:
		b.heap.add(ts, p.Heap)
	case *pb.Event_Syscalls:
		b.sys.add(ts, p.Syscalls)
	case *pb.Event_Io:
		b.io.add(ts, p.Io)
	case *pb.Event_IoThroughput:
		b.io.readBps.add(p.IoThroughput.GetReadBytesPerS())
		b.io.writeBps.add(p.IoThroughput.GetWriteBytesPerS())
	case *pb.Event_IoWait:
		b.io.wait.add(p.IoWait.GetPct())
	case *pb.Event_FsEvent:
		b.fs.add(p.FsEvent)
	case *pb.Event_NetThroughput:
		b.net.addThroughput(ts, p.NetThroughput)
	case *pb.Event_Network:
		b.net.addConns(ts, p.Network)
	case *pb.Event_NetError:
		e := p.NetError
		k := fmt.Sprintf("%s\x00%s\x00%s\x00%d\x00%s", e.GetKind(), e.GetPhase(), e.GetRemote(), e.GetNameState(),
			strings.Join(e.GetNames(), " "))
		b.netErr.add(k, func() *pb.NetErrorCount {
			return &pb.NetErrorCount{Kind: e.GetKind(), Phase: e.GetPhase(), Remote: e.GetRemote(),
				Names: e.GetNames(), NameState: e.GetNameState()}
		})
	case *pb.Event_Locks:
		b.locks.add(ts, p.Locks, b.listCap)
	case *pb.Event_Signal:
		s := p.Signal
		b.signals.add(s.GetSignal()+"\x00"+s.GetSenderComm()+"\x00"+s.GetSender().String(), func() *pb.SignalCount {
			return &pb.SignalCount{Signal: s.GetSignal(), SenderComm: s.GetSenderComm(), Sender: s.GetSender()}
		})
	case *pb.Event_ProcLifecycle:
		b.life.add(ts, p.ProcLifecycle)
	case *pb.Event_OomKill:
		b.life.addOOM(p.OomKill)
	case *pb.Event_LifecycleLost:
		b.life.addLost(p.LifecycleLost)
	case *pb.Event_Security:
		b.addSecurity(p.Security)
	case *pb.Event_Fds:
		b.fds.add(p.Fds)
	case *pb.Event_FdEvent:
		b.fds.events++
	}
}

// Report renders what the Builder has seen. target is the handshake of the
// stream the events came from; it says which probes ran, and therefore which
// sections are absent for want of a probe rather than for want of events.
func (b *Builder) Report(target *pb.TargetInfo, w Window) *pb.CaptureReport {
	b.mu.Lock()
	defer b.mu.Unlock()

	n := b.topN
	target, modules := b.modules.report(target)
	r := &pb.CaptureReport{
		Target: target,
		Window: &pb.CaptureWindow{
			StartUnixNano: w.Start.UnixNano(),
			EndUnixNano:   w.End.UnixNano(),
			RequestedMs:   uint64(w.Requested.Milliseconds()),
			DurationMs:    uint64(max(w.End.Sub(w.Start), 0).Milliseconds()),
			End:           w.How,
			TopN:          uint32(n),
		},
		ProbeChanges:    b.changes,
		Context:         b.context,
		Host:            b.host.report(),
		Cost:            b.cost.report(),
		CpuProfile:      b.prof.report(n),
		Threads:         b.threadsReport(n),
		Memory:          b.mem.report(),
		Heap:            b.heap.report(n),
		Syscalls:        b.sys.report(n),
		Io:              b.ioReport(target, n),
		Network:         b.netReport(target, n),
		Locks:           b.locks.report(n),
		Fds:             b.fds.report(),
		OffCpu:          b.offcpu.report(n),
		Waits:           b.waits.report(n, w.End),
		ConfigReads:     b.config.report(w.End),
		TlsClassify:     b.tls.report(n),
		Modules:         modules,
		Startup:         b.startup,
		Dns:             b.dns.report(n),
		Resolver:        b.resolve.report(n),
		PacketDrops:     b.drops.report(n),
		CpuDemand:       b.demand.report(),
		DbClients:       b.db.report(n),
		DbStatements:    b.served.report(n),
		TlsHandshakes:   b.tlsMeta.report(n),
		TlsVerification: b.verify.report(n),
	}
	if d := b.cpu.dist(); d != nil {
		r.Cpu = &pb.CpuReport{UsagePct: d}
	}
	if b.signals.seen() || b.measured(target, collector.SubsystemSignals) {
		top, omitted := b.signals.top(n)
		r.Signals = &pb.SignalsReport{Total: b.signals.total, Signals: top, Omitted: omitted}
	}
	if b.life.any() || b.measured(target, collector.SubsystemLifecycle) {
		r.Lifecycle = b.life.report(n)
	}
	if b.sec.seen() || b.measured(target, collector.SubsystemSecurity) {
		r.Security = b.secReport(n)
	}
	return r
}

// ebpfActive reports whether the named probe ran on its eBPF lane, the only
// lane that sees the events its section counts. Its zeros are measurements
// then; otherwise the section is absent and target.probes says why. A PARTIAL
// probe ran there too (#210): its section stays, and target.probes says what
// it may have missed.
func ebpfActive(target *pb.TargetInfo, name string) bool {
	for _, p := range target.GetProbes() {
		if p.GetName() == name {
			s := p.GetState()
			return (s == pb.ProbeState_PROBE_STATE_ACTIVE || s == pb.ProbeState_PROBE_STATE_PARTIAL) && p.GetSource() == "eBPF"
		}
	}
	return false
}

// measured is ebpfActive for a probe whose readings still stand: one no change
// retracted during the window.
func (b *Builder) measured(target *pb.TargetInfo, name string) bool {
	return ebpfActive(target, name) && !b.retracted[name]
}

// retracts reports whether a change takes back what its probe read before it:
// the probe failed mid-window, or left its eBPF lane for another. Both say ptop
// can no longer vouch for what the eBPF lane read, which is what the filter
// check concludes when the target filter matched nothing (#199): every zero
// before it was the filter, not the target. A probe detached on purpose
// (--overhead-budget) read what it read, and keeps it.
func retracts(st *pb.ProbeInfo) bool {
	switch st.GetState() {
	case pb.ProbeState_PROBE_STATE_FAILED:
		return true
	case pb.ProbeState_PROBE_STATE_ACTIVE, pb.ProbeState_PROBE_STATE_PARTIAL:
		return st.GetSource() != "eBPF"
	}
	return false
}

// retract forgets what a probe's eBPF lane read, so its section is absent, as
// it would be had the probe never run, and the probe set says why. io keeps
// what its /proc lane read: iowait and throughput.
func (b *Builder) retract(name string) {
	if b.retracted == nil {
		b.retracted = make(map[string]bool)
	}
	b.retracted[name] = true
	switch name {
	case collector.SubsystemCPU:
		b.cpu = nil
	case collector.SubsystemCPUProf:
		b.prof = profAgg{}
	case collector.SubsystemThreads:
		b.threads, b.runq = threadsAgg{}, histAgg{}
	case collector.SubsystemGoPause:
		b.pauses = histAgg{}
	case collector.SubsystemJVMPause:
		b.jvmSP, b.jvmGC = histAgg{}, histAgg{}
	case collector.SubsystemOffCPU:
		b.offcpu = offCPUAgg{}
	case collector.SubsystemWaits:
		b.waits = waitsAgg{}
	case collector.SubsystemMemory:
		b.mem = memAgg{}
	case collector.SubsystemHeap:
		b.heap = heapAgg{}
	case collector.SubsystemSyscalls:
		b.sys = sysAgg{}
	case collector.SubsystemIO:
		b.io = ioAgg{readBps: b.io.readBps, writeBps: b.io.writeBps, wait: b.io.wait}
		b.fs = fsAgg{}
		b.config = configAgg{}
	case collector.SubsystemNetwork:
		b.net, b.netErr = netAgg{}, counts[*pb.NetErrorCount]{}
	case collector.SubsystemFutex:
		b.locks = lockAgg{}
	case collector.SubsystemSecurity:
		b.sec = counts[*pb.SecurityCount]{}
	case collector.SubsystemTLS:
		b.tls = tlsAgg{}
	case collector.SubsystemDNS:
		b.dns = dnsAgg{}
	case collector.SubsystemDrops:
		b.drops = dropsAgg{}
	case collector.SubsystemDBClient:
		b.db = dbClientAgg{}
	case collector.SubsystemDB:
		b.served = dbStatementAgg{}
	case collector.SubsystemResolver:
		b.resolve = resolverAgg{}
	case collector.SubsystemStartup:
		b.startup = nil
	case collector.SubsystemTLSMeta:
		b.tlsMeta = tlsMetaAgg{}
	case collector.SubsystemTLSVerify:
		b.verify = tlsVerifyAgg{}
	}
}

// payloadProbe names the probe whose eBPF lane sends a payload, for the
// payloads retract can take back; "" for the rest. A /proc lane that sends the
// same payload (cpu, memory, threads) runs only when the eBPF one did not, and
// then nothing retracts it.
func payloadProbe(p any) string {
	switch p.(type) {
	case *pb.Event_Cpu:
		return collector.SubsystemCPU
	case *pb.Event_CpuProfile:
		return collector.SubsystemCPUProf
	case *pb.Event_Threads, *pb.Event_RunqLatency:
		return collector.SubsystemThreads
	case *pb.Event_GoPauses:
		return collector.SubsystemGoPause
	case *pb.Event_JvmPauses:
		return collector.SubsystemJVMPause
	case *pb.Event_OffCpu:
		return collector.SubsystemOffCPU
	case *pb.Event_Waits:
		return collector.SubsystemWaits
	case *pb.Event_Memory:
		return collector.SubsystemMemory
	case *pb.Event_Heap:
		return collector.SubsystemHeap
	case *pb.Event_Syscalls:
		return collector.SubsystemSyscalls
	case *pb.Event_Io, *pb.Event_FsEvent, *pb.Event_ConfigReads:
		return collector.SubsystemIO
	case *pb.Event_NetThroughput, *pb.Event_Network, *pb.Event_NetError:
		return collector.SubsystemNetwork
	case *pb.Event_Locks:
		return collector.SubsystemFutex
	case *pb.Event_Security:
		return collector.SubsystemSecurity
	case *pb.Event_TlsClassification:
		return collector.SubsystemTLS
	case *pb.Event_Dns:
		return collector.SubsystemDNS
	case *pb.Event_PacketDrops:
		return collector.SubsystemDrops
	case *pb.Event_DbClients:
		return collector.SubsystemDBClient
	case *pb.Event_DbStatements:
		return collector.SubsystemDB
	case *pb.Event_Resolver:
		return collector.SubsystemResolver
	case *pb.Event_Startup:
		return collector.SubsystemStartup
	case *pb.Event_TlsHandshakes:
		return collector.SubsystemTLSMeta
	case *pb.Event_TlsVerification:
		return collector.SubsystemTLSVerify
	}
	return ""
}

// ─── Building blocks ────────────────────────────────────────────────────────

// series is the readings of one value, in arrival order.
type series []float64

func (s *series) add(v float64) { *s = append(*s, v) }

// dist summarizes the readings; nil when there are none.
func (s series) dist() *pb.Distribution {
	if len(s) == 0 {
		return nil
	}
	sorted := append([]float64(nil), s...)
	sort.Float64s(sorted)
	var sum float64
	for _, v := range s {
		sum += v
	}
	return &pb.Distribution{
		N:     uint32(len(s)),
		Min:   sorted[0],
		Mean:  sum / float64(len(s)),
		P50:   nearestRank(sorted, 50),
		P95:   nearestRank(sorted, 95),
		Max:   sorted[len(sorted)-1],
		First: s[0],
		Last:  s[len(s)-1],
	}
}

// nearestRank is the p-th percentile of sorted values: the smallest value at
// or above which p percent of the readings lie. It is always a reading, never
// an interpolation between two.
func nearestRank(sorted []float64, p float64) float64 {
	r := int(math.Ceil(p / 100 * float64(len(sorted))))
	r = max(r, 1)
	return sorted[r-1]
}

// span is when an axis's readings arrived. The first is the baseline of the
// axis's totals.
type span struct {
	n           uint32
	first, last int64
}

// add records a reading and reports whether it is the baseline.
func (s *span) add(ts int64) (baseline bool) {
	s.n++
	if s.n == 1 {
		s.first = ts
	}
	s.last = ts
	return s.n == 1
}

// ms is the time from the baseline to the last reading.
func (s span) ms() uint64 {
	if s.n < 2 || s.last <= s.first {
		return 0
	}
	return uint64((s.last - s.first) / int64(time.Millisecond))
}

// mono is one cumulative counter over a span: its value at the baseline
// reading and the highest value since. A counter first seen after the baseline
// started at zero. One that went backwards (a kernel entry evicted and
// recreated) keeps its high-water mark, so the difference never goes negative
// and no stretch is counted twice.
type mono struct{ base, top uint64 }

func (m *mono) see(v uint64, baseline bool) {
	if baseline {
		m.base, m.top = v, v
		return
	}
	m.top = max(m.top, v)
}

func (m mono) delta() uint64 { return m.top - m.base }

// nanos converts a mean in milliseconds over n calls back to the sum it was
// taken from, which is what a difference between two readings needs.
func nanos(meanMs float64, n uint64) uint64 {
	return uint64(math.Round(meanMs * 1e6 * float64(n)))
}

// ranked sorts rows by key, descending, ties broken by name so a report is
// the same however a map was iterated, and splits them at n.
func ranked[T any](rows []T, n int, key func(T) float64, name func(T) string) (top, rest []T) {
	sort.SliceStable(rows, func(i, j int) bool {
		ki, kj := key(rows[i]), key(rows[j])
		if ki != kj {
			return ki > kj
		}
		return name(rows[i]) < name(rows[j])
	})
	if len(rows) <= n {
		return rows, nil
	}
	return rows[:n], rows[n:]
}

// counts tallies events by a key, keeping one message per key to report.
type counts[T proto.Message] struct {
	total uint64
	rows  map[string]T
	n     map[string]uint64
}

func (c *counts[T]) add(key string, mk func() T) {
	if c.rows == nil {
		c.rows, c.n = make(map[string]T), make(map[string]uint64)
	}
	c.total++
	if _, ok := c.rows[key]; !ok {
		c.rows[key] = mk()
	}
	c.n[key]++
}

func (c *counts[T]) seen() bool { return c.total > 0 }

// top returns the n most frequent, with their counts set, and the count of the
// rest.
func (c *counts[T]) top(n int) ([]T, uint64) {
	keys := make([]string, 0, len(c.rows))
	for k := range c.rows {
		keys = append(keys, k)
	}
	top, rest := ranked(keys, n, func(k string) float64 { return float64(c.n[k]) }, func(k string) string { return k })
	out := make([]T, 0, len(top))
	for _, k := range top {
		m := proto.Clone(c.rows[k]).(T)
		setCount(m, c.n[k])
		out = append(out, m)
	}
	var omitted uint64
	for _, k := range rest {
		omitted += c.n[k]
	}
	return out, omitted
}

// setCount writes a tally into whichever count message it is.
func setCount(m proto.Message, n uint64) {
	switch x := m.(type) {
	case *pb.SignalCount:
		x.Count = n
	case *pb.NetErrorCount:
		x.Count = n
	case *pb.SecurityCount:
		x.Count = n
	case *pb.ExecCount:
		x.Count = n
	case *pb.FsEventCount:
		x.Count = n
	}
}

// ─── Context ────────────────────────────────────────────────────────────────

type hostAgg struct {
	span  span
	steal series
	pace  struct{ loop, syscall series }
	thr   struct {
		n                        uint32
		periods, throttled, usec mono
	}
	press  [3]stallAgg // cpu, memory, io
	limits *pb.CgroupLimits
}

type stallAgg struct {
	n, fullN   uint32
	some, full mono
}

func (s *stallAgg) add(p *pb.Pressure) {
	if p == nil {
		return
	}
	s.n++
	s.some.see(p.GetSome().GetTotalUsec(), s.n == 1)
	if p.GetFull() != nil {
		s.fullN++
		s.full.see(p.GetFull().GetTotalUsec(), s.fullN == 1)
	}
}

func (s stallAgg) report() *pb.StallTime {
	if s.n < 2 {
		return nil
	}
	st := &pb.StallTime{SomeUsec: s.some.delta()}
	if s.fullN >= 2 {
		st.FullUsec = proto.Uint64(s.full.delta())
	}
	return st
}

func (h *hostAgg) add(ts int64, s *pb.HostSample) {
	h.span.add(ts)
	if s.StealPct != nil {
		h.steal.add(s.GetStealPct())
	}
	if p := s.GetPace(); p != nil {
		h.pace.loop.add(p.GetLoopNsMedian())
		h.pace.syscall.add(p.GetSyscallNsMedian())
	}
	if t := s.GetThrottling(); t != nil {
		h.thr.n++
		first := h.thr.n == 1
		h.thr.periods.see(t.GetNrPeriods(), first)
		h.thr.throttled.see(t.GetNrThrottled(), first)
		h.thr.usec.see(t.GetThrottledUsec(), first)
	}
	if p := s.GetPressure(); p != nil {
		h.press[0].add(p.GetCpu())
		h.press[1].add(p.GetMemory())
		h.press[2].add(p.GetIo())
	}
	if s.GetLimits() != nil {
		h.limits = s.GetLimits()
	}
}

func (h *hostAgg) report() *pb.HostReport {
	if h.span.n == 0 {
		return nil
	}
	r := &pb.HostReport{Readings: h.span.n, SpanMs: h.span.ms(), StealPct: h.steal.dist(), Limits: h.limits,
		PaceLoopNs: h.pace.loop.dist(), PaceSyscallNs: h.pace.syscall.dist()}
	if h.thr.n >= 2 {
		r.Throttling = &pb.CpuThrottling{
			NrPeriods:     h.thr.periods.delta(),
			NrThrottled:   h.thr.throttled.delta(),
			ThrottledUsec: h.thr.usec.delta(),
		}
	}
	cpu, mem, io := h.press[0].report(), h.press[1].report(), h.press[2].report()
	if cpu != nil || mem != nil || io != nil {
		r.Pressure = &pb.PressureReport{Cpu: cpu, Memory: mem, Io: io}
	}
	return r
}

type costAgg struct {
	n      uint32
	ptop   series
	probes map[string]*probeCostAgg
	order  []string
	tramp  *trampAgg // nil until a reading carries them
}

type trampAgg struct{ count, lat mono }

type probeCostAgg struct {
	est, share       series
	entries, returns uint64
	calibration      string
}

func (c *costAgg) add(cc *pb.CaptureCost) {
	c.n++
	if cc.PtopCpuPct != nil {
		c.ptop.add(cc.GetPtopCpuPct())
	}
	if t := cc.GetTrampolineSyscalls(); t != nil {
		base := c.tramp == nil
		if base {
			c.tramp = &trampAgg{}
		}
		c.tramp.count.see(t.GetCount(), base)
		c.tramp.lat.see(t.GetLatencyNs(), base)
	}
	for _, p := range cc.GetProbes() {
		if c.probes == nil {
			c.probes = make(map[string]*probeCostAgg)
		}
		a := c.probes[p.GetProbe()]
		if a == nil {
			a = &probeCostAgg{}
			c.probes[p.GetProbe()] = a
			c.order = append(c.order, p.GetProbe())
		}
		a.est.add(p.GetEstimatePct())
		if p.TargetSharePct != nil {
			a.share.add(p.GetTargetSharePct())
		}
		// Hits are per window; the first reading's window began before the
		// report did.
		if c.n > 1 {
			a.entries += p.GetEntries()
			a.returns += p.GetReturns()
		}
		a.calibration = p.GetCalibration()
	}
}

func (c *costAgg) report() *pb.CostReport {
	if c.n == 0 {
		return nil
	}
	r := &pb.CostReport{PtopCpuPct: c.ptop.dist()}
	if c.tramp != nil {
		r.TrampolineSyscalls = &pb.TrampolineSyscalls{Count: c.tramp.count.delta(), LatencyNs: c.tramp.lat.delta()}
	}
	for _, name := range c.order {
		a := c.probes[name]
		r.Probes = append(r.Probes, &pb.ProbeCostReport{
			Probe: name, EstimatePct: a.est.dist(), TargetSharePct: a.share.dist(),
			Entries: a.entries, Returns: a.returns, Calibration: a.calibration,
		})
	}
	return r
}

// ─── CPU ────────────────────────────────────────────────────────────────────

type profSite struct {
	site            *pb.CpuSite // from the window where it took the most samples
	best            uint64
	samples, kernel uint64
}

type profAgg struct {
	span                      span
	sites                     map[string]*profSite
	total, unresolved, kernel uint64
	windowMs                  uint64
	rateMs                    float64 // Σ sample_rate_hz × window_ms
	requested                 float64
	scope                     pb.StackScope
	truncated                 uint32
	// The windows' samples by leaf state and stack end (#221), nil until a
	// window carried them: a server older than the fields says nothing.
	states *pb.SymbolStateCounts
	ends   *pb.StackEndCounts
}

func (a *profAgg) add(ts int64, p *pb.CpuProfile) {
	a.requested, a.scope = p.GetRequestedRateHz(), p.GetStackScope()
	if a.span.add(ts) {
		return // the baseline's window began before the report did
	}
	if a.sites == nil {
		a.sites = make(map[string]*profSite)
	}
	a.total += p.GetTotalSamples()
	a.unresolved += p.GetUnresolvedSamples()
	a.kernel += p.GetKernelModeSamples()
	a.windowMs += p.GetWindowMs()
	a.rateMs += p.GetSampleRateHz() * float64(p.GetWindowMs())
	if p.GetTotalSites() > uint32(len(p.GetSites())) {
		a.truncated++
	}
	if st := p.GetLeafStates(); st != nil {
		if a.states == nil {
			a.states = &pb.SymbolStateCounts{}
		}
		a.states.Symbolized += st.GetSymbolized()
		a.states.FunctionOnly += st.GetFunctionOnly()
		a.states.ModuleOffset += st.GetModuleOffset()
		a.states.Unresolved += st.GetUnresolved()
	}
	if e := p.GetStackEnds(); e != nil {
		if a.ends == nil {
			a.ends = &pb.StackEndCounts{}
		}
		a.ends.Complete += e.GetComplete()
		a.ends.Depth += e.GetDepth()
		a.ends.Copy += e.GetCopy()
		a.ends.Lost += e.GetLost()
		a.ends.NotCaptured += e.GetNotCaptured()
		a.ends.FramePointers += e.GetFramePointers()
	}
	for _, s := range p.GetSites() {
		// The collector's own fold rule, so a function merges across windows
		// exactly as it merged within one.
		k := collector.CPUSite{Func: s.GetFunc(), Module: s.GetModule(), Addr: s.GetAddr()}.Key()
		r := a.sites[k]
		if r == nil {
			r = &profSite{}
			a.sites[k] = r
		}
		r.samples += s.GetSamples()
		r.kernel += s.GetKernelModeSamples()
		if r.site == nil || s.GetSamples() > r.best {
			r.site, r.best = s, s.GetSamples()
		}
	}
}

func (a *profAgg) report(n int) *pb.CpuProfileReport {
	if a.span.n == 0 {
		return nil
	}
	r := &pb.CpuProfileReport{
		Readings:          a.span.n,
		SpanMs:            a.windowMs,
		TotalSamples:      a.total,
		UnresolvedSamples: a.unresolved,
		KernelModeSamples: a.kernel,
		TotalSites:        uint32(len(a.sites)),
		TruncatedReadings: a.truncated,
		RequestedRateHz:   a.requested,
		StackScope:        a.scope,
		LeafStates:        a.states,
		StackEnds:         a.ends,
	}
	if a.windowMs > 0 {
		r.SampleRateHz = a.rateMs / float64(a.windowMs)
	}
	rows := make([]*profSite, 0, len(a.sites))
	for _, s := range a.sites {
		rows = append(rows, s)
	}
	top, _ := ranked(rows, n,
		func(s *profSite) float64 { return float64(s.samples) },
		func(s *profSite) string {
			return collector.CPUSite{Func: s.site.GetFunc(), Module: s.site.GetModule(), Addr: s.site.GetAddr()}.Key()
		})
	listed := uint64(0)
	for _, s := range top {
		site := proto.Clone(s.site).(*pb.CpuSite)
		site.Samples, site.KernelModeSamples = s.samples, s.kernel
		site.SharePct = share(s.samples, a.total)
		r.Sites = append(r.Sites, site)
		listed += s.samples
	}
	// Everything not in a listed site's count: the functions cut here and the
	// ones each window's own list had already cut.
	if seen := a.unresolved + listed; a.total > seen {
		r.OmittedSamples = a.total - seen
	}
	return r
}

func share(part, whole uint64) float64 {
	if whole == 0 {
		return 0
	}
	return float64(part) / float64(whole) * 100
}

// ─── Threads ────────────────────────────────────────────────────────────────

type threadRow struct {
	tid                  int32
	name, state, waiting string
	n                    uint32
	cpu, off, runq       float64 // summed over its readings
	ctx                  uint64
}

type threadsAgg struct {
	readings uint32
	count    series
	rows     map[int32]*threadRow
}

func (a *threadsAgg) add(s *pb.ThreadSnapshot) {
	a.readings++
	a.count.add(float64(len(s.GetThreads())))
	if a.rows == nil {
		a.rows = make(map[int32]*threadRow)
	}
	for _, t := range s.GetThreads() {
		r := a.rows[t.GetTid()]
		if r == nil {
			r = &threadRow{tid: t.GetTid()}
			a.rows[t.GetTid()] = r
		}
		r.name, r.state, r.waiting = t.GetName(), t.GetState(), t.GetWaiting()
		r.n++
		r.cpu += t.GetCpuPct()
		r.off += t.GetOffCpuPct()
		r.runq += t.GetRunqWaitPct()
		r.ctx += t.GetCtxSwitches()
	}
}

func (b *Builder) threadsReport(n int) *pb.ThreadsReport {
	a := &b.threads
	runq, pauses := b.runq.report(), b.pauses.report()
	jvmSP, jvmGC := b.jvmSP.report(), b.jvmGC.report()
	if a.readings == 0 && runq == nil && pauses == nil && jvmSP == nil && jvmGC == nil {
		return nil
	}
	r := &pb.ThreadsReport{
		Readings:      a.readings,
		Count:         a.count.dist(),
		TotalThreads:  uint32(len(a.rows)),
		RunqLatency:   runq,
		GoPauses:      pauses,
		JvmSafepoints: jvmSP,
		JvmGcPauses:   jvmGC,
	}
	rows := make([]*threadRow, 0, len(a.rows))
	for _, t := range a.rows {
		rows = append(rows, t)
	}
	// On-CPU time over the window is the sum of a thread's per-reading shares.
	top, rest := ranked(rows, n,
		func(t *threadRow) float64 { return t.cpu },
		func(t *threadRow) string { return fmt.Sprintf("%010d", t.tid) })
	for _, t := range top {
		k := float64(t.n)
		r.Threads = append(r.Threads, &pb.ThreadSummary{
			Tid: t.tid, Name: t.name, Readings: t.n,
			CpuPct: t.cpu / k, OffCpuPct: t.off / k, RunqWaitPct: t.runq / k,
			CtxSwitches: t.ctx, State: t.state, Waiting: t.waiting,
		})
	}
	for _, t := range rest {
		r.OmittedCpuPct += t.cpu
	}
	if a.readings > 0 {
		r.OmittedCpuPct /= float64(a.readings)
	}
	return r
}

type histAgg struct {
	span       span
	count, sum mono
	buckets    []mono
}

func (h *histAgg) add(ts int64, count, sum uint64, buckets []uint64) {
	base := h.span.add(ts)
	h.count.see(count, base)
	h.sum.see(sum, base)
	for len(h.buckets) < len(buckets) {
		h.buckets = append(h.buckets, mono{})
	}
	for i, v := range buckets {
		h.buckets[i].see(v, base)
	}
}

func (h *histAgg) report() *pb.LatencyHistogram {
	if h.span.n == 0 {
		return nil
	}
	r := &pb.LatencyHistogram{Readings: h.span.n, SpanMs: h.span.ms(), Count: h.count.delta(), SumNs: h.sum.delta()}
	for _, b := range h.buckets {
		r.Buckets = append(r.Buckets, b.delta())
	}
	return r
}

// ─── Loaded modules (#290) ──────────────────────────────────────────────────

// modulesAgg keeps the last inventory of mapped files the window saw. Each one
// is whole, so nothing is summed or differenced.
type modulesAgg struct {
	last   *pb.LoadedModules
	lastTs int64
}

func (a *modulesAgg) add(ts int64, m *pb.LoadedModules) {
	if a.last == nil || ts >= a.lastTs {
		a.last, a.lastTs = m, ts
	}
}

// report is the inventory, and the handshake without its own copy. The
// handshake's stands when no event came: the collector publishes on a change,
// and the first inventory usually leaves before the window opens.
func (a *modulesAgg) report(target *pb.TargetInfo) (*pb.TargetInfo, *pb.LoadedModules) {
	m := a.last
	if target.GetModules() == nil {
		return target, m
	}
	if m == nil {
		m = target.GetModules()
	}
	target = proto.Clone(target).(*pb.TargetInfo)
	target.Modules = nil
	return target, m
}

// ─── Off-CPU (#228) ─────────────────────────────────────────────────────────

// configAgg keeps the window's last kubelet volume reading (#245). Like a
// waits snapshot it stands alone: its counts run from the watch's start, and
// nothing is differenced. The collector cuts its file lists already.
type configAgg struct {
	readings uint32
	last     *pb.ConfigReads
	lastTs   int64
}

func (a *configAgg) add(ts int64, c *pb.ConfigReads) {
	a.readings++
	if ts >= a.lastTs {
		a.last, a.lastTs = c, ts
	}
}

func (a *configAgg) report(end time.Time) *pb.ConfigReadsReport {
	if a.readings == 0 || a.last == nil {
		return nil
	}
	return &pb.ConfigReadsReport{
		Readings: a.readings,
		AgeNs:    uint64(max(end.UnixNano()-a.lastTs, 0)),
		Last:     a.last,
	}
}

// waitsAgg keeps the window's last waits snapshot (#244). A snapshot is a
// state, not a count: it is neither summed nor differenced. What it adds over
// the window is how many snapshots came and the most threads any one held
// blocked.
type waitsAgg struct {
	readings   uint32
	last       *pb.Waits
	lastTs     int64
	maxBlocked uint32
}

func (a *waitsAgg) add(ts int64, w *pb.Waits) {
	a.readings++
	if ts >= a.lastTs {
		a.last, a.lastTs = w, ts
	}
	a.maxBlocked = max(a.maxBlocked, w.GetBlockedTotal())
}

// report renders the last snapshot with its lists cut to n; the totals still
// count everything.
func (a *waitsAgg) report(n int, end time.Time) *pb.WaitsReport {
	if a.readings == 0 || a.last == nil {
		return nil
	}
	last := proto.Clone(a.last).(*pb.Waits)
	if n > 0 {
		if len(last.Blocked) > n {
			last.Blocked = last.Blocked[:n]
		}
		if len(last.Locks) > n {
			last.Locks = last.Locks[:n]
		}
		if len(last.Roots) > n {
			last.Roots = last.Roots[:n]
		}
		if len(last.Pending) > n {
			last.Pending = last.Pending[:n]
		}
	}
	return &pb.WaitsReport{
		Readings:   a.readings,
		AgeNs:      uint64(max(end.UnixNano()-a.lastTs, 0)),
		Last:       last,
		MaxBlocked: a.maxBlocked,
	}
}

// offCPUAgg differences the cumulative OffCpu readings: the last less the
// first, per reason and per site.
type offCPUAgg struct {
	span      span
	threads   series
	reasons   map[pb.OffCpuReason]*offReasonRow
	sites     map[string]*offSiteRow
	truncated uint32
	lost      [2]mono // stack lost: count, ns
	overflow  [2]mono // site table full: count, ns
	version   uint32
}

type offReasonRow struct {
	count, sum, since mono
	buckets           []mono
}

type offSiteRow struct {
	site       *pb.OffCpuSite // the latest reading's
	count, sum mono
	copies     mono
}

// offSiteKey is a site's identity across readings: its call site when it has
// one, else the stack it was named by.
func offSiteKey(s *pb.OffCpuSite) string {
	k := fmt.Sprintf("%d\x00%s\x00%s\x00", s.GetReason(), s.GetSyscall(), s.GetFdClass())
	if cs := s.GetCallSite(); cs != nil {
		return k + fmt.Sprintf("%s\x00%x", cs.GetModule(), cs.GetOffset())
	}
	return k + fmt.Sprintf("stack %x", s.GetStackId())
}

func (a *offCPUAgg) add(ts int64, o *pb.OffCpu) {
	base := a.span.add(ts)
	a.threads.add(float64(o.GetThreads()))
	a.version = o.GetReasonsVersion()
	if uint32(len(o.GetSites())) < o.GetTotalSites() {
		a.truncated++ // the reading says what it cut
	}
	if a.reasons == nil {
		a.reasons = make(map[pb.OffCpuReason]*offReasonRow)
		a.sites = make(map[string]*offSiteRow)
	}
	for _, r := range o.GetReasons() {
		row := a.reasons[r.GetReason()]
		if row == nil {
			row = &offReasonRow{}
			a.reasons[r.GetReason()] = row
		}
		row.count.see(r.GetCount(), base)
		row.sum.see(r.GetSumNs(), base)
		row.since.see(r.GetSinceAttachNs(), base)
		for len(row.buckets) < len(r.GetBuckets()) {
			row.buckets = append(row.buckets, mono{})
		}
		for i, v := range r.GetBuckets() {
			row.buckets[i].see(v, base)
		}
	}
	for _, s := range o.GetSites() {
		k := offSiteKey(s)
		row := a.sites[k]
		if row == nil {
			row = &offSiteRow{}
			a.sites[k] = row
		}
		row.site = s
		row.count.see(s.GetCount(), base)
		row.sum.see(s.GetSumNs(), base)
		row.copies.see(s.GetStackCopies(), base)
	}
	a.lost[0].see(o.GetStackLostCount(), base)
	a.lost[1].see(o.GetStackLostNs(), base)
	a.overflow[0].see(o.GetSiteOverflowCount(), base)
	a.overflow[1].see(o.GetSiteOverflowNs(), base)
}

func (a *offCPUAgg) report(n int) *pb.OffCpuReport {
	if a.span.n == 0 {
		return nil
	}
	r := &pb.OffCpuReport{
		Readings:          a.span.n,
		SpanMs:            a.span.ms(),
		Threads:           a.threads.dist(),
		TruncatedReadings: a.truncated,
		StackLostCount:    a.lost[0].delta(),
		StackLostNs:       a.lost[1].delta(),
		SiteOverflowCount: a.overflow[0].delta(),
		SiteOverflowNs:    a.overflow[1].delta(),
		ReasonsVersion:    a.version,
	}
	r.Partial = r.StackLostCount > 0 || r.SiteOverflowCount > 0
	reasons := make([]pb.OffCpuReason, 0, len(a.reasons))
	for k := range a.reasons {
		reasons = append(reasons, k)
	}
	sort.Slice(reasons, func(i, j int) bool { return reasons[i] < reasons[j] })
	for _, k := range reasons {
		row := a.reasons[k]
		if row.sum.delta() == 0 && row.count.delta() == 0 {
			continue
		}
		h := &pb.LatencyHistogram{Readings: a.span.n, SpanMs: a.span.ms(), Count: row.count.delta(), SumNs: row.sum.delta()}
		for _, b := range row.buckets {
			h.Buckets = append(h.Buckets, b.delta())
		}
		r.Reasons = append(r.Reasons, &pb.OffCpuReasonSummary{
			Reason: k, Waits: h, SumNs: row.sum.delta(), SinceAttachNs: row.since.delta(),
		})
	}
	rows := make([]*offSiteRow, 0, len(a.sites))
	keys := map[*offSiteRow]string{}
	for k, s := range a.sites {
		if s.sum.delta() > 0 || s.count.delta() > 0 {
			rows = append(rows, s)
			keys[s] = k
		}
	}
	r.TotalSites = uint32(len(rows))
	top, rest := ranked(rows, n,
		func(s *offSiteRow) float64 { return float64(s.sum.delta()) },
		func(s *offSiteRow) string { return keys[s] })
	for _, s := range top {
		site := &pb.OffCpuSite{
			Reason: s.site.GetReason(), Syscall: s.site.GetSyscall(), FdClass: s.site.GetFdClass(),
			CallSite: s.site.GetCallSite(), StackId: s.site.GetStackId(),
			Count: s.count.delta(), SumNs: s.sum.delta(),
			StackEnd: s.site.GetStackEnd(), StackCopies: s.copies.delta(),
		}
		r.Sites = append(r.Sites, site)
	}
	for _, s := range rest {
		r.OmittedCount += s.count.delta()
		r.OmittedNs += s.sum.delta()
	}
	return r
}

// ─── Memory ─────────────────────────────────────────────────────────────────

// memAgg leaves MemoryReport.heap_bytes unset: it carried the data segment,
// and an agent reading the report has the field's name to go on (#205).
type memAgg struct {
	span            span
	rss, anon, data series
	faults          mono
}

func (m *memAgg) add(ts int64, s *pb.MemStats) {
	base := m.span.add(ts)
	m.rss.add(float64(s.GetRssBytes()))
	if s.AnonBytes != nil {
		m.anon.add(float64(s.GetAnonBytes()))
	}
	if s.DataBytes != nil {
		m.data.add(float64(s.GetDataBytes()))
	}
	m.faults.see(s.GetPageFaults(), base)
}

func (m *memAgg) report() *pb.MemoryReport {
	if m.span.n == 0 {
		return nil
	}
	return &pb.MemoryReport{
		Readings: m.span.n, SpanMs: m.span.ms(),
		RssBytes: m.rss.dist(), AnonBytes: m.anon.dist(), DataBytes: m.data.dist(),
		PageFaults: m.faults.delta(),
	}
}

type heapRow struct {
	site         *pb.HeapCallSite // its last reading
	count, bytes mono
}

type heapAgg struct {
	span          span
	lane          string
	liveMeasured  bool
	sampleBytes   uint64
	allocs, bytes float64 // each reading's rate × its interval, summed
	prevTs        int64
	live          series
	rows          map[uint64]*heapRow // Go lane, by call site
	all           struct{ count, bytes mono }
	last          *pb.HeapSnapshot // libc lane: the list is the last reading's
	truncated     uint32
}

func (a *heapAgg) add(ts int64, h *pb.HeapSnapshot) {
	base := a.span.add(ts)
	a.lane, a.liveMeasured, a.sampleBytes = h.GetLane(), h.GetLiveMeasured(), h.GetSampleBytes()
	if h.GetLiveMeasured() {
		a.live.add(float64(h.GetLiveHeapBytes()))
	}
	// A reading's rate is over the interval since the previous one, measured
	// on the clock that stamped both.
	if !base && ts > a.prevTs {
		dt := float64(ts-a.prevTs) / 1e9
		a.allocs += h.GetAllocRate() * dt
		a.bytes += h.GetAllocBytesRate() * dt
	}
	a.prevTs = ts
	a.last = h
	if h.GetLane() != collector.HeapLaneGo {
		return
	}
	if h.GetTotalCallSites() > uint32(len(h.GetTopCallSites())) {
		a.truncated++
	}
	if a.rows == nil {
		a.rows = make(map[uint64]*heapRow)
	}
	count, bytes := h.GetOmittedAllocCount(), h.GetOmittedAllocBytes()
	for _, s := range h.GetTopCallSites() {
		r := a.rows[s.GetCallSite()]
		if r == nil {
			r = &heapRow{}
			a.rows[s.GetCallSite()] = r
		}
		r.site = s
		r.count.see(s.GetAllocCount(), base)
		r.bytes.see(s.GetAllocBytes(), base)
		count += s.GetAllocCount()
		bytes += s.GetAllocBytes()
	}
	// Every site's allocations, listed or cut, as one cumulative counter: what
	// the report's own cut leaves out is this less what it lists.
	a.all.count.see(count, base)
	a.all.bytes.see(bytes, base)
}

func (a *heapAgg) report(n int) *pb.HeapReport {
	if a.span.n == 0 {
		return nil
	}
	r := &pb.HeapReport{
		Lane: a.lane, LiveMeasured: a.liveMeasured, SampleBytes: a.sampleBytes,
		Readings: a.span.n, SpanMs: a.span.ms(),
		AllocCount: uint64(math.Round(a.allocs)), AllocBytes: uint64(math.Round(a.bytes)),
		LiveHeapBytes: a.live.dist(),
	}
	if a.lane != collector.HeapLaneGo {
		a.libcSites(r, n)
		return r
	}
	r.TruncatedReadings = a.truncated
	rows := make([]*heapRow, 0, len(a.rows))
	for _, s := range a.rows {
		if s.count.delta() > 0 || s.bytes.delta() > 0 {
			rows = append(rows, s)
		}
	}
	r.TotalCallSites = uint32(len(rows))
	top, _ := ranked(rows, n,
		func(s *heapRow) float64 { return float64(s.bytes.delta()) },
		func(s *heapRow) string { return s.site.GetAddrHex() })
	var count, bytes uint64
	for _, s := range top {
		site := proto.Clone(s.site).(*pb.HeapCallSite)
		site.AllocCount, site.AllocBytes = s.count.delta(), s.bytes.delta()
		r.Sites = append(r.Sites, site)
		count += site.AllocCount
		bytes += site.AllocBytes
	}
	r.OmittedAllocCount = sub(a.all.count.delta(), count)
	r.OmittedAllocBytes = sub(a.all.bytes.delta(), bytes)
	return r
}

// libcSites lists the live set at the last reading: the libc lane keeps live
// allocations per site, not what each site allocated over time.
func (a *heapAgg) libcSites(r *pb.HeapReport, n int) {
	h := a.last
	sites := append([]*pb.HeapCallSite(nil), h.GetTopCallSites()...)
	top, rest := ranked(sites, n,
		func(s *pb.HeapCallSite) float64 { return float64(s.GetLiveBytes()) },
		func(s *pb.HeapCallSite) string { return s.GetAddrHex() })
	r.Sites = top
	r.TotalCallSites = h.GetTotalCallSites()
	r.OmittedAllocCount = h.GetOmittedAllocCount()
	r.OmittedAllocBytes = h.GetOmittedAllocBytes()
	r.OmittedLiveBytes = h.GetOmittedLiveBytes()
	for _, s := range rest {
		r.OmittedAllocCount += s.GetAllocCount()
		r.OmittedAllocBytes += s.GetAllocBytes()
		r.OmittedLiveBytes += s.GetLiveBytes()
	}
}

func sub(a, b uint64) uint64 {
	if a < b {
		return 0
	}
	return a - b
}

// ─── Syscalls ───────────────────────────────────────────────────────────────

type sysRow struct {
	name       string
	count, lat mono
	timed      bool
	classes    map[string]*sysClass
	errs       mono
	errsSeen   bool // the source counts failures
	unkeyed    mono
}

type sysClass struct{ count, lat mono }

type sysAgg struct {
	span span
	rows map[string]*sysRow
	errs errAgg
}

func (a *sysAgg) add(ts int64, s *pb.SyscallSnapshot) {
	base := a.span.add(ts)
	a.errs.meta(s)
	if a.rows == nil {
		a.rows = make(map[string]*sysRow)
	}
	for _, st := range s.GetStats() {
		r := a.rows[st.GetName()]
		if r == nil {
			r = &sysRow{name: st.GetName(), classes: make(map[string]*sysClass)}
			a.rows[st.GetName()] = r
		}
		r.count.see(st.GetCount(), base)
		if st.LatencyNs != nil {
			r.timed = true
			r.lat.see(st.GetLatencyNs(), base)
		}
		if st.Errors != nil {
			r.errsSeen = true
			r.errs.see(st.GetErrors(), base)
			r.unkeyed.see(st.GetUnkeyedErrors(), base)
		}
		for _, f := range st.GetFailures() {
			a.errs.see(f, base)
		}
		for _, fc := range st.GetFdClasses() {
			c := r.classes[fc.GetFdClass()]
			if c == nil {
				c = &sysClass{}
				r.classes[fc.GetFdClass()] = c
			}
			c.count.see(fc.GetCount(), base)
			c.lat.see(fc.GetLatencyNs(), base)
		}
	}
}

func (a *sysAgg) report(n int) *pb.SyscallsReport {
	if a.span.n == 0 {
		return nil
	}
	r := &pb.SyscallsReport{Readings: a.span.n, SpanMs: a.span.ms()}
	timed := false
	rows := make([]*sysRow, 0, len(a.rows))
	for _, s := range a.rows {
		if s.count.delta() == 0 {
			continue
		}
		rows = append(rows, s)
		timed = timed || s.timed
		r.Count += s.count.delta()
	}
	r.TotalSyscalls = uint32(len(rows))
	key := func(s *sysRow) float64 { return float64(s.count.delta()) }
	if timed {
		key = func(s *sysRow) float64 { return float64(s.lat.delta()) }
	}
	top, rest := ranked(rows, n, key, func(s *sysRow) string { return s.name })
	var lat, omittedLat, errs, unkeyed uint64
	errsSeen := false
	for _, s := range rows {
		errs += s.errs.delta()
		unkeyed += s.unkeyed.delta()
		errsSeen = errsSeen || s.errsSeen
	}
	if errsSeen {
		r.Errors = proto.Uint64(errs)
		r.Failures = a.errs.report(n, unkeyed)
	}
	for _, s := range top {
		st := &pb.SyscallStat{Name: s.name, Count: s.count.delta()}
		if s.timed {
			st.LatencyNs = proto.Uint64(s.lat.delta())
		}
		if s.errsSeen {
			st.Errors = proto.Uint64(s.errs.delta())
			st.UnkeyedErrors = s.unkeyed.delta()
		}
		names := make([]string, 0, len(s.classes))
		for c := range s.classes {
			names = append(names, c)
		}
		sort.Strings(names)
		for _, c := range names {
			fc := s.classes[c]
			if fc.count.delta() > 0 {
				st.FdClasses = append(st.FdClasses, &pb.FdClassStat{FdClass: c, Count: fc.count.delta(), LatencyNs: fc.lat.delta()})
			}
		}
		r.Syscalls = append(r.Syscalls, st)
		lat += s.lat.delta()
	}
	for _, s := range rest {
		r.OmittedCount += s.count.delta()
		omittedLat += s.lat.delta()
	}
	if timed {
		r.LatencyNs = proto.Uint64(lat + omittedLat)
		r.OmittedLatencyNs = proto.Uint64(omittedLat)
	}
	return r
}

// errRow is one failure key over the span. The rest of its stat is the latest
// reading's: the verdict, family and class are a function of the key, and the
// first and last failure grow with it.
type errRow struct {
	key   string
	stat  *pb.SyscallErrorStat
	count mono
}

// errAgg folds the failed calls (#242). They ride the syscall snapshot, every
// key uncut, so a key absent from the baseline had not failed yet.
type errAgg struct {
	version                  uint32
	rows                     map[string]*errRow
	classified, unclassified []string
}

func (a *errAgg) meta(s *pb.SyscallSnapshot) {
	a.version = s.GetExpectedTableVersion()
	a.classified, a.unclassified = s.GetClassifiedFamilies(), s.GetUnclassifiedFamilies()
}

func (a *errAgg) see(e *pb.SyscallErrorStat, base bool) {
	if a.rows == nil {
		a.rows = make(map[string]*errRow)
	}
	k := fmt.Sprintf("%s/%d/%s/%v", e.GetSyscall(), e.GetErrno(), e.GetTargetClass(), e.GetNonblocking())
	r := a.rows[k]
	if r == nil {
		r = &errRow{key: k}
		a.rows[k] = r
	}
	r.stat = e
	r.count.see(e.GetCount(), base)
}

func (a *errAgg) report(n int, unkeyed uint64) *pb.SyscallErrorsReport {
	r := &pb.SyscallErrorsReport{
		ExpectedTableVersion: a.version,
		UnkeyedCount:         unkeyed,
		ClassifiedFamilies:   a.classified,
		UnclassifiedFamilies: a.unclassified,
	}
	rows := make([]*errRow, 0, len(a.rows))
	for _, e := range a.rows {
		d := e.count.delta()
		if d == 0 {
			continue
		}
		rows = append(rows, e)
		switch e.stat.GetVerdict() {
		case pb.ErrorExpectation_ERROR_EXPECTATION_EXPECTED:
			r.ExpectedCount += d
		case pb.ErrorExpectation_ERROR_EXPECTATION_UNEXPECTED:
			r.UnexpectedCount += d
		default:
			r.UndeterminedCount += d
		}
	}
	r.TotalKeys = uint32(len(rows))
	top, rest := ranked(rows, n, func(e *errRow) float64 { return float64(e.count.delta()) }, func(e *errRow) string { return e.key })
	for _, e := range top {
		st := proto.Clone(e.stat).(*pb.SyscallErrorStat)
		st.Count = e.count.delta()
		r.Errors = append(r.Errors, st)
	}
	for _, e := range rest {
		r.OmittedCount += e.count.delta()
	}
	return r
}

// ─── I/O ────────────────────────────────────────────────────────────────────

type ioRow struct {
	path, typ                 string
	reads, writes, bytes, lat mono
}

type ioAgg struct {
	span span
	rows map[string]*ioRow
	// ring is ring_lost's four counters, from the first reading that carried
	// them (#270).
	ring     *[4]mono
	labels   []string
	buckets  map[string]*[2]float64 // label → read, write
	readBps  series
	writeBps series
	wait     series
}

func (a *ioAgg) add(ts int64, s *pb.IoSnapshot) {
	base := a.span.add(ts)
	if a.rows == nil {
		a.rows = make(map[string]*ioRow)
		a.buckets = make(map[string]*[2]float64)
	}
	for _, f := range s.GetTopFiles() {
		r := a.rows[f.GetPath()]
		if r == nil {
			r = &ioRow{path: f.GetPath()}
			a.rows[f.GetPath()] = r
		}
		r.typ = f.GetType()
		r.reads.see(f.GetReads(), base)
		r.writes.see(f.GetWrites(), base)
		r.bytes.see(f.GetBytes(), base)
		r.lat.see(nanos(f.GetLatencyMs(), f.GetReads()+f.GetWrites()), base)
	}
	if rl := s.GetRingLost(); rl != nil {
		first := a.ring == nil
		if first {
			a.ring = &[4]mono{}
		}
		for i, v := range []uint64{rl.GetOpens(), rl.GetFirstCalls(), rl.GetCloses(), rl.GetFsEvents()} {
			a.ring[i].see(v, base || first)
		}
	}
	for _, b := range s.GetLatencyBuckets() {
		c := a.buckets[b.GetLabel()]
		if c == nil {
			c = &[2]float64{}
			a.buckets[b.GetLabel()] = c
			a.labels = append(a.labels, b.GetLabel())
		}
		if !base { // the baseline's window began before the report did
			c[0] += b.GetRead()
			c[1] += b.GetWrite()
		}
	}
}

func (b *Builder) ioReport(target *pb.TargetInfo, n int) *pb.IoReport {
	a := &b.io
	fs := b.fsReport(target, n)
	if a.span.n == 0 && len(a.readBps) == 0 && len(a.wait) == 0 && fs == nil {
		return nil
	}
	r := &pb.IoReport{
		Readings: a.span.n, SpanMs: a.span.ms(),
		ReadBytesPerS: a.readBps.dist(), WriteBytesPerS: a.writeBps.dist(), IoWaitPct: a.wait.dist(),
		Fs: fs,
	}
	if g := a.ring; g != nil {
		r.RingLost = &pb.IoRingLost{
			Opens: g[0].delta(), FirstCalls: g[1].delta(), Closes: g[2].delta(), FsEvents: g[3].delta(),
		}
	}
	rows := make([]*ioRow, 0, len(a.rows))
	for _, f := range a.rows {
		if f.reads.delta()+f.writes.delta() > 0 {
			rows = append(rows, f)
		}
	}
	r.TotalFiles = uint32(len(rows))
	top, rest := ranked(rows, n,
		func(f *ioRow) float64 { return float64(f.lat.delta()) },
		func(f *ioRow) string { return f.path })
	for _, f := range top {
		r.Files = append(r.Files, &pb.IoFile{
			Path: f.path, Type: f.typ,
			Reads: f.reads.delta(), Writes: f.writes.delta(), Bytes: f.bytes.delta(), LatencyNs: f.lat.delta(),
		})
	}
	for _, f := range rest {
		r.OmittedReads += f.reads.delta()
		r.OmittedWrites += f.writes.delta()
		r.OmittedBytes += f.bytes.delta()
		r.OmittedLatencyNs += f.lat.delta()
	}
	if a.span.n > 0 {
		for _, l := range a.labels {
			c := a.buckets[l]
			r.LatencyBuckets = append(r.LatencyBuckets, &pb.LatencyBucket{Label: l, Read: c[0], Write: c[1]})
		}
	}
	return r
}

type fsAgg struct {
	counts                   counts[*pb.FsEventCount]
	denied, deleted, renamed uint64
}

func (a *fsAgg) add(e *pb.FSEvent) {
	switch e.GetOp() {
	case "denied":
		a.denied++
	case "deleted":
		a.deleted++
	case "renamed":
		a.renamed++
	}
	key := e.GetOp() + "\x00" + e.GetPath() + "\x00" + e.GetNewPath() + "\x00" + e.GetErr()
	a.counts.add(key, func() *pb.FsEventCount {
		return &pb.FsEventCount{Op: e.GetOp(), Path: e.GetPath(), NewPath: e.GetNewPath(), Err: e.GetErr()}
	})
}

func (b *Builder) fsReport(target *pb.TargetInfo, n int) *pb.FsEventsReport {
	a := &b.fs
	if !a.counts.seen() && !b.measured(target, collector.SubsystemIO) {
		return nil
	}
	top, omitted := a.counts.top(n)
	return &pb.FsEventsReport{
		Total: a.counts.total, Denied: a.denied, Deleted: a.deleted, Renamed: a.renamed,
		Events: top, Omitted: omitted,
	}
}

// ─── Network ────────────────────────────────────────────────────────────────

type connRow struct {
	key    string
	conn   *pb.NetConn // its last reading
	at     int64       // and when it was taken
	tx, rx mono
	rwnd   mono // µs its data waited on the peer's window (#229)
}

type netAgg struct {
	tp              span
	tx, rx, dropped mono
	conns           span
	rows            map[string]*connRow
	peers           map[string]*peerRow
	peerLost        mono
	skipped         map[string]*mono      // by event; absent from a reading is 0
	health          map[string]*healthRow // #229, by peer and origin
	accepts         map[uint32]*portRow   // #229, by local port
	noListener      map[string]*refusedRow
	refused         mono // every connect nobody listened for (#236)
	refusedUnkept   mono
	refusedSeen     bool
	inboundLost     mono
	healthLost      mono
	acceptsLost     mono
	tickNs          float64 // the kernel's tick, the last reading that knew it (#229)
}

// healthRow is one peer's record (#229), each counter and each bucket its own
// counter. A record first seen past the baseline had nothing before it: the
// kernel's counts are cumulative since the attach, so its base is 0.
type healthRow struct {
	key                                     string
	peer                                    string
	origin                                  pb.ConnOrigin
	opened, connectSum, closed, rtt, rttSum mono
	rwnd, rwndConns                         mono // ticks; connections
	connectB, lifetimeB, bytesB, requestsB  [collector.PeerHealthBuckets]mono
	rttB                                    [collector.PeerHealthBuckets]mono
	names                                   []string // the last reading's (#217)
	totalNames                              uint32
}

func seeBuckets(b *[collector.PeerHealthBuckets]mono, v []uint64, base bool) {
	for i, x := range v {
		if i < len(b) {
			b[i].see(x, base)
		}
	}
}

func bucketDeltas(b *[collector.PeerHealthBuckets]mono) []uint64 {
	out := make([]uint64, len(b))
	for i := range b {
		out[i] = b[i].delta()
	}
	return out
}

// peerRow is one peer's idle histograms (#236), each bucket its own counter.
// A peer first seen after the baseline had nothing at it: the kernel's
// histograms are cumulative since the attach, so its base is 0.
type peerRow struct {
	peer            string
	reset, answered [collector.PeerIdleBuckets]mono
}

func (p *peerRow) totals() (reset, answered uint64) {
	for i := range p.reset {
		reset += p.reset[i].delta()
		answered += p.answered[i].delta()
	}
	return reset, answered
}

func (a *netAgg) addThroughput(ts int64, s *pb.NetThroughputSample) {
	base := a.tp.add(ts)
	a.tx.see(s.GetTxBytes(), base)
	a.rx.see(s.GetRxBytes(), base)
	a.dropped.see(s.GetDroppedConnections(), base)
	a.peerLost.see(s.GetPeerIdleLost(), base)
	for ev, n := range s.GetSkippedRuns() {
		if a.skipped == nil {
			a.skipped = make(map[string]*mono)
		}
		m := a.skipped[ev]
		if m == nil {
			// An event first seen past the baseline skipped nothing before.
			m = &mono{}
			a.skipped[ev] = m
		}
		m.see(n, base)
	}
	a.healthLost.see(s.GetPeerHealthLost(), base)
	a.acceptsLost.see(s.GetAcceptPortsLost(), base)
	if s.TickNs != nil {
		a.tickNs = s.GetTickNs()
	}
	for _, h := range s.GetPeerHealth() {
		if a.health == nil {
			a.health = make(map[string]*healthRow)
		}
		k := h.GetPeer() + "\x00" + h.GetOrigin().String()
		r := a.health[k]
		if r == nil {
			r = &healthRow{key: k, peer: h.GetPeer(), origin: h.GetOrigin()}
			a.health[k] = r
		}
		r.names, r.totalNames = h.GetNames(), h.GetTotalNames()
		r.opened.see(h.GetOpened(), base)
		r.connectSum.see(h.GetConnectSumNs(), base)
		r.closed.see(h.GetClosed(), base)
		r.rtt.see(h.GetRttSamples(), base)
		r.rttSum.see(h.GetRttSumUs(), base)
		r.rwnd.see(h.GetRwndLimitedTicks(), base)
		r.rwndConns.see(h.GetRwndLimitedConns(), base)
		seeBuckets(&r.connectB, h.GetConnect(), base)
		seeBuckets(&r.lifetimeB, h.GetLifetime(), base)
		seeBuckets(&r.bytesB, h.GetBytes(), base)
		seeBuckets(&r.requestsB, h.GetRequests(), base)
		seeBuckets(&r.rttB, h.GetRtt(), base)
	}
	for _, p := range s.GetAcceptPorts() {
		if a.accepts == nil {
			a.accepts = make(map[uint32]*portRow)
		}
		r := a.accepts[p.GetPort()]
		if r == nil {
			r = &portRow{port: p.GetPort()}
			a.accepts[p.GetPort()] = r
		}
		r.accepted.see(p.GetAccepted(), base)
		for i, v := range [...]*uint64{p.QueueFullSyn, p.QueueFullAck, p.Late, p.LateAnswered, p.LateCompleted} {
			if v != nil {
				r.failed[i].see(*v, base)
				r.measured[i] = true
			}
		}
	}
	a.inboundLost.see(s.GetInboundLost(), base)
	if nl := s.GetNoListener(); nl != nil {
		// A cgroup's namespace can be learned past the baseline: none was
		// counted before, so its base is 0.
		a.refusedSeen = true
		a.refused.see(nl.GetTotal(), base)
		a.refusedUnkept.see(nl.GetUnkept(), base)
		for _, p := range nl.GetPorts() {
			if a.noListener == nil {
				a.noListener = make(map[string]*refusedRow)
			}
			k := fmt.Sprintf("%05d %d %t", p.GetPort(), p.GetClient(), p.GetTargetListened())
			r := a.noListener[k]
			if r == nil {
				r = &refusedRow{key: k, at: p}
				a.noListener[k] = r
			}
			r.n.see(p.GetCount(), base)
		}
	}
	if len(s.GetPeerIdle()) > 0 && a.peers == nil {
		a.peers = make(map[string]*peerRow)
	}
	for _, h := range s.GetPeerIdle() {
		r := a.peers[h.GetPeer()]
		if r == nil {
			r = &peerRow{peer: h.GetPeer()}
			a.peers[h.GetPeer()] = r
		}
		for i, v := range h.GetResets() {
			if i < len(r.reset) {
				r.reset[i].see(v, base)
			}
		}
		for i, v := range h.GetAnswered() {
			if i < len(r.answered) {
				r.answered[i].see(v, base)
			}
		}
	}
}

// peerIdle is each peer's histograms over the window, the peers whose
// histograms moved, ranked by resets, then answered sends.
func (a *netAgg) peerIdle(n int) (top []*pb.PeerIdleHistogram, omitted uint64) {
	rows := make([]*peerRow, 0, len(a.peers))
	for _, p := range a.peers {
		if r, ok := p.totals(); r+ok > 0 {
			rows = append(rows, p)
		}
	}
	sort.SliceStable(rows, func(i, j int) bool {
		ri, oi := rows[i].totals()
		rj, oj := rows[j].totals()
		if ri != rj {
			return ri > rj
		}
		if oi != oj {
			return oi > oj
		}
		return rows[i].peer < rows[j].peer
	})
	for i, p := range rows {
		if i >= n {
			r, ok := p.totals()
			omitted += r + ok
			continue
		}
		h := &pb.PeerIdleHistogram{Peer: p.peer,
			Resets: make([]uint64, len(p.reset)), Answered: make([]uint64, len(p.answered))}
		for b := range p.reset {
			h.Resets[b], h.Answered[b] = p.reset[b].delta(), p.answered[b].delta()
		}
		top = append(top, h)
	}
	return top, omitted
}

// peerHealth is each peer's record over the window (#229), the records that
// moved, ranked by connections opened, then by round trips sampled.
func (a *netAgg) peerHealth(n int) (top []*pb.PeerHealthReport, total uint32, omittedOpened uint64) {
	rows := make([]*healthRow, 0, len(a.health))
	for _, r := range a.health {
		if r.opened.delta()+r.closed.delta()+r.rtt.delta()+r.rwnd.delta() > 0 {
			rows = append(rows, r)
		}
	}
	top0, rest := ranked(rows, n,
		func(r *healthRow) float64 { return float64(r.opened.delta())*1e9 + float64(r.rtt.delta()) },
		func(r *healthRow) string { return r.key })
	secs := float64(a.tp.ms()) / 1e3
	for _, r := range top0 {
		h := &pb.PeerHealthReport{Peer: r.peer, Origin: r.origin,
			Opened: r.opened.delta(), Connect: bucketDeltas(&r.connectB),
			Closed: r.closed.delta(), Lifetime: bucketDeltas(&r.lifetimeB),
			Bytes: bucketDeltas(&r.bytesB), Requests: bucketDeltas(&r.requestsB),
			RttSamples: r.rtt.delta(), Rtt: bucketDeltas(&r.rttB),
			Names: r.names, TotalNames: r.totalNames}
		if secs > 0 {
			h.OpenedPerS = float64(h.Opened) / secs
		}
		if h.Opened > 0 {
			h.ConnectMeanMs = proto.Float64(float64(r.connectSum.delta()) / float64(h.Opened) / 1e6)
		}
		if h.RttSamples > 0 {
			h.RttMeanMs = proto.Float64(float64(r.rttSum.delta()) / float64(h.RttSamples) / 1e3)
		}
		if a.tickNs > 0 {
			h.RwndLimitedMs = proto.Float64(float64(r.rwnd.delta()) * a.tickNs / 1e6)
		}
		h.RwndLimitedConns = r.rwndConns.delta()
		top = append(top, h)
	}
	for _, r := range rest {
		omittedOpened += r.opened.delta()
	}
	return top, uint32(len(rows)), omittedOpened
}

// portRow is what came to one local port (#229, #236). failed is AcceptPort's
// queue_full_syn, queue_full_ack, late, late_answered and late_completed.
type portRow struct {
	port     uint32
	accepted mono
	failed   [5]mono
	measured [5]bool
}

func (r *portRow) queueFull() uint64 { return r.failed[0].delta() + r.failed[1].delta() }
func (r *portRow) late() uint64      { return r.failed[2].delta() }

// refusedRow is the connects nobody listened for to one port, from one place.
type refusedRow struct {
	key string
	at  *pb.NoListenerPort
	n   mono
}

// acceptPorts is what came to each local port over the window, into r: ranked by
// what never reached accept, then by the connections accepted.
func (a *netAgg) acceptPorts(r *pb.NetworkReport, n int) {
	rows := make([]*portRow, 0, len(a.accepts))
	for _, p := range a.accepts {
		if p.accepted.delta()+p.queueFull()+p.late()+p.failed[4].delta() > 0 {
			rows = append(rows, p)
		}
	}
	first, rest := ranked(rows, n,
		func(p *portRow) float64 { return float64(p.queueFull()+p.late())*1e9 + float64(p.accepted.delta()) },
		func(p *portRow) string { return fmt.Sprintf("%05d", p.port) })
	secs := float64(a.tp.ms()) / 1e3
	for _, p := range first {
		out := &pb.AcceptPortReport{Port: p.port, Accepted: p.accepted.delta()}
		if secs > 0 {
			out.AcceptedPerS = float64(out.Accepted) / secs
		}
		for i, to := range [...]**uint64{&out.QueueFullSyn, &out.QueueFullAck, &out.Late, &out.LateAnswered, &out.LateCompleted} {
			if p.measured[i] {
				*to = proto.Uint64(p.failed[i].delta())
			}
		}
		r.AcceptPorts = append(r.AcceptPorts, out)
	}
	for _, p := range rest {
		r.OmittedAccepts += p.accepted.delta()
		r.OmittedQueueFull += p.queueFull()
		r.OmittedLate += p.late()
	}
	r.AcceptPortsLost, r.InboundLost = a.acceptsLost.delta(), a.inboundLost.delta()
}

// refusedPorts is the connects nobody listened for over the window (#236), into r.
func (a *netAgg) refusedPorts(r *pb.NetworkReport, n int) {
	if !a.refusedSeen {
		return
	}
	out := &pb.NoListener{Total: a.refused.delta(), Unkept: a.refusedUnkept.delta()}
	rows := make([]*refusedRow, 0, len(a.noListener))
	for _, p := range a.noListener {
		if p.n.delta() > 0 {
			rows = append(rows, p)
		}
	}
	first, rest := ranked(rows, n,
		func(p *refusedRow) float64 {
			score := float64(p.n.delta())
			if p.at.GetTargetListened() {
				score += 1e15
			}
			return score
		},
		func(p *refusedRow) string { return p.key })
	for _, p := range first {
		out.Ports = append(out.Ports, &pb.NoListenerPort{Port: p.at.GetPort(), Client: p.at.GetClient(),
			TargetListened: p.at.GetTargetListened(), Count: p.n.delta()})
	}
	for _, p := range rest {
		r.OmittedNoListener += p.n.delta()
	}
	r.NoListener = out
}

func (a *netAgg) addConns(ts int64, s *pb.NetworkSnapshot) {
	base := a.conns.add(ts)
	if a.rows == nil {
		a.rows = make(map[string]*connRow)
	}
	for _, c := range s.GetConns() {
		k := connKey(c)
		r := a.rows[k]
		if r == nil {
			r = &connRow{key: k}
			a.rows[k] = r
		}
		r.conn, r.at = c, ts
		r.tx.see(c.GetTxBytes(), base)
		r.rx.see(c.GetRxBytes(), base)
		if c.RwndLimitedMs != nil {
			// A connection whose wait was not counted yet at the baseline
			// counts from 0: from its open, or its first sample.
			r.rwnd.see(uint64(math.Round(c.GetRwndLimitedMs()*1e3)), base)
		}
	}
}

// windowStalls is the connections a zero window held at the last connection
// reading (#229), ranked by how long.
func (a *netAgg) windowStalls(n int) (top []*pb.NetConn, total uint32) {
	stallMs := func(c *pb.NetConn) float64 {
		ms := c.GetRecvFullMs()
		if c.SendWindow != nil && c.GetSendWindow() == 0 && c.SendWaitMs != nil {
			ms = max(ms, c.GetSendWaitMs())
		}
		return ms
	}
	var rows []*connRow
	for _, r := range a.rows {
		c := r.conn
		if r.at != a.conns.last {
			continue
		}
		if c.RecvFullMs != nil || (c.SendWindow != nil && c.GetSendWindow() == 0 && c.SendWaitMs != nil) {
			rows = append(rows, r)
		}
	}
	first, _ := ranked(rows, n,
		func(r *connRow) float64 { return stallMs(r.conn) },
		func(r *connRow) string { return r.key })
	for _, r := range first {
		top = append(top, r.report())
	}
	return top, uint32(len(rows))
}

// report is the row as the report lists it: its last reading, with what it
// moved and waited over the window.
func (r *connRow) report() *pb.NetConn {
	conn := proto.Clone(r.conn).(*pb.NetConn)
	conn.TxBytes, conn.RxBytes = r.tx.delta(), r.rx.delta()
	if conn.RwndLimitedMs != nil {
		conn.RwndLimitedMs = proto.Float64(float64(r.rwnd.delta()) / 1e3)
	}
	return conn
}

// connKey names one connection across readings: its type, both endpoints, and
// the fd where the lane has one. The remote alone names the peer, and the fd
// was 0 on every eBPF row, so every connection to one peer used to fold into a
// single row whose counters jumped between them (#195).
func connKey(c *pb.NetConn) string {
	k := c.GetType() + "\x00" + c.GetLocal() + "\x00" + c.GetRemote()
	if c.Fd != nil {
		k += "\x00" + strconv.Itoa(int(c.GetFd()))
	}
	return k
}

func (b *Builder) netReport(target *pb.TargetInfo, n int) *pb.NetworkReport {
	a := &b.net
	measured := b.measured(target, collector.SubsystemNetwork)
	if a.tp.n == 0 && a.conns.n == 0 && !b.netErr.seen() && !measured {
		return nil
	}
	r := &pb.NetworkReport{
		Readings: a.tp.n, SpanMs: a.tp.ms(),
		TxBytes: a.tx.delta(), RxBytes: a.rx.delta(), DroppedConnections: a.dropped.delta(),
		TotalConns: uint32(len(a.rows)),
	}
	rows := make([]*connRow, 0, len(a.rows))
	for _, c := range a.rows {
		rows = append(rows, c)
	}
	top, rest := ranked(rows, n,
		func(c *connRow) float64 { return float64(c.tx.delta() + c.rx.delta()) },
		func(c *connRow) string { return c.key })
	for _, c := range top {
		r.Conns = append(r.Conns, c.report())
	}
	r.WindowStalls, r.TotalWindowStalls = a.windowStalls(n)
	for _, c := range rest {
		r.OmittedTxBytes += c.tx.delta()
		r.OmittedRxBytes += c.rx.delta()
	}
	if b.netErr.seen() || measured {
		r.Errors = proto.Uint64(b.netErr.total)
		r.ErrorCounts, r.OmittedErrors = b.netErr.top(n)
	}
	r.PeerIdle, r.OmittedPeerIdle = a.peerIdle(n)
	r.PeerIdleLost = a.peerLost.delta()
	r.PeerHealth, r.TotalPeerHealth, r.OmittedPeerOpened = a.peerHealth(n)
	a.acceptPorts(r, n)
	a.refusedPorts(r, n)
	r.PeerHealthLost = a.healthLost.delta()
	for ev, m := range a.skipped {
		if d := m.delta(); d > 0 {
			if r.SkippedRuns == nil {
				r.SkippedRuns = make(map[string]uint64)
			}
			r.SkippedRuns[ev] = d
		}
	}
	return r
}

// ─── Locks ──────────────────────────────────────────────────────────────────

type lockRow struct {
	entry                *pb.LockEntry // its last reading
	waits, wakes, waitNs mono
}

type lockAgg struct {
	span      span
	rows      map[uint64]*lockRow
	truncated uint32
}

func (a *lockAgg) add(ts int64, s *pb.LockSnapshot, listCap int) {
	base := a.span.add(ts)
	if len(s.GetLocks()) >= listCap {
		a.truncated++ // the list does not say what it cut, so assume it did
	}
	if a.rows == nil {
		a.rows = make(map[uint64]*lockRow)
	}
	for _, l := range s.GetLocks() {
		r := a.rows[l.GetUaddr()]
		if r == nil {
			r = &lockRow{}
			a.rows[l.GetUaddr()] = r
		}
		r.entry = l
		r.waits.see(l.GetWaiters(), base)
		r.wakes.see(l.GetWakers(), base)
		r.waitNs.see(nanos(l.GetLatencyMs(), l.GetWaiters()), base)
	}
}

func (a *lockAgg) report(n int) *pb.LocksReport {
	if a.span.n == 0 {
		return nil
	}
	r := &pb.LocksReport{Readings: a.span.n, SpanMs: a.span.ms(), TruncatedReadings: a.truncated}
	rows := make([]*lockRow, 0, len(a.rows))
	for _, l := range a.rows {
		if l.waits.delta() > 0 {
			rows = append(rows, l)
			r.Waits += l.waits.delta()
			r.WaitNs += l.waitNs.delta()
		}
	}
	r.TotalLocks = uint32(len(rows))
	top, rest := ranked(rows, n,
		func(l *lockRow) float64 { return float64(l.waitNs.delta()) },
		func(l *lockRow) string { return fmt.Sprintf("%016x", l.entry.GetUaddr()) })
	for _, l := range top {
		r.Locks = append(r.Locks, &pb.LockSummary{
			Uaddr: l.entry.GetUaddr(), Waits: l.waits.delta(), Wakes: l.wakes.delta(), WaitNs: l.waitNs.delta(),
			CallSite: l.entry.GetCallSite(), StackId: l.entry.GetStackId(),
			StackEnd: l.entry.GetStackEnd(), StackCopies: l.entry.GetStackCopies(),
		})
	}
	for _, l := range rest {
		r.OmittedWaits += l.waits.delta()
		r.OmittedWaitNs += l.waitNs.delta()
	}
	return r
}

// ─── Events ─────────────────────────────────────────────────────────────────

type lifeAgg struct {
	forks, exits uint64
	execs        counts[*pb.ExecCount]
	// The processes that ended and the OOM kills, in order (#241). Kept up
	// to lifeKept each; the report cuts them to its list cap.
	procExits  []*pb.ProcessExit
	procExitsN uint64
	ooms       []*pb.OomKillEvent
	oomsN      uint64
	// What the probe could not record, the latest reading (#226).
	lost *pb.LifecycleLost
}

// addLost keeps the highest of each count: they are cumulative since the
// attach, and never fall.
func (a *lifeAgg) addLost(l *pb.LifecycleLost) {
	if a.lost == nil {
		a.lost = &pb.LifecycleLost{}
	}
	a.lost.RingLost = max(a.lost.RingLost, l.GetRingLost())
	a.lost.Untracked = max(a.lost.Untracked, l.GetUntracked())
}

// lifeKept bounds what the builder holds of either list before the report
// cuts it: a fork-heavy target can end thousands of processes in a window.
const lifeKept = 1024

func (a *lifeAgg) add(ts int64, e *pb.ProcLifecycleEvent) {
	switch e.GetKind() {
	case "fork":
		a.forks++
	case "exit":
		a.exits++
		if e.GetProcessExit() {
			a.procExitsN++
			if len(a.procExits) < lifeKept {
				a.procExits = append(a.procExits, &pb.ProcessExit{
					TsUnixNano: ts, Pid: e.GetTgid(), Comm: e.GetComm(), Exit: e.GetExit(),
				})
			}
		}
	case "exec":
		a.execs.add(e.GetFilename(), func() *pb.ExecCount { return &pb.ExecCount{Filename: e.GetFilename()} })
	}
}

func (a *lifeAgg) addOOM(k *pb.OomKillEvent) {
	a.oomsN++
	if len(a.ooms) < lifeKept {
		a.ooms = append(a.ooms, k)
	}
}

func (a *lifeAgg) any() bool { return a.forks+a.exits+a.oomsN > 0 || a.execs.seen() }

func (a *lifeAgg) report(n int) *pb.LifecycleReport {
	top, omitted := a.execs.top(n)
	r := &pb.LifecycleReport{
		Forks: a.forks, Execs: a.execs.total, Exits: a.exits, ExecFiles: top, OmittedExecs: omitted,
		ProcessExits: a.procExitsN,
	}
	exits := a.procExits
	if len(exits) > n {
		exits = exits[:n]
	}
	r.ProcessExitList = exits
	r.OmittedProcessExits = a.procExitsN - uint64(len(exits))
	ooms := a.ooms
	if len(ooms) > n {
		ooms = ooms[:n]
	}
	r.OomKills = ooms
	r.OmittedOomKills = a.oomsN - uint64(len(ooms))
	// Since the attach, not since the window opened: the first reading comes
	// a second into the window, and a loss before it would otherwise be
	// subtracted away. The attach is a few seconds earlier, so the counts
	// above are short by no more than these.
	if a.lost != nil {
		r.RingLost, r.Untracked = &a.lost.RingLost, &a.lost.Untracked
	}
	return r
}

func (b *Builder) addSecurity(e *pb.SecurityEvent) {
	cs := e.GetCallSite()
	key := e.GetKind() + "\x00" + e.GetOp() + "\x00" + cs.GetModule() + "\x00" + cs.GetFunc() + "\x00" +
		strconv.FormatUint(cs.GetOffset(), 16) + "\x00" + e.GetDetail() + "\x00" + boolKey(e.GetWriteExec()) + boolKey(e.GetAnon())
	b.sec.add(key, func() *pb.SecurityCount {
		return &pb.SecurityCount{
			Kind: e.GetKind(), Op: e.GetOp(), CallSite: cs, Detail: e.GetDetail(),
			WriteExec: e.GetWriteExec(), Anon: e.GetAnon(), StackEnd: e.GetStackEnd(),
		}
	})
}

func boolKey(v bool) string {
	if v {
		return "1"
	}
	return "0"
}

func (b *Builder) secReport(n int) *pb.SecurityReport {
	r := &pb.SecurityReport{}
	for k, m := range b.sec.rows {
		c := b.sec.n[k]
		switch m.GetKind() {
		case "exec-map":
			r.ExecMaps += c
		case "lsm-decision":
			r.LsmDecisions += c
		}
		if m.GetWriteExec() {
			r.WriteExec += c
		}
		if m.GetAnon() {
			r.Anon += c
		}
	}
	r.Events, r.Omitted = b.sec.top(n)
	return r
}

type fdAgg struct {
	readings uint32
	open     series
	types    map[string]uint32 // at the last reading
	events   uint64
	// The limit at the last reading that carried one, and the highest share
	// of it open, each reading against its own limit (#203).
	soft, hard *uint64
	peakPct    *float64
}

func (a *fdAgg) add(s *pb.FdSnapshot) {
	a.readings++
	open := len(s.GetFds())
	a.open.add(float64(open))
	a.types = make(map[string]uint32)
	for _, f := range s.GetFds() {
		a.types[f.GetType()]++
	}
	if s.LimitSoft == nil {
		return
	}
	a.soft, a.hard = proto.Uint64(s.GetLimitSoft()), proto.Uint64(s.GetLimitHard())
	if soft := s.GetLimitSoft(); soft > 0 {
		if pct := float64(open) / float64(soft) * 100; a.peakPct == nil || pct > *a.peakPct {
			a.peakPct = proto.Float64(pct)
		}
	}
}

func (a *fdAgg) report() *pb.FdReport {
	if a.readings == 0 {
		return nil
	}
	r := &pb.FdReport{Readings: a.readings, Open: a.open.dist(), Events: a.events,
		LimitSoft: a.soft, LimitHard: a.hard, PeakLimitPct: a.peakPct}
	names := make([]string, 0, len(a.types))
	for t := range a.types {
		names = append(names, t)
	}
	top, _ := ranked(names, len(names),
		func(t string) float64 { return float64(a.types[t]) },
		func(t string) string { return t })
	for _, t := range top {
		r.Types = append(r.Types, &pb.FdTypeCount{Type: t, Count: a.types[t]})
	}
	return r
}
