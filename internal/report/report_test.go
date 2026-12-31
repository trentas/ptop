package report

import (
	"maps"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/trentas/ptop/pkg/collector"
	pb "github.com/trentas/ptop/pkg/streampb"
)

// t0 is an arbitrary origin; readings land at t0 + i seconds.
var t0 = time.Date(2026, 11, 14, 12, 0, 0, 0, time.UTC)

func at(sec float64) int64 { return t0.Add(time.Duration(sec * float64(time.Second))).UnixNano() }

func ev(sec float64, payload any) *pb.Event {
	e := &pb.Event{TsUnixNano: at(sec)}
	switch p := payload.(type) {
	case *pb.CpuSample:
		e.Payload = &pb.Event_Cpu{Cpu: p}
	case *pb.CpuProfile:
		e.Payload = &pb.Event_CpuProfile{CpuProfile: p}
	case *pb.SyscallSnapshot:
		e.Payload = &pb.Event_Syscalls{Syscalls: p}
	case *pb.HeapSnapshot:
		e.Payload = &pb.Event_Heap{Heap: p}
	case *pb.IoSnapshot:
		e.Payload = &pb.Event_Io{Io: p}
	case *pb.NetThroughputSample:
		e.Payload = &pb.Event_NetThroughput{NetThroughput: p}
	case *pb.NetworkSnapshot:
		e.Payload = &pb.Event_Network{Network: p}
	case *pb.NetErrorEvent:
		e.Payload = &pb.Event_NetError{NetError: p}
	case *pb.LockSnapshot:
		e.Payload = &pb.Event_Locks{Locks: p}
	case *pb.ThreadSnapshot:
		e.Payload = &pb.Event_Threads{Threads: p}
	case *pb.RunqLatency:
		e.Payload = &pb.Event_RunqLatency{RunqLatency: p}
	case *pb.GoPauses:
		e.Payload = &pb.Event_GoPauses{GoPauses: p}
	case *pb.JvmPauses:
		e.Payload = &pb.Event_JvmPauses{JvmPauses: p}
	case *pb.OffCpu:
		e.Payload = &pb.Event_OffCpu{OffCpu: p}
	case *pb.Waits:
		e.Payload = &pb.Event_Waits{Waits: p}
	case *pb.ConfigReads:
		e.Payload = &pb.Event_ConfigReads{ConfigReads: p}
	case *pb.Dns:
		e.Payload = &pb.Event_Dns{Dns: p}
	case *pb.SignalEvent:
		e.Payload = &pb.Event_Signal{Signal: p}
	case *pb.FSEvent:
		e.Payload = &pb.Event_FsEvent{FsEvent: p}
	case *pb.MemStats:
		e.Payload = &pb.Event_Memory{Memory: p}
	case *pb.FdSnapshot:
		e.Payload = &pb.Event_Fds{Fds: p}
	case *pb.DbStatements:
		e.Payload = &pb.Event_DbStatements{DbStatements: p}
	case *pb.CpuDemand:
		e.Payload = &pb.Event_CpuDemand{CpuDemand: p}
	case *pb.HostSample:
		e.Payload = &pb.Event_Host{Host: p}
	case *pb.ProbeInfo:
		e.Payload = &pb.Event_ProbeChange{ProbeChange: p}
	case *pb.ProcLifecycleEvent:
		e.Payload = &pb.Event_ProcLifecycle{ProcLifecycle: p}
	case *pb.OomKillEvent:
		e.Payload = &pb.Event_OomKill{OomKill: p}
	case *pb.LifecycleLost:
		e.Payload = &pb.Event_LifecycleLost{LifecycleLost: p}
	case *pb.Startup:
		e.Payload = &pb.Event_Startup{Startup: p}
	case *pb.LoadedModules:
		e.Payload = &pb.Event_LoadedModules{LoadedModules: p}
	case *pb.TlsClassification:
		e.Payload = &pb.Event_TlsClassification{TlsClassification: p}
	case *pb.TlsHandshakes:
		e.Payload = &pb.Event_TlsHandshakes{TlsHandshakes: p}
	case *pb.TlsVerification:
		e.Payload = &pb.Event_TlsVerification{TlsVerification: p}
	default:
		panic("ev: unhandled payload type")
	}
	return e
}

func build(t *testing.T, cfg Config, target *pb.TargetInfo, events ...*pb.Event) *pb.CaptureReport {
	t.Helper()
	b := New(cfg)
	for _, e := range events {
		b.Emit(e)
	}
	return b.Report(target, Window{Start: t0, End: t0.Add(10 * time.Second), Requested: 10 * time.Second, How: pb.WindowEnd_WINDOW_END_COMPLETE})
}

func probes(active ...string) *pb.TargetInfo {
	ti := &pb.TargetInfo{Mode: pb.TargetMode_TARGET_MODE_PID, Pid: 42}
	for _, name := range active {
		ti.Probes = append(ti.Probes, &pb.ProbeInfo{Name: name, State: pb.ProbeState_PROBE_STATE_ACTIVE, Source: "eBPF"})
	}
	return ti
}

func TestDistributionIsNearestRank(t *testing.T) {
	var s series
	for _, v := range []float64{3, 1, 2, 5, 4} {
		s.add(v)
	}
	want := &pb.Distribution{N: 5, Min: 1, Mean: 3, P50: 3, P95: 5, Max: 5, First: 3, Last: 4}
	if got := s.dist(); !proto.Equal(got, want) {
		t.Errorf("dist = %v, want %v", got, want)
	}
	if (series{}).dist() != nil {
		t.Error("no readings must be no distribution, not one of zeros")
	}
}

// The window's first reading is the baseline: what a counter held when the
// report started is not the report's, and a syscall first seen later started
// at zero.
func TestSyscallsAreTheDifferenceFromTheBaseline(t *testing.T) {
	lat := func(v uint64) *uint64 { return &v }
	r := build(t, Config{TopN: 2}, probes(),
		ev(0, &pb.SyscallSnapshot{Stats: []*pb.SyscallStat{{Name: "read", Count: 100, LatencyNs: lat(1000)}}}),
		ev(1, &pb.SyscallSnapshot{Stats: []*pb.SyscallStat{
			{Name: "read", Count: 150, LatencyNs: lat(1600)},
			{Name: "write", Count: 10, LatencyNs: lat(50)},
		}}),
		ev(2, &pb.SyscallSnapshot{Stats: []*pb.SyscallStat{
			{Name: "read", Count: 200, LatencyNs: lat(2000)},
			{Name: "write", Count: 30, LatencyNs: lat(300)},
			{Name: "openat", Count: 5, LatencyNs: lat(10000)},
		}}),
	).GetSyscalls()

	if r.GetReadings() != 3 || r.GetSpanMs() != 2000 {
		t.Errorf("readings %d span %dms, want 3 and 2000", r.GetReadings(), r.GetSpanMs())
	}
	// Ranked by time: openat 10000ns, read 1000ns, then write 300ns cut.
	got := r.GetSyscalls()
	if len(got) != 2 || got[0].GetName() != "openat" || got[1].GetName() != "read" {
		t.Fatalf("syscalls = %v, want openat then read", got)
	}
	if got[1].GetCount() != 100 || got[1].GetLatencyNs() != 1000 {
		t.Errorf("read = %d calls %dns, want 100 and 1000 (200-100, 2000-1000)", got[1].GetCount(), got[1].GetLatencyNs())
	}
	if r.GetOmittedCount() != 30 || r.GetOmittedLatencyNs() != 300 {
		t.Errorf("omitted = %d calls %dns, want write's 30 and 300", r.GetOmittedCount(), r.GetOmittedLatencyNs())
	}
	if r.GetCount() != 135 || r.GetLatencyNs() != 11300 || r.GetTotalSyscalls() != 3 {
		t.Errorf("totals = %d calls %dns over %d syscalls, want 135, 11300, 3", r.GetCount(), r.GetLatencyNs(), r.GetTotalSyscalls())
	}
}

// A kernel entry evicted and recreated reads lower than before. The high-water
// mark keeps the difference from going negative or counting a stretch twice.
func TestACounterThatGoesBackwardsKeepsItsHighWaterMark(t *testing.T) {
	r := build(t, Config{}, probes(),
		ev(0, &pb.SyscallSnapshot{Stats: []*pb.SyscallStat{{Name: "read", Count: 10}}}),
		ev(1, &pb.SyscallSnapshot{Stats: []*pb.SyscallStat{{Name: "read", Count: 50}}}),
		ev(2, &pb.SyscallSnapshot{Stats: []*pb.SyscallStat{{Name: "read", Count: 3}}}),
	).GetSyscalls()
	if got := r.GetSyscalls()[0].GetCount(); got != 40 {
		t.Errorf("read = %d, want 40", got)
	}
	if r.LatencyNs != nil {
		t.Error("no reading was timed, so the latency must be absent, not 0")
	}
}

// One reading is a baseline and no interval: the section says so with its
// readings and span, and has nothing to list.
func TestOneReadingHasNoInterval(t *testing.T) {
	r := build(t, Config{}, probes(),
		ev(0, &pb.SyscallSnapshot{Stats: []*pb.SyscallStat{{Name: "read", Count: 10}}}),
	).GetSyscalls()
	if r.GetReadings() != 1 || r.GetSpanMs() != 0 || r.GetCount() != 0 || len(r.GetSyscalls()) != 0 {
		t.Errorf("got %v, want one reading, no span, nothing listed", r)
	}
}

func TestCpuProfileSumsWindowsAfterTheFirstByFunction(t *testing.T) {
	site := func(fn string, addr, samples uint64) *pb.CpuSite {
		return &pb.CpuSite{Func: fn, Module: "app", Addr: addr, Samples: samples, StackId: addr}
	}
	r := build(t, Config{TopN: 1}, probes(),
		// The baseline: its window began before the report, so none of it counts.
		ev(1, &pb.CpuProfile{TotalSamples: 1000, Sites: []*pb.CpuSite{site("hot", 1, 1000)}, WindowMs: 1000, SampleRateHz: 99}),
		// "hot" at two addresses in two windows: one function.
		ev(2, &pb.CpuProfile{TotalSamples: 100, UnresolvedSamples: 5, KernelModeSamples: 10, WindowMs: 1000, SampleRateHz: 90,
			RequestedRateHz: 99, TotalSites: 3, Sites: []*pb.CpuSite{site("hot", 1, 60), site("warm", 2, 30)}}),
		ev(3, &pb.CpuProfile{TotalSamples: 100, WindowMs: 1000, SampleRateHz: 100, RequestedRateHz: 99, TotalSites: 2,
			Sites: []*pb.CpuSite{site("hot", 7, 70), site("warm", 2, 30)}}),
	).GetCpuProfile()

	if r.GetReadings() != 3 || r.GetSpanMs() != 2000 || r.GetTotalSamples() != 200 {
		t.Errorf("readings %d span %dms total %d, want 3, 2000, 200", r.GetReadings(), r.GetSpanMs(), r.GetTotalSamples())
	}
	if len(r.GetSites()) != 1 {
		t.Fatalf("sites = %v, want only hot", r.GetSites())
	}
	hot := r.GetSites()[0]
	if hot.GetFunc() != "hot" || hot.GetSamples() != 130 || hot.GetSharePct() != 65 {
		t.Errorf("hot = %d samples, %.0f%%, want 130 and 65", hot.GetSamples(), hot.GetSharePct())
	}
	// Its address and stack are the window where it took the most samples.
	if hot.GetAddr() != 7 || hot.GetStackId() != 7 {
		t.Errorf("hot is named by addr %d stack %d, want the 70-sample window's 7", hot.GetAddr(), hot.GetStackId())
	}
	// 200 total, 5 unresolved, 130 listed: 65 omitted. That covers warm's 60
	// and the 5 samples the first window's own list had already cut.
	if r.GetOmittedSamples() != 65 || r.GetTotalSites() != 2 || r.GetTruncatedReadings() != 1 {
		t.Errorf("omitted %d over %d sites, %d truncated, want 65, 2, 1", r.GetOmittedSamples(), r.GetTotalSites(), r.GetTruncatedReadings())
	}
	if r.GetSampleRateHz() != 95 || r.GetRequestedRateHz() != 99 {
		t.Errorf("rate %.1f of %.1f, want the window-weighted 95 of 99", r.GetSampleRateHz(), r.GetRequestedRateHz())
	}
}

// The leaf states and stack ends sum over the windows after the baseline,
// and stay absent when no window carried them (#221).
func TestCpuProfileSumsStatesAndEnds(t *testing.T) {
	prof := func(states *pb.SymbolStateCounts, ends *pb.StackEndCounts) *pb.CpuProfile {
		return &pb.CpuProfile{TotalSamples: 10, WindowMs: 1000, LeafStates: states, StackEnds: ends}
	}
	r := build(t, Config{TopN: 1}, probes(),
		ev(1, prof(&pb.SymbolStateCounts{Symbolized: 100}, &pb.StackEndCounts{Complete: 100})),
		ev(2, prof(&pb.SymbolStateCounts{Symbolized: 7, Unresolved: 3}, &pb.StackEndCounts{Complete: 6, Copy: 1, NotCaptured: 3})),
		ev(3, prof(&pb.SymbolStateCounts{FunctionOnly: 4, ModuleOffset: 6}, &pb.StackEndCounts{Depth: 4, Lost: 2, Complete: 4})),
	).GetCpuProfile()
	st, e := r.GetLeafStates(), r.GetStackEnds()
	if st.GetSymbolized() != 7 || st.GetFunctionOnly() != 4 || st.GetModuleOffset() != 6 || st.GetUnresolved() != 3 {
		t.Errorf("states = %v", st)
	}
	if e.GetComplete() != 10 || e.GetCopy() != 1 || e.GetDepth() != 4 || e.GetLost() != 2 || e.GetNotCaptured() != 3 {
		t.Errorf("ends = %v", e)
	}
	old := build(t, Config{TopN: 1}, probes(), ev(1, prof(nil, nil)), ev(2, prof(nil, nil))).GetCpuProfile()
	if old.GetLeafStates() != nil || old.GetStackEnds() != nil {
		t.Errorf("a server without the fields reads %v, %v; want absent", old.GetLeafStates(), old.GetStackEnds())
	}
}

func TestHeapGoLane(t *testing.T) {
	site := func(cs, count, bytes uint64) *pb.HeapCallSite {
		return &pb.HeapCallSite{CallSite: cs, AddrHex: "0x" + string(rune('0'+cs)), AllocCount: count, AllocBytes: bytes}
	}
	r := build(t, Config{TopN: 1}, probes(),
		ev(0, &pb.HeapSnapshot{Lane: collector.HeapLaneGo, AllocRate: 1e6, AllocBytesRate: 1e9, TotalCallSites: 2,
			TopCallSites: []*pb.HeapCallSite{site(1, 100, 1000), site(2, 10, 100)}}),
		// 1000 allocations/s and 64 KiB/s over half a second, then over a second.
		ev(0.5, &pb.HeapSnapshot{Lane: collector.HeapLaneGo, AllocRate: 1000, AllocBytesRate: 65536, TotalCallSites: 3,
			OmittedAllocCount: 7, OmittedAllocBytes: 70,
			TopCallSites: []*pb.HeapCallSite{site(1, 400, 4000), site(2, 20, 300)}}),
		ev(1.5, &pb.HeapSnapshot{Lane: collector.HeapLaneGo, AllocRate: 1000, AllocBytesRate: 65536, TotalCallSites: 3,
			OmittedAllocCount: 7, OmittedAllocBytes: 70,
			TopCallSites: []*pb.HeapCallSite{site(1, 900, 9000), site(2, 30, 500)}}),
	).GetHeap()

	if r.GetAllocCount() != 1500 || r.GetAllocBytes() != 98304 {
		t.Errorf("totals %d allocations %d bytes, want 1500 and 98304: each rate times its interval, the baseline's left out",
			r.GetAllocCount(), r.GetAllocBytes())
	}
	if len(r.GetSites()) != 1 || r.GetSites()[0].GetAllocBytes() != 8000 || r.GetSites()[0].GetAllocCount() != 800 {
		t.Fatalf("sites = %v, want site 1 at 800 allocations, 8000 bytes", r.GetSites())
	}
	// Site 2 grew by 400 bytes in 20 allocations, and a third site the
	// collector cut from both later readings allocated 70 in 7.
	if r.GetOmittedAllocBytes() != 470 || r.GetOmittedAllocCount() != 27 {
		t.Errorf("omitted %d allocations %d bytes, want 27 and 470", r.GetOmittedAllocCount(), r.GetOmittedAllocBytes())
	}
	// The third site was never listed, so the census stops at two, and the two
	// truncated readings are what say it is not a census.
	if r.GetTotalCallSites() != 2 || r.GetTruncatedReadings() != 2 {
		t.Errorf("%d sites, %d truncated readings, want 2 and 2", r.GetTotalCallSites(), r.GetTruncatedReadings())
	}
	if r.GetLiveHeapBytes() != nil {
		t.Error("the Go lane measures no live bytes: their distribution must be absent")
	}
}

// The libc lane keeps the live set per site, so its list is the last
// reading's, re-cut, with that reading's own omitted totals carried along.
func TestHeapLibcLaneListsTheLastLiveSet(t *testing.T) {
	r := build(t, Config{TopN: 1}, probes(),
		ev(0, &pb.HeapSnapshot{Lane: collector.HeapLaneLibc, LiveMeasured: true, LiveHeapBytes: 10,
			TopCallSites: []*pb.HeapCallSite{{CallSite: 9, AddrHex: "0x9", LiveBytes: 10}}}),
		ev(1, &pb.HeapSnapshot{Lane: collector.HeapLaneLibc, LiveMeasured: true, LiveHeapBytes: 600, TotalCallSites: 3,
			OmittedAllocCount: 1, OmittedLiveBytes: 100,
			TopCallSites: []*pb.HeapCallSite{
				{CallSite: 1, AddrHex: "0x1", LiveBytes: 200, AllocCount: 2},
				{CallSite: 2, AddrHex: "0x2", LiveBytes: 300, AllocCount: 3},
			}}),
	).GetHeap()
	if len(r.GetSites()) != 1 || r.GetSites()[0].GetCallSite() != 2 {
		t.Fatalf("sites = %v, want 0x2, the larger live set", r.GetSites())
	}
	if r.GetTotalCallSites() != 3 || r.GetOmittedLiveBytes() != 300 || r.GetOmittedAllocCount() != 3 {
		t.Errorf("%d sites, omitted %d live bytes %d allocations, want 3, 300, 3", r.GetTotalCallSites(), r.GetOmittedLiveBytes(), r.GetOmittedAllocCount())
	}
	if d := r.GetLiveHeapBytes(); d.GetN() != 2 || d.GetLast() != 600 {
		t.Errorf("live heap = %v, want two readings ending at 600", d)
	}
}

func TestIoFilesAndBuckets(t *testing.T) {
	buckets := func(r, w float64) []*pb.LatencyBucket {
		return []*pb.LatencyBucket{{Label: "<0.1ms", Read: r, Write: w}, {Label: ">20ms", Read: 1, Write: 0}}
	}
	r := build(t, Config{TopN: 1}, probes(collector.SubsystemIO),
		ev(0, &pb.IoSnapshot{LatencyBuckets: buckets(500, 500), TopFiles: []*pb.IoFileStats{
			{Path: "/a", Type: "log", Writes: 10, Bytes: 100, LatencyMs: 0.01},
		}}),
		ev(0.5, &pb.IoSnapshot{LatencyBuckets: buckets(3, 4), TopFiles: []*pb.IoFileStats{
			{Path: "/a", Type: "log", Writes: 110, Bytes: 1100, LatencyMs: 0.01},
			{Path: "/b", Type: "db", Reads: 2, Bytes: 8192, LatencyMs: 25},
		}}),
		ev(1, &pb.IoSnapshot{LatencyBuckets: buckets(5, 6), TopFiles: []*pb.IoFileStats{
			{Path: "/a", Type: "log", Writes: 210, Bytes: 2100, LatencyMs: 0.01},
			{Path: "/b", Type: "db", Reads: 2, Bytes: 8192, LatencyMs: 25},
		}}),
	).GetIo()

	// /b's two reads took 50ms; /a's 200 writes took 2ms. Time ranks /b first.
	if len(r.GetFiles()) != 1 || r.GetFiles()[0].GetPath() != "/b" || r.GetFiles()[0].GetLatencyNs() != 50_000_000 {
		t.Fatalf("files = %v, want /b at 50ms", r.GetFiles())
	}
	// /a at the baseline held 10 writes and 0.1ms; it gained 200 writes.
	if r.GetOmittedWrites() != 200 || r.GetOmittedBytes() != 2000 || r.GetOmittedLatencyNs() != 2_000_000 {
		t.Errorf("omitted %d writes %d bytes %dns, want 200, 2000, 2ms", r.GetOmittedWrites(), r.GetOmittedBytes(), r.GetOmittedLatencyNs())
	}
	b := r.GetLatencyBuckets()
	if len(b) != 2 || b[0].GetRead() != 8 || b[0].GetWrite() != 10 || b[1].GetRead() != 2 {
		t.Errorf("buckets = %v, want the windows after the baseline summed: 8/10 and 2/0", b)
	}
	if fs := r.GetFs(); fs == nil || fs.GetTotal() != 0 {
		t.Errorf("fs = %v: with the io probe on eBPF, no event is a measured zero", fs)
	}
}

// The ring's losses are counters since the probe attached, so the report
// carries what they gained after the baseline, and leaves them out when the
// stream never carried them (#270).
func TestIoRingLost(t *testing.T) {
	ring := func(o, f, c, e uint64) *pb.IoRingLost {
		return &pb.IoRingLost{Opens: o, FirstCalls: f, Closes: c, FsEvents: e}
	}
	r := build(t, Config{}, probes(collector.SubsystemIO),
		ev(0, &pb.IoSnapshot{RingLost: ring(100, 10, 5, 7)}),
		ev(0.5, &pb.IoSnapshot{RingLost: ring(130, 12, 5, 9)}),
		ev(1, &pb.IoSnapshot{RingLost: ring(160, 15, 6, 9)}),
	).GetIo()
	got := r.GetRingLost()
	if got == nil || got.GetOpens() != 60 || got.GetFirstCalls() != 5 || got.GetCloses() != 1 || got.GetFsEvents() != 2 {
		t.Errorf("ring_lost = %v, want 60/5/1/2: the last reading less the baseline", got)
	}

	r = build(t, Config{}, probes(collector.SubsystemIO),
		ev(0, &pb.IoSnapshot{}), ev(1, &pb.IoSnapshot{}),
	).GetIo()
	if r.GetRingLost() != nil {
		t.Errorf("ring_lost = %v from a stream that never carried it, want absent", r.GetRingLost())
	}
}

func TestNetwork(t *testing.T) {
	conn := func(local, remote string, tx, rx uint64) *pb.NetConn {
		return &pb.NetConn{Type: "TCP", Local: local, Remote: remote, State: "ESTABLISHED", TxBytes: tx, RxBytes: rx}
	}
	events := []*pb.Event{
		ev(0, &pb.NetThroughputSample{TxBytes: 1000, RxBytes: 2000}),
		ev(1, &pb.NetThroughputSample{TxBytes: 1500, RxBytes: 2600, DroppedConnections: 1}),
		ev(0, &pb.NetworkSnapshot{Conns: []*pb.NetConn{conn("10.0.9.9:40000", "10.0.0.1:443", 1000, 2000)}}),
		ev(1, &pb.NetworkSnapshot{Conns: []*pb.NetConn{conn("10.0.9.9:40000", "10.0.0.1:443", 1100, 2100), conn("10.0.9.9:40001", "10.0.0.2:80", 400, 500)}}),
		ev(0.5, &pb.NetErrorEvent{Kind: "reset", Remote: "10.0.0.3:80"}),
		ev(0.6, &pb.NetErrorEvent{Kind: "reset", Remote: "10.0.0.3:80"}),
	}
	r := build(t, Config{TopN: 1}, probes(collector.SubsystemNetwork), events...).GetNetwork()
	if r.GetTxBytes() != 500 || r.GetRxBytes() != 600 || r.GetDroppedConnections() != 1 {
		t.Errorf("volume %d/%d dropped %d, want 500/600 and 1", r.GetTxBytes(), r.GetRxBytes(), r.GetDroppedConnections())
	}
	// The new connection moved 900 bytes, all of it in the window; the old one
	// moved 200 after the baseline.
	if len(r.GetConns()) != 1 || r.GetConns()[0].GetRemote() != "10.0.0.2:80" || r.GetConns()[0].GetTxBytes() != 400 {
		t.Fatalf("conns = %v, want 10.0.0.2:80 with 400 sent", r.GetConns())
	}
	if r.GetOmittedTxBytes() != 100 || r.GetOmittedRxBytes() != 100 || r.GetTotalConns() != 2 {
		t.Errorf("omitted %d/%d of %d conns, want 100/100 of 2", r.GetOmittedTxBytes(), r.GetOmittedRxBytes(), r.GetTotalConns())
	}
	if r.Errors == nil || r.GetErrors() != 2 || r.GetErrorCounts()[0].GetCount() != 2 {
		t.Errorf("errors = %v %v, want 2, both resets from one peer", r.Errors, r.GetErrorCounts())
	}

	// Without the eBPF lane nothing counts errors: absent, not zero.
	proc := &pb.TargetInfo{Probes: []*pb.ProbeInfo{{Name: collector.SubsystemNetwork, State: pb.ProbeState_PROBE_STATE_ACTIVE, Source: "/proc"}}}
	if got := build(t, Config{}, proc, events[:4]...).GetNetwork(); got.Errors != nil {
		t.Errorf("errors = %d from a /proc lane, want absent", got.GetErrors())
	}

	// A partial probe ran on its eBPF lane (#210): its section stays, and the
	// probe set beside it says what it may have missed.
	partial := &pb.TargetInfo{Probes: []*pb.ProbeInfo{{Name: collector.SubsystemNetwork,
		State: pb.ProbeState_PROBE_STATE_PARTIAL, Source: "eBPF", Detail: "bytes ride kprobes"}}}
	if got := build(t, Config{}, partial, events...).GetNetwork(); got.Errors == nil || got.GetErrors() != 2 {
		t.Errorf("a partial probe's errors = %v, want its section, 2", got.Errors)
	}
}

// A peer's idle histograms are the window's (#236): the last reading less the
// first, bucket by bucket. A peer first seen after the baseline had nothing at
// it, and a peer whose histograms did not move is not listed.
func TestNetworkPeerIdle(t *testing.T) {
	h := func(peer string, reset, answered map[int]uint64) *pb.PeerIdleHistogram {
		out := &pb.PeerIdleHistogram{Peer: peer, Resets: make([]uint64, 16), Answered: make([]uint64, 16)}
		for b, n := range reset {
			out.Resets[b] = n
		}
		for b, n := range answered {
			out.Answered[b] = n
		}
		return out
	}
	r := build(t, Config{TopN: 2}, probes(collector.SubsystemNetwork),
		ev(0, &pb.NetThroughputSample{PeerIdleLost: 3, PeerIdle: []*pb.PeerIdleHistogram{
			h("10.0.0.1", map[int]uint64{6: 4}, map[int]uint64{2: 10}),
			h("10.0.0.2", nil, map[int]uint64{1: 5}),
		}}),
		ev(1, &pb.NetThroughputSample{PeerIdleLost: 5, PeerIdle: []*pb.PeerIdleHistogram{
			h("10.0.0.1", map[int]uint64{6: 7}, map[int]uint64{2: 12}),
			h("10.0.0.2", nil, map[int]uint64{1: 5}),
			h("10.0.0.3", nil, map[int]uint64{3: 1}),
			h("10.0.0.4", map[int]uint64{2: 1}, nil),
		}}),
	).GetNetwork()
	got := r.GetPeerIdle()
	if len(got) != 2 || got[0].GetPeer() != "10.0.0.1" || got[1].GetPeer() != "10.0.0.4" {
		t.Fatalf("peers = %v, want 10.0.0.1 then 10.0.0.4, ranked by resets", got)
	}
	if got[0].GetResets()[6] != 3 || got[0].GetAnswered()[2] != 2 || got[1].GetResets()[2] != 1 {
		t.Errorf("deltas %v / %v, want 3 resets at bucket 6, 2 answered at 2; 1 reset at 2", got[0], got[1])
	}
	if r.GetOmittedPeerIdle() != 1 || r.GetPeerIdleLost() != 2 {
		t.Errorf("omitted %d lost %d, want 1 (10.0.0.3; 10.0.0.2 did not move) and 2", r.GetOmittedPeerIdle(), r.GetPeerIdleLost())
	}
}

// A peer's record is the window's (#229): each counter and each bucket the
// last reading less the first. A record first seen past the baseline had
// nothing at it. A peer and its two origins are two records. The means are
// the window's sums over its counts, and the churn is over the readings'
// span.
func TestNetworkPeerHealth(t *testing.T) {
	buckets := func(at map[int]uint64) []uint64 {
		out := make([]uint64, collector.PeerHealthBuckets)
		for b, n := range at {
			out[b] = n
		}
		return out
	}
	rec := func(peer string, origin pb.ConnOrigin, opened, connectNs, closed, rtt, rttUs uint64, lifetime map[int]uint64) *pb.PeerHealth {
		return &pb.PeerHealth{Peer: peer, Origin: origin,
			Opened: opened, ConnectSumNs: connectNs, Connect: buckets(map[int]uint64{14: opened}),
			Closed: closed, Lifetime: buckets(lifetime), Bytes: buckets(map[int]uint64{8: closed}),
			Requests:   buckets(map[int]uint64{1: closed}),
			RttSamples: rtt, RttSumUs: rttUs, Rtt: buckets(map[int]uint64{14: rtt})}
	}
	conn, unk := pb.ConnOrigin_CONN_ORIGIN_CONNECTED, pb.ConnOrigin_CONN_ORIGIN_UNSPECIFIED
	r := build(t, Config{TopN: 3}, probes(collector.SubsystemNetwork),
		ev(0, &pb.NetThroughputSample{PeerHealthLost: 1, AcceptPortsLost: 2,
			PeerHealth: []*pb.PeerHealth{
				rec("10.0.0.1", conn, 10, 200e6, 9, 30, 600_000, map[int]uint64{10: 9}),
				rec("10.0.0.2", conn, 5, 100e6, 5, 5, 100_000, nil),
				rec("10.0.0.1", unk, 0, 0, 0, 4, 80_000, nil),
			},
			AcceptPorts: []*pb.AcceptPort{{Port: 8080, Accepted: 100}, {Port: 9090, Accepted: 7}}}),
		ev(2, &pb.NetThroughputSample{PeerHealthLost: 1, AcceptPortsLost: 3,
			PeerHealth: []*pb.PeerHealth{
				rec("10.0.0.1", conn, 50, 1000e6, 48, 70, 1_400_000, map[int]uint64{10: 40, 11: 8}),
				rec("10.0.0.2", conn, 5, 100e6, 5, 5, 100_000, nil),
				rec("10.0.0.1", unk, 0, 0, 0, 10, 200_000, nil),
				rec("10.0.0.3", conn, 2, 60e6, 0, 2, 50_000, nil),
				rec("10.0.0.4", unk, 0, 0, 0, 1, 1_000, nil),
			},
			AcceptPorts: []*pb.AcceptPort{{Port: 8080, Accepted: 140}, {Port: 9090, Accepted: 7}, {Port: 7070, Accepted: 3}}}),
	).GetNetwork()
	got := r.GetPeerHealth()
	if len(got) != 3 || got[0].GetPeer() != "10.0.0.1" || got[0].GetOrigin() != conn ||
		got[1].GetPeer() != "10.0.0.3" || got[2].GetPeer() != "10.0.0.1" || got[2].GetOrigin() != unk {
		t.Fatalf("peers = %v, want 10.0.0.1 connected, 10.0.0.3, then 10.0.0.1 unknown: by opens, then by samples", got)
	}
	a := got[0]
	if a.GetOpened() != 40 || a.GetClosed() != 39 || a.GetOpenedPerS() != 20 ||
		a.GetConnectMeanMs() != 20 || a.GetRttSamples() != 40 || a.GetRttMeanMs() != 20 {
		t.Errorf("10.0.0.1: %v, want 40 opened (20/s), 39 closed, connect 20ms, 40 samples of 20ms", a)
	}
	if a.GetLifetime()[10] != 31 || a.GetLifetime()[11] != 8 || a.GetConnect()[14] != 40 || a.GetRequests()[1] != 39 {
		t.Errorf("10.0.0.1's buckets: lifetime %v, connect %v, requests %v", a.GetLifetime()[10:12], a.GetConnect()[14], a.GetRequests()[1])
	}
	if b := got[1]; b.GetOpened() != 2 || b.GetConnectMeanMs() != 30 || b.GetRttMeanMs() != 25 {
		t.Errorf("10.0.0.3, first seen past the baseline: %v, want all of its counts", b)
	}
	if c := got[2]; c.GetOpened() != 0 || c.ConnectMeanMs != nil || c.GetRttSamples() != 6 || c.GetRttMeanMs() != 20 {
		t.Errorf("10.0.0.1 unknown: %v, want no handshake mean and 6 samples of 20ms", c)
	}
	if r.GetTotalPeerHealth() != 4 || r.GetOmittedPeerOpened() != 0 {
		t.Errorf("total %d omitted %d, want 4 (10.0.0.2 did not move) and 0", r.GetTotalPeerHealth(), r.GetOmittedPeerOpened())
	}
	ports := r.GetAcceptPorts()
	if len(ports) != 2 || ports[0].GetPort() != 8080 || ports[0].GetAccepted() != 40 || ports[0].GetAcceptedPerS() != 20 ||
		ports[1].GetPort() != 7070 || ports[1].GetAccepted() != 3 {
		t.Errorf("accepts = %v, want 8080: 40 (20/s), then 7070: 3; 9090 did not move", ports)
	}
	if r.GetPeerHealthLost() != 0 || r.GetAcceptPortsLost() != 1 {
		t.Errorf("lost %d and %d, want 0 and 1", r.GetPeerHealthLost(), r.GetAcceptPortsLost())
	}
}

// What never reached accept (#236): differenced, the ports with a failure before
// the busy ones, absent where nobody measured it, and nothing cut uncounted.
func TestNetworkInbound(t *testing.T) {
	port := func(port uint32, accepted, syn, ack, late, completed uint64) *pb.AcceptPort {
		return &pb.AcceptPort{Port: port, Accepted: accepted, QueueFullSyn: &syn, QueueFullAck: &ack, Late: &late, LateAnswered: proto.Uint64(0), LateCompleted: &completed}
	}
	refused := func(port uint32, listened bool, n uint64) *pb.NoListenerPort {
		return &pb.NoListenerPort{Port: port, Client: pb.RefusedClient_REFUSED_CLIENT_OTHER, TargetListened: listened, Count: n}
	}
	r := build(t, Config{TopN: 2}, probes(collector.SubsystemNetwork),
		ev(0, &pb.NetThroughputSample{InboundLost: 1,
			AcceptPorts: []*pb.AcceptPort{port(8080, 1000, 5, 0, 2, 0), port(9090, 10, 0, 0, 0, 0)},
			NoListener:  &pb.NoListener{Total: 12, Unkept: 2, Ports: []*pb.NoListenerPort{refused(22, false, 10)}}}),
		ev(2, &pb.NetThroughputSample{InboundLost: 4,
			AcceptPorts: []*pb.AcceptPort{port(8080, 9000, 5, 0, 2, 1), port(9090, 12, 3, 4, 1, 0), port(7070, 0, 1, 0, 0, 0), {Port: 6060, Accepted: 5}},
			NoListener:  &pb.NoListener{Total: 52, Unkept: 5, Ports: []*pb.NoListenerPort{refused(22, false, 40), refused(80, true, 3), refused(23, false, 4)}}}),
	).GetNetwork()
	p := r.GetAcceptPorts()
	if len(p) != 2 || p[0].GetPort() != 9090 || p[0].GetQueueFullSyn() != 3 || p[0].GetQueueFullAck() != 4 || p[0].GetLate() != 1 || p[0].GetAccepted() != 2 ||
		p[1].GetPort() != 7070 || p[1].GetQueueFullSyn() != 1 {
		t.Errorf("ports = %v, want 9090 then 7070, which failed, before 8080, which is busy", p)
	}
	if r.GetOmittedAccepts() != 8005 || r.GetOmittedQueueFull() != 0 || r.GetInboundLost() != 3 {
		t.Errorf("omitted %d accepts and %d, lost %d, want 8005, 0, 3", r.GetOmittedAccepts(), r.GetOmittedQueueFull(), r.GetInboundLost())
	}
	n := r.GetNoListener()
	if n.GetTotal() != 40 || n.GetUnkept() != 3 || len(n.GetPorts()) != 2 || n.GetPorts()[0].GetPort() != 80 || n.GetPorts()[1].GetCount() != 30 || r.GetOmittedNoListener() != 4 {
		t.Errorf("no listener = %v, omitted %d, want 40, the target's port first, then 22 ×30, 4 omitted", n, r.GetOmittedNoListener())
	}

	// Not measured is absent, never 0.
	r = build(t, Config{TopN: 5}, probes(collector.SubsystemNetwork), ev(0, &pb.NetThroughputSample{}),
		ev(1, &pb.NetThroughputSample{AcceptPorts: []*pb.AcceptPort{{Port: 6060, Accepted: 5}}})).GetNetwork()
	if r.NoListener != nil || len(r.GetAcceptPorts()) != 1 || r.GetAcceptPorts()[0].QueueFullSyn != nil || r.GetAcceptPorts()[0].Late != nil {
		t.Errorf("unmeasured: %v, %v", r.NoListener, r.GetAcceptPorts())
	}
}

// A connection's backlog is of its last send: the report has the last reading's,
// with its age, and nothing for a connection that sent nothing (#249).
func TestNetworkBacklog(t *testing.T) {
	conn := func(local string, tx uint64, notsent *uint64) *pb.NetConn {
		c := &pb.NetConn{Type: "TCP", Local: local, Remote: "10.0.0.1:5432", TxBytes: tx, NotsentBytes: notsent}
		if notsent != nil {
			c.WmemQueuedBytes, c.NotsentAgeMs = proto.Uint64(*notsent+500), proto.Float64(40)
		}
		return c
	}
	r := build(t, Config{TopN: 5}, probes(collector.SubsystemNetwork),
		ev(0, &pb.NetworkSnapshot{Conns: []*pb.NetConn{conn("a", 10, proto.Uint64(9000)), conn("b", 0, nil)}}),
		ev(1, &pb.NetworkSnapshot{Conns: []*pb.NetConn{conn("a", 90, proto.Uint64(70)), conn("b", 0, nil)}})).GetNetwork()
	got := map[string]*pb.NetConn{}
	for _, c := range r.GetConns() {
		got[c.GetLocal()] = c
	}
	if a := got["a"]; a.GetNotsentBytes() != 70 || a.GetWmemQueuedBytes() != 570 || a.GetNotsentAgeMs() != 40 || a.GetTxBytes() != 80 {
		t.Errorf("a = %v, want 70 not sent and 570 queued, 40ms old", a)
	}
	if b := got["b"]; b == nil || b.NotsentBytes != nil || b.NotsentAgeMs != nil {
		t.Errorf("b = %v, want no backlog", b)
	}
}

// Which side stopped reading (#229). A peer's wait is a difference of ticks,
// read at the last tick measured; a row's is a difference of its own; and the
// stalls are the connections a zero window held at the last reading.
func TestNetworkWindows(t *testing.T) {
	conn, unk := pb.ConnOrigin_CONN_ORIGIN_CONNECTED, pb.ConnOrigin_CONN_ORIGIN_UNSPECIFIED
	row := func(local string, rwnd *float64, f func(*pb.NetConn)) *pb.NetConn {
		c := &pb.NetConn{Type: "TCP", Local: local, Remote: "10.0.0.1:5432", State: "ESTABLISHED",
			Origin: conn, RwndLimitedMs: rwnd, UnreadBytes: proto.Uint64(0), UnsentBytes: proto.Uint64(0),
			RecvWindow: proto.Uint32(65536), SendWindow: proto.Uint32(65536)}
		if f != nil {
			f(c)
		}
		return c
	}
	peerStalled := func(ms float64) func(*pb.NetConn) {
		return func(c *pb.NetConn) {
			c.SendWindow, c.SendWaitMs, c.UnsentBytes = proto.Uint32(0), proto.Float64(ms), proto.Uint64(4096)
		}
	}
	targetStalled := func(ms float64) func(*pb.NetConn) {
		return func(c *pb.NetConn) {
			c.RecvWindow, c.RecvFullMs, c.UnreadBytes = proto.Uint32(0), proto.Float64(ms), proto.Uint64(131072)
		}
	}
	waitingOpen := func(c *pb.NetConn) { c.SendWaitMs = proto.Float64(900) } // a window that is not 0
	r := build(t, Config{TopN: 2}, probes(collector.SubsystemNetwork),
		ev(0, &pb.NetThroughputSample{PeerHealth: []*pb.PeerHealth{
			{Peer: "10.0.0.1", Origin: conn, RwndLimitedTicks: 1000, RwndLimitedConns: 2},
			{Peer: "10.0.0.9", Origin: unk, RwndLimitedTicks: 50}}}),
		ev(0, &pb.NetworkSnapshot{Conns: []*pb.NetConn{
			row("10.0.9.9:1", proto.Float64(300), nil),
			row("10.0.9.9:2", nil, nil),
			row("10.0.9.9:5", proto.Float64(0), peerStalled(100)), // stalled, then not: not listed
		}}),
		ev(1, &pb.NetThroughputSample{TickNs: proto.Float64(4e6), PeerHealth: []*pb.PeerHealth{
			{Peer: "10.0.0.1", Origin: conn, RwndLimitedTicks: 1500, RwndLimitedConns: 3},
			{Peer: "10.0.0.9", Origin: unk, RwndLimitedTicks: 50}}}),
		ev(2, &pb.NetThroughputSample{PeerHealth: []*pb.PeerHealth{
			{Peer: "10.0.0.1", Origin: conn, RwndLimitedTicks: 1750, RwndLimitedConns: 3},
			{Peer: "10.0.0.9", Origin: unk, RwndLimitedTicks: 50}}}),
		ev(2, &pb.NetworkSnapshot{Conns: []*pb.NetConn{
			row("10.0.9.9:1", proto.Float64(1300), peerStalled(700)),
			row("10.0.9.9:2", proto.Float64(400), targetStalled(2500)),
			row("10.0.9.9:3", nil, targetStalled(1200)),
			row("10.0.9.9:4", proto.Float64(0), waitingOpen),
			row("10.0.9.9:5", proto.Float64(100), nil),
		}}),
	).GetNetwork()

	var a *pb.PeerHealthReport
	for _, h := range r.GetPeerHealth() {
		if h.GetPeer() == "10.0.0.1" {
			a = h
		}
		if h.GetPeer() == "10.0.0.9" {
			t.Errorf("10.0.0.9 listed: %v, its wait did not move", h)
		}
	}
	if a == nil || a.GetRwndLimitedMs() != 3000 || a.GetRwndLimitedConns() != 1 {
		t.Fatalf("10.0.0.1: %v, want 750 ticks at 4ms (3000ms) and 1 connection", a)
	}
	stalls := r.GetWindowStalls()
	if r.GetTotalWindowStalls() != 3 || len(stalls) != 2 ||
		stalls[0].GetLocal() != "10.0.9.9:2" || stalls[1].GetLocal() != "10.0.9.9:3" {
		t.Fatalf("stalls %v of %d, want :2 (2.5s, the target's) then :3 (1.2s) of 3: :1 waits 0.7s, :4's window is open, :5's stall ended", stalls, r.GetTotalWindowStalls())
	}
	if stalls[0].GetRwndLimitedMs() != 400 {
		t.Errorf("a stall's row waited %v over the window, want 400 as in conns", stalls[0].RwndLimitedMs)
	}

	// The rows: one counted at the baseline is a difference, one with no
	// count there counts from 0, and one never counted is absent.
	rows := build(t, Config{TopN: 10}, probes(collector.SubsystemNetwork),
		ev(0, &pb.NetworkSnapshot{Conns: []*pb.NetConn{row("10.0.9.9:1", proto.Float64(300), nil), row("10.0.9.9:2", nil, nil)}}),
		ev(1, &pb.NetworkSnapshot{Conns: []*pb.NetConn{row("10.0.9.9:1", proto.Float64(1300), nil), row("10.0.9.9:2", proto.Float64(400), nil), row("10.0.9.9:3", nil, nil)}}),
	).GetNetwork().GetConns()
	want := map[string]*float64{"10.0.9.9:1": proto.Float64(1000), "10.0.9.9:2": proto.Float64(400), "10.0.9.9:3": nil}
	if len(rows) != 3 {
		t.Fatalf("%d rows, want 3", len(rows))
	}
	for _, c := range rows {
		w := want[c.GetLocal()]
		if (w == nil) != (c.RwndLimitedMs == nil) || (w != nil && *w != c.GetRwndLimitedMs()) {
			t.Errorf("%s: rwnd %v, want %v", c.GetLocal(), c.RwndLimitedMs, w)
		}
	}
}

// A skipped run is a difference too (#236): the first reading is the
// baseline, an event that appears later skipped nothing before it, and one
// that did not move over the window has no key.
func TestNetworkSkippedRuns(t *testing.T) {
	r := build(t, Config{}, probes(collector.SubsystemNetwork),
		ev(0, &pb.NetThroughputSample{SkippedRuns: map[string]uint64{"tcp:tcp_send_reset": 4, "tcp:tcp_retransmit_skb": 2}}),
		ev(1, &pb.NetThroughputSample{SkippedRuns: map[string]uint64{"tcp:tcp_send_reset": 9, "tcp:tcp_retransmit_skb": 2, "sock:inet_sock_set_state": 1}}),
	).GetNetwork()
	want := map[string]uint64{"tcp:tcp_send_reset": 5, "sock:inet_sock_set_state": 1}
	if got := r.GetSkippedRuns(); !maps.Equal(got, want) {
		t.Errorf("skipped runs %v, want %v", got, want)
	}
}

// The phase is part of an error's key: a reset in the handshake and one after
// an idle stretch call for different fixes.
func TestNetworkErrorPhases(t *testing.T) {
	r := build(t, Config{}, probes(collector.SubsystemNetwork),
		ev(0.1, &pb.NetErrorEvent{Kind: "reset", Phase: "after_idle", Remote: "10.0.0.3:80"}),
		ev(0.2, &pb.NetErrorEvent{Kind: "reset", Phase: "after_idle", Remote: "10.0.0.3:80"}),
		ev(0.3, &pb.NetErrorEvent{Kind: "reset", Phase: "established", Remote: "10.0.0.3:80"}),
	).GetNetwork()
	c := r.GetErrorCounts()
	if r.GetErrors() != 3 || len(c) != 2 || c[0].GetPhase() != "after_idle" || c[0].GetCount() != 2 || c[1].GetPhase() != "established" {
		t.Errorf("errors %d, counts %v: want after_idle 2 and established 1", r.GetErrors(), c)
	}
}

// Two connections to one peer are two rows (#195). The eBPF lane's rows all
// carried fd 0, so a key of type, remote and fd folded them into one: here a
// single connection that moved 4,000 bytes, baselined on whichever of the two
// the first reading listed last, where there are two that moved 100 and 4,000.
func TestNetworkConnsToOnePeerAreRows(t *testing.T) {
	conn := func(local string, tx uint64, origin pb.ConnOrigin) *pb.NetConn {
		return &pb.NetConn{Type: "TCP", Local: local, Remote: "10.0.0.1:5432", State: "ESTABLISHED",
			TxBytes: tx, Origin: origin}
	}
	connected, accepted := pb.ConnOrigin_CONN_ORIGIN_CONNECTED, pb.ConnOrigin_CONN_ORIGIN_ACCEPTED
	r := build(t, Config{}, probes(collector.SubsystemNetwork),
		ev(0, &pb.NetworkSnapshot{Conns: []*pb.NetConn{conn("10.0.9.9:40000", 0, connected), conn("10.0.9.9:40001", 5000, accepted)}}),
		ev(1, &pb.NetworkSnapshot{Conns: []*pb.NetConn{conn("10.0.9.9:40001", 9000, accepted), conn("10.0.9.9:40000", 100, connected)}}),
	).GetNetwork()
	if r.GetTotalConns() != 2 || len(r.GetConns()) != 2 {
		t.Fatalf("%d conns, %d rows, want 2 and 2: %v", r.GetTotalConns(), len(r.GetConns()), r.GetConns())
	}
	want := map[string]struct {
		tx     uint64
		origin pb.ConnOrigin
	}{"10.0.9.9:40000": {100, connected}, "10.0.9.9:40001": {4000, accepted}}
	for _, c := range r.GetConns() {
		w, ok := want[c.GetLocal()]
		if !ok || c.GetTxBytes() != w.tx || c.GetOrigin() != w.origin {
			t.Errorf("row %s: tx %d origin %v, want %+v", c.GetLocal(), c.GetTxBytes(), c.GetOrigin(), w)
		}
	}

	// A lane that knows the fd keys on it too: two UNIX sockets to one path.
	unix := func(fd int32, tx uint64) *pb.NetConn {
		return &pb.NetConn{Type: "UNIX", Remote: "/run/db.sock", Fd: proto.Int32(fd), TxBytes: tx}
	}
	r = build(t, Config{}, probes(collector.SubsystemNetwork),
		ev(0, &pb.NetworkSnapshot{Conns: []*pb.NetConn{unix(7, 0), unix(8, 0)}}),
		ev(1, &pb.NetworkSnapshot{Conns: []*pb.NetConn{unix(7, 10), unix(8, 20)}}),
	).GetNetwork()
	if r.GetTotalConns() != 2 {
		t.Errorf("%d UNIX conns, want 2 told apart by fd", r.GetTotalConns())
	}
}

func TestLocksRankByWaitTime(t *testing.T) {
	lock := func(uaddr, waits uint64, meanMs float64) *pb.LockEntry {
		return &pb.LockEntry{Uaddr: uaddr, Waiters: waits, LatencyMs: meanMs}
	}
	r := build(t, Config{TopN: 1, ListCap: 2}, probes(),
		ev(0, &pb.LockSnapshot{Locks: []*pb.LockEntry{lock(1, 10, 1)}}),
		// Lock 2 is waited on less often, for longer: 5 waits × 10ms against
		// lock 1's 90 waits gaining 8ms of total wait.
		ev(1, &pb.LockSnapshot{Locks: []*pb.LockEntry{lock(1, 100, 0.18), lock(2, 5, 10)}}),
	).GetLocks()
	if len(r.GetLocks()) != 1 || r.GetLocks()[0].GetUaddr() != 2 || r.GetLocks()[0].GetWaitNs() != 50_000_000 {
		t.Fatalf("locks = %v, want lock 2 at 50ms", r.GetLocks())
	}
	if r.GetOmittedWaits() != 90 || r.GetOmittedWaitNs() != 8_000_000 {
		t.Errorf("omitted %d waits %dns, want 90 and 8ms", r.GetOmittedWaits(), r.GetOmittedWaitNs())
	}
	if r.GetWaits() != 95 || r.GetTotalLocks() != 2 || r.GetTruncatedReadings() != 1 {
		t.Errorf("%d waits on %d locks, %d truncated, want 95, 2 and 1 (the reading as long as the cap)",
			r.GetWaits(), r.GetTotalLocks(), r.GetTruncatedReadings())
	}
}

func TestThreadsRankByOnCpuTime(t *testing.T) {
	r := build(t, Config{TopN: 1}, probes(),
		ev(0, &pb.ThreadSnapshot{Threads: []*pb.ThreadInfo{
			{Tid: 1, Name: "main", CpuPct: 40, OffCpuPct: 60},
			{Tid: 2, Name: "worker", CpuPct: 90, RunqWaitPct: 10, CtxSwitches: 3},
		}}),
		ev(1, &pb.ThreadSnapshot{Threads: []*pb.ThreadInfo{
			{Tid: 1, Name: "main", CpuPct: 60, OffCpuPct: 40, State: "sleeping"},
		}}),
		ev(1, &pb.RunqLatency{Count: 10, SumNs: 100, Buckets: []uint64{10}}),
		ev(2, &pb.RunqLatency{Count: 15, SumNs: 400, Buckets: []uint64{12, 3}}),
	).GetThreads()
	// main spent 100 points of CPU over the window, worker 90 in the one
	// reading it lived for: main ranks first, worker is the omitted 45%.
	th := r.GetThreads()
	if len(th) != 1 || th[0].GetTid() != 1 || th[0].GetCpuPct() != 50 || th[0].GetOffCpuPct() != 50 || th[0].GetState() != "sleeping" {
		t.Fatalf("threads = %v, want main at a mean 50%% on and off CPU, sleeping", th)
	}
	if r.GetOmittedCpuPct() != 45 || r.GetTotalThreads() != 2 || r.GetCount().GetMax() != 2 {
		t.Errorf("omitted %.0f%% of %d threads, max %v, want 45%% of 2 and 2", r.GetOmittedCpuPct(), r.GetTotalThreads(), r.GetCount().GetMax())
	}
	rq := r.GetRunqLatency()
	if rq.GetCount() != 5 || rq.GetSumNs() != 300 || len(rq.GetBuckets()) != 2 || rq.GetBuckets()[0] != 2 || rq.GetBuckets()[1] != 3 {
		t.Errorf("runq = %v, want 5 waits, 300ns, buckets 2 and 3", rq)
	}
}

// A JVM's two lanes are each the difference between the first reading and the
// last, like GoPauses; a lane that never attached is absent from every reading
// and stays absent from the report, rather than reading as no collection
// (#189).
func TestJvmPausesAreTheDifferenceAndAMissingLaneStaysAbsent(t *testing.T) {
	hist := func(count, sum uint64, b ...uint64) *pb.PauseHistogram {
		return &pb.PauseHistogram{Count: count, SumNs: sum, Buckets: b}
	}
	r := build(t, Config{}, probes(),
		ev(1, &pb.JvmPauses{Safepoints: hist(40, 9000, 30, 10), Gc: hist(3, 6000, 0, 3)}),
		ev(2, &pb.JvmPauses{Safepoints: hist(52, 30000, 38, 14), Gc: hist(7, 25000, 0, 7)}),
		ev(1, &pb.GoPauses{Count: 4, SumNs: 100, Buckets: []uint64{4}}),
		ev(2, &pb.GoPauses{Count: 4, SumNs: 100, Buckets: []uint64{4}}),
	).GetThreads()
	sp, gc := r.GetJvmSafepoints(), r.GetJvmGcPauses()
	if sp.GetCount() != 12 || sp.GetSumNs() != 21000 || sp.GetBuckets()[0] != 8 || sp.GetBuckets()[1] != 4 || sp.GetReadings() != 2 {
		t.Errorf("safepoints = %v, want 12 pauses, 21000ns, buckets 8 and 4, 2 readings", sp)
	}
	if gc.GetCount() != 4 || gc.GetSumNs() != 19000 || gc.GetBuckets()[1] != 4 {
		t.Errorf("gc = %v, want 4 pauses, 19000ns", gc)
	}
	if gp := r.GetGoPauses(); gp.GetCount() != 0 || gp.GetReadings() != 2 {
		t.Errorf("go pauses = %v, want a measured zero over 2 readings", gp)
	}

	r = build(t, Config{}, probes(),
		ev(1, &pb.JvmPauses{Safepoints: hist(1, 10, 1)}),
		ev(2, &pb.JvmPauses{Safepoints: hist(2, 20, 2)}),
	).GetThreads()
	if r.GetJvmSafepoints().GetCount() != 1 || r.JvmGcPauses != nil {
		t.Errorf("safepoints %v, gc %v: want one pause and no gc section", r.GetJvmSafepoints(), r.JvmGcPauses)
	}
}

// The off-CPU section is the last reading less the first, per reason and per
// site (#228). The first reading is the baseline; a site seen only in it
// moved nothing in the window and is not listed.
func TestOffCpuIsTheDifferenceBetweenReadings(t *testing.T) {
	site := func(fn string, count, ns uint64) *pb.OffCpuSite {
		return &pb.OffCpuSite{
			Reason: pb.OffCpuReason_OFF_CPU_REASON_NET, Syscall: "read", FdClass: "socket",
			CallSite: &pb.StackFrame{Func: fn, Module: "/srv/app", Offset: uint64(fn[0])},
			StackId:  3<<32 | 7, Count: count, SumNs: ns,
		}
	}
	reason := func(r pb.OffCpuReason, count, ns, since uint64, b ...uint64) *pb.OffCpuReasonStat {
		return &pb.OffCpuReasonStat{Reason: r, Count: count, SumNs: ns, SinceAttachNs: since, Buckets: b}
	}
	net, poll := pb.OffCpuReason_OFF_CPU_REASON_NET, pb.OffCpuReason_OFF_CPU_REASON_POLL
	r := build(t, Config{TopN: 1}, probes(collector.SubsystemOffCPU),
		ev(0, &pb.OffCpu{Threads: 3, ReasonsVersion: 1,
			Reasons: []*pb.OffCpuReasonStat{reason(net, 10, 1000, 0, 10), reason(poll, 0, 5000, 5000)},
			Sites:   []*pb.OffCpuSite{site("a", 10, 1000), site("old", 4, 400)}, TotalSites: 2,
		}),
		ev(1, &pb.OffCpu{Threads: 4, ReasonsVersion: 1,
			Reasons: []*pb.OffCpuReasonStat{reason(net, 15, 9000, 0, 12, 3), reason(poll, 0, 6000, 6000)},
			Sites:   []*pb.OffCpuSite{site("a", 12, 3000), site("b", 3, 6000)}, TotalSites: 3,
			StackLostCount: 2, StackLostNs: 20,
		}),
		ev(2, &pb.OffCpu{Threads: 4, ReasonsVersion: 1,
			Reasons: []*pb.OffCpuReasonStat{reason(net, 15, 9000, 0, 12, 3), reason(poll, 0, 7000, 7000)},
			Sites:   []*pb.OffCpuSite{site("a", 12, 3000), site("b", 3, 6000), site("old", 4, 400)}, TotalSites: 3,
			StackLostCount: 2, StackLostNs: 20,
		}),
	).GetOffCpu()
	if r == nil {
		t.Fatal("no off_cpu section")
	}
	if r.GetReadings() != 3 || r.GetSpanMs() != 2000 || r.GetThreads().GetMax() != 4 || r.GetReasonsVersion() != 1 {
		t.Errorf("readings %d span %dms threads %v version %d, want 3, 2000, max 4, 1",
			r.GetReadings(), r.GetSpanMs(), r.GetThreads(), r.GetReasonsVersion())
	}
	if len(r.GetReasons()) != 2 {
		t.Fatalf("reasons = %v, want net and poll", r.GetReasons())
	}
	n, p := r.GetReasons()[0], r.GetReasons()[1]
	if n.GetReason() != net || n.GetWaits().GetCount() != 5 || n.GetSumNs() != 8000 ||
		len(n.GetWaits().GetBuckets()) != 2 || n.GetWaits().GetBuckets()[0] != 2 || n.GetWaits().GetBuckets()[1] != 3 {
		t.Errorf("net = %v, want 5 waits, 8000ns, buckets 2 and 3", n)
	}
	if p.GetReason() != poll || p.GetSumNs() != 2000 || p.GetSinceAttachNs() != 2000 || p.GetWaits().GetCount() != 0 {
		t.Errorf("poll = %v, want 2000ns, all of it since the attach, no wait ended", p)
	}
	// b gained 6000ns (first seen after the baseline), a 2000ns; old none.
	if len(r.GetSites()) != 1 || r.GetSites()[0].GetCallSite().GetFunc() != "b" || r.GetSites()[0].GetSumNs() != 6000 || r.GetSites()[0].GetCount() != 3 {
		t.Errorf("sites = %v, want b at 6000ns", r.GetSites())
	}
	if r.GetTotalSites() != 2 || r.GetOmittedCount() != 2 || r.GetOmittedNs() != 2000 {
		t.Errorf("%d sites, omitted %d/%d, want 2 and a's 2 waits, 2000ns", r.GetTotalSites(), r.GetOmittedCount(), r.GetOmittedNs())
	}
	if r.GetTruncatedReadings() != 1 {
		t.Errorf("truncated = %d, want 1 (the baseline listed 2 of 2; the others 2 of 3, 3 of 3)", r.GetTruncatedReadings())
	}
	if !r.GetPartial() || r.GetStackLostCount() != 2 || r.GetStackLostNs() != 20 {
		t.Errorf("partial %v lost %d/%d, want two stacks lost in the window", r.GetPartial(), r.GetStackLostCount(), r.GetStackLostNs())
	}

	if none := build(t, Config{}, probes()); none.GetOffCpu() != nil {
		t.Errorf("no offcpu reading, but a section: %v", none.GetOffCpu())
	}
}

// An event section is present whenever its probe ran on eBPF, so its zeros are
// measurements, and absent when nothing could have counted.
func TestEventSectionsArePresentWhenTheirProbeRan(t *testing.T) {
	quiet := build(t, Config{}, probes(collector.SubsystemSignals, collector.SubsystemLifecycle, collector.SubsystemSecurity))
	if quiet.GetSignals() == nil || quiet.GetLifecycle() == nil || quiet.GetSecurity() == nil {
		t.Errorf("with their probes active, an idle target's event sections must read zero: %v", quiet)
	}
	none := build(t, Config{}, probes())
	if none.GetSignals() != nil || none.GetLifecycle() != nil || none.GetSecurity() != nil || none.GetIo() != nil || none.GetNetwork() != nil {
		t.Errorf("with no probe to count them, the event sections must be absent: %v", none)
	}

	r := build(t, Config{TopN: 1}, probes(collector.SubsystemSignals),
		ev(0, &pb.SignalEvent{Signal: "SIGURG", SenderComm: "app"}),
		ev(0, &pb.SignalEvent{Signal: "SIGURG", SenderComm: "app"}),
		ev(0, &pb.SignalEvent{Signal: "SIGTERM", SenderComm: "systemd"}),
	).GetSignals()
	if r.GetTotal() != 3 || len(r.GetSignals()) != 1 || r.GetSignals()[0].GetCount() != 2 || r.GetOmitted() != 1 {
		t.Errorf("signals = %v, want 3 with SIGURG×2 listed and 1 omitted", r)
	}
}

func TestWindowAndProbeChanges(t *testing.T) {
	detached := &pb.ProbeInfo{Name: "heap", State: pb.ProbeState_PROBE_STATE_DISABLED, Detail: "over budget"}
	r := build(t, Config{TopN: 7}, probes(), ev(3, detached), ev(1, &pb.CpuSample{UsagePct: 12}))
	w := r.GetWindow()
	if w.GetDurationMs() != 10000 || w.GetRequestedMs() != 10000 || w.GetTopN() != 7 || w.GetEnd() != pb.WindowEnd_WINDOW_END_COMPLETE {
		t.Errorf("window = %v", w)
	}
	if len(r.GetProbeChanges()) != 1 || r.GetProbeChanges()[0].GetTsUnixNano() != at(3) || !proto.Equal(r.GetProbeChanges()[0].GetProbe(), detached) {
		t.Errorf("probe changes = %v, want the detach at t+3s", r.GetProbeChanges())
	}
	if r.GetCpu().GetUsagePct().GetMean() != 12 {
		t.Errorf("cpu = %v", r.GetCpu())
	}
	// Axes that sent nothing are absent.
	if r.GetSyscalls() != nil || r.GetHeap() != nil || r.GetThreads() != nil || r.GetMemory() != nil || r.GetHost() != nil {
		t.Errorf("sections with no readings must be absent: %v", r)
	}
}

// A filter that matched nothing (#199): the probes behind it fail mid-window,
// and what they read before is not a measurement. Their sections go, as if
// they had never run, event sections included; io keeps its /proc lane; a
// probe detached on purpose keeps what it read; signals, behind a filter of
// their own, are untouched.
func TestAProbeThatFailsMidWindowTakesBackItsReadings(t *testing.T) {
	blind := func(name string) *pb.ProbeInfo {
		return &pb.ProbeInfo{Name: name, State: pb.ProbeState_PROBE_STATE_FAILED, Detail: collector.FilterBlindPrefix}
	}
	ioProc := &pb.ProbeInfo{Name: collector.SubsystemIO, State: pb.ProbeState_PROBE_STATE_ACTIVE, Source: "/proc", Detail: "iowait and throughput only"}
	iowait := func(sec, pct float64) *pb.Event {
		return &pb.Event{TsUnixNano: at(sec), Payload: &pb.Event_IoWait{IoWait: &pb.IoWaitSample{Pct: pct}}}
	}
	zero := &pb.SyscallSnapshot{}
	r := build(t, Config{}, probes(collector.SubsystemCPU, collector.SubsystemSyscalls, collector.SubsystemIO,
		collector.SubsystemSecurity, collector.SubsystemNetwork, collector.SubsystemSignals, collector.SubsystemHeap),
		ev(0, &pb.CpuSample{UsagePct: 0}), ev(1, &pb.CpuSample{UsagePct: 0}),
		ev(0, zero), ev(1, zero),
		ev(0, &pb.IoSnapshot{}), iowait(0, 4), iowait(1, 6), ev(1, &pb.ConfigReads{}),
		ev(0, &pb.HeapSnapshot{AllocRate: 10}), ev(1, &pb.HeapSnapshot{AllocRate: 10}),
		ev(2, blind(collector.SubsystemCPU)), ev(2, blind(collector.SubsystemSyscalls)), ev(2, ioProc),
		ev(2, blind(collector.SubsystemSecurity)), ev(2, blind(collector.SubsystemNetwork)),
		ev(2, &pb.ProbeInfo{Name: collector.SubsystemHeap, State: pb.ProbeState_PROBE_STATE_DISABLED, Detail: "over budget"}),
		// Sent before the change took effect, arriving after it.
		ev(2.1, &pb.CpuSample{UsagePct: 0}), ev(2.1, zero),
		ev(3, &pb.SignalEvent{Signal: "SIGTERM"}),
	)
	if r.GetCpu() != nil || r.GetSyscalls() != nil || r.GetSecurity() != nil || r.GetNetwork() != nil {
		t.Errorf("a probe failed mid-window kept its section: cpu %v syscalls %v security %v network %v",
			r.GetCpu(), r.GetSyscalls(), r.GetSecurity(), r.GetNetwork())
	}
	io := r.GetIo()
	if io == nil || io.GetIoWaitPct().GetN() != 2 || io.GetReadings() != 0 || io.GetFs() != nil {
		t.Errorf("io = %v, want iowait's two readings and nothing from the eBPF lane", io)
	}
	if r.GetConfigReads() != nil {
		t.Errorf("config reads = %v, want none: io's eBPF lane read them", r.GetConfigReads())
	}
	if r.GetHeap() == nil {
		t.Error("a probe detached by its budget lost what it measured")
	}
	if r.GetSignals().GetTotal() != 1 {
		t.Errorf("signals = %v, want the one signal", r.GetSignals())
	}
	if len(r.GetProbeChanges()) != 6 {
		t.Errorf("probe changes = %d, want all 6", len(r.GetProbeChanges()))
	}
}

// The DNS readings are cumulative: the report is the last less the first, and a
// name or a row that did not grow is not in it (#237).
func TestDNSOverTheSpan(t *testing.T) {
	u := func(v uint64) *uint64 { return &v }
	nx, ok := pb.DnsOutcome_DNS_OUTCOME_NXDOMAIN, pb.DnsOutcome_DNS_OUTCOME_ANSWERED
	reading := func(answered, gone, search, old uint64) *pb.Dns {
		return &pb.Dns{TimeoutNs: 5e9, Queries: answered + gone + search + old, Pending: 1, RingLost: u(4), EncryptedSends: u(answered),
			RetransmitGaps: []uint64{0, answered}, Retransmits: answered,
			Rows: []*pb.DnsRow{
				{Resolver: "10.0.0.2", Qtype: "A", Outcome: ok, Count: answered, LatencyCount: answered, LatencySumNs: answered * 1000, LatencyBuckets: []uint64{answered, 0}},
				{Resolver: "10.0.0.2", Qtype: "A", Outcome: nx, Count: gone + search, SearchPath: search},
				{Resolver: "10.0.0.3", Qtype: "A", Outcome: nx, Count: old},
			},
			Failures: []*pb.DnsFailure{{Outcome: nx, TotalNames: 3, OmittedQueries: 1, Names: []*pb.DnsName{
				{Name: "gone.test", Count: gone}, {Name: "api.svc.test", Count: search, SearchPath: search}, {Name: "old.test", Count: old}}}},
			Search: []*pb.DnsSearch{{Qtype: "A", Lookups: search, Expansions: search * 5, Buckets: []uint64{0, search}}},
		}
	}
	r := build(t, Config{}, probes(collector.SubsystemDNS), ev(0, reading(10, 1, 2, 9)), ev(1, reading(15, 2, 3, 9)), ev(2, reading(110, 8, 6, 9))).GetDns()
	d := r.GetDns()
	if r.GetReadings() != 3 || r.GetSpanMs() != 2000 || d.GetQueries() != 111 || d.GetRetransmits() != 100 || d.GetRetransmitGaps()[1] != 100 ||
		d.GetPending() != 1 || d.GetTimeoutNs() != 5e9 {
		t.Errorf("totals: %v", r)
	}
	if d.RingLost == nil || d.GetRingLost() != 0 || d.GetEncryptedSends() != 100 {
		t.Errorf("the kernel's counts: %v %v, want 0 and 100", d.RingLost, d.EncryptedSends)
	}
	if len(d.Rows) != 2 || d.Rows[0].Count != 100 || d.Rows[0].LatencySumNs != 100000 || d.Rows[0].LatencyBuckets[0] != 100 ||
		d.Rows[1].Count != 11 || d.Rows[1].SearchPath != 4 {
		t.Errorf("rows: %v", d.Rows)
	}
	if len(d.Failures) != 1 || len(d.Failures[0].Names) != 1 || d.Failures[0].Names[0].Name != "gone.test" || d.Failures[0].Names[0].Count != 7 ||
		d.Failures[0].OmittedQueries != 0 {
		t.Errorf("names: %v", d.Failures)
	}
	if r.GetTruncatedReadings() != 3 {
		t.Errorf("readings cut = %d, want 3", r.GetTruncatedReadings())
	}
	if len(d.Search) != 1 || d.Search[0].Lookups != 4 || d.Search[0].Expansions != 20 || d.Search[0].Buckets[1] != 4 {
		t.Errorf("search: %v", d.Search)
	}

	// A step sent before the window, told to be one inside it.
	a, b := reading(1, 3, 0, 0), reading(2, 1, 3, 0)
	d = build(t, Config{}, probes(collector.SubsystemDNS), ev(0, a), ev(1, b)).GetDns().GetDns()
	for _, row := range d.GetRows() {
		if row.SearchPath > row.Count {
			t.Errorf("more search-list steps than queries: %v", row)
		}
	}
	// The probe failed mid-window: what it read was its silence.
	blind := &pb.ProbeInfo{Name: collector.SubsystemDNS, State: pb.ProbeState_PROBE_STATE_FAILED}
	if got := build(t, Config{}, probes(collector.SubsystemDNS), ev(0, a), ev(1, b), ev(2, blind)).GetDns(); got != nil {
		t.Errorf("a failed probe kept its section: %v", got)
	}
}

// The names and the zones (#217): the last reading less the first, a name new
// to a reading from 0, and the rows past the top counted.
func TestDNSNamesAndZonesOverTheSpan(t *testing.T) {
	reading := func(a, b uint64) *pb.Dns {
		d := &pb.Dns{Names: []*pb.DnsAsked{{Name: "a.test", Count: a, Answered: a / 2}}, TotalNames: 1,
			Zones: []*pb.DnsZone{{Zone: "a.test", Queries: a, NewNames: 1, LongestSubdomain: 3}}, TotalZones: 1}
		if b > 0 {
			d.Names = append(d.Names, &pb.DnsAsked{Name: "x.b.test", Count: b})
			d.Zones = append(d.Zones, &pb.DnsZone{Zone: "b.test", Queries: b, NewNames: b, SubdomainBytes: b * 100, EntropyMillibits: b * 4000, LongestSubdomain: 100})
		}
		return d
	}
	d := build(t, Config{TopN: 1}, probes(collector.SubsystemDNS), ev(0, reading(10, 0)), ev(1, reading(30, 5)), ev(2, reading(110, 7))).GetDns().GetDns()
	if len(d.Names) != 1 || d.Names[0].Name != "a.test" || d.Names[0].Count != 100 || d.Names[0].Answered != 50 || d.TotalNames != 2 || d.OmittedNameQueries != 7 {
		t.Errorf("names %v of %d, %d queries left out", d.Names, d.TotalNames, d.OmittedNameQueries)
	}
	if len(d.Zones) != 1 || d.Zones[0].Zone != "b.test" || d.Zones[0].NewNames != 7 || d.Zones[0].SubdomainBytes != 700 ||
		d.Zones[0].EntropyMillibits != 28000 || d.TotalZones != 2 || d.OmittedZoneQueries != 100 {
		t.Errorf("zones %v of %d, %d queries left out", d.Zones, d.TotalZones, d.OmittedZoneQueries)
	}
}

// One address refused for two names is two rows.
func TestNetErrorsByName(t *testing.T) {
	e := func(name string) *pb.NetErrorEvent {
		return &pb.NetErrorEvent{Kind: "refused", Remote: "192.0.2.1:80", Phase: "handshake", Names: []string{name},
			NameState: pb.ConnNameState_CONN_NAME_STATE_RESOLVED}
	}
	r := build(t, Config{}, probes(collector.SubsystemNetwork), ev(0, e("a.test")), ev(1, e("a.test")), ev(1, e("b.test"))).GetNetwork()
	c := r.GetErrorCounts()
	if len(c) != 2 || c[0].Count != 2 || c[0].Names[0] != "a.test" || c[1].Names[0] != "b.test" || r.GetErrors() != 3 {
		t.Errorf("refused: %v", c)
	}
}

func TestHostSaturationOverTheSpan(t *testing.T) {
	sample := func(steal *float64, throttled uint64, some uint64) *pb.HostSample {
		return &pb.HostSample{
			StealPct:   steal,
			Throttling: &pb.CpuThrottling{NrPeriods: throttled * 2, NrThrottled: throttled, ThrottledUsec: throttled * 100},
			Pressure:   &pb.CgroupPressure{Cpu: &pb.Pressure{Some: &pb.PressureStall{TotalUsec: some}}},
			Limits:     &pb.CgroupLimits{CpuMax: "max 100000"},
		}
	}
	r := build(t, Config{}, probes(),
		ev(0, sample(nil, 10, 1000)),
		ev(1, sample(proto.Float64(2), 15, 4000)),
	).GetHost()
	if r.GetThrottling().GetNrThrottled() != 5 || r.GetThrottling().GetThrottledUsec() != 500 {
		t.Errorf("throttling = %v, want 5 periods and 500µs", r.GetThrottling())
	}
	if p := r.GetPressure().GetCpu(); p.GetSomeUsec() != 3000 || p.FullUsec != nil {
		t.Errorf("cpu pressure = %v, want 3000µs some and no full line", p)
	}
	if r.GetPressure().GetMemory() != nil || r.GetStealPct().GetN() != 1 || r.GetLimits().GetCpuMax() != "max 100000" {
		t.Errorf("host = %v", r)
	}
}

// #273: the pace over the span is each reading's median, and a reading
// without one is not a zero.
func TestHostPaceOverTheSpan(t *testing.T) {
	paced := func(loop, call float64) *pb.HostSample {
		return &pb.HostSample{Pace: &pb.HostPace{LoopNsMedian: loop, LoopNsMax: 2 * loop, SyscallNsMedian: call}}
	}
	r := build(t, Config{}, probes(),
		ev(0, paced(11625, 112)),
		ev(1, &pb.HostSample{}),
		ev(2, paced(20750, 228)),
	).GetHost()
	if l := r.GetPaceLoopNs(); l.GetN() != 2 || l.GetMin() != 11625 || l.GetMax() != 20750 {
		t.Errorf("loop pace = %v, want the two medians", l)
	}
	if c := r.GetPaceSyscallNs(); c.GetN() != 2 || c.GetMin() != 112 || c.GetMax() != 228 {
		t.Errorf("syscall pace = %v", c)
	}
	r = build(t, Config{}, probes(), ev(0, &pb.HostSample{}), ev(1, &pb.HostSample{})).GetHost()
	if r.PaceLoopNs != nil || r.PaceSyscallNs != nil {
		t.Errorf("no reading carried a pace, yet the report has %v / %v", r.PaceLoopNs, r.PaceSyscallNs)
	}
}

func TestMemory(t *testing.T) {
	r := build(t, Config{}, probes(),
		ev(0, &pb.MemStats{RssBytes: 100, PageFaults: 1000}),
		ev(1, &pb.MemStats{RssBytes: 300, PageFaults: 1500}),
	).GetMemory()
	if r.GetPageFaults() != 500 || r.GetRssBytes().GetFirst() != 100 || r.GetRssBytes().GetLast() != 300 || r.GetSpanMs() != 1000 {
		t.Errorf("memory = %v", r)
	}
}

// fdSnap is a reading of n open fds, with a soft limit when soft is not nil.
func fdSnap(n int, soft *uint64) *pb.FdSnapshot {
	s := &pb.FdSnapshot{Fds: make([]*pb.FdEntry, n)}
	for i := range s.Fds {
		s.Fds[i] = &pb.FdEntry{Fd: int32(i), Type: "file"}
	}
	if soft != nil {
		s.LimitSoft, s.LimitHard = soft, proto.Uint64(524288)
	}
	return s
}

// #203: the open fds are judged against the limit, each reading against its
// own. The busiest reading in count is not the closest to its limit here: the
// target raised its soft limit in between, as a Go program does at startup.
func TestFdLimit(t *testing.T) {
	r := build(t, Config{}, probes(),
		ev(0, fdSnap(100, proto.Uint64(1024))),
		ev(1, fdSnap(900, proto.Uint64(1024))),
		ev(2, fdSnap(950, proto.Uint64(65536))),
		ev(3, fdSnap(40, nil)),
	).GetFds()
	if r.LimitSoft == nil || r.GetLimitSoft() != 65536 || r.GetLimitHard() != 524288 {
		t.Errorf("limit = %v/%v, want the last reading that carried one", r.LimitSoft, r.LimitHard)
	}
	if want := 900.0 / 1024 * 100; r.PeakLimitPct == nil || r.GetPeakLimitPct() != want {
		t.Errorf("peak = %v, want %v: 900 of 1024", r.PeakLimitPct, want)
	}

	r = build(t, Config{}, probes(), ev(0, fdSnap(10, nil)), ev(1, fdSnap(12, nil))).GetFds()
	if r.LimitSoft != nil || r.LimitHard != nil || r.PeakLimitPct != nil {
		t.Errorf("fds = %v, want no limit fields where no reading carried a limit, not 0", r)
	}

	// A soft limit of 0 is a limit, and no share of it can be taken.
	r = build(t, Config{}, probes(), ev(0, fdSnap(3, proto.Uint64(0)))).GetFds()
	if r.LimitSoft == nil || r.GetLimitSoft() != 0 || r.PeakLimitPct != nil {
		t.Errorf("fds = %v, want soft 0 present and no share", r)
	}
}

// #205: the report names the anonymous memory and the data segment for what
// they are, and no longer has a "heap" that was the data segment. A lane that
// reads neither (macOS) leaves both absent, not 0.
func TestMemoryNamesWhatItMeasures(t *testing.T) {
	r := build(t, Config{}, probes(),
		ev(0, &pb.MemStats{RssBytes: 100, AnonBytes: proto.Uint64(60), DataBytes: proto.Uint64(5000), HeapBytes: 5000}),
		ev(1, &pb.MemStats{RssBytes: 300, AnonBytes: proto.Uint64(250), DataBytes: proto.Uint64(5000), HeapBytes: 5000}),
	).GetMemory()
	if r.GetAnonBytes().GetLast() != 250 || r.GetDataBytes().GetMax() != 5000 {
		t.Errorf("memory = %v, want anon and data under their own names", r)
	}
	if r.HeapBytes != nil { //nolint:staticcheck
		t.Errorf("heap_bytes = %v: it was the data segment, read as the heap", r.HeapBytes) //nolint:staticcheck
	}

	r = build(t, Config{}, probes(), ev(0, &pb.MemStats{RssBytes: 100}), ev(1, &pb.MemStats{RssBytes: 100})).GetMemory()
	if r.GetAnonBytes() != nil || r.GetDataBytes() != nil {
		t.Errorf("memory = %v, want anon and data absent where no reading carried them", r)
	}
}

// Ties are broken by name, so two runs over the same events print the same
// report whatever order a map was walked in.
func TestReportIsDeterministic(t *testing.T) {
	events := []*pb.Event{
		ev(0, &pb.FSEvent{Op: "deleted", Path: "/b"}),
		ev(0, &pb.FSEvent{Op: "deleted", Path: "/a"}),
		ev(0, &pb.FSEvent{Op: "deleted", Path: "/c"}),
	}
	first, _ := protojson.Marshal(build(t, Config{TopN: 2}, probes(collector.SubsystemIO), events...))
	for range 20 {
		again, _ := protojson.Marshal(build(t, Config{TopN: 2}, probes(collector.SubsystemIO), events...))
		if string(again) != string(first) {
			t.Fatalf("two builds differ:\n%s\n%s", first, again)
		}
	}
	fs := build(t, Config{TopN: 2}, probes(collector.SubsystemIO), events...).GetIo().GetFs()
	if fs.GetEvents()[0].GetPath() != "/a" || fs.GetEvents()[1].GetPath() != "/b" || fs.GetOmitted() != 1 || fs.GetDeleted() != 3 {
		t.Errorf("fs = %v, want /a and /b listed, /c omitted", fs)
	}
}

// Every list is bounded by the top-N, whatever the target did.
func TestListsAreCutToTopN(t *testing.T) {
	b := New(Config{TopN: 3})
	var stats []*pb.SyscallStat
	for i := range 100 {
		stats = append(stats, &pb.SyscallStat{Name: string(rune('a'+i%26)) + string(rune('a'+i/26)), Count: uint64(i + 1)})
	}
	b.Emit(ev(0, &pb.SyscallSnapshot{}))
	b.Emit(ev(1, &pb.SyscallSnapshot{Stats: stats}))
	for i := range 100 {
		b.Emit(ev(1, &pb.SignalEvent{Signal: string(rune('A' + i%26))}))
	}
	r := b.Report(probes(collector.SubsystemSignals), Window{Start: t0, End: t0.Add(time.Second)})
	if len(r.GetSyscalls().GetSyscalls()) != 3 || len(r.GetSignals().GetSignals()) != 3 {
		t.Errorf("lists of %d and %d, want 3", len(r.GetSyscalls().GetSyscalls()), len(r.GetSignals().GetSignals()))
	}
	if r.GetSyscalls().GetTotalSyscalls() != 100 || r.GetSignals().GetTotal() != 100 {
		t.Errorf("the totals must count everything, listed or not")
	}
}

// The processes that ended are listed in order, with how, and cut to the
// list cap with the rest counted; a thread's exit is counted only (#241).
func TestLifecycleListsProcessExitsAndOOMKills(t *testing.T) {
	three := int32(3)
	r := build(t, Config{TopN: 2}, probes(collector.SubsystemLifecycle),
		ev(1, &pb.ProcLifecycleEvent{Kind: "exit", Pid: 11, Tgid: 10, Comm: "app"}),
		ev(2, &pb.ProcLifecycleEvent{Kind: "exit", Pid: 10, Tgid: 10, Comm: "app", ProcessExit: true,
			Exit: &pb.ExitStatus{Status: &three}}),
		ev(3, &pb.OomKillEvent{Pid: 20, Scope: pb.OomScope_OOM_SCOPE_CGROUP, LimitCgroup: "/x"}),
		ev(4, &pb.ProcLifecycleEvent{Kind: "exit", Pid: 20, Tgid: 20, ProcessExit: true,
			Exit: &pb.ExitStatus{Signal: "SIGKILL", Signo: 9}}),
		ev(5, &pb.ProcLifecycleEvent{Kind: "exit", Pid: 30, Tgid: 30, ProcessExit: true,
			Exit: &pb.ExitStatus{Signal: "SIGTERM", Signo: 15}}),
	).GetLifecycle()
	if r.GetExits() != 4 || r.GetProcessExits() != 3 {
		t.Errorf("exits %d, process exits %d; want 4 and 3", r.GetExits(), r.GetProcessExits())
	}
	l := r.GetProcessExitList()
	if len(l) != 2 || l[0].GetPid() != 10 || l[0].GetExit().GetStatus() != 3 || l[0].GetTsUnixNano() != at(2) ||
		l[1].GetPid() != 20 || l[1].GetExit().GetSignal() != "SIGKILL" || r.GetOmittedProcessExits() != 1 {
		t.Errorf("process exits %v, omitted %d", l, r.GetOmittedProcessExits())
	}
	if k := r.GetOomKills(); len(k) != 1 || k[0].GetLimitCgroup() != "/x" || r.GetOmittedOomKills() != 0 {
		t.Errorf("oom kills %v", k)
	}
}

// What the lifecycle probe could not record rides its section (#226): the
// highest reading, since the attach, and absent where no reading came.
func TestLifecycleCarriesWhatItLost(t *testing.T) {
	r := build(t, Config{}, probes(collector.SubsystemLifecycle),
		ev(1, &pb.LifecycleLost{RingLost: 3, Untracked: 1}),
		ev(2, &pb.LifecycleLost{RingLost: 7, Untracked: 1}),
		ev(3, &pb.ProcLifecycleEvent{Kind: "fork", Pid: 11}),
	).GetLifecycle()
	if r.RingLost == nil || r.GetRingLost() != 7 || r.Untracked == nil || r.GetUntracked() != 1 {
		t.Errorf("ring lost %v, untracked %v; want 7 and 1", r.RingLost, r.Untracked)
	}
	r = build(t, Config{}, probes(collector.SubsystemLifecycle),
		ev(1, &pb.ProcLifecycleEvent{Kind: "fork", Pid: 11}),
	).GetLifecycle()
	if r.RingLost != nil || r.Untracked != nil {
		t.Errorf("no reading, and ring lost %v, untracked %v: want both absent", r.RingLost, r.Untracked)
	}
}

// A signal the kernel raised and one a process sent are counted apart, even
// under one name.
func TestSignalsAreCountedBySender(t *testing.T) {
	r := build(t, Config{}, probes(collector.SubsystemSignals),
		ev(0, &pb.SignalEvent{Signal: "SIGKILL", Sender: pb.SignalSender_SIGNAL_SENDER_KERNEL}),
		ev(0, &pb.SignalEvent{Signal: "SIGKILL", Sender: pb.SignalSender_SIGNAL_SENDER_PROCESS}),
	).GetSignals()
	if len(r.GetSignals()) != 2 {
		t.Errorf("signals %v, want the kernel's and the process's apart", r.GetSignals())
	}
}

// Failed calls (#242) ride the syscall snapshot. Each count is the last
// reading less the baseline, a key absent from the baseline had not failed,
// and K+1 keys leave one omitted with the total preserved.
func TestSyscallFailuresAreTheDifferenceFromTheBaseline(t *testing.T) {
	u := func(v uint64) *uint64 { return &v }
	key := func(sc, errno string, n uint32, class string, nonblock bool, verdict pb.ErrorExpectation, count uint64) *pb.SyscallErrorStat {
		return &pb.SyscallErrorStat{Syscall: sc, ErrnoName: errno, Errno: n, TargetClass: class, Nonblocking: nonblock, Verdict: verdict, Count: count, FirstUnixNano: at(0)}
	}
	const (
		exp = pb.ErrorExpectation_ERROR_EXPECTATION_EXPECTED
		une = pb.ErrorExpectation_ERROR_EXPECTATION_UNEXPECTED
		und = pb.ErrorExpectation_ERROR_EXPECTATION_UNDETERMINED
	)
	r := build(t, Config{TopN: 2}, probes(),
		ev(0, &pb.SyscallSnapshot{ExpectedTableVersion: 1, Stats: []*pb.SyscallStat{
			{Name: "read", Count: 100, Errors: u(40), Failures: []*pb.SyscallErrorStat{key("read", "EAGAIN", 11, "socket", true, exp, 40)}},
		}}),
		ev(2, &pb.SyscallSnapshot{ExpectedTableVersion: 1, Stats: []*pb.SyscallStat{
			{Name: "read", Count: 300, Errors: u(100), Failures: []*pb.SyscallErrorStat{
				key("read", "EAGAIN", 11, "socket", true, exp, 90),
				key("read", "EAGAIN", 11, "socket", false, une, 10),
			}},
			{Name: "openat", Count: 50, Errors: u(22), UnkeyedErrors: 2, Failures: []*pb.SyscallErrorStat{
				key("openat", "ENOENT", 2, "unclassified", false, und, 20),
			}},
			{Name: "connect", Count: 5, Errors: u(3), Failures: []*pb.SyscallErrorStat{
				key("connect", "ECONNREFUSED", 111, "socket", false, une, 3),
			}},
		}}),
	).GetSyscalls()

	if r.GetErrors() != 85 {
		t.Errorf("errors = %d, want 85 (60 + 22 + 3)", r.GetErrors())
	}
	f := r.GetFailures()
	if f.GetExpectedTableVersion() != 1 {
		t.Fatalf("version %d, want 1", f.GetExpectedTableVersion())
	}
	got := f.GetErrors()
	if len(got) != 2 || got[0].GetSyscall() != "read" || got[0].GetCount() != 50 || got[1].GetSyscall() != "openat" || got[1].GetCount() != 20 {
		t.Fatalf("errors = %v, want read EAGAIN 50 (90-40) then openat ENOENT 20", got)
	}
	// The same syscall and errno on a blocking fd is its own key, and it was
	// absent from the baseline: it had not failed yet.
	if f.GetTotalKeys() != 4 || f.GetOmittedCount() != 13 || f.GetUnkeyedCount() != 2 {
		t.Errorf("keys %d omitted %d unkeyed %d, want 4, 13 (the blocking read's 10, connect's 3) and 2", f.GetTotalKeys(), f.GetOmittedCount(), f.GetUnkeyedCount())
	}
	var listed uint64
	for _, e := range got {
		listed += e.GetCount()
	}
	if listed+f.GetOmittedCount()+f.GetUnkeyedCount() != r.GetErrors() {
		t.Errorf("listed %d + omitted %d + unkeyed %d != errors %d", listed, f.GetOmittedCount(), f.GetUnkeyedCount(), r.GetErrors())
	}
	if f.GetExpectedCount() != 50 || f.GetUnexpectedCount() != 13 || f.GetUndeterminedCount() != 20 {
		t.Errorf("verdicts %d/%d/%d, want 50/13/20", f.GetExpectedCount(), f.GetUnexpectedCount(), f.GetUndeterminedCount())
	}
	for _, st := range r.GetSyscalls() {
		if len(st.GetFailures()) != 0 {
			t.Errorf("%s repeats its failures in the report's syscall list", st.GetName())
		}
	}
}

// A source that does not count failures leaves both absent, never 0.
func TestSyscallFailuresAbsentWhenNotCounted(t *testing.T) {
	r := build(t, Config{}, probes(),
		ev(0, &pb.SyscallSnapshot{Stats: []*pb.SyscallStat{{Name: "read", Count: 1}}}),
		ev(1, &pb.SyscallSnapshot{Stats: []*pb.SyscallStat{{Name: "read", Count: 9}}}),
	).GetSyscalls()
	if r.Errors != nil || r.Failures != nil || r.GetSyscalls()[0].Errors != nil {
		t.Errorf("errors %v failures %v row %v: want all absent", r.Errors, r.Failures, r.GetSyscalls()[0].Errors)
	}
}

// The config section is the window's last reading, whole: its counts run from
// the watch's start, so nothing is differenced (#245).
func TestConfigReadsIsTheLastReading(t *testing.T) {
	b := New(Config{TopN: 2})
	reading := func(opens uint64) *pb.ConfigReads {
		return &pb.ConfigReads{Volumes: []*pb.ConfigVolume{{Name: "cfg", Files: []*pb.ConfigFile{{Name: "a", Opens: opens}}}}}
	}
	b.Emit(ev(1, reading(3)))
	b.Emit(ev(2, reading(5)))
	r := b.Report(nil, Window{Start: time.Unix(0, at(0)), End: time.Unix(0, at(2.25))})
	c := r.GetConfigReads()
	if c.GetReadings() != 2 || c.GetAgeNs() != uint64(0.25e9) || c.GetLast().GetVolumes()[0].GetFiles()[0].GetOpens() != 5 {
		t.Errorf("config reads = %v, want the second of 2 readings, 0.25s old, 5 opens", c)
	}
	if New(Config{}).Report(nil, Window{}).GetConfigReads() != nil {
		t.Error("a window with no reading has a config section")
	}
}

// The modules section is the last inventory: the handshake's until an event
// brings another. The handshake in the report does not repeat it (#290).
func TestModulesIsTheLastInventory(t *testing.T) {
	inv := func(paths ...string) *pb.LoadedModules {
		m := &pb.LoadedModules{}
		for _, p := range paths {
			m.Modules = append(m.Modules, &pb.LoadedModule{Path: p})
		}
		return m
	}
	target := &pb.TargetInfo{Pid: 7, Modules: inv("/bin/app")}

	r := New(Config{TopN: 1}).Report(target, Window{})
	if len(r.GetModules().GetModules()) != 1 || r.GetTarget().GetModules() != nil || r.GetTarget().GetPid() != 7 {
		t.Errorf("no event: modules %v, target %v", r.GetModules(), r.GetTarget())
	}
	if target.GetModules() == nil {
		t.Error("the caller's handshake lost its modules")
	}

	b := New(Config{TopN: 1})
	b.Emit(ev(1, inv("/bin/app", "/lib/a.so")))
	b.Emit(ev(2, inv("/bin/app", "/lib/a.so", "/lib/b.so")))
	if r := b.Report(target, Window{}); len(r.GetModules().GetModules()) != 3 {
		t.Errorf("modules %v, want the last inventory, not cut to top_n", r.GetModules())
	}
	if r := New(Config{}).Report(&pb.TargetInfo{}, Window{}); r.GetModules() != nil {
		t.Error("a window with no reading has a modules section")
	}
}

// The waits section is the window's last snapshot, its lists cut to the top
// N with the totals intact, the pending connections' too; the most threads blocked in any snapshot rides
// beside it (#244).
func TestWaitsIsTheLastSnapshot(t *testing.T) {
	b := New(Config{TopN: 2})
	snap := func(blocked uint32, tids ...uint32) *pb.Waits {
		w := &pb.Waits{BlockedTotal: blocked}
		for _, tid := range tids {
			w.Blocked = append(w.Blocked, &pb.BlockedThread{Tid: tid})
		}
		return w
	}
	b.Emit(ev(1, snap(1, 10)))
	b.Emit(ev(2, snap(7, 20, 21, 22)))
	third := snap(3, 30, 31, 32)
	third.PendingTotal = 3
	for _, ns := range []uint64{9e9, 8e9, 7e9} {
		third.Pending = append(third.Pending, &pb.PendingConnection{WaitedNs: ns})
	}
	b.Emit(ev(3, third))
	r := b.Report(nil, Window{Start: time.Unix(0, at(0)), End: time.Unix(0, at(3.5))})
	w := r.GetWaits()
	if w == nil {
		t.Fatal("no waits section")
	}
	if w.GetReadings() != 3 || w.GetMaxBlocked() != 7 || w.GetAgeNs() != uint64(0.5e9) {
		t.Errorf("readings %d max %d age %d, want 3, 7, 0.5s", w.GetReadings(), w.GetMaxBlocked(), w.GetAgeNs())
	}
	if got := w.GetLast(); got.GetBlockedTotal() != 3 || len(got.GetBlocked()) != 2 || got.GetBlocked()[0].GetTid() != 30 {
		t.Errorf("last = %v, want the third snapshot cut to 2", got)
	}
	if got := w.GetLast(); got.GetPendingTotal() != 3 || len(got.GetPending()) != 2 || got.GetPending()[0].GetWaitedNs() != 9e9 {
		t.Errorf("pending = %v of %d, want the longest 2 of 3", got.GetPending(), got.GetPendingTotal())
	}
	if New(Config{TopN: 2}).Report(nil, Window{}).GetWaits() != nil {
		t.Error("a window with no snapshot has a waits section")
	}
}

// A command's start (#243) is the report's as it came, and absent, never
// empty, when its window did not end or its probe failed.
func TestStartupSection(t *testing.T) {
	d := &pb.Startup{End: pb.StartupEnd_STARTUP_END_ACCEPTED, DurationNs: 5}
	if got := build(t, Config{}, probes(collector.SubsystemStartup), ev(1, d)).GetStartup(); got.GetDurationNs() != 5 {
		t.Errorf("startup: %v", got)
	}
	if got := build(t, Config{}, probes(collector.SubsystemStartup)).GetStartup(); got != nil {
		t.Errorf("no document came: %v", got)
	}
	blind := &pb.ProbeInfo{Name: collector.SubsystemStartup, State: pb.ProbeState_PROBE_STATE_FAILED}
	if got := build(t, Config{}, probes(collector.SubsystemStartup), ev(1, d), ev(2, blind)).GetStartup(); got != nil {
		t.Errorf("its probe failed: %v", got)
	}
}

// The probes' own syscalls are the span's, like every other total, and absent
// when no reading measured them (#336).
func TestCostTrampolines(t *testing.T) {
	var c costAgg
	c.add(&pb.CaptureCost{})
	if c.report().TrampolineSyscalls != nil {
		t.Error("not measured reads as a count")
	}
	for _, n := range []uint64{1000, 1400, 2500} {
		c.add(&pb.CaptureCost{TrampolineSyscalls: &pb.TrampolineSyscalls{Count: n, LatencyNs: n * 10}})
	}
	if got := c.report().GetTrampolineSyscalls(); got.GetCount() != 1500 || got.GetLatencyNs() != 15_000 {
		t.Errorf("trampolines = %v, want 1500 calls and 15000ns", got)
	}
}
