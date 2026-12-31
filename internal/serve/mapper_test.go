package serve

import (
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/trentas/ptop/pkg/collector"
	pb "github.com/trentas/ptop/pkg/streampb"
	"github.com/trentas/ptop/pkg/symbol"
	"google.golang.org/protobuf/reflect/protoreflect"
)

func TestToEventCategoriesAndPayloads(t *testing.T) {
	const pid = 1234
	const buildID = "bid-abc"
	cases := []struct {
		name string
		in   interface{}
		cat  pb.Category
		ok   func(*pb.Event) bool
	}{
		{"cpu", collector.CpuSample{UsagePct: 42, Timestamp: time.Unix(1, 0)},
			pb.Category_CATEGORY_CPU, func(e *pb.Event) bool { return e.GetCpu().GetUsagePct() == 42 }},
		// latency_ns is present on every row, including a measured 0: absence
		// is what says "not measured" (#139).
		{"syscalls", []collector.SyscallEvent{
			{Name: "epoll_pwait", Count: 4, LatencyNs: 8000},
			{Name: "getpid", Count: 2, LatencyNs: 0},
		}, pb.Category_CATEGORY_SYSCALL, func(e *pb.Event) bool {
			s := e.GetSyscalls().GetStats()
			return len(s) == 2 &&
				s[0].GetName() == "epoll_pwait" && s[0].GetCount() == 4 &&
				s[0].LatencyNs != nil && s[0].GetLatencyNs() == 8000 &&
				s[1].LatencyNs != nil && s[1].GetLatencyNs() == 0
		}},
		// #242: failures ride their syscall's row, named and judged, with the
		// table version and the lane's classified families on the snapshot.
		{"syscall_failures", []collector.SyscallEvent{{
			Name: "read", Count: 10, LatencyNs: 100, Errors: 4, UnkeyedErrors: 1,
			Failures: []collector.SyscallFailure{{
				Errno: 11, ErrnoName: "EAGAIN", Family: "fd", Class: "socket", Nonblock: true,
				Verdict: collector.ErrorExpected, Count: 3, First: time.Unix(5, 0), Last: time.Unix(6, 0),
			}},
		}}, pb.Category_CATEGORY_SYSCALL, func(e *pb.Event) bool {
			snap := e.GetSyscalls()
			st := snap.GetStats()[0]
			f := st.GetFailures()
			return snap.GetExpectedTableVersion() == collector.ExpectedErrorsVersion &&
				len(snap.GetClassifiedFamilies()) == 4 && len(snap.GetUnclassifiedFamilies()) == 1 &&
				st.Errors != nil && st.GetErrors() == 4 && st.GetUnkeyedErrors() == 1 && len(f) == 1 &&
				f[0].GetSyscall() == "read" && f[0].GetErrnoName() == "EAGAIN" && f[0].GetErrno() == 11 &&
				f[0].GetTargetClass() == "socket" && f[0].GetNonblocking() && f[0].GetFamily() == "fd" &&
				f[0].GetVerdict() == pb.ErrorExpectation_ERROR_EXPECTATION_EXPECTED && f[0].GetCount() == 3 &&
				f[0].GetFirstUnixNano() == 5e9 && f[0].GetLastUnixNano() == 6e9
		}},
		{"network", []collector.NetConn{{FD: 7, FDKnown: true, Type: "TCP", Remote: "1.2.3.4:80"}},
			pb.Category_CATEGORY_NETWORK, func(e *pb.Event) bool {
				c := e.GetNetwork().GetConns()
				return len(c) == 1 && c[0].GetFd() == 7 && c[0].GetType() == "TCP"
			}},
		// #205: each field under its own name, optional where a lane has none,
		// and the deprecated pair still carrying what it always held.
		{"memory", collector.MemStats{RSSBytes: 1000, AnonBytes: 600, AnonKnown: true, DataBytes: 5000, DataKnown: true,
			FaultsPerS: 9, HeapBytes: 5000, AllocsPerS: 9},
			pb.Category_CATEGORY_MEMORY, func(e *pb.Event) bool {
				m := e.GetMemory()
				return m.GetRssBytes() == 1000 && m.AnonBytes != nil && m.GetAnonBytes() == 600 &&
					m.DataBytes != nil && m.GetDataBytes() == 5000 && m.GetFaultsPerS() == 9 &&
					m.MapCallsPerS == nil && m.GetHeapBytes() == 5000 && m.GetAllocsPerS() == 9 //nolint:staticcheck
			}},
		{"memory_macos", collector.MemStats{RSSBytes: 1000, FaultsPerS: 3},
			pb.Category_CATEGORY_MEMORY, func(e *pb.Event) bool {
				m := e.GetMemory()
				return m.AnonBytes == nil && m.DataBytes == nil && m.MapCallsPerS == nil
			}},
		{"memory_ebpf", collector.MemStats{RSSBytes: 1000, MapCallsPerS: 0, MapCallsKnown: true},
			pb.Category_CATEGORY_MEMORY, func(e *pb.Event) bool {
				m := e.GetMemory()
				return m.MapCallsPerS != nil && m.GetMapCallsPerS() == 0
			}},
		{"heap_snapshot", collector.HeapStats{
			LiveHeapBytes: 4096, AllocRate: 12.5, SuspectedLeakBytes: 1024,
			TopCallSites: []collector.HeapCallSite{{CallSite: 0xabc, AddrHex: "0xabc",
				Func: "main.leak", File: "/build/main.go", Line: 42, Module: "app", Offset: 0x1a3,
				StackID: 7, LiveBytes: 4096, Suspected: true}},
			Timestamp: time.Unix(6, 0),
		}, pb.Category_CATEGORY_MEMORY, func(e *pb.Event) bool {
			h := e.GetHeap()
			if h.GetLiveHeapBytes() != 4096 || h.GetSuspectedLeakBytes() != 1024 || len(h.GetTopCallSites()) != 1 {
				return false
			}
			cs := h.GetTopCallSites()[0]
			return cs.GetAddrHex() == "0xabc" && cs.GetFunc() == "main.leak" &&
				cs.GetFile() == "/build/main.go" && cs.GetLine() == 42 &&
				cs.GetModule() == "app" && cs.GetOffset() == 0x1a3 && cs.GetStackId() == 7
		}},
		// heap_event carries a StackRef{stack_id, build_id} on the envelope.
		{"heap_event", collector.HeapEvent{Op: "free", Size: 256, Addr: 0xdead, LifetimeMs: 7.5, CallSite: 0xabc, StackID: 9, Large: false},
			pb.Category_CATEGORY_MEMORY, func(e *pb.Event) bool {
				he := e.GetHeapEvent()
				return he.GetOp() == "free" && he.GetSize() == 256 && he.GetLifetimeMs() == 7.5 &&
					e.GetStack().GetStackId() == 9 && e.GetStack().GetBuildId() == buildID
			}},
		{"threads", []collector.ThreadInfo{{TID: 11, Name: "main", CtxSwitches: 4, OffCpuPct: 62.5, RunqWaitPct: 12.5}},
			pb.Category_CATEGORY_THREAD, func(e *pb.Event) bool {
				th := e.GetThreads().GetThreads()
				return len(th) == 1 && th[0].GetTid() == 11 && th[0].GetCtxSwitches() == 4 &&
					th[0].GetOffCpuPct() == 62.5 && th[0].GetRunqWaitPct() == 12.5
			}},
		{"capture_cost", collector.CaptureCost{Timestamp: time.Unix(6, 0), PtopCPUPct: 1.5, PtopKnown: true,
			Probes: []collector.ProbeCost{{Probe: "heap", EstimatePct: 12.5, Entries: 10, ProgramNs: 90, TrapEntryNs: 480, Calibration: "x"}}},
			pb.Category_CATEGORY_PROCESS, func(e *pb.Event) bool {
				c := e.GetCaptureCost()
				return c.PtopCpuPct != nil && c.GetPtopCpuPct() == 1.5 && len(c.GetProbes()) == 1 &&
					c.GetProbes()[0].GetEstimatePct() == 12.5 && c.GetProbes()[0].GetTrapEntryNs() == 480 &&
					c.GetProbes()[0].GetCalibration() == "x"
			}},
		{"db_statements", collector.DBStatements{Timestamp: time.Unix(6, 0), Engine: "postgresql", Version: "17.12", Children: true, Total: 2, OmittedCalls: 3, NotRun: 4, RingLost: 5,
			Statements: []collector.DBStatement{
				{Fingerprint: "f", Template: "select ?", Calls: 9, SumNs: 90, MaxNs: 20, WaitsKnown: 8, WaitsSumNs: 80, RunqNs: 7,
					Waits: []collector.DBStatementWait{{Name: "Lock", ByServer: true, Count: 2, Ns: 30}, {Name: "sleep", Count: 1, Ns: 10}}},
				{Fingerprint: "g", Calls: 1}}},
			pb.Category_CATEGORY_NETWORK, func(e *pb.Event) bool {
				d := e.GetDbStatements()
				if d == nil || len(d.Statements) != 2 {
					return false
				}
				s, w := d.Statements[0], d.Statements[0].GetWaits()
				return d.Engine == "postgresql" && d.Version == "17.12" && d.ChildProcesses && !d.WaitsOff && d.TotalStatements == 2 && d.OmittedCalls == 3 && d.NotRun == 4 && d.RingLost == 5 &&
					s.Template == "select ?" && s.Calls == 9 && s.SumNs == 90 && s.MaxNs == 20 && len(s.Latency) == collector.DBLatencyBuckets &&
					w.Calls == 8 && w.SumNs == 80 && w.RunqNs == 7 && len(w.Waits) == 2 && w.Waits[0].Name == "Lock" && w.Waits[0].Source == pb.DbWaitSource_DB_WAIT_SOURCE_SERVER &&
					w.Waits[1].Source == pb.DbWaitSource_DB_WAIT_SOURCE_KERNEL && d.Statements[1].Waits == nil // unknown, and not none
			}},
		{"probe_change", collector.ProbeChange{Timestamp: time.Unix(7, 0), Status: collector.ProbeStatus{
			Name: "heap", State: collector.ProbeDisabled, Detail: "budget"}},
			pb.Category_CATEGORY_MEMORY, func(e *pb.Event) bool {
				// The probe's own category: heap → MEMORY.
				p := e.GetProbeChange()
				return p.GetName() == "heap" && p.GetState() == pb.ProbeState_PROBE_STATE_DISABLED && p.GetDetail() == "budget"
			}},
		{"capture_cost with the target share", collector.CaptureCost{Timestamp: time.Unix(6, 0),
			Probes: []collector.ProbeCost{{Probe: "heap", TargetSharePct: 42, TargetShareKnown: true}, {Probe: "x"}}},
			pb.Category_CATEGORY_PROCESS, func(e *pb.Event) bool {
				ps := e.GetCaptureCost().GetProbes()
				return len(ps) == 2 && ps[0].TargetSharePct != nil && ps[0].GetTargetSharePct() == 42 && ps[1].TargetSharePct == nil
			}},
		{"cpu_profile scope and kernel samples", collector.CPUProfile{Timestamp: time.Unix(8, 0), StackScope: collector.StackScopeUser,
			TotalSamples: 100, KernelSamples: 40, Sites: []collector.CPUSite{{Func: "syscall.Syscall6", Samples: 45, KernelSamples: 40}}},
			pb.Category_CATEGORY_CPU, func(e *pb.Event) bool {
				p := e.GetCpuProfile()
				return p.GetStackScope() == pb.StackScope_STACK_SCOPE_USER && p.GetKernelModeSamples() == 40 &&
					len(p.GetSites()) == 1 && p.GetSites()[0].GetKernelModeSamples() == 40
			}},
		{"cpu_profile stacks, states and ends (#221)", collector.CPUProfile{Timestamp: time.Unix(8, 0), TotalSamples: 10,
			LeafStates: collector.SymbolStateCounts{Symbolized: 6, ModuleOffset: 3, Unresolved: 1},
			StackEnds:  collector.StackEndCounts{Complete: 7, Depth: 2, NotCaptured: 1},
			Sites: []collector.CPUSite{{Func: "f", File: "f.c", Samples: 6, State: symbol.StateSymbolized,
				StackDepth: 40, StackEnd: symbol.StackDepth,
				Stack: []symbol.Frame{{Func: "f", File: "f.c"}, {Module: "lib.so", Offset: 9, BuildID: "ab"}, {Offset: 0x77}}}}},
			pb.Category_CATEGORY_CPU, func(e *pb.Event) bool {
				p := e.GetCpuProfile()
				s := p.GetSites()[0]
				fs := s.GetStack()
				return p.GetLeafStates().GetSymbolized() == 6 && p.GetLeafStates().GetModuleOffset() == 3 &&
					p.GetLeafStates().GetUnresolved() == 1 && p.GetStackEnds().GetComplete() == 7 &&
					p.GetStackEnds().GetDepth() == 2 && p.GetStackEnds().GetNotCaptured() == 1 &&
					s.GetState() == pb.SymbolState_SYMBOL_STATE_SYMBOLIZED && s.GetStackDepth() == 40 &&
					s.GetStackEnd() == pb.StackEnd_STACK_END_DEPTH && len(fs) == 3 &&
					fs[0].GetState() == pb.SymbolState_SYMBOL_STATE_SYMBOLIZED &&
					fs[1].GetState() == pb.SymbolState_SYMBOL_STATE_MODULE_OFFSET && fs[1].GetBuildId() == "ab" &&
					fs[2].GetState() == pb.SymbolState_SYMBOL_STATE_UNRESOLVED
			}},
		{"cpu_profile with no scope says unknown, not USER", collector.CPUProfile{Timestamp: time.Unix(8, 0)},
			pb.Category_CATEGORY_CPU, func(e *pb.Event) bool {
				return e.GetCpuProfile().GetStackScope() == pb.StackScope_STACK_SCOPE_UNSPECIFIED
			}},
		{"capture_cost with the probes' own syscalls (#336)", collector.CaptureCost{Timestamp: time.Unix(6, 0),
			Trampolines: &collector.TrampolineSyscalls{Count: 7, LatencyNs: 70}},
			pb.Category_CATEGORY_PROCESS, func(e *pb.Event) bool {
				t := e.GetCaptureCost().GetTrampolineSyscalls()
				return t.GetCount() == 7 && t.GetLatencyNs() == 70
			}},
		{"capture_cost, first sample", collector.CaptureCost{Timestamp: time.Unix(6, 0)},
			pb.Category_CATEGORY_PROCESS, func(e *pb.Event) bool {
				return e.GetCaptureCost() != nil && e.GetCaptureCost().PtopCpuPct == nil &&
					e.GetCaptureCost().TrampolineSyscalls == nil
			}},
		{"runq_latency", collector.RunqLatency{Timestamp: time.Unix(5, 0), Buckets: []uint64{0, 3, 1}, Count: 4, SumNs: 9000},
			pb.Category_CATEGORY_THREAD, func(e *pb.Event) bool {
				r := e.GetRunqLatency()
				return len(r.GetBuckets()) == 3 && r.GetBuckets()[1] == 3 && r.GetCount() == 4 && r.GetSumNs() == 9000
			}},
		{"go_pauses", collector.GoPauses{Timestamp: time.Unix(5, 0), Count: 2, SumNs: 60000, Buckets: []uint64{0, 0, 0, 0, 2}},
			pb.Category_CATEGORY_THREAD, func(e *pb.Event) bool {
				g := e.GetGoPauses()
				return g.GetCount() == 2 && g.GetSumNs() == 60000 && len(g.GetBuckets()) == 5
			}},
		{"jvm_pauses, both lanes", collector.JVMPauses{Timestamp: time.Unix(5, 0),
			Safepoints: &collector.PauseHistogram{Count: 7, SumNs: 7000, Buckets: []uint64{0, 7}},
			GC:         &collector.PauseHistogram{Count: 2, SumNs: 5000, Buckets: []uint64{0, 0, 2}}},
			pb.Category_CATEGORY_THREAD, func(e *pb.Event) bool {
				j := e.GetJvmPauses()
				return j.GetSafepoints().GetCount() == 7 && j.GetSafepoints().GetSumNs() == 7000 &&
					len(j.GetSafepoints().GetBuckets()) == 2 && j.GetGc().GetCount() == 2 && j.GetGc().GetBuckets()[2] == 2
			}},
		// A lane that did not attach is absent on the wire, never a zero
		// histogram that reads as "no collection" (#189).
		{"jvm_pauses, safepoints only", collector.JVMPauses{Timestamp: time.Unix(5, 0),
			Safepoints: &collector.PauseHistogram{Count: 1, SumNs: 10, Buckets: []uint64{1}}},
			pb.Category_CATEGORY_THREAD, func(e *pb.Event) bool {
				j := e.GetJvmPauses()
				return j.GetSafepoints().GetCount() == 1 && j.Gc == nil
			}},
		{"host", collector.HostSample{StealPct: 7.5, StealKnown: true, Timestamp: time.Unix(4, 0),
			Limits: collector.CgroupLimits{Cgroup: "/a.slice", CPUMax: "50000 100000", MemoryMax: "max"}},
			pb.Category_CATEGORY_PROCESS, func(e *pb.Event) bool {
				h := e.GetHost()
				return h != nil && h.StealPct != nil && h.GetStealPct() == 7.5 &&
					h.GetLimits().GetCgroup() == "/a.slice" && h.GetLimits().GetCpuMax() == "50000 100000" &&
					h.GetLimits().GetMemoryMax() == "max" && h.GetLimits().GetCpuWeight() == ""
			}},
		{"host, saturation", collector.HostSample{Timestamp: time.Unix(4, 0),
			Throttling: &collector.CPUThrottling{NrPeriods: 25, NrThrottled: 20, ThrottledUsec: 1600000},
			Pressure: collector.CgroupPressure{CPU: &collector.Pressure{
				Some: collector.PressureStall{Avg10: 14.12, TotalUsec: 1819065}}}},
			pb.Category_CATEGORY_PROCESS, func(e *pb.Event) bool {
				h := e.GetHost()
				thr, cpu := h.GetThrottling(), h.GetPressure().GetCpu()
				return thr.GetNrPeriods() == 25 && thr.GetNrThrottled() == 20 && thr.GetThrottledUsec() == 1600000 &&
					cpu.GetSome().GetAvg10() == 14.12 && cpu.GetSome().GetTotalUsec() == 1819065 && cpu.GetFull() == nil &&
					h.GetPressure().GetMemory() == nil && h.GetPressure().GetIo() == nil
			}},
		{"host, first sample", collector.HostSample{Timestamp: time.Unix(4, 0)},
			pb.Category_CATEGORY_PROCESS, func(e *pb.Event) bool {
				// No previous sample: steal is absent, not 0; no cgroup read: no
				// limits; no pace measured: no pace.
				h := e.GetHost()
				return h != nil && h.StealPct == nil && h.GetLimits() == nil &&
					h.GetThrottling() == nil && h.GetPressure() == nil && h.GetPace() == nil
			}},
		{"host, pace", collector.HostSample{Timestamp: time.Unix(4, 0), Pace: &collector.HostPace{
			LoopNsMedian: 11625, LoopNsMax: 20750, SyscallNsMedian: 112, SyscallNsMax: 228,
			CPUsMeasured: 8, CPUsEligible: 64}},
			pb.Category_CATEGORY_PROCESS, func(e *pb.Event) bool {
				p := e.GetHost().GetPace()
				return p.GetLoopNsMedian() == 11625 && p.GetLoopNsMax() == 20750 && p.GetSyscallNsMedian() == 112 &&
					p.GetSyscallNsMax() == 228 && p.GetCpusMeasured() == 8 && p.GetCpusEligible() == 64
			}},
		{"io_wait", collector.IOWaitSample{Pct: 12.5, Timestamp: time.Unix(2, 0)},
			pb.Category_CATEGORY_IO, func(e *pb.Event) bool { return e.GetIoWait().GetPct() == 12.5 }},
		{"io_throughput", collector.IOThroughputSample{ReadBytesPerS: 100, WriteOps: 3, Timestamp: time.Unix(3, 0)},
			pb.Category_CATEGORY_IO, func(e *pb.Event) bool { return e.GetIoThroughput().GetReadBytesPerS() == 100 }},
		{"io_snapshot", collector.IOEBPFSnapshot{
			TopFiles: []collector.IOFileStats{{Path: "/x", Reads: 2}},
			Buckets:  []collector.LatencyBucket{{Label: "1ms", Read: 1}},
			RingLost: collector.IORingLost{Opens: 3, FirstCalls: 4, Closes: 5, FSEvents: 6},
		}, pb.Category_CATEGORY_IO, func(e *pb.Event) bool {
			io := e.GetIo()
			rl := io.GetRingLost()
			return len(io.GetTopFiles()) == 1 && io.GetTopFiles()[0].GetPath() == "/x" && len(io.GetLatencyBuckets()) == 1 &&
				rl.GetOpens() == 3 && rl.GetFirstCalls() == 4 && rl.GetCloses() == 5 && rl.GetFsEvents() == 6
		}},
		{"fds", []collector.FDEntry{{FD: 5, Type: "socket", Active: true}},
			pb.Category_CATEGORY_FD, func(e *pb.Event) bool {
				f := e.GetFds().GetFds()
				return len(f) == 1 && f[0].GetFd() == 5 && f[0].GetActive()
			}},
		{"fd_event", collector.FDEvent{Message: "openat /etc/hosts", Timestamp: time.Unix(4, 0)},
			pb.Category_CATEGORY_FD, func(e *pb.Event) bool { return e.GetFdEvent().GetMessage() == "openat /etc/hosts" }},
		{"locks", []collector.LockEntry{{UAddr: 0xdead, Waiters: 2, LastWaitTID: 9,
			CallSite: 0xabc, Func: "pool.acquire", File: "/build/db.go", Line: 42,
			Module: "app", Offset: 0x1a3, StackID: 7}},
			pb.Category_CATEGORY_LOCK, func(e *pb.Event) bool {
				l := e.GetLocks().GetLocks()
				if len(l) != 1 || l[0].GetUaddr() != 0xdead || l[0].GetLastWaitTid() != 9 {
					return false
				}
				cs := l[0].GetCallSite()
				return cs.GetFunc() == "pool.acquire" && cs.GetFile() == "/build/db.go" &&
					cs.GetLine() == 42 && cs.GetModule() == "app" && cs.GetOffset() == 0x1a3 &&
					// tagged with its source so ResolveStack reaches the futex
					// tracer, not the heap one
					l[0].GetStackId() == taggedStackID(StackSourceFutex, 7)
			}},
		{"timeline_lock", collector.TimelineEvent{Category: "lock", Message: "futex", Timestamp: time.Unix(5, 0)},
			pb.Category_CATEGORY_LOCK, func(e *pb.Event) bool { return e.GetTimeline().GetMessage() == "futex" }},
		{"timeline_net", collector.TimelineEvent{Category: "net", Message: "connect"},
			pb.Category_CATEGORY_NETWORK, func(e *pb.Event) bool { return e.GetTimeline().GetMessage() == "connect" }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ev := toEvent(pid, buildID, tc.in)
			if ev == nil {
				t.Fatalf("toEvent returned nil for %T", tc.in)
			}
			if ev.GetPid() != pid {
				t.Errorf("pid = %d, want %d", ev.GetPid(), pid)
			}
			if ev.GetCategory() != tc.cat {
				t.Errorf("category = %v, want %v", ev.GetCategory(), tc.cat)
			}
			if ev.GetTsUnixNano() == 0 {
				t.Errorf("ts_unix_nano not set")
			}
			if !tc.ok(ev) {
				t.Errorf("payload check failed: %v", ev)
			}
		})
	}
}

func TestToEventUnknownReturnsNil(t *testing.T) {
	if ev := toEvent(1, "", "not a collector value"); ev != nil {
		t.Errorf("expected nil for unknown type, got %v", ev)
	}
	if ev := toEvent(1, "", 42); ev != nil {
		t.Errorf("expected nil for unknown type, got %v", ev)
	}
}

// A failed stack walk (negative kernel sentinel) must not surface a dead id:
// the heap event gets no StackRef and a snapshot site reports stack_id 0.
func TestToEventNegativeStackID(t *testing.T) {
	ev := toEvent(1, "bid", collector.HeapEvent{Op: "malloc", StackID: -1})
	if ev.GetStack() != nil {
		t.Errorf("Stack = %v, want nil for a failed stack walk", ev.GetStack())
	}

	ev = toEvent(1, "bid", collector.HeapStats{
		TopCallSites: []collector.HeapCallSite{{AddrHex: "unknown", StackID: -1}},
	})
	if id := ev.GetHeap().GetTopCallSites()[0].GetStackId(); id != 0 {
		t.Errorf("StackId = %d, want 0 for a failed stack walk", id)
	}
}

// A lock whose contention stack couldn't be walked reports no call site and no
// stack id, rather than a frame of zeros pointing at a dead id.
func TestToEventLockWithoutCallSite(t *testing.T) {
	ev := toEvent(1, "bid", []collector.LockEntry{{UAddr: 0xdead, Waiters: 2, StackID: -1}})
	l := ev.GetLocks().GetLocks()[0]
	if l.GetCallSite() != nil {
		t.Errorf("CallSite = %v, want nil for a failed stack walk", l.GetCallSite())
	}
	if l.GetStackId() != 0 {
		t.Errorf("StackId = %d, want 0 for a failed stack walk", l.GetStackId())
	}
	if l.GetUaddr() != 0xdead {
		t.Errorf("Uaddr = %#x, want 0xdead — the live-process identity still ships", l.GetUaddr())
	}
}

// A value carrying a timestamp uses it; one without falls back to now.
func TestToEventTimestamp(t *testing.T) {
	ts := time.Unix(100, 500)
	ev := toEvent(1, "", collector.CpuSample{UsagePct: 1, Timestamp: ts})
	if ev.GetTsUnixNano() != ts.UnixNano() {
		t.Errorf("ts = %d, want %d", ev.GetTsUnixNano(), ts.UnixNano())
	}

	before := time.Now().UnixNano()
	ev = toEvent(1, "", collector.MemStats{RSSBytes: 1})
	if ev.GetTsUnixNano() < before {
		t.Errorf("ts = %d, expected >= %d (now)", ev.GetTsUnixNano(), before)
	}
}

// The lane and live_measured flags are the wire contract that stops a consumer
// from reading an unmeasured 0 as a measurement. A Witness diffing two deploys
// would otherwise report the live heap collapsing to nothing the moment a
// target switched lanes — so assert they survive the mapping, in both states.
func TestMapHeapSnapshotCarriesLaneAndLiveMeasured(t *testing.T) {
	cases := []struct {
		name         string
		in           collector.HeapStats
		wantLane     string
		wantMeasured bool
		wantBytes    uint64
	}{
		{
			name: "go lane reports live as unmeasured",
			in: collector.HeapStats{
				Lane: collector.HeapLaneGo, LiveMeasured: false,
				AllocRate: 259943, AllocBytesRate: 2.08e8,
				TopCallSites: []collector.HeapCallSite{{
					CallSite: 0x82e50, Func: "main.allocBig",
					File: "/build/main.go", Line: 22,
					AllocBytes: 1 << 30, AllocCount: 15678,
				}},
				Timestamp: time.Unix(9, 0),
			},
			wantLane: "go", wantMeasured: false, wantBytes: 1 << 30,
		},
		{
			name: "libc lane reports live as measured",
			in: collector.HeapStats{
				Lane: collector.HeapLaneLibc, LiveMeasured: true,
				LiveHeapBytes: 4096, AllocRate: 12.5,
				TopCallSites: []collector.HeapCallSite{{CallSite: 0xabc, LiveBytes: 4096}},
				Timestamp:    time.Unix(9, 0),
			},
			wantLane: "libc", wantMeasured: true, wantBytes: 0,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ev := toEvent(1, "", c.in)
			if ev == nil {
				t.Fatal("mapEvent returned nil")
			}
			h := ev.GetHeap()
			if h == nil {
				t.Fatal("payload is not a HeapSnapshot")
			}
			if h.GetLane() != c.wantLane {
				t.Errorf("lane = %q, want %q", h.GetLane(), c.wantLane)
			}
			if h.GetLiveMeasured() != c.wantMeasured {
				t.Errorf("live_measured = %v, want %v", h.GetLiveMeasured(), c.wantMeasured)
			}
			if h.GetAllocBytesRate() != c.in.AllocBytesRate {
				t.Errorf("alloc_bytes_rate = %v, want %v", h.GetAllocBytesRate(), c.in.AllocBytesRate)
			}
			if got := h.GetTopCallSites()[0].GetAllocBytes(); got != c.wantBytes {
				t.Errorf("call site alloc_bytes = %d, want %d", got, c.wantBytes)
			}
		})
	}
}

// TestMapHeapSnapshotCarriesCompleteness pins the completeness signal onto the
// wire (#109).
//
// Without it a consumer holding a truncated list cannot tell a site that
// stopped allocating from one that stopped being reported, and reading the
// first where the second holds reports the largest regression such an engine
// can express over no evidence at all (sunnysystems/witness#69). total_call_sites
// equal to the list length is the one state in which absence means zero.
func TestMapHeapSnapshotCarriesCompleteness(t *testing.T) {
	in := collector.HeapStats{
		Lane: collector.HeapLaneGo, Timestamp: time.Unix(9, 0),
		TopCallSites: []collector.HeapCallSite{
			{CallSite: 0x1000, Func: "main.(*cache).storeThumb", AllocCount: 12024},
			{CallSite: 0x2000, Func: "main.decode", AllocCount: 6008},
		},
		TotalCallSites:    9,
		OmittedAllocCount: 11973,
		OmittedAllocBytes: 96 << 10,
		OmittedLiveBytes:  0,
	}
	h := toEvent(1, "", in).GetHeap()
	if h == nil {
		t.Fatal("payload is not a HeapSnapshot")
	}
	if h.GetTotalCallSites() != 9 {
		t.Errorf("total_call_sites = %d, want 9", h.GetTotalCallSites())
	}
	if got := len(h.GetTopCallSites()); uint32(got) == h.GetTotalCallSites() {
		t.Errorf("a truncated list reported itself as a census (%d of %d)", got, h.GetTotalCallSites())
	}
	if h.GetOmittedAllocCount() != 11973 {
		t.Errorf("omitted_alloc_count = %d, want 11973", h.GetOmittedAllocCount())
	}
	if h.GetOmittedAllocBytes() != 96<<10 {
		t.Errorf("omitted_alloc_bytes = %d, want %d", h.GetOmittedAllocBytes(), 96<<10)
	}
}

// An untimed handshake must reach the wire as ABSENT, not as 0ms (#135): an
// accepted connection and one older than the capture have no handshake the
// probe could time, and every connection used to publish 0 — which a consumer
// read as an instant connect.
func TestMapNetConnLatencyPresenceAndPreexisting(t *testing.T) {
	ev := toEvent(1, "", []collector.NetConn{
		{Remote: "10.0.0.1:443", LatencyMs: 12.5, RTTMeasured: true},
		{Remote: "10.0.0.2:5432", Preexisting: true, TxBytes: 4096},
		{Remote: "10.0.0.3:80"}, // accepted: nothing timed, nothing pre-existing
	})
	c := ev.GetNetwork().GetConns()
	if len(c) != 3 {
		t.Fatalf("got %d conns, want 3", len(c))
	}
	if c[0].LatencyMs == nil || c[0].GetLatencyMs() != 12.5 {
		t.Errorf("measured RTT = %v, want 12.5", c[0].LatencyMs)
	}
	for _, i := range []int{1, 2} {
		if c[i].LatencyMs != nil {
			t.Errorf("conn %d: latency_ms = %v, want absent — nothing was measured", i, *c[i].LatencyMs)
		}
	}
	if !c[1].GetPreexisting() || c[0].GetPreexisting() || c[2].GetPreexisting() {
		t.Errorf("preexisting = %v/%v/%v, want false/true/false",
			c[0].GetPreexisting(), c[1].GetPreexisting(), c[2].GetPreexisting())
	}
	if c[1].GetTxBytes() != 4096 {
		t.Errorf("a pre-existing connection's bytes are measured and must pass through, got %d", c[1].GetTxBytes())
	}
}

// A connection names itself by its two endpoints, says who opened it, and
// carries an fd only when the lane read one (#195). The eBPF lane has none,
// and published 0 for every socket; 0 is a descriptor too.
func TestMapNetConnIdentityOriginAndFD(t *testing.T) {
	ev := toEvent(1, "", []collector.NetConn{
		{Type: "TCP", Local: "10.0.9.9:40000", Remote: "10.0.0.1:5432", Origin: collector.ConnOriginConnected},
		{Type: "TCP", Local: "10.0.9.9:8080", Remote: "10.0.0.7:51000", Origin: collector.ConnOriginAccepted},
		{Type: "TCP", Local: "10.0.9.9:40001", Remote: "10.0.0.1:5432"},                       // nobody saw the open
		{Type: "TCP", Local: "10.0.9.9:8080", Remote: "10.0.0.8:51000", FD: 0, FDKnown: true}, // socket-activated
	})
	c := ev.GetNetwork().GetConns()
	if len(c) != 4 {
		t.Fatalf("got %d conns, want 4", len(c))
	}
	wantOrigin := []pb.ConnOrigin{
		pb.ConnOrigin_CONN_ORIGIN_CONNECTED, pb.ConnOrigin_CONN_ORIGIN_ACCEPTED,
		pb.ConnOrigin_CONN_ORIGIN_UNSPECIFIED, pb.ConnOrigin_CONN_ORIGIN_UNSPECIFIED,
	}
	for i, w := range wantOrigin {
		if c[i].GetOrigin() != w {
			t.Errorf("conn %d: origin %v, want %v", i, c[i].GetOrigin(), w)
		}
	}
	if c[0].GetLocal() != "10.0.9.9:40000" || c[2].GetLocal() != "10.0.9.9:40001" || c[0].GetRemote() != c[2].GetRemote() {
		t.Errorf("two connections to one peer: local %q and %q to %q/%q, want them told apart by local",
			c[0].GetLocal(), c[2].GetLocal(), c[0].GetRemote(), c[2].GetRemote())
	}
	for i := 0; i < 3; i++ {
		if c[i].Fd != nil {
			t.Errorf("conn %d: fd = %d, want absent — the lane never read one", i, *c[i].Fd)
		}
	}
	if c[3].Fd == nil || c[3].GetFd() != 0 {
		t.Errorf("a known fd 0 must reach the wire as 0, got %v", c[3].Fd)
	}
}

// The collector's reasons and the wire's are one list in one order (#228): a
// reason added to one and not the other maps to UNSPECIFIED, which reads as a
// wait the classifier never saw.
func TestOffCPUReasonsMatchTheWire(t *testing.T) {
	for r := collector.OffCPUUnclassified; r <= collector.OffCPUOther; r++ {
		got := offCPUReason(r)
		if int32(got) != int32(r) {
			t.Errorf("%s maps to %s (%d), want wire value %d", r, got, got, r)
		}
		name := strings.ToLower(strings.TrimPrefix(got.String(), "OFF_CPU_REASON_"))
		if r != collector.OffCPUUnclassified && name != r.String() {
			t.Errorf("%s maps to %s", r, got)
		}
	}
	if n := len(pb.OffCpuReason_name); n != int(collector.OffCPUOther)+1 {
		t.Errorf("the wire has %d reasons, the collector %d", n, collector.OffCPUOther+1)
	}
}

// A site with no frame to name it has no call site on the wire, and its stack
// id is tagged with the offcpu source so ResolveStack routes it.
func TestToEventOffCPU(t *testing.T) {
	ev := toEvent(1, "", collector.OffCPU{
		Threads: 2,
		Reasons: []collector.OffCPUReasonStat{{Reason: collector.OffCPUPoll, Count: 1, SumNs: 5}},
		Sites: []collector.OffCPUSite{
			{Reason: collector.OffCPUPoll, Syscall: "epoll_pwait", StackID: 4, Addr: 0x40, Count: 1, SumNs: 5},
			{Reason: collector.OffCPUNet, Syscall: "read", FDClass: "socket", StackID: 9, Func: "main.handle", Module: "/srv/app", Offset: 0x70},
		},
		TotalSites: 2, Partial: true,
	})
	o := ev.GetOffCpu()
	if ev.GetCategory() != pb.Category_CATEGORY_THREAD || o == nil {
		t.Fatalf("event = %v, want an OffCpu payload in THREAD", ev)
	}
	if o.GetReasonsVersion() != collector.OffCPUReasonsVersion || !o.GetPartial() || o.GetThreads() != 2 {
		t.Errorf("off_cpu = %v", o)
	}
	s0, s1 := o.GetSites()[0], o.GetSites()[1]
	if s0.GetCallSite() != nil || s0.GetStackId() != uint64(StackSourceOffCPU)<<32|4 {
		t.Errorf("unnamed site = %v, want no call site and a tagged stack id", s0)
	}
	if s1.GetCallSite().GetFunc() != "main.handle" || s1.GetFdClass() != "socket" || s1.GetReason() != pb.OffCpuReason_OFF_CPU_REASON_NET {
		t.Errorf("named site = %v", s1)
	}
}

// The grace window's waits ride the target's exit (#241); a thread's exit
// carries no status, and an exit with no waits read carries none.
func TestExitStatusGraceWaits(t *testing.T) {
	x := ExitStatusPB(&collector.ExitStatus{
		Signal: "SIGKILL", Signo: 9, TermSeen: true, TermToExit: 400 * time.Millisecond, KilledAfterTerm: true,
		GraceWaits: &collector.GraceWaits{
			MarkLag: 2 * time.Millisecond, Threads: 5,
			Reasons: []collector.GraceReason{{Reason: collector.OffCPUNet, Count: 1, SumNs: 398e6}},
			Unseen:  []collector.GraceUnseen{{Reason: collector.OffCPULock, Threads: 3}},
		},
	})
	g := x.GetGraceWaits()
	if x.GetTermToExitNs() != 400e6 || g.GetMarkLagNs() != 2e6 || g.GetThreads() != 5 {
		t.Fatalf("exit = %v", x)
	}
	if r := g.GetReasons(); len(r) != 1 || r[0].GetReason() != pb.OffCpuReason_OFF_CPU_REASON_NET || r[0].GetCount() != 1 || r[0].GetSumNs() != 398e6 {
		t.Errorf("reasons = %v", r)
	}
	if u := g.GetUnseen(); len(u) != 1 || u[0].GetReason() != pb.OffCpuReason_OFF_CPU_REASON_LOCK || u[0].GetThreads() != 3 {
		t.Errorf("unseen = %v", u)
	}
	if ExitStatusPB(&collector.ExitStatus{TermSeen: true}).GetGraceWaits() != nil {
		t.Error("an exit with no waits read carries some")
	}
}

// The waits enums are converted by value, so each collector value must be
// the wire value of the same name (#244).
func TestWaitsEnumsMatchTheWire(t *testing.T) {
	for k := collector.WaitKindLock; k <= collector.WaitKindOther; k++ {
		if got := strings.ToLower(strings.TrimPrefix(pb.WaitKind(k).String(), "WAIT_KIND_")); got != k.String() {
			t.Errorf("kind %d: collector %q, wire %q", k, k, got)
		}
	}
	if n := len(pb.WaitKind_name); n != int(collector.WaitKindOther)+1 {
		t.Errorf("the wire has %d kinds, the collector %d", n, collector.WaitKindOther+1)
	}
	for f := collector.LockFlavorMutex; f <= collector.LockFlavorGoRuntime; f++ {
		if got := strings.ToLower(strings.TrimPrefix(pb.LockFlavor(f).String(), "LOCK_FLAVOR_")); got != f.String() {
			t.Errorf("flavor %d: collector %q, wire %q", f, f, got)
		}
	}
	if n := len(pb.LockFlavor_name); n != int(collector.LockFlavorGoRuntime)+1 {
		t.Errorf("the wire has %d flavors, the collector %d", n, collector.LockFlavorGoRuntime+1)
	}
	for o := collector.OwnerNotALock; o <= collector.OwnerMemoryUnreadable; o++ {
		if got := strings.ToLower(strings.TrimPrefix(pb.OwnerUnknown(o).String(), "OWNER_UNKNOWN_")); got != o.String() {
			t.Errorf("owner-unknown %d: collector %q, wire %q", o, o, got)
		}
	}
	if n := len(pb.OwnerUnknown_name); n != int(collector.OwnerMemoryUnreadable)+1 {
		t.Errorf("the wire has %d reasons, the collector %d", n, collector.OwnerMemoryUnreadable+1)
	}
	for k := collector.PendingSentWithoutReply; k <= collector.PendingReceivedWithoutReply; k++ {
		if got := strings.ToLower(strings.TrimPrefix(pb.PendingKind(k).String(), "PENDING_KIND_")); got != k.String() {
			t.Errorf("pending kind %d: collector %q, wire %q", k, k, got)
		}
	}
	if n := len(pb.PendingKind_name); n != int(collector.PendingReceivedWithoutReply)+1 {
		t.Errorf("the wire has %d pending kinds, the collector %d", n, collector.PendingReceivedWithoutReply+1)
	}
}

// A socket's ages ride only once they are known; a pending connection carries
// its socket and the threads waiting on it.
func TestToEventWaitsSockets(t *testing.T) {
	sock := collector.WaitSocket{FD: 7, Local: "127.0.0.1:40000", Remote: "127.0.0.1:8080", State: "ESTABLISHED",
		Origin: collector.ConnOriginConnected, AgesKnown: true, SentAgoNs: 3e9, ReceivedAgoNs: 4e9, AckedAgoNs: 3e9, UnreadBytes: 2}
	unaged := sock
	unaged.AgesKnown, unaged.SentAgoNs = false, 0
	ev := toEvent(1, "", collector.Waits{
		Blocked:      []collector.BlockedThread{{TID: 10, Kind: collector.WaitKindSocket, Socket: &sock}, {TID: 11, Socket: &unaged}, {TID: 12}},
		Pending:      []collector.PendingConnection{{Kind: collector.PendingSentWithoutReply, WaitedNs: 3e9, Acknowledged: true, Socket: sock, Threads: []int{10}}},
		PendingTotal: 1,
		Coverage:     collector.WaitsCoverage{SocketsRead: true},
	})
	w := ev.GetWaits()
	if w == nil {
		t.Fatal("no waits payload")
	}
	b := w.GetBlocked()
	if s := b[0].GetSocket(); s.GetRemote() != "127.0.0.1:8080" || s.GetOrigin() != pb.ConnOrigin_CONN_ORIGIN_CONNECTED ||
		s.SentAgoNs == nil || s.GetSentAgoNs() != 3e9 || s.GetUnreadBytes() != 2 || s.GetFd() != 7 {
		t.Errorf("socket: %v", s)
	}
	if s := b[1].GetSocket(); s == nil || s.SentAgoNs != nil || s.ReceivedAgoNs != nil || s.AckedAgoNs != nil {
		t.Errorf("a socket with no tick length carries ages: %v", s)
	}
	if b[2].GetSocket() != nil {
		t.Errorf("a wait with no socket carries one: %v", b[2].GetSocket())
	}
	p := w.GetPending()
	if len(p) != 1 || p[0].GetKind() != pb.PendingKind_PENDING_KIND_SENT_WITHOUT_REPLY || !p[0].GetAcknowledged() ||
		p[0].GetWaitedNs() != 3e9 || len(p[0].GetThreads()) != 1 || p[0].GetThreads()[0] != 10 || w.GetPendingTotal() != 1 ||
		!w.GetCoverage().GetSocketsRead() {
		t.Errorf("pending: %v total %d coverage %v", p, w.GetPendingTotal(), w.GetCoverage())
	}
}

// A lock with an owner carries it; one without has no owner field at all,
// and says why.
func TestToEventWaits(t *testing.T) {
	ev := toEvent(1, "", collector.Waits{
		ThresholdNs: 5e9, Threads: 3, BlockedTotal: 2, LocksTotal: 2,
		Blocked: []collector.BlockedThread{{TID: 11, Name: "w", WaitedNs: 9e9, SinceAttach: true, Kind: collector.WaitKindLock, Syscall: "futex", LockID: 1,
			Stack: []collector.WaitFrame{{Func: "pthread_mutex_lock", Module: "libc.so.6", Offset: 0x10}}}},
		Locks: []collector.WaitLock{
			{ID: 1, Flavor: collector.LockFlavorMutex, OwnerTID: 12, Waiters: []int{11}},
			{ID: 2, Flavor: collector.LockFlavorGoRuntime, Unknown: collector.OwnerRuntimeLock, Waiters: []int{13}},
		},
		Cycles:   []collector.WaitCycle{{Edges: []collector.WaitEdge{{TID: 11, LockID: 1, OwnerTID: 12}}}},
		Roots:    []collector.RootWait{{TID: 12, Kind: collector.WaitKindSocket, Behind: 1}},
		Coverage: collector.WaitsCoverage{MemoryReadable: true},
	})
	w := ev.GetWaits()
	if ev.GetCategory() != pb.Category_CATEGORY_THREAD || w == nil {
		t.Fatalf("event = %v, want a Waits payload in THREAD", ev)
	}
	if w.GetThreads() != 3 || w.GetBlockedTotal() != 2 || !w.GetCoverage().GetMemoryReadable() {
		t.Errorf("waits = %v", w)
	}
	b := w.GetBlocked()[0]
	if b.GetKind() != pb.WaitKind_WAIT_KIND_LOCK || !b.GetSinceAttach() || b.GetStack()[0].GetFunc() != "pthread_mutex_lock" || b.GetLockId() != 1 {
		t.Errorf("blocked = %v", b)
	}
	l0, l1 := w.GetLocks()[0], w.GetLocks()[1]
	if l0.OwnerTid == nil || l0.GetOwnerTid() != 12 || l0.GetOwnerUnknown() != pb.OwnerUnknown_OWNER_UNKNOWN_UNSPECIFIED {
		t.Errorf("owned lock = %v", l0)
	}
	if l1.OwnerTid != nil || l1.GetOwnerUnknown() != pb.OwnerUnknown_OWNER_UNKNOWN_RUNTIME_LOCK || l1.GetFlavor() != pb.LockFlavor_LOCK_FLAVOR_GO_RUNTIME {
		t.Errorf("unowned lock = %v", l1)
	}
	if w.GetCycles()[0].GetEdges()[0].GetOwnerTid() != 12 || w.GetRoots()[0].GetKind() != pb.WaitKind_WAIT_KIND_SOCKET {
		t.Errorf("cycles %v roots %v", w.GetCycles(), w.GetRoots())
	}
}

// Unknown and none are different build-ids, a time that was not measured is
// absent, and a path that is not UTF-8 does not fail the message (#290).
func TestToEventLoadedModules(t *testing.T) {
	t0 := time.Unix(1000, 0)
	ev := toEvent(1, "", collector.LoadedModules{Timestamp: t0, Omitted: 2,
		Packages: collector.PackageSources{DistroID: "debian", DBs: []collector.PackageDB{{Type: collector.PackageRPM, Err: "no"}}},
		Modules: []collector.LoadedModule{
			{Path: "/lib/a\xff.so", AtAttach: true, BuildIDKnown: true},
			{Path: "/lib/b.so", MappedAfter: t0, MappedBy: t0.Add(1), UnmappedBy: t0.Add(2), Deleted: true,
				Package: &collector.ModulePackage{Type: collector.PackageDeb, Name: "b", Version: "1", Arch: "amd64"}},
		}})
	if ev.GetCategory() != pb.Category_CATEGORY_PROCESS || ev.GetTsUnixNano() != t0.UnixNano() {
		t.Errorf("envelope %v", ev)
	}
	if _, err := proto.Marshal(ev); err != nil {
		t.Fatalf("marshal: %v", err)
	}
	m := ev.GetLoadedModules()
	a, b := m.GetModules()[0], m.GetModules()[1]
	if a.BuildId == nil || *a.BuildId != "" || a.MappedAfterUnixNano != nil || a.MappedByUnixNano != nil || a.UnmappedByUnixNano != nil || a.Package != nil {
		t.Errorf("a file with no build-id, mapped at attach: %v", a)
	}
	if b.BuildId != nil || b.GetMappedByUnixNano() != t0.UnixNano()+1 || b.GetUnmappedByUnixNano() != t0.UnixNano()+2 || !b.GetDeleted() ||
		b.GetPackage().GetType() != pb.PackageType_PACKAGE_TYPE_DEB {
		t.Errorf("a file whose build-id could not be read: %v", b)
	}
	if db := m.GetPackages().GetDatabases()[0]; db.GetType() != pb.PackageType_PACKAGE_TYPE_RPM || db.GetRead() || m.GetOmitted() != 2 {
		t.Errorf("sources %v omitted %d", m.GetPackages(), m.GetOmitted())
	}
}

func TestDNSOutcomesMatchTheWire(t *testing.T) {
	n := 0
	for v, name := range pb.DnsOutcome_name {
		if got, want := collector.DNSOutcome(v).String(), strings.ToLower(strings.TrimPrefix(name, "DNS_OUTCOME_")); got != want {
			t.Errorf("outcome %d: collector %q, wire %q", v, got, want)
		}
		n++
	}
	if n != int(collector.DNSUnread)+1 {
		t.Errorf("the wire has %d outcomes, the collector %d", n, collector.DNSUnread+1)
	}
}

// What the kernel counts is absent when it could not be read, never 0 (#237).
func TestToEventDNS(t *testing.T) {
	in := collector.DNS{Timestamp: time.Unix(1000, 0), TimeoutNs: 5e9, Queries: 3, Untracked: 1,
		Rows: []collector.DNSRow{{Resolver: "10.0.0.2", QType: "A", Outcome: collector.DNSNXDomain, Count: 2, SearchPath: 1, LatencyCount: 2, LatencySumNs: 9}},
		Failures: []collector.DNSFailure{{Outcome: collector.DNSNXDomain, TotalNames: 4, OmittedQueries: 5, Overflowed: true,
			Names: []collector.DNSName{{Name: "a.example", Count: 1}}}},
		Search: []collector.DNSSearch{{QType: "A", Lookups: 1, Expansions: 1}}}
	ev := toEvent(1, "", in)
	d := ev.GetDns()
	if ev.GetCategory() != pb.Category_CATEGORY_NETWORK || ev.GetTsUnixNano() != in.Timestamp.UnixNano() || d.GetQueries() != 3 || d.GetUntracked() != 1 {
		t.Errorf("envelope or totals: %v", ev)
	}
	if d.RingLost != nil || d.EncryptedSends != nil {
		t.Errorf("counts nobody read are on the wire: %v", d)
	}
	r, f := d.GetRows()[0], d.GetFailures()[0]
	if r.Outcome != pb.DnsOutcome_DNS_OUTCOME_NXDOMAIN || r.SearchPath != 1 || r.LatencySumNs != 9 || f.TotalNames != 4 || !f.Overflowed || f.Names[0].Name != "a.example" ||
		d.GetSearch()[0].Lookups != 1 {
		t.Errorf("rows %v failures %v", d.Rows, d.Failures)
	}
	in.KernelKnown = true
	if d := toEvent(1, "", in).GetDns(); d.RingLost == nil || *d.RingLost != 0 || d.EncryptedSends == nil {
		t.Errorf("a count of 0 is absent: %v", d)
	}
}

func TestConfigReadsEnumsMatchTheWire(t *testing.T) {
	for k := collector.ConfigKindConfigMap; k <= collector.ConfigKindProjected; k++ {
		if got := strings.ToLower(strings.TrimPrefix(pb.ConfigKind(k).String(), "CONFIG_KIND_")); got != k.String() {
			t.Errorf("kind %d: collector %q, wire %q", k, k, got)
		}
	}
	if n := len(pb.ConfigKind_name); n != int(collector.ConfigKindProjected)+1 {
		t.Errorf("the wire has %d kinds, the collector %d", n, collector.ConfigKindProjected+1)
	}
	for f := collector.ConfigRereadAfterReplacement; f <= collector.ConfigNoReplacementObserved; f++ {
		if got := strings.ToLower(strings.TrimPrefix(pb.ConfigFact(f).String(), "CONFIG_FACT_")); got != f.String() {
			t.Errorf("fact %d: collector %q, wire %q", f, f, got)
		}
	}
	if n := len(pb.ConfigFact_name); n != int(collector.ConfigNoReplacementObserved)+1 {
		t.Errorf("the wire has %d facts, the collector %d", n, collector.ConfigNoReplacementObserved+1)
	}
}

// A volume never replaced carries no replacement interval, and a file never
// opened no open times: absent, not the epoch.
func TestToEventConfigReads(t *testing.T) {
	t0 := time.Unix(1000, 0)
	ev := toEvent(1, "", collector.ConfigReads{Timestamp: t0, Volumes: []collector.ConfigVolume{
		{Name: "cfg", Kind: collector.ConfigKindConfigMap, MountPoint: "/etc/app", ObservedFrom: t0,
			Files: []collector.ConfigFile{
				{Name: "a", Opens: 2, FirstOpen: t0, LastOpen: t0.Add(time.Second), Fact: collector.ConfigNoReplacementObserved},
				{Name: "b", Fact: collector.ConfigNotOpenedSince},
			}, TotalFiles: 2},
		{Name: "tls", Kind: collector.ConfigKindSecret, ObservedFrom: t0, Replacements: 1,
			ReplacedAfter: t0, ReplacedBy: t0.Add(time.Second)},
	}})
	if ev.Category != pb.Category_CATEGORY_IO {
		t.Errorf("category %v", ev.Category)
	}
	vs := ev.GetConfigReads().GetVolumes()
	if len(vs) != 2 {
		t.Fatalf("volumes %v", vs)
	}
	if vs[0].ReplacedAfterUnixNano != nil || vs[0].ReplacedByUnixNano != nil {
		t.Errorf("a volume never replaced carries an interval: %v", vs[0])
	}
	if f := vs[0].Files[1]; f.FirstOpenUnixNano != nil || f.LastOpenUnixNano != nil || f.Fact != pb.ConfigFact_CONFIG_FACT_NOT_OPENED_SINCE {
		t.Errorf("a file never opened: %v", f)
	}
	if f := vs[0].Files[0]; f.GetLastOpenUnixNano() != t0.Add(time.Second).UnixNano() || f.Opens != 2 {
		t.Errorf("an opened file: %v", f)
	}
	if vs[1].GetReplacedAfterUnixNano() != t0.UnixNano() || vs[1].GetReplacedByUnixNano() != t0.Add(time.Second).UnixNano() || vs[1].Kind != pb.ConfigKind_CONFIG_KIND_SECRET {
		t.Errorf("a replaced volume: %v", vs[1])
	}
}

func TestToEventTLSClassification(t *testing.T) {
	t0 := time.Unix(2000, 0)
	in := collector.TLSClassification{Timestamp: t0, ClassifiersVersion: 1,
		Destinations: []collector.TLSDestination{
			{Kind: collector.TLSDestRemote, Remote: "203.0.113.7:443", Dir: "write", Calls: 3, BytesInspected: 300, BytesSkipped: 10,
				Counts: []collector.TLSClassCount{{Class: collector.DataClassCPF, Count: 2}, {Class: collector.DataClassJWT, Count: 1}}},
			{Kind: collector.TLSDestAccepted, LocalPort: 8443, Dir: "read", Calls: 1},
			{Kind: collector.TLSDestNoFD, Dir: "write", Calls: 1},
		}}
	ev := toEvent(1, "", in)
	if ev.Category != pb.Category_CATEGORY_NETWORK || ev.TsUnixNano != t0.UnixNano() {
		t.Errorf("category %v ts %d", ev.Category, ev.TsUnixNano)
	}
	c := ev.GetTlsClassification()
	if c.GetClassifiersVersion() != 1 || len(c.GetDestinations()) != 3 {
		t.Fatalf("%v", c)
	}
	if c.LostWriteCalls != nil {
		t.Errorf("lost %d, want absent: the reading did not know it", c.GetLostWriteCalls())
	}
	d := c.GetDestinations()[0]
	if d.Kind != pb.TlsDestinationKind_TLS_DESTINATION_KIND_REMOTE || d.Remote != "203.0.113.7:443" ||
		d.Direction != pb.TlsDirection_TLS_DIRECTION_WRITE || d.Calls != 3 || d.BytesSkipped != 10 ||
		len(d.Counts) != 2 || d.Counts[0].DataClass != pb.DataClass_DATA_CLASS_CPF || d.Counts[1].DataClass != pb.DataClass_DATA_CLASS_JWT {
		t.Errorf("remote row %v", d)
	}
	if d.ServerName != nil {
		t.Errorf("server_name %q before #215 fills it", d.GetServerName())
	}
	if a := c.GetDestinations()[1]; a.Kind != pb.TlsDestinationKind_TLS_DESTINATION_KIND_ACCEPTED || a.LocalPort != 8443 || a.Remote != "" ||
		a.Direction != pb.TlsDirection_TLS_DIRECTION_READ {
		t.Errorf("accepted row %v", a)
	}
	in.LostKnown, in.LostCalls, in.LostBytes = true, [2]uint64{4, 0}, [2]uint64{400, 0}
	c = toEvent(1, "", in).GetTlsClassification()
	if c.LostWriteCalls == nil || c.GetLostWriteCalls() != 4 || c.GetLostWriteBytes() != 400 || c.LostReadCalls == nil || c.GetLostReadCalls() != 0 {
		t.Errorf("lost %v", c)
	}
}

// Every state of a connection's name is on the wire as one of its own (#217).
func TestConnNameStatesMatchTheWire(t *testing.T) {
	for state, want := range map[string]string{collector.ConnNameUnknown: "UNSPECIFIED", collector.ConnNameResolved: "RESOLVED",
		collector.ConnNameAmbiguous: "AMBIGUOUS", collector.ConnNameExpired: "EXPIRED", collector.ConnNameUnresolved: "UNRESOLVED"} {
		c := toEvent(1, "", []collector.NetConn{{Names: []string{"a.test"}, NameState: state}}).GetNetwork().GetConns()[0]
		e := toEvent(1, "", collector.NetError{Names: []string{"a.test"}, NameState: state}).GetNetError()
		if got := strings.TrimPrefix(c.GetNameState().String(), "CONN_NAME_STATE_"); got != want || e.GetNameState() != c.GetNameState() || c.GetNames()[0] != "a.test" {
			t.Errorf("%q is %s and %s on the wire, want %s", state, got, e.GetNameState(), want)
		}
	}
}

func TestToEventResolver(t *testing.T) {
	in := collector.Resolver{Timestamp: time.Unix(1000, 0), LibC: true, Lookups: 5, LookupNs: 9, Failed: 2,
		Failures: []collector.ResolverFailure{{Code: "EAI_NONAME", Count: 2}},
		Names:    []collector.ResolverName{{Name: "web", Count: 5, Failed: 2}}, TotalNames: 3, OmittedNameCalls: 4, NamesOverflowed: true, Unread: 1}
	ev := toEvent(7, "", in)
	want := &pb.Resolver{Lookups: &pb.ResolverLookups{Calls: 5, SumNs: 9, Failed: 2, Failures: []*pb.ResolverFailure{{Code: "EAI_NONAME", Count: 2}}},
		Names: []*pb.ResolverName{{Name: "web", Count: 5, Failed: 2}}, TotalNames: 3, OmittedNameCalls: 4, NamesOverflowed: true, Unread: 1}
	if got := ev.GetResolver(); !proto.Equal(got, want) || ev.GetCategory() != pb.Category_CATEGORY_NETWORK || ev.GetTsUnixNano() != 1000e9 {
		t.Errorf("no dialer, and the losses not read:\ngot  %v\nwant %v", ev, want)
	}
	in.LibC, in.Go, in.Dials, in.KernelKnown = false, true, 3, true
	want.Lookups, want.Dials, want.RingLost = nil, &pb.ResolverDials{Count: 3, Unknown: proto.Uint64(0)}, proto.Uint64(0)
	if got := toEvent(7, "", in).GetResolver(); !proto.Equal(got, want) {
		t.Errorf("a Go program, nothing lost:\ngot  %v\nwant %v", got, want)
	}
}

// The collector's enums are declared in the wire's order (#215).
func TestTLSHandshakeEnumsMatchTheWire(t *testing.T) {
	for got, want := range map[int32]pb.TlsRole{int32(collector.TLSClient): pb.TlsRole_TLS_ROLE_CLIENT, int32(collector.TLSServer): pb.TlsRole_TLS_ROLE_SERVER} {
		if got != int32(want) {
			t.Errorf("role %v is %d in the collector", want, got)
		}
	}
	outcomes := map[pb.TlsOutcome]collector.TLSOutcome{
		pb.TlsOutcome_TLS_OUTCOME_NEGOTIATED: collector.TLSNegotiated, pb.TlsOutcome_TLS_OUTCOME_ALERT: collector.TLSAlerted,
		pb.TlsOutcome_TLS_OUTCOME_CLOSED: collector.TLSClosed, pb.TlsOutcome_TLS_OUTCOME_UNANSWERED: collector.TLSUnanswered,
		pb.TlsOutcome_TLS_OUTCOME_UNREAD: collector.TLSUnread,
	}
	for want, got := range outcomes {
		if int32(got) != int32(want) {
			t.Errorf("outcome %v is %d in the collector", want, got)
		}
	}
	if len(pb.TlsOutcome_name) != len(outcomes)+1 || len(pb.TlsRole_name) != 3 {
		t.Errorf("the wire has %d outcomes and %d roles", len(pb.TlsOutcome_name), len(pb.TlsRole_name))
	}
}

// What a handshake did not say is absent, and an alert whose code is 0 or 10 is
// one all the same.
func TestToEventTLSHandshakes(t *testing.T) {
	in := collector.TLSHandshakes{Timestamp: time.Unix(1000, 0), Handshakes: 3, Pending: 1, NotSeen: 2, HTTPPrivate: 4,
		HTTP: []collector.PlaintextHTTPRow{{Remote: "8.8.8.8:80", Connections: 5}},
		Rows: []collector.TLSHandshakeRow{
			{TLSHandshakeKey: collector.TLSHandshakeKey{Role: collector.TLSClient, Remote: "8.8.8.8:443", SNI: "a.example", Outcome: collector.TLSNegotiated, Version: 0x0303, Cipher: 0x009c, CertKey: "rsa", CertBits: 2048}, Count: 1},
			{TLSHandshakeKey: collector.TLSHandshakeKey{Role: collector.TLSServer, LocalPort: 443, Outcome: collector.TLSAlerted, Alert: 10, AlertSent: true}, Count: 1},
		}}
	ev := toEvent(1, "", in)
	h := ev.GetTlsHandshakes()
	if ev.GetCategory() != pb.Category_CATEGORY_NETWORK || h.GetHandshakes() != 3 || h.GetPending() != 1 || h.GetNotSeen() != 2 ||
		h.GetPlaintextHttpPrivate() != 4 || h.GetPlaintextHttp()[0].GetConnections() != 5 || h.RingLost != nil {
		t.Errorf("%v", ev)
	}
	a, b := h.GetRows()[0], h.GetRows()[1]
	if a.GetVersion().GetName() != "TLS 1.2" || a.GetCipher().GetName() != "TLS_RSA_WITH_AES_128_GCM_SHA256" || a.Group != nil || a.Signature != nil || a.Alert != nil ||
		a.GetCertBits() != 2048 {
		t.Errorf("negotiated: %v", a)
	}
	if b.Version != nil || b.Cipher != nil || b.GetAlert().GetName() != "unexpected_message" || !b.GetAlertSent() || b.GetLocalPort() != 443 {
		t.Errorf("alert: %v", b)
	}
	in.KernelKnown = true
	if h := toEvent(1, "", in).GetTlsHandshakes(); h.RingLost == nil || *h.RingLost != 0 {
		t.Errorf("a count of 0 is absent: %v", h)
	}
}

func TestToEventTLSVerification(t *testing.T) {
	if pb.TlsLibrary_TLS_LIBRARY_OPENSSL != pb.TlsLibrary(collector.TLSLibraryOpenSSL) || pb.TlsLibrary_TLS_LIBRARY_GO != pb.TlsLibrary(collector.TLSLibraryGo) || len(pb.TlsLibrary_name) != 3 {
		t.Errorf("the libraries are not the wire's")
	}
	ev := toEvent(1, "", collector.TLSVerification{Timestamp: time.Unix(1000, 0), OpenSSL: true, Handshakes: 9, NotRead: 1, Pending: 2, Untracked: 3,
		Rows: []collector.TLSVerifyRow{{TLSVerifyKey: collector.TLSVerifyKey{Library: collector.TLSLibraryOpenSSL, CustomCheck: true, Remote: "8.8.8.8:443", SNI: "a.example"},
			Count: 3, ResultRead: 2, Copies: 3, OmittedSites: 1, Sites: []collector.TLSVerifySite{
				{Count: 2, SiteKnown: true, Site: symbol.Frame{Func: "fetch", Module: "app"}, Stack: []symbol.Frame{{Module: "libssl.so.3"}, {Func: "fetch"}}, StackDepth: 9, StackEnd: symbol.StackComplete},
				{Count: 1, StackEnd: symbol.StackLost}}}}})
	v := ev.GetTlsVerification()
	if ev.GetCategory() != pb.Category_CATEGORY_NETWORK || !v.GetOpenssl() || v.GetGo() || v.GetHandshakes() != 9 || v.GetNotRead() != 1 || v.GetPending() != 2 || v.GetUntracked() != 3 {
		t.Errorf("%v", ev)
	}
	r := v.GetRows()[0]
	if r.GetChecked() || !r.GetCustomCheck() || r.GetResultRead() != 2 || r.GetRemote() != "8.8.8.8:443" || r.GetSni() != "a.example" || r.GetStackCopies() != 3 || r.GetOmittedSites() != 1 {
		t.Errorf("%v", r)
	}
	if s := r.GetSites()[0]; s.GetCallSite().GetFunc() != "fetch" || len(s.GetStack()) != 2 || s.GetStackDepth() != 9 || s.GetStackEnd() != pb.StackEnd_STACK_END_COMPLETE {
		t.Errorf("%v", s)
	}
	if s := r.GetSites()[1]; s.CallSite != nil {
		t.Errorf("a site nobody knows: %v", s)
	}
}

// No message of the handshake payload has a bytes field: what a record held
// cannot be put on the wire.
func TestTLSHandshakesWireHoldsNoBytes(t *testing.T) {
	seen := map[protoreflect.FullName]bool{}
	var walk func(protoreflect.MessageDescriptor)
	walk = func(m protoreflect.MessageDescriptor) {
		if seen[m.FullName()] {
			return
		}
		seen[m.FullName()] = true
		for i := range m.Fields().Len() {
			f := m.Fields().Get(i)
			if f.Kind() == protoreflect.BytesKind {
				t.Errorf("%s holds bytes", f.FullName())
			}
			if f.Message() != nil {
				walk(f.Message())
			}
		}
	}
	walk((&pb.TlsHandshakesReport{}).ProtoReflect().Descriptor())
	if len(seen) < 5 {
		t.Errorf("walked %v only", seen)
	}
}
