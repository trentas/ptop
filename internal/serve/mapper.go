package serve

import (
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/trentas/ptop/pkg/collector"
	pb "github.com/trentas/ptop/pkg/streampb"
	"github.com/trentas/ptop/pkg/symbol"
)

// toEvent converts a value published on a collector channel into a stream
// Event. It handles exactly the concrete types the collectors emit (the same
// set the TUI's waitFor* handlers demux). Unknown values return nil and are
// skipped by the hub.
//
// The envelope timestamp comes from the value's own Timestamp where it has one,
// else the current time. buildID stamps the StackRef on stack-bearing events
// (#54). Field copies are mechanical: the proto messages mirror
// collector/types.go 1:1.
func toEvent(pid int, buildID string, v interface{}) *pb.Event {
	ev := &pb.Event{Pid: int32(pid)}

	switch x := v.(type) {
	case collector.CpuSample:
		ev.TsUnixNano = tsNano(x.Timestamp)
		ev.Category = pb.Category_CATEGORY_CPU
		ev.Payload = &pb.Event_Cpu{Cpu: &pb.CpuSample{UsagePct: x.UsagePct}}

	case collector.CPUProfile:
		// CATEGORY_CPU, the same category as CpuSample: one subsystem, two
		// questions. A consumer separates them by payload type, never by
		// category — and nothing maps one onto the other (#125).
		ev.TsUnixNano = tsNano(x.Timestamp)
		ev.Category = pb.Category_CATEGORY_CPU
		ev.Payload = &pb.Event_CpuProfile{CpuProfile: &pb.CpuProfile{
			Sites:             cpuSites(x.Sites),
			TotalSamples:      x.TotalSamples,
			UnresolvedSamples: x.UnresolvedSamples,
			WindowMs:          x.WindowMs,
			SampleRateHz:      x.SampleRateHz,
			RequestedRateHz:   x.RequestedRateHz,
			TotalSites:        x.TotalSites,
			OmittedSamples:    x.OmittedSamples,
			StackScope:        stackScopes[x.StackScope],
			KernelModeSamples: x.KernelSamples,
			LeafStates: &pb.SymbolStateCounts{
				Symbolized: x.LeafStates.Symbolized, FunctionOnly: x.LeafStates.FunctionOnly,
				ModuleOffset: x.LeafStates.ModuleOffset, Unresolved: x.LeafStates.Unresolved,
			},
			StackEnds: &pb.StackEndCounts{
				Complete: x.StackEnds.Complete, Depth: x.StackEnds.Depth, Copy: x.StackEnds.Copy,
				Lost: x.StackEnds.Lost, NotCaptured: x.StackEnds.NotCaptured,
				FramePointers: x.StackEnds.FramePointers,
			},
		}}

	case []collector.SyscallEvent:
		ev.TsUnixNano = nowNano()
		ev.Category = pb.Category_CATEGORY_SYSCALL
		stats := make([]*pb.SyscallStat, len(x))
		for i, s := range x {
			// Always set: the only syscall source times every call it counts,
			// and an unset latency_ns is how the wire says "not measured" (#139).
			// errors likewise: that source counts every failure it times (#242).
			lat, errs := s.LatencyNs, s.Errors
			stats[i] = &pb.SyscallStat{Name: s.Name, Count: s.Count, LatencyNs: &lat, Errors: &errs, UnkeyedErrors: s.UnkeyedErrors}
			for _, f := range s.Failures {
				stats[i].Failures = append(stats[i].Failures, SyscallFailurePB(s.Name, f))
			}
			for _, fc := range s.FdClasses {
				stats[i].FdClasses = append(stats[i].FdClasses, &pb.FdClassStat{FdClass: fc.Class, Count: fc.Count, LatencyNs: fc.LatencyNs})
			}
		}
		ev.Payload = &pb.Event_Syscalls{Syscalls: &pb.SyscallSnapshot{
			Stats:                stats,
			ExpectedTableVersion: collector.ExpectedErrorsVersion,
			ClassifiedFamilies:   collector.ClassifiedErrorFamilies,
			UnclassifiedFamilies: collector.UnclassifiedErrorFamilies,
		}}

	case []collector.NetConn:
		ev.TsUnixNano = nowNano()
		ev.Category = pb.Category_CATEGORY_NETWORK
		conns := make([]*pb.NetConn, len(x))
		for i, c := range x {
			conns[i] = &pb.NetConn{
				Type: c.Type, Local: c.Local, Remote: c.Remote, State: c.State,
				Dir: c.Dir, TxBytes: c.TxBytes, RxBytes: c.RxBytes,
				Preexisting: c.Preexisting, Origin: connOrigins[c.Origin],
				Names: c.Names, NameState: connNameStates[c.NameState],
			}
			// Absent unless measured: an untimed handshake is not a 0ms one.
			if c.SRTTMeasured {
				conns[i].SrttMs = proto.Float64(c.SRTTMs)
			}
			netWindowsPB(conns[i], c.NetWindows)
			if b := c.SendBacklog; b.BacklogRead {
				conns[i].NotsentBytes, conns[i].WmemQueuedBytes = proto.Uint64(b.NotSentBytes), proto.Uint64(b.WmemQueuedBytes)
				conns[i].NotsentAgeMs = proto.Float64(b.BacklogAgeMs)
			}
			if c.RTTMeasured {
				conns[i].LatencyMs = proto.Float64(c.LatencyMs)
			}
			// Absent unless the lane read it: 0 is a descriptor too (#195).
			if c.FDKnown {
				conns[i].Fd = proto.Int32(int32(c.FD))
			}
		}
		ev.Payload = &pb.Event_Network{Network: &pb.NetworkSnapshot{Conns: conns}}

	case collector.NetThroughputSample:
		// CATEGORY_NETWORK, beside the connection list rather than inside it:
		// the list is who the target is talking to, this is how much has moved,
		// and the second cannot be recovered from the first once a connection
		// closes (#128).
		ev.TsUnixNano = tsNano(x.Timestamp)
		ev.Category = pb.Category_CATEGORY_NETWORK
		ev.Payload = &pb.Event_NetThroughput{NetThroughput: &pb.NetThroughputSample{
			TxBytes:            x.TxBytes,
			RxBytes:            x.RxBytes,
			TxBytesPerS:        x.TxBytesPerS,
			RxBytesPerS:        x.RxBytesPerS,
			DroppedConnections: x.DroppedConnections,
			PeerIdle:           peerIdlePB(x.PeerIdle),
			PeerIdleLost:       x.PeerIdleLost,
			SkippedRuns:        x.SkippedRuns,
			PeerHealth:         peerHealthPB(x.PeerHealth),
			AcceptPorts:        acceptPortsPB(x.AcceptPorts),
			PeerHealthLost:     x.PeerHealthLost,
			AcceptPortsLost:    x.AcceptPortsLost,
			InboundLost:        x.InboundLost,
			NoListener:         noListenerPB(x.NoListener),
		}}
		if x.TickNs > 0 {
			ev.GetNetThroughput().TickNs = proto.Float64(x.TickNs)
		}

	case collector.NetError:
		ev.TsUnixNano = tsNano(x.Timestamp)
		ev.Category = pb.Category_CATEGORY_NETWORK
		ev.Payload = &pb.Event_NetError{NetError: &pb.NetErrorEvent{
			Kind: x.Kind, Phase: x.Phase, Remote: x.Remote, Local: x.Local,
			Retransmits: x.Retransmits, DetailMs: x.DetailMs,
			Errno: x.Errno, Reason: x.Reason,
			IdleMs: x.IdleMs, SendGapMs: x.SendGapMs, AfterSend: x.AfterSend,
			Names: x.Names, NameState: connNameStates[x.NameState],
		}}

	case collector.TLSPayload:
		ev.TsUnixNano = tsNano(x.Timestamp)
		ev.Category = pb.Category_CATEGORY_NETWORK
		ev.Payload = &pb.Event_Tls{Tls: &pb.TLSPayloadEvent{
			Dir: x.Dir, Fd: int32(x.FD), Len: int32(x.Len), Data: x.Data,
		}}

	case collector.TLSClassification:
		ev.TsUnixNano = tsNano(x.Timestamp)
		ev.Category = pb.Category_CATEGORY_NETWORK
		ev.Payload = &pb.Event_TlsClassification{TlsClassification: TLSClassificationPB(x)}

	case collector.MemStats:
		ev.TsUnixNano = nowNano()
		ev.Category = pb.Category_CATEGORY_MEMORY
		m := &pb.MemStats{
			RssBytes: x.RSSBytes, PageFaults: x.PageFaults, FaultsPerS: x.FaultsPerS,
			// Deprecated, still sent with the values they always held (#205).
			HeapBytes: x.HeapBytes, AllocsPerS: x.AllocsPerS, //nolint:staticcheck
		}
		if x.AnonKnown {
			m.AnonBytes = proto.Uint64(x.AnonBytes)
		}
		if x.DataKnown {
			m.DataBytes = proto.Uint64(x.DataBytes)
		}
		if x.MapCallsKnown {
			m.MapCallsPerS = proto.Uint64(x.MapCallsPerS)
		}
		ev.Payload = &pb.Event_Memory{Memory: m}

	case collector.HeapStats:
		ev.TsUnixNano = tsNano(x.Timestamp)
		ev.Category = pb.Category_CATEGORY_MEMORY
		ev.Payload = &pb.Event_Heap{Heap: &pb.HeapSnapshot{
			LiveHeapBytes:      x.LiveHeapBytes,
			AllocRate:          x.AllocRate,
			AllocBytesRate:     x.AllocBytesRate,
			SuspectedLeakBytes: x.SuspectedLeakBytes,
			TopCallSites:       heapCallSites(x.TopCallSites),
			Lane:               x.Lane,
			LiveMeasured:       x.LiveMeasured,
			SampleBytes:        x.SampleBytes,
			TotalCallSites:     x.TotalCallSites,
			OmittedAllocCount:  x.OmittedAllocCount,
			OmittedAllocBytes:  x.OmittedAllocBytes,
			OmittedLiveBytes:   x.OmittedLiveBytes,
		}}

	case collector.HeapEvent:
		ev.TsUnixNano = nowNano()
		ev.Category = pb.Category_CATEGORY_MEMORY
		ev.Stack = stackRef(x.StackID, buildID)
		ev.Payload = &pb.Event_HeapEvent{HeapEvent: &pb.HeapEvent{
			Op: x.Op, Size: x.Size, Addr: x.Addr,
			LifetimeMs: x.LifetimeMs, CallSite: x.CallSite, Large: x.Large,
			WeightCount: x.WeightCount, WeightBytes: x.WeightBytes,
		}}

	case []collector.ThreadInfo:
		ev.TsUnixNano = nowNano()
		ev.Category = pb.Category_CATEGORY_THREAD
		threads := make([]*pb.ThreadInfo, len(x))
		for i, t := range x {
			threads[i] = &pb.ThreadInfo{
				Tid: int32(t.TID), Name: t.Name, State: t.State,
				CpuPct: t.CPUPct, Waiting: t.Waiting, CtxSwitches: t.CtxSwitches,
				OffCpuPct: t.OffCpuPct, RunqWaitPct: t.RunqWaitPct,
			}
		}
		ev.Payload = &pb.Event_Threads{Threads: &pb.ThreadSnapshot{Threads: threads}}

	case collector.IOWaitSample:
		ev.TsUnixNano = tsNano(x.Timestamp)
		ev.Category = pb.Category_CATEGORY_IO
		ev.Payload = &pb.Event_IoWait{IoWait: &pb.IoWaitSample{Pct: x.Pct}}

	case collector.IOThroughputSample:
		ev.TsUnixNano = tsNano(x.Timestamp)
		ev.Category = pb.Category_CATEGORY_IO
		ev.Payload = &pb.Event_IoThroughput{IoThroughput: &pb.IoThroughputSample{
			ReadBytesPerS: x.ReadBytesPerS, WriteBytesPerS: x.WriteBytesPerS,
			ReadOps: x.ReadOps, WriteOps: x.WriteOps,
		}}

	case collector.IOEBPFSnapshot:
		ev.TsUnixNano = nowNano()
		ev.Category = pb.Category_CATEGORY_IO
		ev.Payload = &pb.Event_Io{Io: &pb.IoSnapshot{
			TopFiles:       fileStats(x.TopFiles),
			LatencyBuckets: latencyBuckets(x.Buckets),
			RingLost: &pb.IoRingLost{
				Opens: x.RingLost.Opens, FirstCalls: x.RingLost.FirstCalls,
				Closes: x.RingLost.Closes, FsEvents: x.RingLost.FSEvents,
			},
		}}

	case collector.FSEvent:
		ev.TsUnixNano = tsNano(x.Timestamp)
		ev.Category = pb.Category_CATEGORY_IO
		ev.Payload = &pb.Event_FsEvent{FsEvent: &pb.FSEvent{
			Op: x.Op, Path: x.Path, NewPath: x.NewPath,
			Errno: x.Errno, Err: x.Err,
		}}

	case []collector.FDEntry:
		ev.TsUnixNano = nowNano()
		ev.Category = pb.Category_CATEGORY_FD
		fds := make([]*pb.FdEntry, len(x))
		for i, f := range x {
			fds[i] = &pb.FdEntry{
				Fd: int32(f.FD), Type: f.Type, Desc: f.Desc, Flags: f.Flags,
				Bytes: f.Bytes, AgeMs: f.AgeMs, Active: f.Active,
			}
		}
		ev.Payload = &pb.Event_Fds{Fds: &pb.FdSnapshot{Fds: fds}}

	case collector.FDEvent:
		ev.TsUnixNano = tsNano(x.Timestamp)
		ev.Category = pb.Category_CATEGORY_FD
		ev.Payload = &pb.Event_FdEvent{FdEvent: &pb.FdEvent{Message: x.Message}}

	case []collector.LockEntry:
		ev.TsUnixNano = nowNano()
		ev.Category = pb.Category_CATEGORY_LOCK
		locks := make([]*pb.LockEntry, len(x))
		for i, l := range x {
			locks[i] = &pb.LockEntry{
				Uaddr: l.UAddr, Waiters: l.Waiters, Wakers: l.Wakers,
				WaitDelta: l.WaitDelta, LatencyMs: l.LatencyMs,
				LastWaitTid: int32(l.LastWaitTID), LastWakeTid: int32(l.LastWakeTID),
				// The lock's cross-run identity (#89); absent when the stack
				// walk failed, so consumers never key on a made-up site.
				CallSite: lockCallSite(l),
				StackId:  taggedStackID(StackSourceFutex, l.StackID),
				StackEnd: stackEnds[l.StackEnd], StackCopies: l.StackCopies,
			}
		}
		ev.Payload = &pb.Event_Locks{Locks: &pb.LockSnapshot{Locks: locks}}

	case collector.SignalEvent:
		ev.TsUnixNano = tsNano(x.Timestamp)
		ev.Category = pb.Category_CATEGORY_SIGNAL
		ev.Tid = x.TargetTID
		ev.Payload = &pb.Event_Signal{Signal: &pb.SignalEvent{
			Signal: x.Signal, Signo: x.Signo, SenderPid: x.SenderPID,
			SenderComm: x.SenderComm, TargetTid: x.TargetTID,
			Code: x.Code, Result: x.Result,
			Sender: signalSenderPB(x.Sender), SenderCgroupId: x.SenderCgroupID,
		}}

	case collector.ProcContext:
		ev.TsUnixNano = tsNano(x.Timestamp)
		ev.Category = pb.Category_CATEGORY_PROCESS
		ev.Payload = &pb.Event_ProcContext{ProcContext: &pb.ProcContext{
			Uid: x.UID, Gid: x.GID,
			PidNs: x.PIDNS, NetNs: x.NetNS, MntNs: x.MntNS, UserNs: x.UserNS,
			CgroupNs: x.CgroupNS, IpcNs: x.IPCNS, UtsNs: x.UTSNS,
			CgroupId: x.CgroupID, Cgroup: x.Cgroup, Container: x.Container,
		}}

	case collector.RunqLatency:
		ev.TsUnixNano = tsNano(x.Timestamp)
		ev.Category = pb.Category_CATEGORY_THREAD
		ev.Payload = &pb.Event_RunqLatency{RunqLatency: &pb.RunqLatency{
			Buckets: x.Buckets, Count: x.Count, SumNs: x.SumNs,
		}}

	case collector.GoPauses:
		ev.TsUnixNano = tsNano(x.Timestamp)
		ev.Category = pb.Category_CATEGORY_THREAD
		ev.Payload = &pb.Event_GoPauses{GoPauses: &pb.GoPauses{
			Buckets: x.Buckets, Count: x.Count, SumNs: x.SumNs,
		}}

	case collector.OffCPU:
		ev.TsUnixNano = tsNano(x.Timestamp)
		ev.Category = pb.Category_CATEGORY_THREAD
		ev.Payload = &pb.Event_OffCpu{OffCpu: toOffCPU(x)}

	case collector.Waits:
		ev.TsUnixNano = tsNano(x.Timestamp)
		ev.Category = pb.Category_CATEGORY_THREAD
		ev.Payload = &pb.Event_Waits{Waits: toWaits(x)}

	case collector.ConfigReads:
		ev.TsUnixNano = tsNano(x.Timestamp)
		ev.Category = pb.Category_CATEGORY_IO
		ev.Payload = &pb.Event_ConfigReads{ConfigReads: toConfigReads(x)}

	case collector.DNS:
		ev.TsUnixNano = tsNano(x.Timestamp)
		ev.Category = pb.Category_CATEGORY_NETWORK
		ev.Payload = &pb.Event_Dns{Dns: toDNS(x)}

	case collector.TLSVerification:
		ev.TsUnixNano = tsNano(x.Timestamp)
		ev.Category = pb.Category_CATEGORY_NETWORK
		ev.Payload = &pb.Event_TlsVerification{TlsVerification: toTLSVerification(x)}
	case collector.CPUDemand:
		ev.TsUnixNano = tsNano(x.Timestamp)
		ev.Category = pb.Category_CATEGORY_CPU
		ev.Payload = &pb.Event_CpuDemand{CpuDemand: toCPUDemand(x)}

	case collector.PacketDrops:
		ev.TsUnixNano = tsNano(x.Timestamp)
		ev.Category = pb.Category_CATEGORY_NETWORK
		ev.Payload = &pb.Event_PacketDrops{PacketDrops: toPacketDrops(x)}
	case collector.DBStatements:
		ev.TsUnixNano = tsNano(x.Timestamp)
		ev.Category = pb.Category_CATEGORY_NETWORK
		ev.Payload = &pb.Event_DbStatements{DbStatements: toDBStatements(x)}
	case collector.DBClients:
		ev.TsUnixNano = tsNano(x.Timestamp)
		ev.Category = pb.Category_CATEGORY_NETWORK
		ev.Payload = &pb.Event_DbClients{DbClients: toDBClients(x)}
	case collector.Resolver:
		ev.TsUnixNano = tsNano(x.Timestamp)
		ev.Category = pb.Category_CATEGORY_NETWORK
		ev.Payload = &pb.Event_Resolver{Resolver: toResolver(x)}

	case collector.Startup:
		ev.TsUnixNano = tsNano(time.Now()) // when it was read; its own times are offsets
		ev.Category = pb.Category_CATEGORY_PROCESS
		ev.Payload = &pb.Event_Startup{Startup: toStartup(x)}

	case collector.TLSHandshakes:
		ev.TsUnixNano = tsNano(x.Timestamp)
		ev.Category = pb.Category_CATEGORY_NETWORK
		ev.Payload = &pb.Event_TlsHandshakes{TlsHandshakes: toTLSHandshakes(x)}

	case collector.LoadedModules:
		ev.TsUnixNano = tsNano(x.Timestamp)
		ev.Category = pb.Category_CATEGORY_PROCESS
		ev.Payload = &pb.Event_LoadedModules{LoadedModules: toLoadedModules(x)}

	case collector.JVMPauses:
		ev.TsUnixNano = tsNano(x.Timestamp)
		ev.Category = pb.Category_CATEGORY_THREAD
		ev.Payload = &pb.Event_JvmPauses{JvmPauses: &pb.JvmPauses{
			Safepoints: toPauseHistogram(x.Safepoints),
			Gc:         toPauseHistogram(x.GC),
		}}

	case collector.CaptureCost:
		// CATEGORY_PROCESS, like HostSample: what the numbers were measured
		// under, the observer's own cost included (#154).
		ev.TsUnixNano = tsNano(x.Timestamp)
		ev.Category = pb.Category_CATEGORY_PROCESS
		cc := &pb.CaptureCost{}
		if x.PtopKnown {
			cc.PtopCpuPct = &x.PtopCPUPct
		}
		if t := x.Trampolines; t != nil {
			cc.TrampolineSyscalls = &pb.TrampolineSyscalls{Count: t.Count, LatencyNs: t.LatencyNs}
		}
		for _, p := range x.Probes {
			pc := &pb.ProbeCost{
				Probe: p.Probe, EstimatePct: p.EstimatePct, Entries: p.Entries, Returns: p.Returns,
				ProgramNs: p.ProgramNs, TrapEntryNs: p.TrapEntryNs, TrapReturnNs: p.TrapReturnNs,
				Calibration: p.Calibration,
			}
			if p.TargetShareKnown {
				pc.TargetSharePct = &p.TargetSharePct
			}
			cc.Probes = append(cc.Probes, pc)
		}
		ev.Payload = &pb.Event_CaptureCost{CaptureCost: cc}

	case collector.ProbeChange:
		// The probe's own category, so it reaches whoever reads that axis, in
		// order with its events (#154).
		ev.TsUnixNano = tsNano(x.Timestamp)
		ev.Category = probeCategory(x.Status.Name)
		ev.Payload = &pb.Event_ProbeChange{ProbeChange: probeInfo(x.Status)}

	case collector.HostSample:
		// CATEGORY_PROCESS, like ProcContext: the conditions the numbers were
		// measured under (#153).
		ev.TsUnixNano = tsNano(x.Timestamp)
		ev.Category = pb.Category_CATEGORY_PROCESS
		hs := &pb.HostSample{Limits: limitsWire(x.Limits), Throttling: throttlingWire(x.Throttling),
			Pressure: pressureWire(x.Pressure), Pace: paceWire(x.Pace)}
		if x.StealKnown {
			hs.StealPct = &x.StealPct
		}
		ev.Payload = &pb.Event_Host{Host: hs}

	case collector.ProcLifecycleEvent:
		ev.TsUnixNano = tsNano(x.Timestamp)
		ev.Category = pb.Category_CATEGORY_PROCESS
		ev.Payload = &pb.Event_ProcLifecycle{ProcLifecycle: &pb.ProcLifecycleEvent{
			Kind: x.Kind, Pid: x.PID, Ppid: x.PPID,
			Comm: x.Comm, Filename: x.Filename,
			Tgid: x.TGID, ProcessExit: x.ProcessExit, Exit: ExitStatusPB(x.Exit),
		}}

	case collector.LifecycleLost:
		ev.TsUnixNano = tsNano(x.Timestamp)
		ev.Category = pb.Category_CATEGORY_PROCESS
		ev.Payload = &pb.Event_LifecycleLost{LifecycleLost: &pb.LifecycleLost{
			RingLost: x.RingLost, Untracked: x.Untracked,
		}}

	case collector.OOMKill:
		ev.TsUnixNano = tsNano(x.Timestamp)
		ev.Category = pb.Category_CATEGORY_PROCESS
		ev.Pid = x.PID
		ev.Payload = &pb.Event_OomKill{OomKill: oomKillPB(x)}

	case collector.SecurityEvent:
		ev.TsUnixNano = tsNano(x.Timestamp)
		ev.Category = pb.Category_CATEGORY_SECURITY
		sec := &pb.SecurityEvent{
			Kind: x.Kind, Op: x.Op, Addr: x.Addr, Len: x.Len, Prot: x.Prot,
			WriteExec: x.WriteExec, Anon: x.Anon, Detail: x.Detail,
			StackEnd: stackEnds[x.StackEnd],
		}
		if x.Kind == "exec-map" {
			sec.CallSite = stackFrame(symbol.Frame{
				Func: x.Func, File: x.File, Line: x.Line,
				Module: x.Module, Offset: x.Offset,
			})
		}
		ev.Payload = &pb.Event_Security{Security: sec}

	case collector.TimelineEvent:
		ev.TsUnixNano = tsNano(x.Timestamp)
		ev.Category = timelineCategory(x.Category)
		ev.Payload = &pb.Event_Timeline{Timeline: &pb.TimelineEvent{Message: x.Message}}

	default:
		return nil
	}

	return ev
}

func heapCallSites(in []collector.HeapCallSite) []*pb.HeapCallSite {
	out := make([]*pb.HeapCallSite, len(in))
	for i, s := range in {
		out[i] = &pb.HeapCallSite{
			CallSite: s.CallSite, AddrHex: s.AddrHex, LiveBytes: s.LiveBytes,
			AllocBytes: s.AllocBytes,
			AllocCount: s.AllocCount, AvgLifetimeMs: s.AvgLifetimeMs, Suspected: s.Suspected,
			Func: s.Func, File: s.File, Line: int32(s.Line), Module: s.Module, Offset: s.Offset,
			StackId:  taggedStackID(StackSourceHeap, s.StackID),
			StackEnd: stackEnds[s.StackEnd], StackCopies: s.StackCopies,
		}
	}
	return out
}

// stackScopes maps the collector's scope onto the wire enum. A scope this
// server does not know becomes UNSPECIFIED, read by a consumer as unknown,
// never as USER (#152).
var stackScopes = map[string]pb.StackScope{
	collector.StackScopeUser: pb.StackScope_STACK_SCOPE_USER,
}

// connOrigins maps a connection's origin onto the wire enum. "" and anything
// this server does not know become UNSPECIFIED: unknown, never a guess (#195).
var connOrigins = map[string]pb.ConnOrigin{
	collector.ConnOriginConnected: pb.ConnOrigin_CONN_ORIGIN_CONNECTED,
	collector.ConnOriginAccepted:  pb.ConnOrigin_CONN_ORIGIN_ACCEPTED,
}

func cpuSites(in []collector.CPUSite) []*pb.CpuSite {
	out := make([]*pb.CpuSite, len(in))
	for i, s := range in {
		out[i] = &pb.CpuSite{
			Addr: s.Addr, AddrHex: s.AddrHex,
			Func: s.Func, File: s.File, Line: int32(s.Line),
			Module: s.Module, Offset: s.Offset,
			StackId:  taggedStackID(StackSourceCPUProf, s.StackID),
			Samples:  s.Samples,
			SharePct: s.SharePct,

			KernelModeSamples: s.KernelSamples,
			State:             symbolStates[s.State],
			Stack:             stackFrames(s.Stack),
			StackDepth:        uint32(s.StackDepth),
			StackEnd:          stackEnds[s.StackEnd],
		}
	}
	return out
}

// symbolStates and stackEnds map the symbol package's answers onto the wire
// enums (#221). A value this server does not know is UNSPECIFIED.
var symbolStates = map[symbol.State]pb.SymbolState{
	symbol.StateSymbolized:   pb.SymbolState_SYMBOL_STATE_SYMBOLIZED,
	symbol.StateFunctionOnly: pb.SymbolState_SYMBOL_STATE_FUNCTION_ONLY,
	symbol.StateModuleOffset: pb.SymbolState_SYMBOL_STATE_MODULE_OFFSET,
	symbol.StateUnresolved:   pb.SymbolState_SYMBOL_STATE_UNRESOLVED,
}

var stackEnds = map[symbol.StackEnd]pb.StackEnd{
	symbol.StackComplete:      pb.StackEnd_STACK_END_COMPLETE,
	symbol.StackDepth:         pb.StackEnd_STACK_END_DEPTH,
	symbol.StackCopy:          pb.StackEnd_STACK_END_COPY,
	symbol.StackLost:          pb.StackEnd_STACK_END_LOST,
	symbol.StackFramePointers: pb.StackEnd_STACK_END_FRAME_POINTERS,
}

// stackFrame is one frame on the wire, with how much of it was named.
func stackFrame(f symbol.Frame) *pb.StackFrame {
	return &pb.StackFrame{
		Func: f.Func, File: f.File, Line: int32(f.Line),
		Module: f.Module, Offset: f.Offset, BuildId: f.BuildID,
		State: symbolStates[f.State()],
	}
}

// stackRef builds the envelope StackRef for a stack-bearing event, or nil when
// the stack walk failed (negative kernel sentinel) so consumers don't chase a
// dead id. Heap events are the only stack-bearing ones today (#54).
func stackRef(stackID int32, buildID string) *pb.StackRef {
	if stackID < 0 {
		return nil
	}
	return &pb.StackRef{
		StackId: taggedStackID(StackSourceHeap, stackID),
		BuildId: buildID,
	}
}

// lockCallSite is the symbolized frame that blocked on a lock (#89), or nil
// when nothing was resolved — an unresolved site is reported as absent rather
// than as a frame of zeros.
func lockCallSite(l collector.LockEntry) *pb.StackFrame {
	if l.Func == "" && l.Module == "" && l.Offset == 0 {
		return nil
	}
	return stackFrame(symbol.Frame{
		Func: l.Func, File: l.File, Line: l.Line,
		Module: l.Module, Offset: l.Offset,
	})
}

// toOffCPU maps an offcpu reading (#228). A site's call site is absent when
// its stack held nothing but machinery, never a frame made up from the leaf.
func toOffCPU(x collector.OffCPU) *pb.OffCpu {
	out := &pb.OffCpu{
		Threads:           uint32(x.Threads),
		TotalSites:        uint32(x.TotalSites),
		OmittedCount:      x.OmittedCount,
		OmittedNs:         x.OmittedNs,
		Partial:           x.Partial,
		StackLostCount:    x.StackLostCount,
		StackLostNs:       x.StackLostNs,
		SiteOverflowCount: x.SiteOverflowCount,
		SiteOverflowNs:    x.SiteOverflowNs,
		ReasonsVersion:    collector.OffCPUReasonsVersion,
	}
	for _, r := range x.Reasons {
		out.Reasons = append(out.Reasons, &pb.OffCpuReasonStat{
			Reason: offCPUReason(r.Reason), Count: r.Count, SumNs: r.SumNs,
			Buckets: r.Buckets, SinceAttachNs: r.SinceAttachNs,
		})
	}
	for _, s := range x.Sites {
		site := &pb.OffCpuSite{
			Reason: offCPUReason(s.Reason), Syscall: s.Syscall, FdClass: s.FDClass,
			StackId: taggedStackID(StackSourceOffCPU, s.StackID),
			Count:   s.Count, SumNs: s.SumNs,
			StackEnd: stackEnds[s.StackEnd], StackCopies: s.StackCopies,
		}
		if s.Func != "" || s.Module != "" {
			site.CallSite = stackFrame(symbol.Frame{
				Func: s.Func, File: s.File, Line: s.Line,
				Module: s.Module, Offset: s.Offset,
			})
		}
		out.Sites = append(out.Sites, site)
	}
	return out
}

var connNameStates = map[string]pb.ConnNameState{
	collector.ConnNameResolved:   pb.ConnNameState_CONN_NAME_STATE_RESOLVED,
	collector.ConnNameAmbiguous:  pb.ConnNameState_CONN_NAME_STATE_AMBIGUOUS,
	collector.ConnNameExpired:    pb.ConnNameState_CONN_NAME_STATE_EXPIRED,
	collector.ConnNameUnresolved: pb.ConnNameState_CONN_NAME_STATE_UNRESOLVED,
}

// tlsParam is a registry's value on the wire, absent where the handshake did not
// say it: 0 is no version, no group and no signature scheme, and the cipher
// suite TLS_NULL_WITH_NULL_NULL, which is never negotiated.
func tlsParam(v uint16, name func(uint16) string) *pb.TlsParam {
	if v == 0 {
		return nil
	}
	return &pb.TlsParam{Id: uint32(v), Name: name(v)}
}

// toTLSHandshakes maps a tlsmeta reading (#215). The roles and outcomes are
// declared in the wire's order, which TestTLSHandshakeEnumsMatchTheWire pins.
func toTLSHandshakes(x collector.TLSHandshakes) *pb.TlsHandshakes {
	out := &pb.TlsHandshakes{
		Handshakes: x.Handshakes, Pending: x.Pending, Untracked: x.Untracked, NotSeen: x.NotSeen,
		PlaintextHttpPrivate: x.HTTPPrivate, PlaintextHttpUntracked: x.HTTPUntracked,
	}
	if x.KernelKnown {
		out.RingLost = &x.RingLost
	}
	for _, r := range x.Rows {
		row := &pb.TlsHandshakeRow{
			Count: r.Count, Role: pb.TlsRole(r.Role), Remote: r.Remote, LocalPort: uint32(r.LocalPort), Sni: r.SNI,
			Outcome: pb.TlsOutcome(r.Outcome), Version: tlsParam(r.Version, collector.TLSVersionName),
			Cipher: tlsParam(r.Cipher, collector.TLSCipherName), Group: tlsParam(r.Group, collector.TLSGroupName),
			DhBits: uint32(r.DHBits), Signature: tlsParam(r.Signature, collector.TLSSignatureName),
			CertKey: r.CertKey, CertBits: uint32(r.CertBits), Resumed: r.Resumed, EchOffered: r.ECH,
		}
		if r.Outcome == collector.TLSAlerted {
			row.Alert = &pb.TlsParam{Id: uint32(r.Alert), Name: collector.TLSAlertName(r.Alert)}
			row.AlertSent = r.AlertSent
		}
		out.Rows = append(out.Rows, row)
	}
	for _, h := range x.HTTP {
		out.PlaintextHttp = append(out.PlaintextHttp, &pb.PlaintextHttp{Remote: h.Remote, Connections: h.Connections})
	}
	return out
}

// toTLSVerification maps a tlsverify reading (#215).
func toTLSVerification(x collector.TLSVerification) *pb.TlsVerification {
	out := &pb.TlsVerification{Openssl: x.OpenSSL, Go: x.Go, Handshakes: x.Handshakes,
		NotRead: x.NotRead, Pending: x.Pending, Untracked: x.Untracked}
	for _, r := range x.Rows {
		row := &pb.TlsVerificationRow{Count: r.Count, Library: pb.TlsLibrary(r.Library), Checked: r.Checked, CustomCheck: r.CustomCheck,
			ResultRead: r.ResultRead, Remote: r.Remote, Sni: r.SNI, OmittedSites: uint32(r.OmittedSites), StackCopies: r.Copies}
		for _, s := range r.Sites {
			site := &pb.TlsVerificationSite{Count: s.Count, StackDepth: uint32(s.StackDepth), StackEnd: stackEnds[s.StackEnd]}
			if s.SiteKnown {
				site.CallSite = stackFrame(s.Site)
			}
			for _, f := range s.Stack {
				site.Stack = append(site.Stack, stackFrame(f))
			}
			row.Sites = append(row.Sites, site)
		}
		out.Rows = append(out.Rows, row)
	}
	return out
}

func toCPUDemand(x collector.CPUDemand) *pb.CpuDemand {
	out := &pb.CpuDemand{
		Cgroup: x.Cgroup, LevelsUp: uint32(x.LevelsUp), AncestorsHidden: x.AncestorsHidden, Epoch: x.Epoch,
		PeriodUsec: uint64(x.Period.Microseconds()), PeriodSource: pb.CpuPeriodSource_CPU_PERIOD_SOURCE_CPU_MAX,
		Aligned: x.Aligned, Periods: x.Periods, Censored: x.Censored, CensoredElsewhere: x.CensoredElsewhere, Missed: x.Missed,
		PeakCores: x.PeakCores, UsageUsec: x.UsageUsec, RunnableUnavailable: x.RunnableOff,
	}
	if x.PeriodAssumed {
		out.PeriodSource = pb.CpuPeriodSource_CPU_PERIOD_SOURCE_ASSUMED
	}
	if x.QuotaCores > 0 {
		out.QuotaCores = &x.QuotaCores
	}
	if x.BurstCores > 0 {
		out.BurstCores = &x.BurstCores
	}
	for _, b := range x.Buckets {
		out.Buckets = append(out.Buckets, &pb.CpuDemandBucket{LeCores: b.LeCores, Count: b.Count})
	}
	if r := x.Runnable; r != nil {
		out.Runnable = &pb.RunnableThreads{Readings: r.Readings, Held: r.Held}
		for _, b := range r.Buckets {
			out.Runnable.Buckets = append(out.Runnable.Buckets, &pb.RunnableBucket{LeThreads: b.LeThreads, Count: b.Count})
		}
	}
	return out
}

func toPacketDrops(x collector.PacketDrops) *pb.PacketDrops {
	out := &pb.PacketDrops{Lost: x.Lost, FreedLost: x.FreedLost, LeftOut: x.LeftOut, FreedLeftOut: x.FreedLeftOut,
		UntrackedSockets: x.UntrackedSockets, SkippedRuns: x.SkippedRuns}
	inPart := func(count, estimated uint64) *uint64 {
		if estimated == count {
			return nil
		}
		return &estimated
	}
	for _, r := range x.Rows {
		row := &pb.PacketDropRow{Role: pb.PacketDropRole(r.Role), Freed: r.Freed, Reason: r.Reason, Function: r.Function, Protocol: r.Protocol,
			Count: r.Count, Estimated: inPart(r.Count, r.Estimated), TotalPeers: uint32(r.TotalPeers), OmittedPeerDrops: r.OmittedPeerDrops, PeerUnknown: r.PeerUnknown}
		for _, p := range r.Peers {
			row.Peers = append(row.Peers, &pb.PacketDropPeer{Address: p.Address, Port: uint32(p.Port), OwnPort: p.OwnPort,
				Count: p.Count, Estimated: inPart(p.Count, p.Estimated)})
		}
		out.Rows = append(out.Rows, row)
	}
	return out
}

func toDBStatements(x collector.DBStatements) *pb.DbStatements {
	out := &pb.DbStatements{Engine: x.Engine, Version: x.Version, ChildProcesses: x.Children, WaitsOff: x.WaitsOff, TotalStatements: uint32(x.Total),
		OmittedCalls: x.OmittedCalls, OmittedNs: x.OmittedNs, OverflowCalls: x.OverflowCalls, UnnamedCalls: x.UnnamedCalls, UnnamedNs: x.UnnamedNs,
		NotRun: x.NotRun, Unfinished: x.Unfinished, RingLost: x.RingLost, ThreadsFull: x.ThreadsFull, SkippedRuns: x.SkippedRuns}
	for _, s := range x.Statements {
		p := &pb.DbStatement{Fingerprint: s.Fingerprint, Template: s.Template, TextCut: s.Cut, Calls: s.Calls, SumNs: s.SumNs, MaxNs: s.MaxNs, Latency: s.Latency[:]}
		if s.WaitsKnown > 0 {
			p.Waits = &pb.DbStatementWaits{Calls: s.WaitsKnown, SumNs: s.WaitsSumNs, RunqNs: s.RunqNs, UnclassedWaits: s.WaitsLost}
			for _, w := range s.Waits {
				by := pb.DbWaitSource_DB_WAIT_SOURCE_KERNEL
				if w.ByServer {
					by = pb.DbWaitSource_DB_WAIT_SOURCE_SERVER
				}
				p.Waits.Waits = append(p.Waits.Waits, &pb.DbStatementWait{Name: w.Name, Source: by, Count: w.Count, Ns: w.Ns})
			}
		}
		out.Statements = append(out.Statements, p)
	}
	return out
}

func toDBClients(x collector.DBClients) *pb.DbClients {
	out := &pb.DbClients{TotalPeers: uint32(x.TotalPeers), OmittedExchanges: x.OmittedExchanges, LostConnections: x.LostConnections, SkippedRuns: x.SkippedRuns}
	for _, p := range x.Peers {
		out.Peers = append(out.Peers, &pb.DbClientPeer{Address: p.Address, Port: uint32(p.Port), Kind: p.Kind, DetectedBy: pb.DbDetectedBy(p.DetectedBy),
			Connections: p.Connections, UnprovenConnections: p.UnprovenConnections, OlderConnections: p.OlderConnections,
			Open: uint32(p.Open), Waiting: uint32(p.Waiting), LongestWaitNs: p.LongestWaitNs,
			Exchanges: p.Exchanges, AnswerSumNs: p.AnswerSumNs, Answer: p.Answer[:], UnreadSumNs: p.UnreadSumNs, Unread: p.Unread[:], Estimated: p.Estimated,
			Pipelined: p.Early > 0, Overlapped: p.Overlapped, Early: p.Early, Setup: p.Setup, Failed: p.Failed, TxBytes: p.TxBytes, RxBytes: p.RxBytes,
			RttSamples: p.RTTSamples, RttSumUs: p.RTTSumUs, Rtt: p.RTT[:]})
	}
	return out
}

func toResolver(x collector.Resolver) *pb.Resolver {
	out := &pb.Resolver{TotalNames: uint32(x.TotalNames), OmittedNameCalls: x.OmittedNameCalls,
		NamesOverflowed: x.NamesOverflowed, Unread: x.Unread}
	if x.LibC {
		out.Lookups = &pb.ResolverLookups{Calls: x.Lookups, SumNs: x.LookupNs, Failed: x.Failed}
		for _, f := range x.Failures {
			out.Lookups.Failures = append(out.Lookups.Failures, &pb.ResolverFailure{Code: f.Code, Count: f.Count})
		}
	}
	if x.Go {
		out.Dials = &pb.ResolverDials{Count: x.Dials}
	}
	if x.KernelKnown {
		out.RingLost = &x.RingLost
		if x.Go {
			out.Dials.Unknown = &x.DialUnknown
		}
	}
	for _, n := range x.Names {
		out.Names = append(out.Names, &pb.ResolverName{Name: n.Name, Count: n.Count, Failed: n.Failed})
	}
	return out
}

// toDNS maps a DNS reading (#237). The outcomes are declared in the wire's
// order, which TestDNSOutcomesMatchTheWire pins.
func toDNS(x collector.DNS) *pb.Dns {
	out := &pb.Dns{
		TimeoutNs: x.TimeoutNs, Queries: x.Queries, TcpQueries: x.TCPQueries,
		Pending: x.Pending, Untracked: x.Untracked,
		Retransmits: x.Retransmits, RetransmitGaps: x.RetransmitGaps, RetransmitGapSumNs: x.RetransmitGapSumNs,
		LateAnswers: x.LateAnswers, Unmatched: x.Unmatched, Unread: x.Unread,
	}
	if x.KernelKnown {
		out.RingLost, out.EncryptedSends = &x.RingLost, &x.Encrypted
	}
	for _, r := range x.Rows {
		out.Rows = append(out.Rows, &pb.DnsRow{
			Resolver: r.Resolver, Qtype: r.QType, Outcome: pb.DnsOutcome(r.Outcome), Detail: r.Detail,
			Count: r.Count, SearchPath: r.SearchPath,
			LatencyBuckets: r.LatencyBuckets, LatencyCount: r.LatencyCount, LatencySumNs: r.LatencySumNs,
		})
	}
	for _, f := range x.Failures {
		pf := &pb.DnsFailure{Outcome: pb.DnsOutcome(f.Outcome), TotalNames: uint32(f.TotalNames),
			OmittedQueries: f.OmittedQueries, Overflowed: f.Overflowed}
		for _, n := range f.Names {
			pf.Names = append(pf.Names, &pb.DnsName{Name: n.Name, Count: n.Count, SearchPath: n.SearchPath})
		}
		out.Failures = append(out.Failures, pf)
	}
	for _, s := range x.Search {
		out.Search = append(out.Search, &pb.DnsSearch{Qtype: s.QType, Lookups: s.Lookups,
			Expansions: s.Expansions, Buckets: s.Buckets})
	}
	out.TotalNames, out.OmittedNameQueries, out.NamesOverflowed = uint32(x.TotalNames), x.OmittedNameQueries, x.NamesOverflowed
	for _, n := range x.Names {
		out.Names = append(out.Names, &pb.DnsAsked{Name: n.Name, Count: n.Count, Answered: n.Answered})
	}
	out.TotalZones, out.OmittedZoneQueries, out.ZonesOverflowed = uint32(x.TotalZones), x.OmittedZoneQueries, x.ZonesOverflowed
	for _, z := range x.Zones {
		out.Zones = append(out.Zones, &pb.DnsZone{Zone: z.Zone, Queries: z.Queries, NewNames: z.NewNames,
			UntoldQueries: z.Untold, SubdomainBytes: z.SubdomainBytes, LongestSubdomain: uint32(z.LongestSubdomain),
			EntropyMillibits: z.EntropyMillibits})
	}
	return out
}

// toConfigReads maps a kubelet volume reading (#245). The collector's enums
// are declared in the wire's order, which TestConfigReadsEnumsMatchTheWire
// pins.
func toConfigReads(x collector.ConfigReads) *pb.ConfigReads {
	out := &pb.ConfigReads{}
	opt := func(t time.Time) *int64 {
		if t.IsZero() {
			return nil
		}
		n := t.UnixNano()
		return &n
	}
	for _, v := range x.Volumes {
		pv := &pb.ConfigVolume{
			Name:                 v.Name,
			Kind:                 pb.ConfigKind(v.Kind),
			PodUid:               v.PodUID,
			MountPoint:           v.MountPoint,
			SubPath:              v.SubPath,
			ObservedFromUnixNano: v.ObservedFrom.UnixNano(),
			Replacements:         uint32(v.Replacements),
			TotalFiles:           uint32(v.TotalFiles),
			OmittedOpens:         v.OmittedOpens,
		}
		if v.Replacements > 0 {
			pv.ReplacedAfterUnixNano, pv.ReplacedByUnixNano = opt(v.ReplacedAfter), opt(v.ReplacedBy)
		}
		for _, f := range v.Files {
			pv.Files = append(pv.Files, &pb.ConfigFile{
				Name:              f.Name,
				Opens:             f.Opens,
				FirstOpenUnixNano: opt(f.FirstOpen),
				LastOpenUnixNano:  opt(f.LastOpen),
				Fact:              pb.ConfigFact(f.Fact),
				Removed:           f.Removed,
			})
		}
		out.Volumes = append(out.Volumes, pv)
	}
	return out
}

var packageTypes = map[collector.PackageDBType]pb.PackageType{
	collector.PackageDeb: pb.PackageType_PACKAGE_TYPE_DEB,
	collector.PackageAPK: pb.PackageType_PACKAGE_TYPE_APK,
	collector.PackageRPM: pb.PackageType_PACKAGE_TYPE_RPM,
}

// toLoadedModules maps the inventory of mapped files (#290). Its strings come
// from the target: a path or a package field that is not UTF-8 would fail the
// whole message, and the stream with it.
func toLoadedModules(x collector.LoadedModules) *pb.LoadedModules {
	utf8 := func(s string) string { return strings.ToValidUTF8(s, "\uFFFD") }
	out := &pb.LoadedModules{
		Omitted: x.Omitted,
		Packages: &pb.PackageSources{
			DistroId:      utf8(x.Packages.DistroID),
			DistroVersion: utf8(x.Packages.DistroVersion),
			Error:         utf8(x.Packages.Err),
		},
	}
	for _, db := range x.Packages.DBs {
		out.Packages.Databases = append(out.Packages.Databases,
			&pb.PackageDatabase{Type: packageTypes[db.Type], Read: db.Read, Error: utf8(db.Err)})
	}
	for _, m := range x.Modules {
		pm := &pb.LoadedModule{Path: utf8(m.Path), Deleted: m.Deleted, AtAttach: m.AtAttach}
		if m.BuildIDKnown {
			pm.BuildId = proto.String(m.BuildID)
		}
		if !m.AtAttach {
			pm.MappedAfterUnixNano = proto.Int64(m.MappedAfter.UnixNano())
			pm.MappedByUnixNano = proto.Int64(m.MappedBy.UnixNano())
		}
		if !m.UnmappedBy.IsZero() {
			pm.UnmappedByUnixNano = proto.Int64(m.UnmappedBy.UnixNano())
		}
		if p := m.Package; p != nil {
			pm.Package = &pb.ModulePackage{Type: packageTypes[p.Type], Name: utf8(p.Name), Version: utf8(p.Version), Arch: utf8(p.Arch)}
		}
		out.Modules = append(out.Modules, pm)
	}
	return out
}

// toWaits maps a waits snapshot (#244). The collector's enums are declared in
// the wire's order, which TestWaitsEnumsMatchTheWire pins.
func toWaits(x collector.Waits) *pb.Waits {
	out := &pb.Waits{
		ThresholdNs:  x.ThresholdNs,
		Threads:      uint32(x.Threads),
		BlockedTotal: uint32(x.BlockedTotal),
		LocksTotal:   uint32(x.LocksTotal),
		PendingTotal: uint32(x.PendingTotal),
		Coverage: &pb.WaitsCoverage{MemoryReadable: x.Coverage.MemoryReadable, MemoryError: x.Coverage.MemoryError,
			SocketsRead: x.Coverage.SocketsRead, SocketsError: x.Coverage.SocketsError},
	}
	for _, b := range x.Blocked {
		out.Blocked = append(out.Blocked, &pb.BlockedThread{
			Tid: uint32(b.TID), Name: b.Name, WaitedNs: b.WaitedNs, SinceAttach: b.SinceAttach,
			Kind: pb.WaitKind(b.Kind), Syscall: b.Syscall, FdClass: b.FDClass, Direction: b.Direction,
			Device: b.Device, Uninterruptible: b.Uninterruptible, Stopped: b.Stopped, Iowait: b.IOWait,
			LockId: uint32(b.LockID), Socket: waitSocket(b.Socket), Stack: waitFrames(b.Stack),
		})
	}
	for _, p := range x.Pending {
		pc := &pb.PendingConnection{Kind: pb.PendingKind(p.Kind), WaitedNs: p.WaitedNs, Acknowledged: p.Acknowledged,
			Socket: waitSocket(&p.Socket)}
		for _, t := range p.Threads {
			pc.Threads = append(pc.Threads, uint32(t))
		}
		out.Pending = append(out.Pending, pc)
	}
	for _, l := range x.Locks {
		wl := &pb.WaitLock{Id: uint32(l.ID), Flavor: pb.LockFlavor(l.Flavor), OwnerUnknown: pb.OwnerUnknown(l.Unknown)}
		if l.OwnerTID != 0 {
			o := uint32(l.OwnerTID)
			wl.OwnerTid = &o
		}
		for _, w := range l.Waiters {
			wl.Waiters = append(wl.Waiters, uint32(w))
		}
		out.Locks = append(out.Locks, wl)
	}
	for _, c := range x.Cycles {
		wc := &pb.WaitCycle{}
		for _, e := range c.Edges {
			wc.Edges = append(wc.Edges, &pb.WaitEdge{Tid: uint32(e.TID), Name: e.Name, LockId: uint32(e.LockID), OwnerTid: uint32(e.OwnerTID)})
		}
		out.Cycles = append(out.Cycles, wc)
	}
	for _, r := range x.Roots {
		out.Roots = append(out.Roots, &pb.RootWait{
			Tid: uint32(r.TID), Name: r.Name, Running: r.Running, Kind: pb.WaitKind(r.Kind), Syscall: r.Syscall,
			WaitedNs: r.WaitedNs, SinceAttach: r.SinceAttach, Behind: uint32(r.Behind), Stack: waitFrames(r.Stack),
		})
	}
	return out
}

// waitSocket maps a TCP socket of a waits snapshot. Its ages are absent
// until a kernel tick's length is known, never 0.
func waitSocket(s *collector.WaitSocket) *pb.WaitSocket {
	if s == nil {
		return nil
	}
	out := &pb.WaitSocket{
		Fd: uint32(s.FD), Local: s.Local, Remote: s.Remote, State: s.State, Origin: connOrigins[s.Origin],
		UnackedBytes: s.UnackedBytes, UnsentBytes: s.UnsentBytes, UnreadBytes: s.UnreadBytes, Retransmits: uint32(s.Retransmits),
	}
	if s.AgesKnown {
		sent, recv, acked := s.SentAgoNs, s.ReceivedAgoNs, s.AckedAgoNs
		out.SentAgoNs, out.ReceivedAgoNs, out.AckedAgoNs = &sent, &recv, &acked
	}
	return out
}

// waitFrames maps a blocked thread's stack. A frame keeps its module and
// offset when it has no symbol: that still places it.
func waitFrames(fs []collector.WaitFrame) []*pb.StackFrame {
	out := make([]*pb.StackFrame, 0, len(fs))
	for _, f := range fs {
		out = append(out, stackFrame(symbol.Frame{Func: f.Func, File: f.File, Line: f.Line, Module: f.Module, Offset: f.Offset, BuildID: f.BuildID}))
	}
	return out
}

// offCPUReason maps a collector reason onto the wire enum. The two are kept
// in one order, which TestOffCPUReasonsMatchTheWire pins.
func offCPUReason(r collector.OffCPUReason) pb.OffCpuReason {
	switch r {
	case collector.OffCPULock:
		return pb.OffCpuReason_OFF_CPU_REASON_LOCK
	case collector.OffCPUDisk:
		return pb.OffCpuReason_OFF_CPU_REASON_DISK
	case collector.OffCPUNet:
		return pb.OffCpuReason_OFF_CPU_REASON_NET
	case collector.OffCPUPoll:
		return pb.OffCpuReason_OFF_CPU_REASON_POLL
	case collector.OffCPUSleep:
		return pb.OffCpuReason_OFF_CPU_REASON_SLEEP
	case collector.OffCPUFault:
		return pb.OffCpuReason_OFF_CPU_REASON_FAULT
	case collector.OffCPUOther:
		return pb.OffCpuReason_OFF_CPU_REASON_OTHER
	}
	return pb.OffCpuReason_OFF_CPU_REASON_UNSPECIFIED
}

// stackFrames maps resolved symbol frames onto the wire form for ResolveStack.
func stackFrames(in []symbol.Frame) []*pb.StackFrame {
	if len(in) == 0 {
		return nil
	}
	out := make([]*pb.StackFrame, len(in))
	for i, f := range in {
		out[i] = stackFrame(f)
	}
	return out
}

func fileStats(in []collector.IOFileStats) []*pb.IoFileStats {
	out := make([]*pb.IoFileStats, len(in))
	for i, f := range in {
		out[i] = &pb.IoFileStats{
			Path: f.Path, Type: f.Type, Reads: f.Reads, Writes: f.Writes,
			Bytes: f.Bytes, LatencyMs: f.LatencyMs, Fsyncs: f.Fsyncs,
		}
	}
	return out
}

func latencyBuckets(in []collector.LatencyBucket) []*pb.LatencyBucket {
	out := make([]*pb.LatencyBucket, len(in))
	for i, b := range in {
		out[i] = &pb.LatencyBucket{Label: b.Label, Read: b.Read, Write: b.Write}
	}
	return out
}

// timelineCategory maps the collector's timeline category string (the F7
// taxonomy) onto the proto enum. TimelineEvents flow from several collectors
// (FD, futex) carrying their own category.
func timelineCategory(s string) pb.Category {
	switch s {
	case "syscall":
		return pb.Category_CATEGORY_SYSCALL
	case "net":
		return pb.Category_CATEGORY_NETWORK
	case "mem":
		return pb.Category_CATEGORY_MEMORY
	case "cpu":
		return pb.Category_CATEGORY_CPU
	case "lock":
		return pb.Category_CATEGORY_LOCK
	case "io":
		return pb.Category_CATEGORY_IO
	case "fd":
		return pb.Category_CATEGORY_FD
	case "sig":
		return pb.Category_CATEGORY_SIGNAL
	case "proc":
		return pb.Category_CATEGORY_PROCESS
	case "sec":
		return pb.Category_CATEGORY_SECURITY
	default:
		return pb.Category_CATEGORY_TIMELINE
	}
}

func tsNano(t time.Time) int64 {
	if t.IsZero() {
		return nowNano()
	}
	return t.UnixNano()
}

func nowNano() int64 { return time.Now().UnixNano() }

// toPauseHistogram maps one lane of a runtime's pauses; a lane that did not
// attach stays absent on the wire (#189).
func toPauseHistogram(h *collector.PauseHistogram) *pb.PauseHistogram {
	if h == nil {
		return nil
	}
	return &pb.PauseHistogram{Buckets: h.Buckets, Count: h.Count, SumNs: h.SumNs}
}

func signalSenderPB(s collector.SignalSender) pb.SignalSender {
	switch s {
	case collector.SignalSenderKernel:
		return pb.SignalSender_SIGNAL_SENDER_KERNEL
	case collector.SignalSenderSelf:
		return pb.SignalSender_SIGNAL_SENDER_SELF
	case collector.SignalSenderProcess:
		return pb.SignalSender_SIGNAL_SENDER_PROCESS
	}
	return pb.SignalSender_SIGNAL_SENDER_UNSPECIFIED
}

// ExitStatusPB is how a process ended, on the wire (#241). Nil stays nil: a
// thread's exit carries none.
func ExitStatusPB(e *collector.ExitStatus) *pb.ExitStatus {
	if e == nil {
		return nil
	}
	out := &pb.ExitStatus{
		Signal: e.Signal, Signo: e.Signo, CoreDumped: e.CoreDumped,
		KilledAfterTerm: e.KilledAfterTerm, LastThreadDerived: e.LastThreadDerived,
	}
	if e.Exited {
		out.Status = &e.Status
	}
	if e.TermSeen {
		ns := uint64(e.TermToExit)
		out.TermToExitNs = &ns
	}
	out.GraceWaits = graceWaitsPB(e.GraceWaits)
	return out
}

// graceWaitsPB is the target's waits between its SIGTERM and its exit (#241).
func graceWaitsPB(g *collector.GraceWaits) *pb.GraceWaits {
	if g == nil {
		return nil
	}
	out := &pb.GraceWaits{MarkLagNs: uint64(g.MarkLag), Threads: uint32(g.Threads)}
	for _, r := range g.Reasons {
		out.Reasons = append(out.Reasons, &pb.GraceReason{Reason: offCPUReason(r.Reason), Count: r.Count, SumNs: r.SumNs})
	}
	for _, u := range g.Unseen {
		out.Unseen = append(out.Unseen, &pb.GraceUnseen{Reason: offCPUReason(u.Reason), Threads: uint32(u.Threads)})
	}
	return out
}

func oomKillPB(k collector.OOMKill) *pb.OomKillEvent {
	out := &pb.OomKillEvent{
		Pid: k.PID, Comm: k.Comm, LimitCgroup: k.LimitCgroup,
		LimitBytes: k.LimitBytes, GroupKill: k.GroupKill,
	}
	switch k.Scope {
	case collector.OOMScopeCgroup:
		out.Scope = pb.OomScope_OOM_SCOPE_CGROUP
	case collector.OOMScopeAncestor:
		out.Scope = pb.OomScope_OOM_SCOPE_ANCESTOR
	case collector.OOMScopeGlobal:
		out.Scope = pb.OomScope_OOM_SCOPE_GLOBAL
	}
	if v := k.Victim; v != nil {
		out.Victim = &pb.OomVictimMemory{
			TotalVmKb: v.TotalVMKB, AnonRssKb: v.AnonRSSKB, FileRssKb: v.FileRSSKB,
			ShmemRssKb: v.ShmemRSSKB, PgtablesKb: v.PgTablesKB,
			OomScoreAdj: v.OOMScoreAdj, Uid: v.UID,
		}
	}
	if c := k.Cgroup; c != nil {
		out.Cgroup = &pb.OomCgroupMemory{
			Cgroup: c.Cgroup, AnonBytes: c.AnonBytes, FileBytes: c.FileBytes, ShmemBytes: c.ShmemBytes,
		}
	}
	return out
}

var errorVerdicts = map[collector.ErrorExpectation]pb.ErrorExpectation{
	collector.ErrorUndetermined: pb.ErrorExpectation_ERROR_EXPECTATION_UNDETERMINED,
	collector.ErrorUnexpected:   pb.ErrorExpectation_ERROR_EXPECTATION_UNEXPECTED,
	collector.ErrorExpected:     pb.ErrorExpectation_ERROR_EXPECTATION_EXPECTED,
}

// peerIdlePB maps each peer's idle histograms (#236) onto the wire.
func peerIdlePB(in []collector.PeerIdle) []*pb.PeerIdleHistogram {
	if len(in) == 0 {
		return nil
	}
	out := make([]*pb.PeerIdleHistogram, 0, len(in))
	for _, p := range in {
		out = append(out, &pb.PeerIdleHistogram{Peer: p.Peer,
			Resets: append([]uint64(nil), p.Reset[:]...), Answered: append([]uint64(nil), p.Answered[:]...)})
	}
	return out
}

// peerHealthPB maps each peer's connections (#229) onto the wire.
func peerHealthPB(in []collector.PeerHealth) []*pb.PeerHealth {
	if len(in) == 0 {
		return nil
	}
	out := make([]*pb.PeerHealth, 0, len(in))
	for _, p := range in {
		h := &pb.PeerHealth{Peer: p.Peer,
			Opened: p.Opened, ConnectSumNs: p.ConnectSumNs, Connect: append([]uint64(nil), p.Connect[:]...),
			Closed: p.Closed, Lifetime: append([]uint64(nil), p.Lifetime[:]...),
			Bytes: append([]uint64(nil), p.Bytes[:]...), Requests: append([]uint64(nil), p.Requests[:]...),
			RttSamples: p.RTTSamples, RttSumUs: p.RTTSumUs, Rtt: append([]uint64(nil), p.RTT[:]...),
			RwndLimitedTicks: p.RwndTicks, RwndLimitedConns: p.RwndConns,
			Names: p.Names, TotalNames: uint32(p.TotalNames)}
		if p.Origin == collector.ConnOriginConnected {
			h.Origin = pb.ConnOrigin_CONN_ORIGIN_CONNECTED
		}
		out = append(out, h)
	}
	return out
}

// acceptPortsPB maps the target's accepts by local port (#229) onto the wire.
func acceptPortsPB(in []collector.AcceptPort) []*pb.AcceptPort {
	if len(in) == 0 {
		return nil
	}
	out := make([]*pb.AcceptPort, 0, len(in))
	for _, a := range in {
		out = append(out, &pb.AcceptPort{Port: uint32(a.Port), Accepted: a.Accepted,
			QueueFullSyn: a.QueueFullSYN, QueueFullAck: a.QueueFullACK,
			Late: a.Late, LateAnswered: a.LateAnswered, LateCompleted: a.LateCompleted})
	}
	return out
}

var refusedClients = map[string]pb.RefusedClient{
	collector.ClientHost:   pb.RefusedClient_REFUSED_CLIENT_HOST,
	collector.ClientItself: pb.RefusedClient_REFUSED_CLIENT_ITSELF,
	collector.ClientOther:  pb.RefusedClient_REFUSED_CLIENT_OTHER,
}

// noListenerPB maps the connects nobody listened for (#236) onto the wire.
func noListenerPB(in *collector.NoListener) *pb.NoListener {
	if in == nil {
		return nil
	}
	out := &pb.NoListener{Total: in.Total, Unkept: in.Unkept}
	for _, p := range in.Ports {
		out.Ports = append(out.Ports, &pb.NoListenerPort{Port: uint32(p.Port), Client: refusedClients[p.Client],
			TargetListened: p.TargetListened, Count: p.Count})
	}
	return out
}

// SyscallFailurePB maps one of a syscall's failures (#242) onto the wire.
func SyscallFailurePB(syscall string, f collector.SyscallFailure) *pb.SyscallErrorStat {
	return &pb.SyscallErrorStat{
		Syscall:       syscall,
		Errno:         uint32(f.Errno),
		ErrnoName:     f.ErrnoName,
		Family:        f.Family,
		TargetClass:   f.Class,
		Nonblocking:   f.Nonblock,
		Verdict:       errorVerdicts[f.Verdict],
		Count:         f.Count,
		FirstUnixNano: f.First.UnixNano(),
		LastUnixNano:  f.Last.UnixNano(),
		NetworkKind:   f.NetworkKind,
	}
}

// netWindowsPB puts a connection's windows and queues on the wire (#229), each
// absent where it was not read.
func netWindowsPB(c *pb.NetConn, w collector.NetWindows) {
	if w.WindowsRead {
		c.UnreadBytes, c.UnsentBytes = proto.Uint64(w.UnreadBytes), proto.Uint64(w.UnsentBytes)
		c.RecvWindow, c.SendWindow = proto.Uint32(w.RecvWindow), proto.Uint32(w.SendWindow)
	}
	if w.RecvFull {
		c.RecvFullMs = proto.Float64(w.RecvFullMs)
	}
	if w.SendWaiting {
		c.SendWaitMs = proto.Float64(w.SendWaitMs)
	}
	if w.RwndMeasured {
		c.RwndLimitedMs = proto.Float64(w.RwndLimitedMs)
	}
}

// TLSClassificationPB is a --tls-classify reading on the wire (#216). It
// copies counts, enums and the remote address the collector formatted from
// the kernel's socket: the reading holds nothing else to copy.
func TLSClassificationPB(x collector.TLSClassification) *pb.TlsClassification {
	out := &pb.TlsClassification{ClassifiersVersion: uint32(x.ClassifiersVersion)}
	for _, d := range x.Destinations {
		out.Destinations = append(out.Destinations, TLSDestinationPB(d))
	}
	if x.LostKnown {
		out.LostWriteCalls = proto.Uint64(x.LostCalls[0])
		out.LostWriteBytes = proto.Uint64(x.LostBytes[0])
		out.LostReadCalls = proto.Uint64(x.LostCalls[1])
		out.LostReadBytes = proto.Uint64(x.LostBytes[1])
	}
	return out
}

// TLSDestinationPB is one destination row on the wire.
func TLSDestinationPB(d collector.TLSDestination) *pb.TlsDestination {
	out := &pb.TlsDestination{
		Kind:           tlsDestKindPB(d.Kind),
		Remote:         d.Remote,
		LocalPort:      uint32(d.LocalPort),
		Calls:          d.Calls,
		BytesInspected: d.BytesInspected,
		BytesSkipped:   d.BytesSkipped,
	}
	switch d.Dir {
	case "write":
		out.Direction = pb.TlsDirection_TLS_DIRECTION_WRITE
	case "read":
		out.Direction = pb.TlsDirection_TLS_DIRECTION_READ
	}
	for _, c := range d.Counts {
		out.Counts = append(out.Counts, &pb.DataClassCount{DataClass: dataClassPB(c.Class), Count: c.Count})
	}
	return out
}

func tlsDestKindPB(k collector.TLSDestKind) pb.TlsDestinationKind {
	switch k {
	case collector.TLSDestRemote:
		return pb.TlsDestinationKind_TLS_DESTINATION_KIND_REMOTE
	case collector.TLSDestAccepted:
		return pb.TlsDestinationKind_TLS_DESTINATION_KIND_ACCEPTED
	case collector.TLSDestNoFD:
		return pb.TlsDestinationKind_TLS_DESTINATION_KIND_NO_FD
	case collector.TLSDestNotInet:
		return pb.TlsDestinationKind_TLS_DESTINATION_KIND_NOT_INET
	case collector.TLSDestOverflow:
		return pb.TlsDestinationKind_TLS_DESTINATION_KIND_OVERFLOW
	}
	return pb.TlsDestinationKind_TLS_DESTINATION_KIND_UNSPECIFIED
}

// dataClassPB: the collector's classes and the wire's are numbered alike,
// which TestDataClassesMatchTheWire holds.
func dataClassPB(c collector.DataClass) pb.DataClass {
	if _, ok := pb.DataClass_name[int32(c)]; ok {
		return pb.DataClass(c)
	}
	return pb.DataClass_DATA_CLASS_UNSPECIFIED
}

// toStartup maps a command's start (#243). Its enums are declared in the wire's
// order, which TestStartupEnumsMatchTheWire pins.
func toStartup(x collector.Startup) *pb.Startup {
	out := &pb.Startup{
		End: pb.StartupEnd(x.End), DurationNs: uint64(x.Duration), LimitNs: uint64(x.Limit),
		Total: startupTimePB(x.Total), OmittedDependencies: uint32(x.OmittedDependencies),
		NoAccept: pb.StartupNoAccept(x.NoAccept), Exit: ExitStatusPB(x.Exit),
		Threads: x.Threads, Execs: x.Execs, SelfConnections: x.SelfConnections,
		Lost: &pb.StartupLost{
			Threads: x.Lost.Threads, Dependencies: x.Lost.Dependencies,
			Milestones: x.Lost.Milestones, Listens: x.Lost.Listens,
		},
		CategoriesVersion: collector.StartupCategoriesVersion,
	}
	for _, m := range x.Milestones {
		p := &pb.StartupMilestone{Kind: pb.StartupMilestoneKind(m.Kind), OffsetNs: uint64(m.Offset), Comm: m.Comm, Port: uint32(m.Port)}
		if m.PID != 0 {
			pid := int32(m.PID)
			p.Pid = &pid
		}
		out.Milestones = append(out.Milestones, p)
	}
	for _, ph := range x.Phases {
		p := &pb.StartupPhase{Milestone: uint32(ph.Milestone), WallNs: uint64(ph.Wall), Time: startupTimePB(ph.Time)}
		for _, w := range ph.Peers {
			p.Peers = append(p.Peers, &pb.StartupPeerWait{Address: w.Address, Ns: uint64(w.Wait)})
		}
		out.Phases = append(out.Phases, p)
	}
	for _, d := range x.Dependencies {
		out.Dependencies = append(out.Dependencies, &pb.StartupDependency{
			Address: d.Address, Protocol: d.Protocol, Attempts: d.Attempts, Established: d.Established,
			Refused: d.Refused, TimedOut: d.TimedOut, Unreachable: d.Unreachable, Abandoned: d.Abandoned,
			Failed: d.Failed, Pending: d.Pending, Reset_: d.Reset, Retries: d.Retries,
			ConnectNs: uint64(d.Connecting), WaitedNs: uint64(d.Waited), FirstOffsetNs: uint64(d.FirstOffset),
		})
	}
	return out
}

func startupTimePB(t collector.StartupTime) *pb.StartupTime {
	return &pb.StartupTime{
		OnCpuNs: t.OnCPU, RunnableNs: t.Runnable, SleepingNs: t.Sleeping, NetworkNs: t.Network,
		NetworkUnattributedNs: t.NetworkUnattributed, DiskNs: t.Disk, OtherNs: t.Other.Sum(),
		Other: &pb.StartupOther{
			LockNs: t.Other.Lock, PollNs: t.Other.Poll, FaultNs: t.Other.Fault, AcceptNs: t.Other.Accept,
			ChildNs: t.Other.Child, LocalSocketNs: t.Other.LocalSocket, OtherNs: t.Other.Other,
		},
		UnclassifiedNs: t.Unclassified,
	}
}
