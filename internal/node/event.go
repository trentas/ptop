package node

import (
	"strings"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/trentas/ptop/internal/bpf"
	"github.com/trentas/ptop/pkg/collector"
	pb "github.com/trentas/ptop/pkg/streampb"
)

var eventKinds = map[bpf.NodeKind]pb.NodeEventKind{
	bpf.NodeExec:           pb.NodeEventKind_NODE_EVENT_KIND_EXEC,
	bpf.NodeConnect:        pb.NodeEventKind_NODE_EVENT_KIND_CONNECT,
	bpf.NodeAccept:         pb.NodeEventKind_NODE_EVENT_KIND_ACCEPT,
	bpf.NodeCred:           pb.NodeEventKind_NODE_EVENT_KIND_CRED_CHANGE,
	bpf.NodeExit:           pb.NodeEventKind_NODE_EVENT_KIND_EXIT,
	bpf.NodeSignal:         pb.NodeEventKind_NODE_EVENT_KIND_SIGNAL,
	bpf.NodeOOM:            pb.NodeEventKind_NODE_EVENT_KIND_OOM_KILL,
	bpf.NodeConnectFailure: pb.NodeEventKind_NODE_EVENT_KIND_CONNECT_FAILURE,
	bpf.NodeReset:          pb.NodeEventKind_NODE_EVENT_KIND_RESET,
	bpf.NodeSockError:      pb.NodeEventKind_NODE_EVENT_KIND_SOCK_ERROR,
	bpf.NodeDNSFailure:     pb.NodeEventKind_NODE_EVENT_KIND_DNS_FAILURE,
	bpf.NodeBlockError:     nodeEvent,
	bpf.NodeFSError:        nodeEvent,
	bpf.NodeHungTask:       nodeEvent,
	bpf.NodeMachineCheck:   nodeEvent,
	bpf.NodeConfigReplaced: pb.NodeEventKind_NODE_EVENT_KIND_CONFIG_REPLACED,
	bpf.NodeAcceptOverflow: pb.NodeEventKind_NODE_EVENT_KIND_ACCEPT_OVERFLOW,
	bpf.NodeHandshakeLate:  pb.NodeEventKind_NODE_EVENT_KIND_HANDSHAKE_LATE,
	bpf.NodeNoListener:     pb.NodeEventKind_NODE_EVENT_KIND_NO_LISTENER,
	bpf.NodePortsExhausted: pb.NodeEventKind_NODE_EVENT_KIND_PORTS_EXHAUSTED,
	bpf.NodeConntrackFull:  pb.NodeEventKind_NODE_EVENT_KIND_CONNTRACK_FULL,
	bpf.NodeForkRefused:    pb.NodeEventKind_NODE_EVENT_KIND_FORK_REFUSED,
	bpf.NodeFDRefused:      pb.NodeEventKind_NODE_EVENT_KIND_FD_REFUSED,
	bpf.NodeWriteRefused:   pb.NodeEventKind_NODE_EVENT_KIND_WRITE_REFUSED,
	bpf.NodeSyscallError:   pb.NodeEventKind_NODE_EVENT_KIND_SYSCALL_ERROR,
	bpf.NodePacketDrop:     packetDrop,
	bpf.NodePacketFreed:    packetFreed,
}

// event puts a record on the wire's terms, but for its times, which are clk's
// own until it is sent. Nil for a kind this build does not know, and for a
// rename that only looks like the kubelet's.
func event(rec bpf.NodeRecord, own *owners, clk *clock) *pb.NodeEvent {
	boot := clk.base
	kind, ok := eventKinds[rec.Kind]
	if !ok {
		return nil
	}
	owner := own.of(rec.CgroupID)
	ev := &pb.NodeEvent{Time: timestamppb.New(boot.Add(rec.Boot)), Kind: kind, Owner: owner}
	ev.Process = process(rec)
	switch rec.Kind {
	case bpf.NodeExec:
		x := &pb.NodeExec{
			Path: utf8(rec.Path), PathTruncated: rec.PathCut, Tty: rec.TTY, Unlinked: rec.Unlinked,
			PidInNamespace: rec.NamespacePID,
		}
		if !rec.FileChanged.IsZero() {
			x.FileChanged = timestamppb.New(rec.FileChanged)
		}
		if rec.NamespaceBoot > 0 {
			started := boot.Add(rec.NamespaceBoot)
			x.NamespaceStarted = timestamppb.New(started)
			if x.FileChanged != nil {
				x.FileChangedAfterStart = clk.after(rec.FileChanged, started, boot.Add(rec.Boot))
			}
		}
		ev.Detail = &pb.NodeEvent_Exec{Exec: x}
	case bpf.NodeConnect, bpf.NodeAccept:
		ev.Detail = &pb.NodeEvent_Connection{Connection: &pb.NodeConnection{
			Local: rec.Local.String(), Remote: rec.Remote.String(),
		}}
	case bpf.NodeCred:
		creds := func(c bpf.NodeCreds) *pb.NodeCreds {
			return &pb.NodeCreds{Uid: c.UID, Euid: c.EUID, EffectiveCaps: c.Caps}
		}
		ev.Detail = &pb.NodeEvent_CredChange{CredChange: &pb.NodeCredChange{
			Before: creds(rec.Old), After: creds(rec.New), ChildUserNamespace: rec.ChildUserNS,
		}}
	case bpf.NodeExit:
		x := &pb.NodeExit{Status: exitStatus(rec.Status), OomKilled: rec.OOMKilled, PidInNamespace: rec.NamespacePID}
		if rec.Started > 0 {
			x.ProcessStarted = timestamppb.New(boot.Add(rec.Started))
		}
		ev.Detail = &pb.NodeEvent_Exit{Exit: x}
	case bpf.NodeSignal:
		g := signal(rec.Signal, rec.PID)
		if g.Sender == pb.SignalSender_SIGNAL_SENDER_PROCESS {
			g.SenderPid, g.SenderComm = rec.Signal.SenderPID, utf8(rec.Signal.SenderComm)
			g.SenderOwner = own.of(rec.Signal.SenderCgroupID)
			g.SenderClass = senderClass(g.SenderComm, g.SenderOwner, owner)
		}
		ev.Detail = &pb.NodeEvent_Signal{Signal: g}
	case bpf.NodeOOM:
		o := &pb.NodeOomKill{Kill: &pb.OomKillEvent{Pid: int32(rec.PID), Comm: utf8(rec.Comm)}}
		if m := rec.Memory; m != nil {
			o.Kill.Victim = &pb.OomVictimMemory{
				TotalVmKb: m.VirtualKB, AnonRssKb: m.AnonKB, FileRssKb: m.FileKB, ShmemRssKb: m.ShmemKB,
				PgtablesKb: m.PageTablesKB, OomScoreAdj: m.ScoreAdj, Uid: rec.UID,
			}
		}
		if rec.VictimKnown {
			o.LimitOwner = own.oomKill(rec.CgroupID, rec.Boot, o.Kill)
		}
		ev.Detail = &pb.NodeEvent_OomKill{OomKill: o}
	case bpf.NodeConfigReplaced:
		c, pod := own.volume(rec, owner)
		if c == nil {
			return nil
		}
		ev.Owner, ev.Detail = pod, &pb.NodeEvent_ConfigReplaced{ConfigReplaced: c}
	case bpf.NodeHungTask:
		ev.Detail = &pb.NodeEvent_HostEvent{HostEvent: &pb.NodeHostEvent{Class: hungTask, Thread: utf8(rec.ThreadComm), Tid: rec.TID}}
	}
	return ev
}

// counted is failures counted together, as event has them. boot is the
// machine's, on the own time.
func counted(a bpf.NodeAggregate, every time.Duration, own *owners, boot time.Time) *pb.NodeEvent {
	at := func(d time.Duration) *timestamppb.Timestamp { return timestamppb.New(boot.Add(d)) }
	ev := &pb.NodeEvent{
		Time: at(a.First), Kind: eventKinds[a.Kind], Owner: own.of(a.CgroupID),
		Counted: &pb.NodeCounted{
			IntervalStart: at(a.Interval), IntervalNs: uint64(every), Count: a.Count, First: at(a.First), Last: at(a.Last),
		},
	}
	if a.Kind == bpf.NodeLogLine {
		ev.Kind, ev.Owner = nodeEvent, machine
		ev.Detail = &pb.NodeEvent_HostEvent{HostEvent: logged(a.Log)}
		return ev
	}
	if c, ok := hostOfKind(a.Kind); ok {
		ev.Owner = machine
		ev.Detail = &pb.NodeEvent_HostEvent{HostEvent: hostCounted(a, c, own.devices)}
		return ev
	}
	switch a.Kind {
	case bpf.NodeExit:
		ev.Kind = pb.NodeEventKind_NODE_EVENT_KIND_CLEAN_EXIT
		ev.Detail = &pb.NodeEvent_Exit{Exit: &pb.NodeExit{Status: exitStatus(0)}}
	case bpf.NodeSignal:
		ev.Detail = &pb.NodeEvent_Signal{Signal: signal(a.Signal, a.Signal.SenderPID)} // raised on itself
	case bpf.NodeAcceptOverflow, bpf.NodeHandshakeLate, bpf.NodeNoListener:
		ev.Detail = &pb.NodeEvent_Inbound{Inbound: &pb.NodeInbound{LocalPort: uint32(a.Listener.Port), ClientAnswered: a.Listener.Answered, Client: pb.NodeClient(a.Listener.Client)}}
	case bpf.NodePortsExhausted, bpf.NodeConntrackFull, bpf.NodeForkRefused, bpf.NodeFDRefused:
		ev.Detail = &pb.NodeEvent_LimitReached{LimitReached: limitReached(a, own)}
	case bpf.NodeWriteRefused:
		ev.Detail = &pb.NodeEvent_WriteRefused{WriteRefused: own.full.wire(a, own.devices.named)}
	case bpf.NodePacketDrop, bpf.NodePacketFreed:
		if n := a.Drop.Estimated; n != a.Count {
			ev.Counted.Estimated = &n
		}
		ev.Detail = &pb.NodeEvent_PacketDrop{PacketDrop: dropped(a.Drop)}
	case bpf.NodeSyscallError:
		ev.Detail = &pb.NodeEvent_SyscallError{SyscallError: syscallError(a)}
	case bpf.NodeDNSFailure:
		d := a.DNS
		if d.Estimated != a.Count {
			ev.Counted.Estimated = &d.Estimated
		}
		ev.Detail = &pb.NodeEvent_DnsFailure{DnsFailure: &pb.NodeDnsFailure{
			Outcome: d.Outcome, Rcode: d.Rcode, Errno: d.Errno, QueryType: d.Type, Resolver: d.Resolver,
			Name: utf8(d.Name), NameOmitted: d.NameOmitted,
		}}
	default:
		f := &pb.NodeConnectionFailure{
			Reason: connectionReason(a), Errno: collector.ErrnoName(int(a.Errno)), Handshake: a.Handshake, Remote: a.Peer.String(),
		}
		if a.Kind == bpf.NodeReset && !a.Handshake && a.Idle != bpf.NodeIdleUnknown {
			idle := a.Idle == bpf.NodeIdleYes
			f.AfterIdle = &idle
		}
		ev.Detail = &pb.NodeEvent_ConnectionFailure{ConnectionFailure: f}
	}
	return ev
}

// limitReached is what the kernel refused at a ceiling (#231).
func limitReached(a bpf.NodeAggregate, own *owners) *pb.NodeLimitReached {
	l := &pb.NodeLimitReached{Comm: utf8(a.Limit.Comm), NetworkNamespace: a.Limit.Netns}
	switch a.Kind {
	case bpf.NodePortsExhausted:
		l.Resource, l.Remote = ports, a.Peer.String()
	case bpf.NodeConntrackFull:
		l.Resource = conntrack
	case bpf.NodeFDRefused:
		l.Resource = processFDs
	case bpf.NodeForkRefused:
		l.Resource = cgroupPIDs
		if a.Limit.CgroupID != 0 {
			l.LimitOwner = own.of(a.Limit.CgroupID)
		}
	}
	return l
}

func exitStatus(status int32) *pb.ExitStatus {
	e := collector.ExitStatusOfWait(uint32(status))
	out := &pb.ExitStatus{Signal: e.Signal, Signo: e.Signo, CoreDumped: e.CoreDumped}
	if e.Exited {
		out.Status = &e.Status
	}
	return out
}

func signal(s bpf.NodeSignalInfo, receiver uint32) *pb.NodeSignal {
	g := &pb.NodeSignal{Signal: collector.SignalName(s.Number), Signo: s.Number, Code: s.Code, Result: s.Result}
	switch collector.SignalSenderOf(s.Number, s.Code, s.SenderPID, receiver) {
	case collector.SignalSenderKernel:
		g.Sender = pb.SignalSender_SIGNAL_SENDER_KERNEL
	case collector.SignalSenderSelf:
		g.Sender = pb.SignalSender_SIGNAL_SENDER_SELF
	case collector.SignalSenderProcess:
		g.Sender = pb.SignalSender_SIGNAL_SENDER_PROCESS
	}
	return g
}

// connectionReason classes a connection's end by the errno the kernel left on
// its socket, as network.bpf.c does for a target (#236).
func connectionReason(a bpf.NodeAggregate) string {
	switch collector.ErrnoName(int(a.Errno)) {
	case "":
		return "abandoned"
	case "ECONNREFUSED":
		return "refused"
	case "ECONNRESET", "EPIPE":
		return "reset"
	case "ETIMEDOUT":
		return "timeout"
	case "ENETUNREACH", "EHOSTUNREACH", "EHOSTDOWN", "ENONET":
		return "unreachable"
	}
	return "error"
}

// utf8 makes a kernel string one protobuf takes.
func utf8(s string) string { return strings.ToValidUTF8(s, "\uFFFD") }

func process(rec bpf.NodeRecord) *pb.NodeProcess {
	if rec.PID == 0 {
		return nil
	}
	return &pb.NodeProcess{
		Pid: rec.PID, ParentPid: rec.PPID, Uid: rec.UID,
		Comm: utf8(rec.Comm), ParentComm: utf8(rec.ParentComm),
	}
}
