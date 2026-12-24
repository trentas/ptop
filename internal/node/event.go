package node

import (
	"strings"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/trentas/ptop/internal/bpf"
	pb "github.com/trentas/ptop/pkg/streampb"
)

var eventKinds = map[bpf.NodeKind]pb.NodeEventKind{
	bpf.NodeExec:    pb.NodeEventKind_NODE_EVENT_KIND_EXEC,
	bpf.NodeConnect: pb.NodeEventKind_NODE_EVENT_KIND_CONNECT,
	bpf.NodeAccept:  pb.NodeEventKind_NODE_EVENT_KIND_ACCEPT,
	bpf.NodeCred:    pb.NodeEventKind_NODE_EVENT_KIND_CRED_CHANGE,
}

// event puts a record on the wire's terms. boot is when the machine booted, on
// the wall clock. Nil for a kind this build does not know.
func event(rec bpf.NodeRecord, owner *pb.NodeOwner, boot time.Time) *pb.NodeEvent {
	kind, ok := eventKinds[rec.Kind]
	if !ok {
		return nil
	}
	ev := &pb.NodeEvent{Time: timestamppb.New(boot.Add(rec.Boot)), Kind: kind, Owner: owner}
	if rec.PID != 0 {
		ev.Process = &pb.NodeProcess{
			Pid: rec.PID, ParentPid: rec.PPID, Uid: rec.UID,
			Comm: utf8(rec.Comm), ParentComm: utf8(rec.ParentComm),
		}
	}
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
				after := rec.FileChanged.After(started)
				x.FileChangedAfterStart = &after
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
	}
	return ev
}

// utf8 makes a kernel string one protobuf takes.
func utf8(s string) string { return strings.ToValidUTF8(s, "\uFFFD") }
