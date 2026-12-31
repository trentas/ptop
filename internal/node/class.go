package node

import (
	"fmt"
	"slices"
	"strings"

	"github.com/trentas/ptop/internal/bpf"
	pb "github.com/trentas/ptop/pkg/streampb"
)

// The classes --events takes. Each has a ring of its own.
const (
	ClassSecurityCore = "security-core"
	ClassFailure      = "failure"
	ClassSyscalls     = "syscall-errors"
	ClassDisks        = "disk-writes"
	// Not a class of events: the start of each new container, which ReadStartups has (#243).
	ClassStartups = "startups"
	// Nor this: who holds up whom, which ReadInterference has (#238).
	ClassInterference = "interference"
	// Nor this: who fetched a cloud identity's credentials, which ReadCredentialAccess has (#225).
	ClassCredentials = "credaccess"
)

// DefaultClasses is what --events is when it is not given. ClassSyscalls costs
// every syscall of the machine something, ClassInterference every switch of a thread, and
// ClassStartups the same for as long as a container is starting. ClassCredentials costs every
// open of a file and every send over TCP a little. They are asked for.
const DefaultClasses = ClassSecurityCore + "," + ClassFailure + "," + ClassDisks

// KnownClasses lists the classes --events takes.
func KnownClasses() string {
	return ClassSecurityCore + ", " + ClassFailure + ", " + ClassDisks + ", " + ClassSyscalls + ", " + ClassStartups + ", " + ClassInterference + ", " + ClassCredentials
}

// ParseClasses reads an --events list, and refuses one that names anything
// else, or nothing.
func ParseClasses(spec string) (bpf.NodeOptions, error) {
	var out bpf.NodeOptions
	for _, c := range strings.Split(spec, ",") {
		switch c = strings.TrimSpace(c); c {
		case ClassSecurityCore:
			out.Core = true
		case ClassFailure:
			out.Failures = true
		case ClassSyscalls:
			out.Syscalls = true
		case ClassDisks:
			out.Disk = true
		case ClassStartups:
			out.Startup = true
		case ClassInterference:
			out.Interference = true
		case ClassCredentials:
			out.Credentials = true
		default:
			return out, fmt.Errorf("unknown event class %q (known: %s)", c, KnownClasses())
		}
	}
	return out, nil
}

const (
	core     = pb.NodeEventClass_NODE_EVENT_CLASS_SECURITY_CORE
	failures = pb.NodeEventClass_NODE_EVENT_CLASS_FAILURE
	syscalls = pb.NodeEventClass_NODE_EVENT_CLASS_SYSCALL_ERROR
	disks    = pb.NodeEventClass_NODE_EVENT_CLASS_DISK_WRITE
)

// classNames are --events'.
var classNames = map[pb.NodeEventClass]string{core: ClassSecurityCore, failures: ClassFailure, syscalls: ClassSyscalls, disks: ClassDisks}

// allClasses in the order a summary has them. The disk writes are ReadDisks'.
var allClasses = []pb.NodeEventClass{core, failures, syscalls}

// classesOf are the classes of the kinds that ok takes.
func classesOf(ok func(pb.NodeEventKind) bool) (out []pb.NodeEventClass) {
	for _, i := range kinds {
		if ok(i.kind) && !slices.Contains(out, i.class) {
			out = append(out, i.class)
		}
	}
	return out
}

// kindInfo is one kind of event: its class, and the hook and the record it
// comes from. One with no record is a kind no ptop makes yet.
type kindInfo struct {
	kind  pb.NodeEventKind
	class pb.NodeEventClass
	hook  bpf.NodeHook
	rec   bpf.NodeKind
	host  bool // the machine's own: hostClasses has the hooks and the records
}

// made reports whether this ptop records the kind.
func (i kindInfo) made() bool { return i.rec != 0 || i.host }

// of reports whether a record of k is of the kind.
func (i kindInfo) of(k bpf.NodeKind) bool {
	_, host := hostOfKind(k)
	return i.made() && (i.host && host || !i.host && i.rec == k)
}

// from reports whether the kind comes from any of the hooks.
func (i kindInfo) from(hooks ...bpf.NodeHook) bool {
	if i.host {
		return slices.ContainsFunc(hooks, func(h bpf.NodeHook) bool { _, ok := hostOfHook(h); return ok })
	}
	return i.made() && slices.Contains(hooks, i.hook)
}

var kinds = []kindInfo{
	{pb.NodeEventKind_NODE_EVENT_KIND_EXEC, core, bpf.NodeHookExec, bpf.NodeExec, false},
	{pb.NodeEventKind_NODE_EVENT_KIND_CONNECT, core, bpf.NodeHookTCP, bpf.NodeConnect, false},
	{pb.NodeEventKind_NODE_EVENT_KIND_ACCEPT, core, bpf.NodeHookTCP, bpf.NodeAccept, false},
	{pb.NodeEventKind_NODE_EVENT_KIND_CRED_CHANGE, core, bpf.NodeHookCred, bpf.NodeCred, false},
	{pb.NodeEventKind_NODE_EVENT_KIND_EXIT, failures, bpf.NodeHookExit, bpf.NodeExit, false},
	{pb.NodeEventKind_NODE_EVENT_KIND_CLEAN_EXIT, failures, bpf.NodeHookExit, bpf.NodeExit, false},
	{pb.NodeEventKind_NODE_EVENT_KIND_SIGNAL, failures, bpf.NodeHookSignal, bpf.NodeSignal, false},
	{pb.NodeEventKind_NODE_EVENT_KIND_OOM_KILL, failures, bpf.NodeHookOOM, bpf.NodeOOM, false},
	{pb.NodeEventKind_NODE_EVENT_KIND_CONNECT_FAILURE, failures, bpf.NodeHookTCPFailures, bpf.NodeConnectFailure, false},
	{pb.NodeEventKind_NODE_EVENT_KIND_RESET, failures, bpf.NodeHookTCPFailures, bpf.NodeReset, false},
	{pb.NodeEventKind_NODE_EVENT_KIND_SOCK_ERROR, failures, bpf.NodeHookTCPFailures, bpf.NodeSockError, false},
	{pb.NodeEventKind_NODE_EVENT_KIND_DNS_FAILURE, failures, bpf.NodeHookDNS, bpf.NodeDNSFailure, false},
	{pb.NodeEventKind_NODE_EVENT_KIND_ACCEPT_OVERFLOW, failures, bpf.NodeHookOverflow, bpf.NodeAcceptOverflow, false},
	{pb.NodeEventKind_NODE_EVENT_KIND_HANDSHAKE_LATE, failures, bpf.NodeHookSynack, bpf.NodeHandshakeLate, false},
	{pb.NodeEventKind_NODE_EVENT_KIND_NO_LISTENER, failures, bpf.NodeHookNoListener, bpf.NodeNoListener, false},
	{pb.NodeEventKind_NODE_EVENT_KIND_PORTS_EXHAUSTED, failures, bpf.NodeHookTCPFailures, bpf.NodePortsExhausted, false},
	{pb.NodeEventKind_NODE_EVENT_KIND_CONNTRACK_FULL, failures, bpf.NodeHookConntrackFull, bpf.NodeConntrackFull, false},
	{pb.NodeEventKind_NODE_EVENT_KIND_FORK_REFUSED, failures, bpf.NodeHookForkRefused, bpf.NodeForkRefused, false},
	{pb.NodeEventKind_NODE_EVENT_KIND_FD_REFUSED, failures, bpf.NodeHookFDRefused, bpf.NodeFDRefused, false},
	{pb.NodeEventKind_NODE_EVENT_KIND_WRITE_REFUSED, failures, bpf.NodeHookWriteRefused, bpf.NodeWriteRefused, false},
	{packetDrop, failures, bpf.NodeHookDrops, bpf.NodePacketDrop, false},
	{packetFreed, failures, bpf.NodeHookDrops, bpf.NodePacketFreed, false},
	{kind: nodeEvent, class: failures, host: true},
	{pb.NodeEventKind_NODE_EVENT_KIND_CONFIG_REPLACED, failures, bpf.NodeHookConfig, bpf.NodeConfigReplaced, false},
	{pb.NodeEventKind_NODE_EVENT_KIND_SYSCALL_ERROR, syscalls, bpf.NodeHookSyscalls, bpf.NodeSyscallError, false},
	{diskWrite, disks, bpf.NodeHookDisk, bpf.NodeDiskWritten, false},
}

func kindOf(k pb.NodeEventKind) (kindInfo, bool) {
	i := slices.IndexFunc(kinds, func(i kindInfo) bool { return i.kind == k })
	if i < 0 {
		return kindInfo{}, false
	}
	return kinds[i], true
}

func kindsWhere(ok func(kindInfo) bool) (out []pb.NodeEventKind) {
	for _, i := range kinds {
		if ok(i) {
			out = append(out, i.kind)
		}
	}
	return out
}

func kindsOfHooks(hooks ...bpf.NodeHook) []pb.NodeEventKind {
	return kindsWhere(func(i kindInfo) bool { return i.from(hooks...) })
}
