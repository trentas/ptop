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
)

// DefaultClasses is what --events is when it is not given.
const DefaultClasses = ClassSecurityCore + "," + ClassFailure

// KnownClasses lists the classes --events takes.
func KnownClasses() string { return ClassSecurityCore + ", " + ClassFailure }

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
		default:
			return out, fmt.Errorf("unknown event class %q (known: %s)", c, KnownClasses())
		}
	}
	return out, nil
}

const (
	core     = pb.NodeEventClass_NODE_EVENT_CLASS_SECURITY_CORE
	failures = pb.NodeEventClass_NODE_EVENT_CLASS_FAILURE
)

// kindInfo is one kind of event: its class, and the hook and the record it
// comes from. One with no record is a kind no ptop makes yet.
type kindInfo struct {
	kind  pb.NodeEventKind
	class pb.NodeEventClass
	hook  bpf.NodeHook
	rec   bpf.NodeKind
}

var kinds = []kindInfo{
	{pb.NodeEventKind_NODE_EVENT_KIND_EXEC, core, bpf.NodeHookExec, bpf.NodeExec},
	{pb.NodeEventKind_NODE_EVENT_KIND_CONNECT, core, bpf.NodeHookTCP, bpf.NodeConnect},
	{pb.NodeEventKind_NODE_EVENT_KIND_ACCEPT, core, bpf.NodeHookTCP, bpf.NodeAccept},
	{pb.NodeEventKind_NODE_EVENT_KIND_CRED_CHANGE, core, bpf.NodeHookCred, bpf.NodeCred},
	{pb.NodeEventKind_NODE_EVENT_KIND_EXIT, failures, bpf.NodeHookExit, bpf.NodeExit},
	{pb.NodeEventKind_NODE_EVENT_KIND_CLEAN_EXIT, failures, bpf.NodeHookExit, bpf.NodeExit},
	{pb.NodeEventKind_NODE_EVENT_KIND_SIGNAL, failures, bpf.NodeHookSignal, bpf.NodeSignal},
	{pb.NodeEventKind_NODE_EVENT_KIND_OOM_KILL, failures, bpf.NodeHookOOM, bpf.NodeOOM},
	{pb.NodeEventKind_NODE_EVENT_KIND_CONNECT_FAILURE, failures, bpf.NodeHookTCPFailures, bpf.NodeConnectFailure},
	{pb.NodeEventKind_NODE_EVENT_KIND_RESET, failures, bpf.NodeHookTCPFailures, bpf.NodeReset},
	{pb.NodeEventKind_NODE_EVENT_KIND_SOCK_ERROR, failures, bpf.NodeHookTCPFailures, bpf.NodeSockError},
	{pb.NodeEventKind_NODE_EVENT_KIND_DNS_FAILURE, failures, bpf.NodeHookDNS, bpf.NodeDNSFailure},
	{kind: pb.NodeEventKind_NODE_EVENT_KIND_SYSCALL_ERROR, class: failures},
	{kind: pb.NodeEventKind_NODE_EVENT_KIND_ACCEPT_OVERFLOW, class: failures},
	{kind: pb.NodeEventKind_NODE_EVENT_KIND_NODE_EVENT, class: failures},
	{kind: pb.NodeEventKind_NODE_EVENT_KIND_CONFIG_REPLACED, class: failures},
}

func kindOf(k pb.NodeEventKind) (kindInfo, bool) {
	i := slices.IndexFunc(kinds, func(i kindInfo) bool { return i.kind == k })
	if i < 0 {
		return kindInfo{}, false
	}
	return kinds[i], true
}

// kindsWhere lists the kinds a record or a hook makes.
func kindsWhere(ok func(kindInfo) bool) (out []pb.NodeEventKind) {
	for _, i := range kinds {
		if i.rec != 0 && ok(i) {
			out = append(out, i.kind)
		}
	}
	return out
}

func kindsOfHooks(hooks ...bpf.NodeHook) []pb.NodeEventKind {
	return kindsWhere(func(i kindInfo) bool { return slices.Contains(hooks, i.hook) })
}
