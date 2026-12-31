package bpf

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/cilium/ebpf/btf"
)

// A probe can attach and still not see every call it is meant to count (#210).
// DepSurf (EuroSys '25) measured the kernel builds: 11% of functions are
// inlined at some call sites and not others, 12% have compiler clones
// (.isra.N, .constprop.N, .part.N), and 6% changed their signature between
// versions. A kprobe on the plain symbol attaches in every one of those cases.
// An inlined call site and a clone's callers never reach it, and a changed
// signature makes it read the wrong register. ptop reported each as `active`,
// and the calls it missed read as calls the target did not make.
//
// This file answers it from the running kernel, before anything attaches. The
// table below names each kernel function or event ptop hooks and the arguments
// its program reads. Three checks run against it:
//
//   - Signature. The function's prototype in the kernel's BTF, or the event's
//     (btf_trace_<event>), must have each argument the program reads, at that
//     position and of that kind. A mismatch refuses the attach point: a probe
//     reading the wrong register gives a wrong answer, where a refused one is
//     a gap the probe set names. No prototype at all refuses it too. pahole
//     leaves out of BTF a function whose parameters the compiler changed, so
//     its absence is itself a sign the arguments may not be where the program
//     reads them.
//   - Clones. A kprobe goes on the plain symbol. A .isra/.constprop/.part
//     clone of it in /proc/kallsyms is code some callers reach instead. The
//     probe is partial, and the clones are named. They are not attached: a
//     clone's parameters are what the compiler made of them, and BTF does not
//     describe them. A .cold part is not an entry point and does not count.
//   - Inlining. A call site inlined into its caller leaves no trace in
//     kallsyms or BTF. Only the kernel's DWARF records it, and a production
//     host does not ship it. So no kprobe's coverage can be proven here, and a
//     probe that counts through one is partial for that reason alone. A
//     function in BTF and absent from kallsyms was inlined at every call site,
//     which the attach error alone would not say.
//
// A tracepoint has none of the three: it is part of the code wherever the
// compiler put it, and its arguments come from its prototype. That is why
// network's error events moved off kprobes (#210), and why memory's kprobe,
// whose count nothing read since #205, is gone. What is left is network's byte
// lane on kernels before 6.4.

// AttachKind is how a program reaches the kernel code it hooks.
type AttachKind string

const (
	AttachKindKprobe AttachKind = "kprobe"
	// AttachKindKretprobe is at a function's return, SEC("kretprobe/<function>").
	AttachKindKretprobe AttachKind = "kretprobe"
	// AttachKindFentry and AttachKindFexit are trampolines at a function's entry
	// and return, SEC("fentry/<function>"). They see what a kprobe there would,
	// and miss what it would.
	AttachKindFentry AttachKind = "fentry"
	AttachKindFexit  AttachKind = "fexit"
	// AttachKindRawTP is a BTF-typed raw tracepoint, SEC("tp_btf/<event>").
	AttachKindRawTP AttachKind = "tp_btf"
	// AttachKindTracepoint is a tracepoint whose program reads the event's
	// record at fixed offsets, SEC("tracepoint/<group>/<event>"). Its layout
	// is checked (tplayout.go), not its prototype.
	AttachKindTracepoint AttachKind = "tracepoint"
)

// atFunction reports whether the kind hooks a kernel function, whose inlined
// call sites and clones it does not see.
func (k AttachKind) atFunction() bool {
	return k == AttachKindKprobe || k == AttachKindKretprobe || k == AttachKindFentry || k == AttachKindFexit
}

// argKind is what a program assumes an argument is.
type argKind uint8

const (
	// argSockPtr: a pointer to struct sock, the program's CO-RE reads start
	// there.
	argSockPtr argKind = iota + 1
	// argInt: an integer of at most 8 bytes, read as one.
	argInt
	// argReqSockPtr: a pointer to struct request_sock, a passive open's
	// request (#236).
	argReqSockPtr
	// argCredPtr: a pointer to struct cred (#214).
	argCredPtr
	// argTimexPtr: a pointer to struct __kernel_timex (#239).
	argTimexPtr
	// argCgroupPtr: a pointer to struct cgroup (#214).
	argCgroupPtr
	// argSkbPtr: a pointer to struct sk_buff (#236).
	argSkbPtr
	// argCharPtr: a kernel string.
	argCharPtr
	// argTaskPtr: a pointer to struct task_struct (#234).
	argTaskPtr
	// argSiginfoPtr: a pointer to struct kernel_siginfo, or 0 or 1 (#234).
	argSiginfoPtr
	// argMsghdrPtr: a pointer to struct msghdr (#237).
	argMsghdrPtr
	// argDentryPtr: a pointer to struct dentry (#245).
	argDentryPtr
	// argNetPtr: a pointer to struct net (#231).
	argNetPtr
	// argCSSSetPtr: a pointer to struct css_set (#231).
	argCSSSetPtr
	// argFolioPtr, argPagePtr and argMappingPtr: pointers to struct folio, struct page
	// and struct address_space (#240).
	argFolioPtr
	argPagePtr
	argMappingPtr
	// argFilePtr and argNameidataPtr: pointers to struct file and struct nameidata (#240).
	argFilePtr
	argNameidataPtr
	// argCfsRqPtr: a pointer to struct cfs_rq (#238).
	argCfsRqPtr
	// argRequestPtr and argQueuePtr: pointers to struct request and struct request_queue (#238).
	argRequestPtr
	argQueuePtr
)

// argStructs is the struct each pointer kind points to.
var argStructs = map[argKind]string{
	argSockPtr:    "sock",
	argReqSockPtr: "request_sock",
	argCredPtr:    "cred",
	argTimexPtr:   "__kernel_timex",
	argCgroupPtr:  "cgroup",
	argSkbPtr:     "sk_buff",
	argTaskPtr:    "task_struct",
	argSiginfoPtr: "kernel_siginfo",
	argMsghdrPtr:  "msghdr",
	argDentryPtr:  "dentry",

	argNetPtr:    "net",
	argCSSSetPtr: "css_set",
	argCfsRqPtr:  "cfs_rq",

	argRequestPtr: "request",
	argQueuePtr:   "request_queue",

	argFolioPtr:   "folio",
	argPagePtr:    "page",
	argMappingPtr: "address_space",

	argFilePtr:      "file",
	argNameidataPtr: "nameidata",
}

func (k argKind) String() string {
	if s, ok := argStructs[k]; ok {
		return "struct " + s + " *"
	}
	switch k {
	case argInt:
		return "an integer"
	case argCharPtr:
		return "a string"
	}
	return "?"
}

// argWant is one argument a program reads.
type argWant struct {
	// Index is the argument's position, from 0. For an event it does not count
	// the leading `void *__data` every btf_trace_<event> has.
	Index int
	Name  string
	Kind  argKind
	// Optional: a prototype without this argument is not a mismatch. The
	// program is told which it got (AttachVerdict.Has).
	Optional bool
}

// attachPoint is one kernel function or event a program hooks.
type attachPoint struct {
	Collector string // the subsystem, as --disable spells it
	Kind      AttachKind
	Name      string // the function, or the event without its group
	Group     string // an event's group ("tcp"); empty for a function
	Program   string // the program in the object
	// Module has the function where it is not built into the kernel. It can be loaded
	// after ptop starts.
	Module string
	// Lane says when the point is used, for --caps: "" for always.
	Lane string
	// Required: the probe fails without this point, rather than running with a
	// gap. Network's byte lane is; its error events are not.
	Required bool
	// Args are the arguments the program reads. Not the prototype: an argument
	// the program never reads may change without harm.
	Args []argWant
	// Instead is the event that kernels without this one have, whose program does the
	// same: a kernel has one of the two, and the other is no gap.
	Instead string
	// Or is the program for the prototype this event has on other kernels: a kernel has one
	// of the two, and the other program is no gap.
	Or string
}

// attachPoints is every kprobe, fentry, fexit and tp_btf program ptop attaches, with what it
// reads. TestAttachPointsMatchPrograms reads the .bpf.c sources back, so a new
// SEC("kprobe/…") or SEC("tp_btf/…") without a row here fails.
var attachPoints = []attachPoint{
	{Collector: "network", Kind: AttachKindRawTP, Group: "tcp", Name: "tcp_retransmit_skb", Program: "handle_tcp_retransmit",
		Args: []argWant{
			{Index: 0, Name: "sk", Kind: argSockPtr},
			{Index: 2, Name: "err", Kind: argInt, Optional: true},
		}},
	{Collector: "network", Kind: AttachKindRawTP, Group: "tcp", Name: "tcp_send_reset", Program: "handle_send_reset",
		Args: []argWant{
			{Index: 0, Name: "sk", Kind: argSockPtr},
			{Index: 2, Name: "reason", Kind: argInt, Optional: true},
		}},
	{Collector: "network", Kind: AttachKindRawTP, Group: "tcp", Name: "tcp_retransmit_synack", Program: "handle_synack_retransmit",
		Args: []argWant{
			{Index: 0, Name: "sk", Kind: argSockPtr},
			{Index: 1, Name: "req", Kind: argReqSockPtr},
		}},
	{Collector: "network", Kind: AttachKindKprobe, Name: "tcp_sendmsg", Program: "handle_tcp_sendmsg",
		Lane: netKprobeLaneName, Required: true,
		Args: []argWant{
			{Index: 0, Name: "sk", Kind: argSockPtr},
			{Index: 2, Name: "size", Kind: argInt},
		}},
	{Collector: "network", Kind: AttachKindKprobe, Name: "tcp_cleanup_rbuf", Program: "handle_tcp_cleanup_rbuf",
		Lane: netKprobeLaneName, Required: true,
		Args: []argWant{
			{Index: 0, Name: "sk", Kind: argSockPtr},
			{Index: 1, Name: "copied", Kind: argInt},
		}},
	{Collector: "drops", Kind: AttachKindRawTP, Group: "skb", Name: "kfree_skb", Program: "handle_drops", Required: true,
		Args: []argWant{{Index: 0, Name: "skb", Kind: argSkbPtr}, {Index: 2, Name: "reason", Kind: argInt}, {Index: 3, Name: "rx_sk", Kind: argSockPtr, Optional: true}}},
	{Collector: "drops", Kind: AttachKindKprobe, Name: "tcp_connect", Program: "handle_drops_connect",
		Args: []argWant{{Index: 0, Name: "sk", Kind: argSockPtr}}},
	{Collector: "drops", Kind: AttachKindKprobe, Name: "security_sock_graft", Program: "handle_drops_accept",
		Args: []argWant{{Index: 0, Name: "sk", Kind: argSockPtr}}},
	{Collector: "drops", Kind: AttachKindKprobe, Name: "inet_csk_listen_start", Program: "handle_drops_listen",
		Args: []argWant{{Index: 0, Name: "sk", Kind: argSockPtr}}},
	{Collector: "drops", Kind: AttachKindKretprobe, Name: "inet_csk_listen_start", Program: "handle_drops_listening"},
	{Collector: "drops", Kind: AttachKindKprobe, Name: "udp_lib_get_port", Program: "handle_drops_bind",
		Args: []argWant{{Index: 0, Name: "sk", Kind: argSockPtr}, {Index: 1, Name: "snum", Kind: argInt}}},
	{Collector: "drops", Kind: AttachKindKretprobe, Name: "udp_lib_get_port", Program: "handle_drops_bound"},
	{Collector: "dbclient", Kind: AttachKindKprobe, Name: "tcp_sendmsg", Program: "handle_db_send", Required: true,
		Args: []argWant{{Index: 0, Name: "sk", Kind: argSockPtr}, {Index: 1, Name: "msg", Kind: argMsghdrPtr}, {Index: 2, Name: "size", Kind: argInt}}},
	{Collector: "dbclient", Kind: AttachKindRawTP, Group: "tcp", Name: "tcp_rcv_space_adjust", Program: "handle_db_read", Required: true,
		Args: []argWant{{Index: 0, Name: "sk", Kind: argSockPtr}}},
	{Collector: "node", Kind: AttachKindKprobe, Name: "commit_creds", Program: "handle_node_cred",
		Lane: nodeLaneName,
		Args: []argWant{{Index: 0, Name: "new", Kind: argCredPtr}}},
	{Collector: "node", Kind: AttachKindRawTP, Group: "cgroup", Name: "cgroup_mkdir", Program: "handle_node_mkdir",
		Lane: nodeLaneName,
		Args: []argWant{
			{Index: 0, Name: "cgrp", Kind: argCgroupPtr},
			{Index: 1, Name: "path", Kind: argCharPtr},
		}},
	{Collector: "startup", Kind: AttachKindRawTP, Group: "cgroup", Name: "cgroup_mkdir", Program: "startup_container",
		Lane: nodeStartupLaneName,
		Args: []argWant{
			{Index: 0, Name: "cgrp", Kind: argCgroupPtr},
		}},
	{Collector: "node", Kind: AttachKindRawTP, Group: "signal", Name: "signal_generate", Program: "handle_node_signal",
		Lane: nodeLaneName,
		Args: []argWant{
			{Index: 0, Name: "sig", Kind: argInt},
			{Index: 1, Name: "info", Kind: argSiginfoPtr},
			{Index: 2, Name: "task", Kind: argTaskPtr},
			{Index: 4, Name: "result", Kind: argInt},
		}},
	{Collector: "node", Kind: AttachKindRawTP, Group: "sched", Name: "sched_process_hang", Program: "handle_node_hung_task",
		Lane: nodeLaneName,
		Args: []argWant{{Index: 0, Name: "tsk", Kind: argTaskPtr}}},
	{Collector: "node", Kind: AttachKindKprobe, Name: "do_settimeofday64", Program: "handle_node_clock_set", Lane: nodeLaneName},
	{Collector: "node", Kind: AttachKindKprobe, Name: "do_adjtimex", Program: "handle_node_clock_adjust", Lane: nodeLaneName,
		Args: []argWant{{Index: 0, Name: "txc", Kind: argTimexPtr}}},
	{Collector: "node", Kind: AttachKindKprobe, Name: "d_move", Program: "handle_node_config", Lane: nodeLaneName,
		Args: []argWant{{Index: 0, Name: "dentry", Kind: argDentryPtr}, {Index: 1, Name: "target", Kind: argDentryPtr}}},
	{Collector: "node", Kind: AttachKindKprobe, Name: "tcp_conn_request", Program: "handle_node_syn", Lane: nodeLaneName,
		Args: []argWant{{Index: 2, Name: "sk", Kind: argSockPtr}}},
	{Collector: "node", Kind: AttachKindKprobe, Name: "tcp_v4_syn_recv_sock", Program: "handle_node_ack", Lane: nodeLaneName,
		Args: []argWant{{Index: 0, Name: "sk", Kind: argSockPtr}}},
	{Collector: "node", Kind: AttachKindKprobe, Name: "tcp_v6_syn_recv_sock", Program: "handle_node_ack6", Lane: nodeLaneName,
		Args: []argWant{{Index: 0, Name: "sk", Kind: argSockPtr}, {Index: 1, Name: "skb", Kind: argSkbPtr}}},
	{Collector: "node", Kind: AttachKindKprobe, Name: "tcp_v4_send_reset", Program: "handle_node_refused", Lane: nodeLaneName,
		Args: []argWant{{Index: 0, Name: "sk", Kind: argSockPtr}, {Index: 1, Name: "skb", Kind: argSkbPtr}}},
	{Collector: "node", Kind: AttachKindKprobe, Name: "tcp_v6_send_reset", Program: "handle_node_refused6", Lane: nodeLaneName,
		Args: []argWant{{Index: 0, Name: "sk", Kind: argSockPtr}, {Index: 1, Name: "skb", Kind: argSkbPtr}}},
	{Collector: "node", Kind: AttachKindKprobe, Name: "early_drop", Module: "nf_conntrack", Program: "handle_node_conntrack_full", Lane: nodeLaneName,
		Args: []argWant{{Index: 0, Name: "net", Kind: argNetPtr}}},
	{Collector: "node", Kind: AttachKindFexit, Name: "pids_can_fork", Program: "handle_node_fork_refused", Lane: nodeLaneName,
		Args: []argWant{{Index: 0, Name: "task", Kind: argTaskPtr}, {Index: 1, Name: "cset", Kind: argCSSSetPtr}}},
	// The program reads the return value past three arguments: 5.10's has two.
	{Collector: "node", Kind: AttachKindFexit, Name: "alloc_fd", Program: "handle_node_fd_refused", Lane: nodeLaneName,
		Args: []argWant{{Index: 0, Name: "start", Kind: argInt}, {Index: 1, Name: "end", Kind: argInt}, {Index: 2, Name: "flags", Kind: argInt}}},
	// The programs read the return value, which is past the last argument.
	{Collector: "node", Kind: AttachKindFexit, Name: "vfs_write", Program: "handle_node_write", Lane: nodeLaneName,
		Args: []argWant{{Index: 0, Name: "file", Kind: argFilePtr}, {Index: 2, Name: "count", Kind: argInt}}},
	{Collector: "node", Kind: AttachKindFexit, Name: "vfs_writev", Program: "handle_node_writev", Lane: nodeLaneName,
		Args: []argWant{{Index: 0, Name: "file", Kind: argFilePtr}, {Index: 4, Name: "flags", Kind: argInt}}},
	{Collector: "node", Kind: AttachKindFexit, Name: "iter_file_splice_write", Program: "handle_node_splice", Lane: nodeLaneName,
		Args: []argWant{{Index: 1, Name: "out", Kind: argFilePtr}, {Index: 4, Name: "flags", Kind: argInt}}},
	{Collector: "node", Kind: AttachKindFexit, Name: "file_write_and_wait_range", Program: "handle_node_fsync", Lane: nodeLaneName,
		Args: []argWant{{Index: 0, Name: "file", Kind: argFilePtr}, {Index: 2, Name: "lend", Kind: argInt}}},
	{Collector: "node", Kind: AttachKindFexit, Name: "vfs_fallocate", Program: "handle_node_fallocate", Lane: nodeLaneName,
		Args: []argWant{{Index: 0, Name: "file", Kind: argFilePtr}, {Index: 3, Name: "len", Kind: argInt}}},
	{Collector: "node", Kind: AttachKindFexit, Name: "path_openat", Program: "handle_node_open", Lane: nodeLaneName,
		Args: []argWant{{Index: 0, Name: "nd", Kind: argNameidataPtr}, {Index: 2, Name: "flags", Kind: argInt}}},
	// One or the other: the event was renamed in 5.18.
	{Collector: "node", Kind: AttachKindRawTP, Group: "writeback", Name: "writeback_dirty_folio", Program: "handle_node_dirty_folio", Lane: nodeLaneName, Instead: "writeback_dirty_page",
		Args: []argWant{{Index: 0, Name: "folio", Kind: argFolioPtr}, {Index: 1, Name: "mapping", Kind: argMappingPtr}}},
	{Collector: "node", Kind: AttachKindRawTP, Group: "writeback", Name: "writeback_dirty_page", Program: "handle_node_dirty_page", Lane: nodeLaneName, Instead: "writeback_dirty_folio",
		Args: []argWant{{Index: 0, Name: "page", Kind: argPagePtr}, {Index: 1, Name: "mapping", Kind: argMappingPtr}}},
	{Collector: "node", Kind: AttachKindRawTP, Group: "skb", Name: "kfree_skb", Program: "handle_node_drop", Lane: nodeLaneName,
		Args: []argWant{{Index: 0, Name: "skb", Kind: argSkbPtr}, {Index: 2, Name: "reason", Kind: argInt}, {Index: 3, Name: "rx_sk", Kind: argSockPtr, Optional: true}}},
	{Collector: "node", Kind: AttachKindRawTP, Group: "sched", Name: "sched_switch", Program: "handle_node_runq", Lane: nodeInterferenceLaneName,
		Args: []argWant{{Index: 1, Name: "prev", Kind: argTaskPtr}, {Index: 2, Name: "next", Kind: argTaskPtr}}},
	{Collector: "node", Kind: AttachKindRawTP, Group: "sched", Name: "sched_migrate_task", Program: "handle_node_runq_move", Lane: nodeInterferenceLaneName,
		Args: []argWant{{Index: 0, Name: "p", Kind: argTaskPtr}}},
	{Collector: "node", Kind: AttachKindKprobe, Name: "unthrottle_cfs_rq", Program: "handle_node_unthrottle", Lane: nodeInterferenceLaneName,
		Args: []argWant{{Index: 0, Name: "cfs_rq", Kind: argCfsRqPtr}}},
	{Collector: "node", Kind: AttachKindRawTP, Group: "vmscan", Name: "mm_vmscan_direct_reclaim_begin", Program: "handle_node_reclaim_begin", Lane: nodeInterferenceLaneName},
	{Collector: "node", Kind: AttachKindRawTP, Group: "vmscan", Name: "mm_vmscan_direct_reclaim_end", Program: "handle_node_reclaim_end", Lane: nodeInterferenceLaneName},
	{Collector: "node", Kind: AttachKindRawTP, Group: "vmscan", Name: "mm_vmscan_memcg_reclaim_begin", Program: "handle_node_memcg_begin", Lane: nodeInterferenceLaneName},
	{Collector: "node", Kind: AttachKindRawTP, Group: "vmscan", Name: "mm_vmscan_memcg_reclaim_end", Program: "handle_node_memcg_end", Lane: nodeInterferenceLaneName},
	{Collector: "node", Kind: AttachKindRawTP, Group: "vmscan", Name: "mm_vmscan_kswapd_wake", Program: "handle_node_kswapd", Lane: nodeInterferenceLaneName},
	{Collector: "node", Kind: AttachKindRawTP, Group: "irq", Name: "softirq_entry", Program: "handle_node_softirq_entry", Lane: nodeInterferenceLaneName},
	{Collector: "node", Kind: AttachKindRawTP, Group: "irq", Name: "softirq_exit", Program: "handle_node_softirq_exit", Lane: nodeInterferenceLaneName,
		Args: []argWant{{Index: 0, Name: "vec_nr", Kind: argInt}}},
	// One or the other: the queue came first before 5.11.
	{Collector: "node", Kind: AttachKindRawTP, Group: "block", Name: "block_rq_issue", Program: "handle_node_block_issue", Lane: nodeInterferenceLaneName, Or: "handle_node_block_issue_queue",
		Args: []argWant{{Index: 0, Name: "rq", Kind: argRequestPtr}}},
	{Collector: "node", Kind: AttachKindRawTP, Group: "block", Name: "block_rq_issue", Program: "handle_node_block_issue_queue", Lane: nodeInterferenceLaneName, Or: "handle_node_block_issue",
		Args: []argWant{{Index: 0, Name: "q", Kind: argQueuePtr}, {Index: 1, Name: "rq", Kind: argRequestPtr}}},
	{Collector: "node", Kind: AttachKindRawTP, Group: "block", Name: "block_rq_complete", Program: "handle_node_block_complete", Lane: nodeInterferenceLaneName,
		Args: []argWant{{Index: 0, Name: "rq", Kind: argRequestPtr}, {Index: 2, Name: "nr_bytes", Kind: argInt}}},
	{Collector: "node", Kind: AttachKindFentry, Name: "tcp_sendmsg", Program: "handle_node_cred_send", Lane: nodeCredLaneName,
		Args: []argWant{{Index: 0, Name: "sk", Kind: argSockPtr}, {Index: 1, Name: "msg", Kind: argMsghdrPtr}}},
	// The program reads the return value, which is past the last argument.
	{Collector: "node", Kind: AttachKindFexit, Name: "path_openat", Program: "handle_node_cred_open", Lane: nodeCredLaneName,
		Args: []argWant{{Index: 0, Name: "nd", Kind: argNameidataPtr}, {Index: 2, Name: "flags", Kind: argInt}}},
	{Collector: "node", Kind: AttachKindFentry, Name: "udp_sendmsg", Program: "handle_node_dns_send", Lane: nodeLaneName, Args: udpMessageArgs},
	{Collector: "node", Kind: AttachKindFentry, Name: "udpv6_sendmsg", Program: "handle_node_dns_send6", Lane: nodeLaneName, Args: udpMessageArgs},
	{Collector: "node", Kind: AttachKindFexit, Name: "udp_recvmsg", Program: "handle_node_dns_recv", Lane: nodeLaneName, Args: udpMessageArgs},
	{Collector: "node", Kind: AttachKindFexit, Name: "udpv6_recvmsg", Program: "handle_node_dns_recv6", Lane: nodeLaneName, Args: udpMessageArgs},
}

var udpMessageArgs = []argWant{{Index: 0, Name: "sk", Kind: argSockPtr}, {Index: 1, Name: "msg", Kind: argMsghdrPtr}}

// netKprobeLaneName is when network's kprobes are used: kernels without the
// sock_{send,recv}_length tracepoints.
const netKprobeLaneName = "bytes, on kernels before 6.4"

// nodeLaneName is when the node programs are used.
const nodeLaneName = "--node"
const nodeStartupLaneName = "with --node --events startup"
const nodeInterferenceLaneName = "with --node --events interference"

// nodeCredLaneName is the credentials' (#225).
const nodeCredLaneName = "with --node --events credaccess"

// attachPointFor returns the table's row for a program.
func attachPointFor(program string) (attachPoint, bool) {
	for _, ap := range attachPoints {
		if ap.Program == program {
			return ap, true
		}
	}
	return attachPoint{}, false
}

// AttachVerdict is what the running kernel says about one attach point.
type AttachVerdict struct {
	Collector string
	Kind      AttachKind
	Name      string
	Group     string
	Lane      string
	Required  bool
	// Refused is why the point must not attach: no prototype, a prototype that
	// does not match what the program reads, or an event the kernel does not
	// have. Empty when it may.
	Refused string
	// Gaps are why an attached point would not see every call: its clones, and
	// for a kprobe the inlining no host can rule out. Empty for a tracepoint.
	Gaps []string
	// Clones are the .isra/.constprop/.part copies of a kprobe's function.
	Clones []string
	// Has names the optional arguments the prototype carries.
	Has map[string]bool
	// Relocated: a tracepoint whose program reads the record through CO-RE,
	// checked against the kernel's BTF rather than the event's format.
	Relocated bool
	// Absent: a tracepoint the kernel does not have, which its probe runs
	// without (an optional event, or a lane another stands in for).
	Absent bool
}

// Partial reports whether an attached point would miss calls.
func (v AttachVerdict) Partial() bool { return v.Refused == "" && len(v.Gaps) > 0 }

// Point names the attach point as the kernel does: tcp_sendmsg, or
// tcp:tcp_retransmit_skb for an event.
func (v AttachVerdict) Point() string {
	if v.Group != "" {
		return v.Group + ":" + v.Name
	}
	return v.Name
}

// kernelView is what the checks read: the kernel's BTF, and for kprobes the
// symbols /proc/kallsyms lists.
type kernelView struct {
	btf *btf.Spec
	// cache holds btf, parsed once. A collection loaded with it
	// (ebpf.CollectionOptions.Cache) relocates its CO-RE reads and finds its
	// tp_btf targets in the same parse, where a load without it would parse
	// the kernel's BTF again.
	cache *btf.Cache
	// syms holds, for each function name the table asks about, whether the
	// plain symbol is listed and which clones of it are. Nil when kallsyms
	// was not read.
	syms map[string]*symState
	// symsErr is why kallsyms could not be read.
	symsErr error
	// module reads a loaded module's BTF. Nil: none is.
	module func(name string) (*btf.Spec, error)
}

type symState struct {
	plain  bool
	clones []string
}

// cloneRE matches a compiler clone of a function: <name>.isra.N,
// <name>.constprop.N or <name>.part.N, possibly stacked (foo.constprop.0.isra.0)
// and possibly with a .cold part after, which is reported apart.
var cloneRE = regexp.MustCompile(`^(.+?)\.(?:isra|constprop|part)\.\d+(?:\.(?:isra|constprop|part)\.\d+)*(\.cold(?:\.\d+)?)?$`)

// readKallsyms collects, from a kallsyms listing, the plain symbol and the
// clones of each name in want. Only the kernel's own text counts: a module's
// symbol is listed with its module in brackets, and only t/T is code.
// Addresses are not read: an unprivileged reader sees zeros, and the names
// are all this needs.
func readKallsyms(r io.Reader, want map[string]bool) (map[string]*symState, error) {
	out := make(map[string]*symState, len(want))
	for name := range want {
		out[name] = &symState{}
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) != 3 && (len(f) != 4 || f[3] != "["+moduleOf(f[2])+"]") {
			continue // a module's, and no point's
		}
		if f[1] != "t" && f[1] != "T" {
			continue
		}
		name := f[2]
		if st, ok := out[name]; ok {
			st.plain = true
			continue
		}
		m := cloneRE.FindStringSubmatch(name)
		if m == nil || m[2] != "" { // not a clone, or a .cold part of one
			continue
		}
		if st, ok := out[m[1]]; ok && !slices.Contains(st.clones, name) {
			st.clones = append(st.clones, name)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	for _, st := range out {
		sort.Strings(st.clones)
	}
	return out, nil
}

// moduleOf is the module that has a function some point is at, where it is one.
func moduleOf(function string) string {
	for _, ap := range attachPoints {
		if ap.Kind.atFunction() && ap.Name == function {
			return ap.Module
		}
	}
	return ""
}

// kallsymsPath is read by the checks; a test points it elsewhere.
var kallsymsPath = "/proc/kallsyms"

// noSuchEvent is why a tp_btf program is refused where there is no event.
const noSuchEvent = "this kernel has no such event"

// loadKernelView reads the kernel's BTF and, when any point is a kprobe,
// /proc/kallsyms. BTF that cannot be loaded is an error: every check needs it.
// kallsyms that cannot be read is not: the kprobe checks then say so as a gap.
func loadKernelView(points []attachPoint) (kernelView, error) {
	cache := btf.NewCache()
	spec, err := cache.Kernel()
	if err != nil {
		return kernelView{}, fmt.Errorf("load the kernel's BTF: %w", err)
	}
	v := kernelView{btf: spec, cache: cache, module: cache.Module}
	v.readSyms(points)
	return v, nil
}

// readSyms reads /proc/kallsyms for the kprobes among points, once. A tracer
// reads it only when it is about to attach a kprobe: 11 MB of text on a 7.3
// kernel, and a tracer on tracepoints alone has no use for it.
func (v *kernelView) readSyms(points []attachPoint) {
	want := map[string]bool{}
	for _, ap := range points {
		if ap.Kind.atFunction() {
			want[ap.Name] = true
		}
	}
	if len(want) == 0 || v.syms != nil || v.symsErr != nil {
		return
	}
	f, err := os.Open(kallsymsPath)
	if err != nil {
		v.symsErr = err
		return
	}
	defer f.Close()
	v.syms, v.symsErr = readKallsyms(f, want)
}

// inliningGap is the reason every kprobe is partial, whatever else is true of
// it: the call sites the compiler inlined are not in anything a host keeps.
const inliningGap = "a call site inlined into its caller never reaches it, and no host without the kernel's DWARF can rule one out"

// check runs the three checks for one attach point.
func (v kernelView) check(ap attachPoint) AttachVerdict {
	out := AttachVerdict{Collector: ap.Collector, Kind: ap.Kind, Name: ap.Name, Group: ap.Group, Lane: ap.Lane,
		Required: ap.Required}
	params, why := v.prototype(ap)
	if why != "" {
		out.Refused = why
		return out
	}
	for _, a := range ap.Args {
		if a.Index >= len(params) {
			if a.Optional {
				continue
			}
			out.Refused = fmt.Sprintf("its prototype has %d argument(s), and the program reads %s as argument %d",
				len(params), a.Name, a.Index+1)
			return out
		}
		if !matches(params[a.Index].Type, a.Kind) {
			out.Refused = fmt.Sprintf("argument %d (%s) is %s, and the program reads it as %s",
				a.Index+1, paramName(params[a.Index]), typeString(params[a.Index].Type), a.Kind)
			return out
		}
		if a.Optional {
			if out.Has == nil {
				out.Has = map[string]bool{}
			}
			out.Has[a.Name] = true
		}
	}
	if !ap.Kind.atFunction() {
		return out
	}
	switch {
	case v.symsErr != nil:
		out.Gaps = append(out.Gaps, fmt.Sprintf("its clones could not be looked for (%v)", v.symsErr))
	case v.syms != nil:
		st := v.syms[ap.Name]
		if st == nil || !st.plain {
			out.Refused = "in the kernel's BTF and not in /proc/kallsyms: inlined at every call site, or renamed"
			if st != nil && len(st.clones) > 0 {
				out.Refused += fmt.Sprintf(" (the kernel has %s)", strings.Join(st.clones, ", "))
			}
			return out
		}
		if len(st.clones) > 0 {
			out.Clones = append([]string(nil), st.clones...)
			out.Gaps = append(out.Gaps, fmt.Sprintf("callers of %s never reach it", strings.Join(st.clones, ", ")))
		}
	}
	out.Gaps = append(out.Gaps, inliningGap)
	return out
}

// prototype returns the parameters of a function's or an event's prototype,
// or why there is none to check against.
func (v kernelView) prototype(ap attachPoint) ([]btf.FuncParam, string) {
	switch ap.Kind {
	case AttachKindKprobe, AttachKindKretprobe, AttachKindFentry, AttachKindFexit:
		types, err := v.btf.AnyTypesByName(ap.Name)
		if err != nil && !errors.Is(err, btf.ErrNotFound) {
			return nil, fmt.Sprintf("its prototype could not be read from the kernel's BTF: %v", err)
		}
		var protos []*btf.FuncProto
		for _, t := range types {
			if fn, ok := t.(*btf.Func); ok {
				if fp, ok := fn.Type.(*btf.FuncProto); ok {
					protos = append(protos, fp)
				}
			}
		}
		if len(protos) == 0 && ap.Module != "" {
			var fn *btf.Func
			switch mod, err := v.moduleTypes(ap.Module); {
			case errors.Is(err, os.ErrNotExist):
				return nil, ap.Module + notLoaded
			case err != nil:
				return nil, fmt.Sprintf("its prototype could not be read from the BTF of %s: %v", ap.Module, err)
			case mod.TypeByName(ap.Name, &fn) == nil:
				if fp, ok := fn.Type.(*btf.FuncProto); ok {
					protos = append(protos, fp)
				}
			}
		}
		switch {
		case len(protos) == 0:
			return nil, "no prototype in the kernel's BTF, so the arguments the program reads cannot be checked " +
				"(pahole leaves out a function whose parameters the compiler changed)"
		case len(protos) > 1 && !sameParams(protos):
			return nil, fmt.Sprintf("%d functions of that name in the kernel's BTF, with different prototypes", len(protos))
		}
		return protos[0].Params, ""
	case AttachKindRawTP:
		var td *btf.Typedef
		if err := v.btf.TypeByName("btf_trace_"+ap.Name, &td); err != nil {
			if errors.Is(err, btf.ErrNotFound) {
				return nil, noSuchEvent
			}
			return nil, fmt.Sprintf("its prototype could not be read from the kernel's BTF: %v", err)
		}
		ptr, ok := btf.UnderlyingType(td.Type).(*btf.Pointer)
		if !ok {
			return nil, "its btf_trace_ typedef is not a function pointer"
		}
		fp, ok := btf.UnderlyingType(ptr.Target).(*btf.FuncProto)
		if !ok || len(fp.Params) == 0 {
			return nil, "its btf_trace_ typedef is not a function pointer"
		}
		return fp.Params[1:], "" // past void *__data
	}
	return nil, "unknown attach kind " + string(ap.Kind)
}

// notLoaded is why a point in a module is refused before the module is there.
const notLoaded = " is not loaded"

func (v kernelView) moduleTypes(name string) (*btf.Spec, error) {
	if v.module == nil {
		return nil, os.ErrNotExist
	}
	return v.module(name)
}

// sameParams reports whether every prototype has the same parameter types:
// one function compiled into several units is the same function.
func sameParams(protos []*btf.FuncProto) bool {
	for _, p := range protos[1:] {
		if len(p.Params) != len(protos[0].Params) {
			return false
		}
		for i := range p.Params {
			if typeString(p.Params[i].Type) != typeString(protos[0].Params[i].Type) {
				return false
			}
		}
	}
	return true
}

func matches(t btf.Type, k argKind) bool {
	switch k {
	case argCharPtr:
		ptr, ok := btf.UnderlyingType(t).(*btf.Pointer)
		if !ok {
			return false
		}
		c, ok := btf.UnderlyingType(ptr.Target).(*btf.Int)
		return ok && c.Size == 1
	case argSockPtr, argReqSockPtr, argCredPtr, argTimexPtr, argCgroupPtr, argSkbPtr, argTaskPtr, argSiginfoPtr, argMsghdrPtr, argDentryPtr, argNetPtr, argCSSSetPtr, argFolioPtr, argPagePtr, argMappingPtr, argFilePtr, argNameidataPtr, argCfsRqPtr, argRequestPtr, argQueuePtr:
		want := argStructs[k]
		ptr, ok := btf.UnderlyingType(t).(*btf.Pointer)
		if !ok {
			return false
		}
		s, ok := btf.UnderlyingType(ptr.Target).(*btf.Struct)
		return ok && s.Name == want
	case argInt:
		switch u := btf.UnderlyingType(t).(type) {
		case *btf.Int:
			return u.Size <= 8
		case *btf.Enum:
			return u.Size <= 8
		}
	}
	return false
}

func paramName(p btf.FuncParam) string {
	if p.Name == "" {
		return "unnamed"
	}
	return p.Name
}

// typeString spells a parameter's type as C would, near enough for a message.
func typeString(t btf.Type) string {
	switch u := t.(type) {
	case *btf.Pointer:
		return typeString(u.Target) + " *"
	case *btf.Const:
		return "const " + typeString(u.Type)
	case *btf.Volatile:
		return "volatile " + typeString(u.Type)
	case *btf.Struct:
		return "struct " + u.Name
	case *btf.Union:
		return "union " + u.Name
	case *btf.Enum:
		return "enum " + u.Name
	case *btf.Void:
		return "void"
	case nil:
		return "?"
	}
	if n := t.TypeName(); n != "" {
		return n
	}
	return fmt.Sprintf("%T", t)
}

// AttachOutlook is the attach-point check as --caps reports it (#210): every
// point ptop has, checked against the running kernel before a target is
// chosen, so an operator learns which probes will be partial here and why.
type AttachOutlook struct {
	Verdicts []AttachVerdict
	// NetKprobeLane: the kernel has no sock_{send,recv}_length events, or
	// their layout is refused, so the network probe counts bytes at its
	// kprobes.
	NetKprobeLane bool
	// Err is why nothing could be checked: the kernel's BTF did not load.
	Err string
	// TracepointsErr is why no tracepoint's layout was checked: tracefs could
	// not be read. Every tracepoint collector is blocked then anyway.
	TracepointsErr string
}

// MeasureAttachPoints checks every attach point against the running kernel:
// each kprobe and tp_btf point in the table, and the layout every tracepoint
// program reads.
func MeasureAttachPoints() *AttachOutlook {
	v, err := loadKernelView(attachPoints)
	if err != nil {
		return &AttachOutlook{Err: err.Error()}
	}
	return v.outlook(tracepointObjects(), readTracepointFormat)
}

// outlook judges every attach point and tracepoint program against one
// kernel: its BTF and kallsyms in v, its tracepoint formats through format.
// MeasureAttachPoints hands it the running kernel; the DepSurf test hands it
// kernels described by the dataset (testdata/depsurf).
func (v kernelView) outlook(objs []tpObject, format func(group, event string) (map[string]tpField, error)) *AttachOutlook {
	out := &AttachOutlook{NetKprobeLane: !v.hasEvents("sock_send_length", "sock_recv_length")}
	for _, ap := range attachPoints {
		verdict := v.check(ap)
		if ap.Instead != "" && !v.hasEvents(ap.Name) && v.hasEvents(ap.Instead) {
			verdict.Refused, verdict.Absent = "", true
		}
		if other, ok := attachPointFor(ap.Or); ok && verdict.Refused != "" && v.check(other).Refused == "" {
			verdict.Refused, verdict.Absent = "", true
		}
		out.Verdicts = append(out.Verdicts, verdict)
	}
	tps, errText := measureTracepoints(objs, v.btf, format)
	out.TracepointsErr = errText
	for _, tp := range tps {
		if tp.Lane == netTracepointLaneName && tp.Refused != "" {
			out.NetKprobeLane = true
		}
	}
	out.Verdicts = append(out.Verdicts, tps...)
	return out
}

// hasEvents reports whether the kernel's BTF has every named event, which is
// whether the kernel has it: a tracepoint is declared with its prototype.
func (v kernelView) hasEvents(events ...string) bool {
	for _, ev := range events {
		var td *btf.Typedef
		if v.btf.TypeByName("btf_trace_"+ev, &td) != nil {
			return false
		}
	}
	return true
}

// Used reports whether a point is used on this kernel: the kprobe byte lane
// only where the tracepoints it stands in for are missing or refused, and the
// tracepoints only where they are not. A refused tracepoint counts as used,
// so its refusal is reported.
func (a *AttachOutlook) Used(v AttachVerdict) bool {
	switch {
	case v.Absent:
		return false
	case v.Lane == netKprobeLaneName:
		return a.NetKprobeLane
	case v.Lane == netTracepointLaneName:
		return !a.NetKprobeLane || v.Refused != ""
	}
	return true
}

// coverage is what the points a collector uses here say about it: a blocker
// when a point it needs is refused, else the gaps that make it partial.
func (a *AttachOutlook) coverage(collector string) (blocker string, gaps []string) {
	if a == nil || a.Err != "" {
		return "", nil
	}
	for _, v := range a.Verdicts {
		if v.Collector != collector || !a.Used(v) {
			continue
		}
		switch {
		case v.Refused != "" && v.Required:
			return fmt.Sprintf("%s %s refused: %s", v.Kind, v.Point(), v.Refused), nil
		case v.Refused != "":
			gaps = append(gaps, fmt.Sprintf("%s not attached: %s", v.Point(), v.Refused))
		default:
			for _, g := range v.Gaps {
				gaps = append(gaps, v.Point()+": "+g)
			}
		}
	}
	return "", gaps
}
