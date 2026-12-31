// SPDX-License-Identifier: GPL-2.0
// Node mode: what every process on the machine executed, connected to,
// accepted, and changed its credentials to (the security core, #214), and what
// failed: exits, signals, OOM kills, connections (the failure class, #234), and
// the machine's own disks, filesystems and processors (#239).
//
// No target filter: every task is the target, and each record carries the
// cgroup id that says whose it is. So each hook is one that fires rarely:
//
//   sched_process_exec      one a program start
//   inet_sock_set_state     a TCP transition; two of them are kept
//   commit_creds            an exec or a set*id call; a change is kept
//   cgroup_mkdir            one a container start, so that userspace knows a
//                           cgroup's path before anything runs in it, and
//                           still does when the container is gone
//   sched_process_exit      one a thread's end; the process's last is kept
//   signal_generate         one a signal; a closed set of them is kept
//   mark_victim             one an OOM kill
//   block_rq_error          one a request a disk failed
//   ext4_error              one an error ext4 found in a filesystem
//   sched_process_hang      one a task the hung-task detector reports
//   mce_record              one a machine check
//   do_settimeofday64,
//   do_adjtimex             one a call that sets the clock; the ones that read
//                           it, or change its pace, end at their mode
//   d_move                  one a rename; the ones that put a new payload in a
//                           volume of the kubelet's are kept
//
// A failure that can repeat fast is not a record: it is counted in a hash, by
// interval, and ptop reads the counts.
//
// Nothing here is on the path of a syscall, a packet or a context switch.

#include <linux/bpf.h>
#include <linux/ptrace.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include "nodecost.bpf.h"

char LICENSE[] SEC("license") = "GPL";

// Mirrored in internal/bpf/node_spec.go.
#define NODE_EXEC    1
#define NODE_CONNECT 2
#define NODE_ACCEPT  3
#define NODE_CRED    4
#define NODE_MKDIR   5
#define NODE_EXIT    6
#define NODE_SIGNAL  7
#define NODE_OOM     8
#define NODE_CONNECT_FAILURE 9
#define NODE_RESET           10
#define NODE_SOCK_ERROR      11
// The machine's own (#239).
#define NODE_BLOCK_ERROR     12
#define NODE_FS_ERROR        13
#define NODE_HUNG_TASK       14
#define NODE_MACHINE_CHECK   15
#define NODE_CLOCK_SET       16
#define NODE_CONFIG_REPLACED 17
// 18 to 20 are ptop's own (node_spec.go).
#define NODE_ACCEPT_OVERFLOW 21
#define NODE_HANDSHAKE_LATE  22
#define NODE_NO_LISTENER     23
// What the kernel refused at a ceiling (#231), only ever counted.
#define NODE_PORTS_EXHAUSTED 24
#define NODE_CONNTRACK_FULL  25
#define NODE_FORK_REFUSED    26
#define NODE_FD_REFUSED      27
#define NODE_WRITE_REFUSED   28 // for a full device or quota (#240)
#define NODE_KINDS           29

#define NODE_F_TTY        (1u << 0) // the process has a controlling terminal
#define NODE_F_UNLINKED   (1u << 1) // the executed file has no name left (memfd, deleted)
#define NODE_F_PATH_CUT   (1u << 2) // the path did not fit
#define NODE_F_CHILD_NS   (1u << 3) // cred: in a user namespace below the host's
#define NODE_F_OOM        (1u << 4) // exit: the OOM killer had chosen it
#define NODE_F_VICTIM     (1u << 5) // oom: the cgroup is the victim's, read at its SIGKILL
#define NODE_F_COMPOSITION (1u << 6) // oom: v and w hold the victim's memory (6.9+)

#define AF_INET  2
#define AF_INET6 10
#define IPPROTO_TCP 6
#define TCP_ESTABLISHED 1
#define TCP_SYN_SENT    2
#define TCP_SYN_RECV    3
#define TCP_CLOSE       7

#define EAGAIN     11
#define EMFILE     24
#define EPIPE      32
#define ECONNRESET 104

#define SIGKILL 9
#define SI_KERNEL 0x80
#define SIGNAL_GROUP_EXIT 0x4

#define PATH_LEN 512

struct task_struct___ptop;
struct pid_namespace___ptop {
    struct task_struct___ptop *child_reaper;
    unsigned int level;
} __attribute__((preserve_access_index));
struct upid___ptop {
    int nr;
    struct pid_namespace___ptop *ns;
} __attribute__((preserve_access_index));
struct pid___ptop {
    unsigned int level;
    struct upid___ptop numbers[1];
} __attribute__((preserve_access_index));
struct tty_struct___ptop;
struct mm_struct___ptop;
typedef struct { int counter; } atomic_t___ptop;
struct signal_struct___ptop {
    struct tty_struct___ptop *tty;
    atomic_t___ptop live;
    unsigned int flags;
    int group_exit_code;
    struct mm_struct___ptop *oom_mm;
} __attribute__((preserve_access_index));
struct user_namespace___ptop { int level; } __attribute__((preserve_access_index));
typedef struct { __u32 val; } kuid_t___ptop;

struct kernel_caps___ptop { __u64 val; } __attribute__((preserve_access_index));
struct cred___ptop {
    kuid_t___ptop uid;
    kuid_t___ptop euid;
    struct kernel_caps___ptop cap_effective;
    struct user_namespace___ptop *user_ns;
} __attribute__((preserve_access_index));
struct timespec64___ptop {
    long long tv_sec;
    long tv_nsec;
} __attribute__((preserve_access_index));
// An inode's ctime has been three shapes: i_ctime, __i_ctime (6.6), and two
// integers (6.11).
struct inode___ctime1 { struct timespec64___ptop i_ctime; } __attribute__((preserve_access_index));
struct inode___ctime2 { struct timespec64___ptop __i_ctime; } __attribute__((preserve_access_index));
// Since 6.13 the nanoseconds carry a flag of the kernel's own in bit 31 (the
// time was read, so the next change must be told from it). Left in, it moves
// the time 2.1 seconds on, past the start of a container that is younger.
#define CTIME_QUERIED (1u << 31)
struct inode___ctime3 { long long i_ctime_sec; __u32 i_ctime_nsec; } __attribute__((preserve_access_index));
struct inode___ptop { unsigned int i_nlink; } __attribute__((preserve_access_index));
struct file___ptop { struct inode___ptop *f_inode; } __attribute__((preserve_access_index));
struct mm_struct___ptop { struct file___ptop *exe_file; } __attribute__((preserve_access_index));
struct css_set___ptop { struct cgroup___ptop *dfl_cgrp; } __attribute__((preserve_access_index));
struct task_struct___ptop {
    int pid;
    int tgid;
    int exit_code;
    struct css_set___ptop *cgroups;
    char comm[16];
    __u64 start_boottime;
    struct task_struct___ptop *real_parent;
    struct task_struct___ptop *group_leader;
    struct signal_struct___ptop *signal;
    struct pid___ptop *thread_pid;
    struct mm_struct___ptop *mm;
    const struct cred___ptop *cred;
    unsigned int flags;
    const struct cred___ptop *real_cred;
} __attribute__((preserve_access_index));

struct kernfs_node___ptop { __u64 id; } __attribute__((preserve_access_index));
struct cgroup_root___ptop { int hierarchy_id; } __attribute__((preserve_access_index));
struct cgroup___ptop {
    struct kernfs_node___ptop *kn;
    struct cgroup_root___ptop *root;
} __attribute__((preserve_access_index));
// A socket's cgroup: a pointer since 5.15, and before it a word that holds
// either that pointer or, with bit 0 set, the v1 controllers' ids.
struct sock_cgroup_data___ptr { struct cgroup___ptop *cgroup; } __attribute__((preserve_access_index));
struct sock_cgroup_data___val { __u64 val; } __attribute__((preserve_access_index));
struct sock___cgptr { struct sock_cgroup_data___ptr sk_cgrp_data; } __attribute__((preserve_access_index));
struct sock___cgval { struct sock_cgroup_data___val sk_cgrp_data; } __attribute__((preserve_access_index));

struct node_event {
    __u64 ts;        // CLOCK_BOOTTIME
    __u64 cgroup_id;
    __u32 kind;
    __u32 pid;       // tgid, in the initial pid namespace; 0: no process (accept)
    __u32 ppid;
    __u32 uid;
    char  comm[16];
    char  pcomm[16];
    // exec: ctime ns, the pid namespace's start; cred: caps before, after;
    // exit: the process's start; signal: the sender's cgroup; oom: anon, file,
    // shmem and virtual memory, KiB; config: the filesystem's device
    __u64 v[4];
    // exec: pid in its namespace, the namespace's level; cred: uid, euid
    // before, after; net: family, sport, dport; exit: wait()'s status, pid in
    // its namespace, the namespace's level; signal: number, si_code, result,
    // the sender's pid (pcomm is its name); oom: page tables KiB, score adj;
    // hung task: the thread's id (pcomm is its name)
    __u32 w[4];
    __u8  saddr[16];
    __u8  daddr[16];
    __u32 flags;
    __u32 path_len;  // with the NUL; 0: none
    // The records without a path end here.
    char  path[PATH_LEN];
};
#define NODE_FIXED __builtin_offsetof(struct node_event, path)

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 4 * 1024 * 1024);
} node_events SEC(".maps");

// Records the ring had no room for, by kind.
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, NODE_KINDS);
    __type(key, __u32);
    __type(value, __u64);
} node_lost SEC(".maps");

// A failure that can repeat is counted here, by the interval it fell in. ptop
// takes the intervals that have ended, and reads the open one for a dump. Full,
// the hash refuses a new key, and the failure counts in node_lost.
struct agg_key {
    __u64 slot; // CLOCK_BOOTTIME / agg_interval_ns
    __u64 cgroup_id;
    __u32 kind;
    // exit: 0; signal: number; connections: errno; block and filesystem errors:
    // the device's number; machine checks: the CPU
    __u32 a;
    // signal: si_code; connections: PHASE_*; block errors: errno;
    // machine checks: the bank; a listener's: 1 once the client had answered;
    // no listener: where the client is, and a: the network namespace, as of a full
    // conntrack table; a refused fork: a and b are the cgroup at its limit; a refused
    // write: the errno, and a: the filesystem's device
    __u32 b;
    // signal: result; block errors: the operation's letter; machine checks: 1
    // for one that was not corrected; a refused write: REFUSED_*, the call
    __u32 c;
    __u32 family; // of the peer; 0: none
    __u32 port;   // the peer's, in the handshake: later it may be a client's own.
                  // A listener's own, whose peers have no row: a flood is one each
    __u8  peer[16];       // of a refused fork, descriptor or write: the process's name
};
struct agg_val {
    __u64 count;
    __u64 first;
    __u64 last;
};
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16384);
    __type(key, struct agg_key);
    __type(value, struct agg_val);
} node_agg SEC(".maps");

const volatile __u64 agg_interval_ns = 10000000000ULL;

// Which classes the TCP hook feeds. The others have hooks of their own, which
// are off when nobody wants them.
#define TCP_CORE     1
#define TCP_FAILURES 2
volatile __u32 tcp_wants = TCP_CORE | TCP_FAILURES;

static __always_inline void lost(__u32 kind)
{
    __u64 *n = bpf_map_lookup_elem(&node_lost, &kind);
    if (n)
        __sync_fetch_and_add(n, 1);
}

// count adds a failure to its interval's row. A row is created at zero and then
// added to, so two CPUs that make it at once lose nothing (#251).
static __always_inline int count_in(void *rows, struct agg_key *k)
{
    __u64 now = bpf_ktime_get_boot_ns();
    k->slot = now / agg_interval_ns;
    struct agg_val *v = bpf_map_lookup_elem(rows, k);
    if (!v) {
        struct agg_val zero = { .first = now, .last = now };
        bpf_map_update_elem(rows, k, &zero, BPF_NOEXIST);
        v = bpf_map_lookup_elem(rows, k);
        if (!v)
            return 0;
    }
    __sync_fetch_and_add(&v->count, 1);
    if (now < v->first)
        v->first = now;
    if (now > v->last)
        v->last = now;
    return 1;
}

static __always_inline void count(struct agg_key *k)
{
    if (!count_in(&node_agg, k))
        lost(k->kind);
}

// A record wakes ptop's reader only past wake_bytes of the ring, at most once a
// millisecond; short of it the reader's poll finds it. The wakeup runs on the
// thread that made the record, and one a record was most of what a connection
// paid (tls.bpf.c has the same rule).
const volatile __u64 wake_bytes = 1 << 20;
#define WAKE_EVERY_NS 1000000ULL

// When a record last forced a wakeup. Racy across CPUs, which costs at most
// one wakeup more.
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} node_woken SEC(".maps");

static __always_inline void submit(struct node_event *e)
{
    __u64 wake = BPF_RB_NO_WAKEUP;
    if (bpf_ringbuf_query(&node_events, BPF_RB_AVAIL_DATA) >= wake_bytes) {
        __u32 zero = 0;
        __u64 now = bpf_ktime_get_ns(), *last = bpf_map_lookup_elem(&node_woken, &zero);
        if (last && now - *last >= WAKE_EVERY_NS) {
            *last = now;
            wake = BPF_RB_FORCE_WAKEUP;
        }
    }
    bpf_ringbuf_submit(e, wake);
}

// begin fills what every record made in the acting task's context has.
static __always_inline void begin(struct node_event *e, __u32 kind)
{
    __builtin_memset(e, 0, NODE_FIXED);
    e->ts   = bpf_ktime_get_boot_ns();
    e->kind = kind;
}

static __always_inline void by_current(struct node_event *e)
{
    struct task_struct___ptop *task = (void *)bpf_get_current_task();
    e->cgroup_id = bpf_get_current_cgroup_id();
    e->pid       = bpf_get_current_pid_tgid() >> 32;
    e->uid       = (__u32)bpf_get_current_uid_gid();
    bpf_get_current_comm(e->comm, sizeof(e->comm));
    e->ppid = BPF_CORE_READ(task, real_parent, tgid);
    BPF_CORE_READ_STR_INTO(&e->pcomm, task, real_parent, group_leader, comm);
}

static __always_inline __u64 task_cgroup_id(const struct task_struct___ptop *task)
{
    return BPF_CORE_READ(task, cgroups, dfl_cgrp, kn, id);
}

// own_pid is the pid a process has in its own pid namespace, and how deep that
// namespace is. level is 0 in the host's.
static __always_inline struct upid___ptop *own_pid(const struct task_struct___ptop *task, __u32 *level)
{
    struct pid___ptop *pid = BPF_CORE_READ(task, thread_pid);
    *level = BPF_CORE_READ(pid, level);
    if (*level == 0 || *level > 32)
        return 0;
    return (void *)pid + bpf_core_field_offset(pid->numbers) + *level * bpf_core_type_size(struct upid___ptop);
}

struct sched_process_exec_args {
    unsigned long long _pad;
    unsigned int filename; // __data_loc
    int _pid;
    int _old_pid;
};

static __always_inline int node_exec(struct sched_process_exec_args *ctx)
{
    struct node_event *e = bpf_ringbuf_reserve(&node_events, sizeof(*e), 0);
    if (!e) {
        lost(NODE_EXEC);
        return 0;
    }
    begin(e, NODE_EXEC);
    by_current(e);

    struct task_struct___ptop *task = (void *)bpf_get_current_task();
    if (BPF_CORE_READ(task, signal, tty))
        e->flags |= NODE_F_TTY;

    // The process in its own pid namespace, and when that namespace's init
    // started: a container's start, and the entrypoint is its pid 1.
    __u32 level;
    struct upid___ptop *up = own_pid(task, &level);
    if (up) {
        e->w[0] = BPF_CORE_READ(up, nr);
        e->w[1] = level;
        e->v[1] = BPF_CORE_READ(up, ns, child_reaper, start_boottime);
    }

    struct inode___ptop *inode = BPF_CORE_READ(task, mm, exe_file, f_inode);
    if (inode) {
        if (BPF_CORE_READ(inode, i_nlink) == 0)
            e->flags |= NODE_F_UNLINKED;
        struct inode___ctime1 *i1 = (void *)inode;
        struct inode___ctime2 *i2 = (void *)inode;
        struct inode___ctime3 *i3 = (void *)inode;
        if (bpf_core_field_exists(i3->i_ctime_sec))
            e->v[0] = BPF_CORE_READ(i3, i_ctime_sec) * 1000000000ULL + (BPF_CORE_READ(i3, i_ctime_nsec) & ~CTIME_QUERIED);
        else if (bpf_core_field_exists(i2->__i_ctime))
            e->v[0] = BPF_CORE_READ(i2, __i_ctime.tv_sec) * 1000000000ULL + BPF_CORE_READ(i2, __i_ctime.tv_nsec);
        else
            e->v[0] = BPF_CORE_READ(i1, i_ctime.tv_sec) * 1000000000ULL + BPF_CORE_READ(i1, i_ctime.tv_nsec);
    }

    long n = bpf_probe_read_kernel_str(e->path, sizeof(e->path), (void *)ctx + (ctx->filename & 0xffff));
    e->path_len = n > 0 ? n : 0;
    if (n == sizeof(e->path))
        e->flags |= NODE_F_PATH_CUT;
    submit(e);
    return 0;
}

SEC("tracepoint/sched/sched_process_exec")
int handle_node_exec(struct sched_process_exec_args *ctx)
{
    __u64 t0 = cost_begin(NODE_EXEC);
    node_exec(ctx);
    cost_end(NODE_EXEC, t0);
    return 0;
}

// sock/inet_sock_set_state, checked against the running kernel's format
// (tplayout.go).
struct sock_set_state_args {
    unsigned long long _pad;
    const void *skaddr;
    int oldstate;
    int newstate;
    __u16 sport;
    __u16 dport;
    __u16 family;
    __u16 protocol;
    __u8  saddr[4];
    __u8  daddr[4];
    __u8  saddr_v6[16];
    __u8  daddr_v6[16];
};

static __always_inline __u64 sock_cgroup_id(const void *sk)
{
    struct cgroup___ptop *cg;
    const struct sock___cgptr *p = sk;
    if (bpf_core_field_exists(struct sock_cgroup_data___ptr, cgroup)) {
        cg = BPF_CORE_READ(p, sk_cgrp_data.cgroup);
    } else {
        const struct sock___cgval *v = sk;
        __u64 val = BPF_CORE_READ(v, sk_cgrp_data.val);
        if (val & 1)
            return 0;
        cg = (void *)val;
    }
    return BPF_CORE_READ(cg, kn, id);
}

struct sock___err { int sk_err; void *sk_socket; } __attribute__((preserve_access_index));

// PHASE_* is where in a connection's life it failed. Of an established one a reset alone
// is told apart: by whether no byte had moved for IDLE_FLOOR_NS.
#define PHASE_ESTABLISHED 0
#define PHASE_HANDSHAKE   1
#define PHASE_AFTER_IDLE  2
#define PHASE_NOT_KNOWN   3

#define IDLE_FLOOR_NS 1000000000ULL // the network collector's
volatile __u64 tick_ns; // a jiffy: no program can read CONFIG_HZ

struct inet_connection_sock___idle {
    struct { __u32 lrcvtime; } icsk_ack;
} __attribute__((preserve_access_index));
struct tcp_sock___idle {
    __u32 snd_una, snd_nxt;
    __u32 lsndtime, rcv_tstamp; // the last data sent, and the last ACK that came: jiffies
    __u64 first_tx_mstamp;      // when what is not acknowledged began to be sent, in us
} __attribute__((preserve_access_index));

// reset_phase tells the silence before a reset by what the socket keeps. packets_out is 0
// by now, and the sequence numbers are as they were. Where a send was not acknowledged the
// silence is what that send ended. Else it goes on until now. A send that was
// acknowledged, and a reset soon after: the silence before that send is known only up to
// the last byte received, and other sends may have been in it.
static __always_inline __u32 reset_phase(const void *sk)
{
    const struct tcp_sock___idle *tp = sk;
    __u32 now = (__u32)bpf_jiffies64(), received = now - BPF_CORE_READ((const struct inet_connection_sock___idle *)sk, icsk_ack.lrcvtime);
    __u32 sent = now - BPF_CORE_READ(tp, lsndtime), acked = now - BPF_CORE_READ(tp, rcv_tstamp);
    if (!tick_ns)
        return PHASE_NOT_KNOWN;
    __u64 floor = IDLE_FLOOR_NS;
    if (BPF_CORE_READ(tp, snd_una) != BPF_CORE_READ(tp, snd_nxt)) {
        __u64 sending = bpf_ktime_get_ns() - BPF_CORE_READ(tp, first_tx_mstamp) * 1000;
        return (acked < received ? acked : received) * tick_ns >= floor + sending ? PHASE_AFTER_IDLE : PHASE_ESTABLISHED;
    }
    if ((sent < received ? sent : received) * tick_ns >= floor)
        return PHASE_AFTER_IDLE;
    return received > sent && (received - sent) * tick_ns >= floor ? PHASE_NOT_KNOWN : PHASE_ESTABLISHED;
}

struct node_clock { __u64 ns, jiffies, tick_ns; };
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct node_clock);
} node_clock SEC(".maps");

// Run by the loader before anything is attached.
SEC("socket")
int read_node_clock(void *ctx)
{
    __u32 zero = 0;
    struct node_clock *c = bpf_map_lookup_elem(&node_clock, &zero);
    if (c) {
        c->jiffies = bpf_jiffies64();
        c->ns = bpf_ktime_get_ns();
    }
    return 0;
}

// A connection that ended in failure: the kernel leaves the reason in the
// socket before it moves it to CLOSE, in any context (#236).
static __always_inline int tcp_failure(struct sock_set_state_args *ctx)
{
    struct agg_key k = {};
    const struct sock___err *sk = ctx->skaddr; // outside the macro, which would relocate ctx too
    // connect() moves the socket to SYN_SENT and only then looks for a local port.
    // With none it goes back, and the kernel leaves no errno in it (#231).
    if (ctx->oldstate == TCP_SYN_SENT && !ctx->sport) {
        k.kind = NODE_PORTS_EXHAUSTED;
        goto counted;
    }
    k.a = BPF_CORE_READ(sk, sk_err);
    k.b = ctx->oldstate == TCP_SYN_SENT || ctx->oldstate == TCP_SYN_RECV;
    if (ctx->oldstate == TCP_SYN_SENT)
        k.kind = NODE_CONNECT_FAILURE; // no errno: given up by who opened it
    else if (k.a == 0 || !BPF_CORE_READ(sk, sk_socket))
        return 0; // an orderly close, or its owner had closed it: nobody was left to fail
    else if (k.a == ECONNRESET || k.a == EPIPE) {
        k.kind = NODE_RESET;
        if (!k.b)
            k.b = reset_phase(ctx->skaddr);
    } else
        k.kind = NODE_SOCK_ERROR;
counted:
    k.cgroup_id = sock_cgroup_id(ctx->skaddr);
    k.family = ctx->family;
    if (k.b == PHASE_HANDSHAKE || k.kind == NODE_PORTS_EXHAUSTED)
        k.port = ctx->dport;
    if (ctx->family == AF_INET)
        __builtin_memcpy(k.peer, ctx->daddr, 4);
    else
        __builtin_memcpy(k.peer, ctx->daddr_v6, 16);
    count(&k);
    return 0;
}

static __always_inline int node_tcp(struct sock_set_state_args *ctx)
{
    __u32 kind;
    if (ctx->newstate == TCP_CLOSE && ctx->protocol == IPPROTO_TCP && (tcp_wants & TCP_FAILURES))
        return tcp_failure(ctx);
    if (!(tcp_wants & TCP_CORE))
        return 0;
    if (ctx->newstate == TCP_SYN_SENT)
        kind = NODE_CONNECT; // in connect()
    else if (ctx->oldstate == TCP_SYN_RECV && ctx->newstate == TCP_ESTABLISHED)
        kind = NODE_ACCEPT;  // in softirq: current is anybody
    else
        return 0;
    if (ctx->protocol != IPPROTO_TCP)
        return 0;
    struct node_event *e = bpf_ringbuf_reserve(&node_events, NODE_FIXED, 0);
    if (!e) {
        lost(kind);
        return 0;
    }
    begin(e, kind);
    if (kind == NODE_CONNECT)
        by_current(e);
    else
        e->cgroup_id = sock_cgroup_id(ctx->skaddr); // the listener's, inherited
    e->w[0] = ctx->family;
    e->w[1] = ctx->sport;
    e->w[2] = ctx->dport;
    if (ctx->family == AF_INET) {
        __builtin_memcpy(e->saddr, ctx->saddr, 4);
        __builtin_memcpy(e->daddr, ctx->daddr, 4);
    } else {
        __builtin_memcpy(e->saddr, ctx->saddr_v6, 16);
        __builtin_memcpy(e->daddr, ctx->daddr_v6, 16);
    }
    submit(e);
    return 0;
}

SEC("tracepoint/sock/inet_sock_set_state")
int handle_node_tcp(struct sock_set_state_args *ctx)
{
    __u64 t0 = cost_begin(NODE_CONNECT);
    node_tcp(ctx);
    cost_end(NODE_CONNECT, t0);
    return 0;
}

struct sock___listener {
    __u32 sk_ack_backlog;
    __u32 sk_max_ack_backlog;
    struct { __u16 skc_num; } __sk_common;
} __attribute__((preserve_access_index));
struct request_sock___ptop { __u8 num_retrans; } __attribute__((preserve_access_index));
struct inet_request_sock___ptop { __u16 acked : 1; } __attribute__((preserve_access_index));

static __always_inline void inbound(__u32 kind, const void *listener, __u32 answered)
{
    const struct sock___listener *sk = listener;
    struct agg_key k = {.kind = kind, .b = answered};
    k.cgroup_id = sock_cgroup_id(listener);
    k.port = BPF_CORE_READ(sk, __sk_common.skc_num);
    count(&k);
}

// The kernel's own test (sk_acceptq_is_full), made again at the entry of the
// functions that make it: each then drops the packet. An accept() between the two
// makes one of them wrong.
static __always_inline int overflow(const void *listener, __u32 answered)
{
    const struct sock___listener *sk = listener;
    if (BPF_CORE_READ(sk, sk_ack_backlog) > BPF_CORE_READ(sk, sk_max_ack_backlog))
        inbound(NODE_ACCEPT_OVERFLOW, listener, answered);
    return 0;
}

// Every SYN to a listener, IPv4 and IPv6. In softirq: current is anybody.
SEC("kprobe/tcp_conn_request")
int BPF_KPROBE(handle_node_syn, const void *rsk_ops, const void *af_ops, const void *sk)
{
    __u64 t0 = cost_begin(NODE_ACCEPT_OVERFLOW);
    overflow(sk, 0);
    cost_end(NODE_ACCEPT_OVERFLOW, t0);
    return 0;
}

// The handshake's last ACK, which makes the connection. An IPv4 client of an IPv6
// listener goes through the second into the first, and is counted there.
SEC("kprobe/tcp_v4_syn_recv_sock")
int BPF_KPROBE(handle_node_ack, const void *sk)
{
    __u64 t0 = cost_begin(NODE_ACCEPT_OVERFLOW);
    overflow(sk, 1);
    cost_end(NODE_ACCEPT_OVERFLOW, t0);
    return 0;
}

struct sk_buff___ptop { __u16 protocol; } __attribute__((preserve_access_index));

SEC("kprobe/tcp_v6_syn_recv_sock")
int BPF_KPROBE(handle_node_ack6, const void *sk, const struct sk_buff___ptop *skb)
{
    __u64 t0 = cost_begin(NODE_ACCEPT_OVERFLOW);
    if (BPF_CORE_READ(skb, protocol) != bpf_htons(0x0800)) // ETH_P_IP
        overflow(sk, 1);
    cost_end(NODE_ACCEPT_OVERFLOW, t0);
    return 0;
}

struct node_synack_args {
    unsigned long long _pad;
    const void *skaddr; // the listener
    const void *req;
};

// A SYN-ACK repeated, a second after the first and then at twice the time. An
// attempt is counted at its first repeat, whose request has none counted yet.
SEC("tracepoint/tcp/tcp_retransmit_synack")
int handle_node_synack(struct node_synack_args *ctx)
{
    __u64 t0 = cost_begin(NODE_HANDSHAKE_LATE);
    const struct request_sock___ptop *req = ctx->req;
    const struct inet_request_sock___ptop *ireq = ctx->req;
    if (BPF_CORE_READ(req, num_retrans) == 0)
        inbound(NODE_HANDSHAKE_LATE, ctx->skaddr, BPF_CORE_READ_BITFIELD_PROBED(ireq, acked));
    cost_end(NODE_HANDSHAKE_LATE, t0);
    return 0;
}

// A connect to a port nobody listens on has no socket, and so no cgroup: only the
// network namespace it was made to, which ptop finds the pod of. The ports have a
// table of their own, that a scan can fill without a loss to any other count: one
// that has no room there is counted with port 0.
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, struct agg_key);
    __type(value, struct agg_val);
} node_ports SEC(".maps");

// The machine's own addresses, an IPv4 one mapped into IPv6, without loopback's.
struct addr { __u8 b[16]; };
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16384);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct addr);
    __type(value, __u8);
} node_addrs SEC(".maps");
volatile __u32 addrs_known;   // node_addrs has all of them
volatile __u32 machine_netns; // the inode

#define FROM_UNKNOWN 0
#define FROM_NODE    1
#define FROM_ITSELF  2
#define FROM_OTHER   3

struct net___node { struct { unsigned int inum; } ns; } __attribute__((preserve_access_index));
struct possible_net_t___node { struct net___node *net; } __attribute__((preserve_access_index));
struct net_device___node { struct possible_net_t___node nd_net; } __attribute__((preserve_access_index));
struct sk_buff___in {
    struct net_device___node *dev;
    unsigned char *head;
    __u16 transport_header;
    __u16 network_header;
} __attribute__((preserve_access_index));

static __always_inline __u32 client_of(const struct addr *from, const struct addr *to, __u32 netns)
{
    const __u32 *f = (const void *)from, *t = (const void *)to;
    int v4 = !f[0] && !f[1] && f[2] == bpf_htonl(0xffff);
    int own = v4 ? from->b[12] == 127 : !f[0] && !f[1] && !f[2] && f[3] == bpf_htonl(1);
    if (own || (f[0] == t[0] && f[1] == t[1] && f[2] == t[2] && f[3] == t[3]))
        return machine_netns && netns == machine_netns ? FROM_NODE : FROM_ITSELF;
    if (bpf_map_lookup_elem(&node_addrs, from))
        return FROM_NODE;
    return addrs_known ? FROM_OTHER : FROM_UNKNOWN;
}

// tcp_v4_send_reset and tcp_v6_send_reset answer what no socket takes. The
// tracepoint in them says nothing of one without a socket before 6.10. Of those, a
// SYN is a connect: the rest are pieces of connections that are gone.
static __always_inline int refused(const void *sk, const struct sk_buff___in *skb, int v6)
{
    if (sk)
        return 0;
    unsigned char *head = BPF_CORE_READ(skb, head);
    unsigned char tcp[14];
    if (bpf_probe_read_kernel(tcp, sizeof(tcp), head + BPF_CORE_READ(skb, transport_header)) ||
        (tcp[13] & 0x16) != 0x02) // SYN, without RST or ACK
        return 0;
    struct addr ends[2] = {}; // from, to
    unsigned char *ip = head + BPF_CORE_READ(skb, network_header);
    if (v6) {
        if (bpf_probe_read_kernel(ends, sizeof(ends), ip + 8))
            return 0;
    } else {
        __u32 v4[2];
        if (bpf_probe_read_kernel(v4, sizeof(v4), ip + 12))
            return 0;
        *(__u32 *)&ends[0].b[8] = *(__u32 *)&ends[1].b[8] = bpf_htonl(0xffff);
        *(__u32 *)&ends[0].b[12] = v4[0];
        *(__u32 *)&ends[1].b[12] = v4[1];
    }
    struct agg_key k = {.kind = NODE_NO_LISTENER};
    k.a = BPF_CORE_READ(skb, dev, nd_net.net, ns.inum);
    k.b = client_of(&ends[0], &ends[1], k.a);
    k.port = (__u32)tcp[2] << 8 | tcp[3];
    if (!count_in(&node_ports, &k)) {
        k.port = 0;
        count(&k);
    }
    return 0;
}

SEC("kprobe/tcp_v4_send_reset")
int BPF_KPROBE(handle_node_refused, const void *sk, const struct sk_buff___in *skb)
{
    __u64 t0 = cost_begin(NODE_NO_LISTENER);
    refused(sk, skb, 0);
    cost_end(NODE_NO_LISTENER, t0);
    return 0;
}

SEC("kprobe/tcp_v6_send_reset")
int BPF_KPROBE(handle_node_refused6, const void *sk, const struct sk_buff___in *skb)
{
    __u64 t0 = cost_begin(NODE_NO_LISTENER);
    refused(sk, skb, 1);
    cost_end(NODE_NO_LISTENER, t0);
    return 0;
}

struct net___ptop { struct { __u32 inum; } ns; } __attribute__((preserve_access_index));

// early_drop runs only for a new connection past nf_conntrack_max. It throws out one
// that had no reply, or else the packet is dropped: the table was full either way.
SEC("kprobe/early_drop")
int BPF_KPROBE(handle_node_conntrack_full, const struct net___ptop *net)
{
    __u64 t0 = cost_begin(NODE_CONNTRACK_FULL);
    struct agg_key k = {.kind = NODE_CONNTRACK_FULL};
    k.a = BPF_CORE_READ(net, ns.inum);
    count(&k);
    cost_end(NODE_CONNTRACK_FULL, t0);
    return 0;
}

static __always_inline void refused_to_current(struct agg_key *k)
{
    struct task_struct___ptop *task = (void *)bpf_get_current_task();
    BPF_CORE_READ_INTO(&k->peer, task, group_leader, comm); // a thread's own is one of many
    count(k);
}

struct cgroup_subsys_state___ptop {
    struct cgroup___ptop *cgroup;
    struct cgroup_subsys_state___ptop *parent;
} __attribute__((preserve_access_index));
struct pids_cgroup___ptop {
    struct cgroup_subsys_state___ptop css;
    struct { long long counter; } counter, limit;
} __attribute__((preserve_access_index));
struct css_set___subsys { struct cgroup_subsys_state___ptop *subsys[1]; } __attribute__((preserve_access_index));
enum cgroup_subsys_id___ptop { pids_cgrp_id___ptop };

#define PIDS_LEVELS 16

// The pids controller's word on every fork and new thread. The cgroup is the child's:
// clone3() can start it in another. The kernel's own hint, a notification of pids.events,
// is no use here: a timer can repeat it, over whoever is running then.
static __always_inline void fork_refused(const struct css_set___ptop *set)
{
    struct agg_key k = {.kind = NODE_FORK_REFUSED};
    if (!set) { // 5.15 and before, for a child that stays
        const struct task_struct___ptop *task = (void *)bpf_get_current_task();
        set = BPF_CORE_READ(task, cgroups);
    }
    k.cgroup_id = BPF_CORE_READ(set, dfl_cgrp, kn, id);
    __u64 id = bpf_core_enum_value(enum cgroup_subsys_id___ptop, pids_cgrp_id___ptop);
    const struct cgroup_subsys_state___ptop *css = 0;
    bpf_probe_read_kernel(&css, sizeof(css), (void *)set + bpf_core_field_offset(struct css_set___subsys, subsys) + id * sizeof(css));
    // Whose limit it was: the lowest that is at its own, as the kernel looked. By now a
    // task of it can have ended, and then nobody's is told.
    for (int i = 0; i < PIDS_LEVELS && css; i++) {
        const struct cgroup_subsys_state___ptop *parent = BPF_CORE_READ(css, parent);
        if (!parent) // the root has no limit
            break;
        const struct pids_cgroup___ptop *pids = (void *)css - bpf_core_field_offset(struct pids_cgroup___ptop, css);
        if (BPF_CORE_READ(pids, counter.counter) >= BPF_CORE_READ(pids, limit.counter)) {
            __u64 at = BPF_CORE_READ(css, cgroup, kn, id);
            k.a = at;
            k.b = at >> 32;
            break;
        }
        css = parent;
    }
    refused_to_current(&k);
}

SEC("fexit/pids_can_fork")
int BPF_PROG(handle_node_fork_refused, void *task, const struct css_set___ptop *cset, int ret)
{
    __u64 t0 = cost_begin(NODE_FORK_REFUSED);
    if (ret == -EAGAIN)
        fork_refused(cset);
    cost_end(NODE_FORK_REFUSED, t0);
    return 0;
}

// alloc_fd gives every descriptor there is. It has no path of its own for a refusal,
// so this one runs for those it gives too.
SEC("fexit/alloc_fd")
int BPF_PROG(handle_node_fd_refused, unsigned int start, unsigned int end, unsigned int flags, int ret)
{
    __u64 t0 = cost_begin(NODE_FD_REFUSED);
    if (ret == -EMFILE) {
        struct agg_key k = {.kind = NODE_FD_REFUSED, .cgroup_id = bpf_get_current_cgroup_id()};
        refused_to_current(&k);
    }
    cost_end(NODE_FD_REFUSED, t0);
    return 0;
}

// A device or a quota that is full (#240). Each filesystem finds that out in code of its
// own, so there is no one place a refusal goes through and nothing else: these run for
// each call, and look at what it returned. io_uring's writes do not come this way, nor
// does a fault on a mapping.
struct super_block___refused {
    __u32 s_dev;
    unsigned long s_magic;
} __attribute__((preserve_access_index));
struct inode___refused {
    unsigned short i_mode;
    struct super_block___refused *i_sb;
} __attribute__((preserve_access_index));
struct file___refused { struct inode___refused *f_inode; } __attribute__((preserve_access_index));
struct nameidata___refused { struct inode___refused *inode; } __attribute__((preserve_access_index));

// Mirrored in internal/bpf/node_spec.go.
#define REFUSED_WRITE    1
#define REFUSED_SYNC     2
#define REFUSED_ALLOCATE 3
#define REFUSED_OPEN     4

#define REFUSED_IN_LAYER 0x100

// An overlay hands a call down to the filesystem its layer is on, as whoever mounted it
// and not as the process: that is how the call below is told from the process's own.
static __always_inline int below_overlay(void)
{
    struct task_struct___ptop *task = (void *)bpf_get_current_task();
    return !(BPF_CORE_READ(task, flags) & 0x200000 /* PF_KTHREAD */) &&
           BPF_CORE_READ(task, cred) != BPF_CORE_READ(task, real_cred);
}

#define ENOSPC___ptop 28
#define EDQUOT___ptop 122

static __always_inline void write_refused(const struct inode___refused *inode, long err, __u32 call)
{
    __u16 type = BPF_CORE_READ(inode, i_mode) & 0170000;
    if (type != 0100000 && type != 0040000) // neither a file nor a directory: /dev/full
        return;
    const struct super_block___refused *sb = BPF_CORE_READ(inode, i_sb);
    switch (BPF_CORE_READ(sb, s_magic)) { // an answer of the kernel's own files, and no disk's
    case 0x63677270: // cgroup2
    case 0x27e0eb:   // cgroup
    case 0x62656572: // sysfs
    case 0x9fa0:     // proc
        return;
    }
    struct agg_key k = {.kind = NODE_WRITE_REFUSED, .cgroup_id = bpf_get_current_cgroup_id(), .b = -err, .c = call};
    if (below_overlay()) {
        if (call == REFUSED_ALLOCATE)
            return; // the overlay's own comes this way too, after this one
        k.c |= REFUSED_IN_LAYER;
    }
    k.a = BPF_CORE_READ(sb, s_dev);
    refused_to_current(&k);
}

static __always_inline int file_refused(const struct file___refused *file, long ret, __u32 call)
{
    __u64 t0 = cost_begin(NODE_WRITE_REFUSED);
    if (ret == -ENOSPC___ptop || ret == -EDQUOT___ptop)
        write_refused(BPF_CORE_READ(file, f_inode), ret, call);
    cost_end(NODE_WRITE_REFUSED, t0);
    return 0;
}

SEC("fexit/vfs_write")
int BPF_PROG(handle_node_write, const struct file___refused *file, const void *buf, unsigned long count, void *pos, long ret)
{
    return file_refused(file, ret, REFUSED_WRITE);
}

SEC("fexit/vfs_writev")
int BPF_PROG(handle_node_writev, const struct file___refused *file, const void *vec, unsigned long vlen, void *pos, int flags, long ret)
{
    return file_refused(file, ret, REFUSED_WRITE);
}

// sendfile(), splice() and copy_file_range(), which is how cp writes.
SEC("fexit/iter_file_splice_write")
int BPF_PROG(handle_node_splice, void *pipe, const struct file___refused *out, void *pos, unsigned long len, unsigned int flags, long ret)
{
    return file_refused(out, ret, REFUSED_WRITE);
}

// What fsync() and its kin end in, on the filesystems that keep pages: it is here that
// a write the disk refused later is told. The syscall's own functions are often inlined.
SEC("fexit/file_write_and_wait_range")
int BPF_PROG(handle_node_fsync, const struct file___refused *file, long long start, long long end, int ret)
{
    return file_refused(file, ret, REFUSED_SYNC);
}

// Some compilers inline it in the syscall, its caller. ptop makes a call of its own once
// this is attached, to see if it comes this way.
volatile __u32 fallocate_seen;

SEC("fexit/vfs_fallocate")
int BPF_PROG(handle_node_fallocate, const struct file___refused *file, int mode, long long offset, long long len, int ret)
{
    fallocate_seen = 1;
    return file_refused(file, ret, REFUSED_ALLOCATE);
}

// The walk is over, and what it held let go, but for the inode it was last at: the
// directory the file was to be made in.
SEC("fexit/path_openat")
int BPF_PROG(handle_node_open, const struct nameidata___refused *nd, void *op, unsigned int flags, long ret)
{
    __u64 t0 = cost_begin(NODE_WRITE_REFUSED);
    if (ret == -ENOSPC___ptop || ret == -EDQUOT___ptop)
        write_refused(BPF_CORE_READ(nd, inode), ret, REFUSED_OPEN);
    cost_end(NODE_WRITE_REFUSED, t0);
    return 0;
}

static __always_inline __u64 caps_of(const struct cred___ptop *c)
{
    __u64 caps = 0;
    // 8 bytes in both shapes: two words, low first, until 6.3, one after.
    bpf_probe_read_kernel(&caps, sizeof(caps), (void *)c + bpf_core_field_offset(c->cap_effective));
    return caps;
}

static __always_inline int node_cred(const struct cred___ptop *new)
{
    struct task_struct___ptop *task = (void *)bpf_get_current_task();
    const struct cred___ptop *old = BPF_CORE_READ(task, cred);
    __u32 ouid = BPF_CORE_READ(old, uid.val), oeuid = BPF_CORE_READ(old, euid.val);
    __u32 nuid = BPF_CORE_READ(new, uid.val), neuid = BPF_CORE_READ(new, euid.val);
    __u64 ocap = caps_of(old), ncap = caps_of(new);
    if (ouid == nuid && oeuid == neuid && ocap == ncap)
        return 0;
    struct node_event *e = bpf_ringbuf_reserve(&node_events, NODE_FIXED, 0);
    if (!e) {
        lost(NODE_CRED);
        return 0;
    }
    begin(e, NODE_CRED);
    by_current(e);
    e->w[0] = ouid;
    e->w[1] = oeuid;
    e->w[2] = nuid;
    e->w[3] = neuid;
    e->v[0] = ocap;
    e->v[1] = ncap;
    if (BPF_CORE_READ(new, user_ns, level) > 0)
        e->flags |= NODE_F_CHILD_NS;
    submit(e);
    return 0;
}

SEC("kprobe/commit_creds")
int BPF_KPROBE(handle_node_cred, const struct cred___ptop *new)
{
    __u64 t0 = cost_begin(NODE_CRED);
    node_cred(new);
    cost_end(NODE_CRED, t0);
    return 0;
}

static __always_inline int node_mkdir(struct cgroup___ptop *cgrp, const char *path)
{
    if (BPF_CORE_READ(cgrp, root, hierarchy_id) != 0)
        return 0; // a v1 hierarchy numbers its cgroups on its own
    struct node_event *e = bpf_ringbuf_reserve(&node_events, sizeof(*e), 0);
    if (!e) {
        lost(NODE_MKDIR);
        return 0;
    }
    begin(e, NODE_MKDIR);
    e->cgroup_id = BPF_CORE_READ(cgrp, kn, id);
    long n = bpf_probe_read_kernel_str(e->path, sizeof(e->path), path);
    e->path_len = n > 0 ? n : 0;
    if (n == sizeof(e->path))
        e->flags |= NODE_F_PATH_CUT;
    submit(e);
    return 0;
}

SEC("tp_btf/cgroup_mkdir")
int BPF_PROG(handle_node_mkdir, struct cgroup___ptop *cgrp, const char *path)
{
    __u64 t0 = cost_begin(NODE_MKDIR);
    node_mkdir(cgrp, path);
    cost_end(NODE_MKDIR, t0);
    return 0;
}

// The ends of processes already recorded. Before 6.16 the event does not say
// which thread was the last, and two that exit together can both look it.
struct exit_key { __u64 start; __u32 tgid; __u32 _pad; };
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 4096);
    __type(key, struct exit_key);
    __type(value, __u8);
} node_exited SEC(".maps");

// The event's own record from 6.16, which added group_dead. Before, it is
// sched_process_template's, and this type is absent.
struct trace_event_raw_sched_process_exit___ptop { _Bool group_dead; } __attribute__((preserve_access_index));
struct sched_process_exit_args { unsigned long long _pad; };

// Set by the selftest to grade the path before 6.16 on a kernel past it.
const volatile __u32 derive_group_dead = 0;

// A process's end, at its last thread's. One that failed is a record, and so is
// a pid namespace's init, whose end is a container's; the others are counted.
static __always_inline int node_exit(void *ctx)
{
    struct task_struct___ptop *task = (void *)bpf_get_current_task();
    struct signal_struct___ptop *sig = BPF_CORE_READ(task, signal);
    struct task_struct___ptop *leader = BPF_CORE_READ(task, group_leader);
    __u64 start = BPF_CORE_READ(leader, start_boottime);
    __u32 tgid = bpf_get_current_pid_tgid() >> 32;
    struct trace_event_raw_sched_process_exit___ptop *own = ctx;
    if (!derive_group_dead && bpf_core_field_exists(own->group_dead)) {
        if (!own->group_dead)
            return 0;
    } else {
        if (BPF_CORE_READ(sig, live.counter) != 0)
            return 0;
        struct exit_key k = { .start = start, .tgid = tgid };
        __u8 one = 1;
        if (bpf_map_update_elem(&node_exited, &k, &one, BPF_NOEXIST) != 0)
            return 0;
    }
    // What wait() reads (wait_task_zombie).
    int status = BPF_CORE_READ(sig, flags) & SIGNAL_GROUP_EXIT ? BPF_CORE_READ(sig, group_exit_code)
                                                                : BPF_CORE_READ(leader, exit_code);
    __u32 level, nr = 0;
    struct upid___ptop *up = own_pid(leader, &level);
    if (up)
        nr = BPF_CORE_READ(up, nr);
    if (status == 0 && nr != 1) {
        struct agg_key k = { .kind = NODE_EXIT };
        k.cgroup_id = bpf_get_current_cgroup_id();
        count(&k);
        return 0;
    }
    struct node_event *e = bpf_ringbuf_reserve(&node_events, NODE_FIXED, 0);
    if (!e) {
        lost(NODE_EXIT);
        return 0;
    }
    begin(e, NODE_EXIT);
    by_current(e);
    BPF_CORE_READ_STR_INTO(&e->comm, leader, comm);
    e->v[0] = start;
    e->w[0] = status;
    e->w[1] = nr;
    e->w[2] = level;
    if (BPF_CORE_READ(sig, oom_mm))
        e->flags |= NODE_F_OOM;
    submit(e);
    return 0;
}

SEC("tracepoint/sched/sched_process_exit")
int handle_node_exit(struct sched_process_exit_args *ctx)
{
    __u64 t0 = cost_begin(NODE_EXIT);
    node_exit(ctx);
    cost_end(NODE_EXIT, t0);
    return 0;
}

// The signals kept: the ones that end, stop or fault a process. A runtime's
// own (SIGURG, SIGPROF, SIGCHLD, the real-time ones) are not failures, and
// come by the thousand.
#define BIT(n) (1u << (n))
#define SIGNALS_KEPT (BIT(1) | BIT(2) | BIT(3) | BIT(4) | BIT(5) | BIT(6) | BIT(7) | BIT(8) | BIT(9) | \
                      BIT(11) | BIT(13) | BIT(15) | BIT(19) | BIT(24) | BIT(25) | BIT(31))
// HUP INT QUIT ILL TRAP ABRT BUS FPE KILL SEGV PIPE TERM STOP XCPU XFSZ SYS

#define TRACE_SIGNAL_IGNORED 1 // include/trace/events/signal.h

struct kernel_siginfo___ptop { int si_code; } __attribute__((preserve_access_index));

// The last processes the kernel sent a SIGKILL: the OOM killer sends one and
// then names its victim, by a pid whose cgroup can be gone when ptop looks.
struct victim {
    __u64 cgroup_id;
    __u32 tgid;
    __u32 uid;
    char  comm[16];
};
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 1024);
    __type(key, __u32);
    __type(value, struct victim);
} node_victims SEC(".maps");

static __always_inline int node_signal(int sig, const struct kernel_siginfo___ptop *info,
                                       const struct task_struct___ptop *task, int result)
{
    if (sig <= 0 || sig > 31 || !(SIGNALS_KEPT & BIT(sig & 31)))
        return 0;
    // SEND_SIG_NOINFO is 0, which reads as SI_USER, and SEND_SIG_PRIV is 1.
    int code = 0;
    if ((unsigned long)info == 1)
        code = SI_KERNEL;
    else
        code = BPF_CORE_READ(info, si_code);
    __u64 cgroup_id = task_cgroup_id(task);
    __u32 tgid = BPF_CORE_READ(task, tgid), sender = bpf_get_current_pid_tgid() >> 32;
    if (sig == SIGKILL && code == SI_KERNEL) {
        struct victim v = { .cgroup_id = cgroup_id, .tgid = tgid };
        v.uid = BPF_CORE_READ(task, cred, uid.val);
        BPF_CORE_READ_STR_INTO(&v.comm, task, group_leader, comm);
        __u32 pid = BPF_CORE_READ(task, pid);
        bpf_map_update_elem(&node_victims, &pid, &v, BPF_ANY);
        // The end of a pid namespace's init sends one to each of its own
        // threads, which are ending already.
        if (result == TRACE_SIGNAL_IGNORED)
            return 0;
    }
    // One a process raised on itself, a fault among them, can come in a loop
    // it handles; if it ends the process, the exit says so.
    if (sender == tgid && sig != SIGKILL) {
        struct agg_key k = { .kind = NODE_SIGNAL };
        k.cgroup_id = cgroup_id;
        k.a = sig;
        k.b = code;
        k.c = result;
        count(&k);
        return 0;
    }
    struct node_event *e = bpf_ringbuf_reserve(&node_events, NODE_FIXED, 0);
    if (!e) {
        lost(NODE_SIGNAL);
        return 0;
    }
    begin(e, NODE_SIGNAL);
    e->cgroup_id = cgroup_id;
    e->pid  = tgid;
    e->ppid = BPF_CORE_READ(task, real_parent, tgid);
    e->uid  = BPF_CORE_READ(task, cred, uid.val);
    BPF_CORE_READ_STR_INTO(&e->comm, task, group_leader, comm);
    bpf_get_current_comm(e->pcomm, sizeof(e->pcomm));
    e->v[0] = bpf_get_current_cgroup_id();
    e->w[0] = sig;
    e->w[1] = code;
    e->w[2] = result;
    e->w[3] = sender;
    submit(e);
    return 0;
}

SEC("tp_btf/signal_generate")
int BPF_PROG(handle_node_signal, int sig, struct kernel_siginfo___ptop *info,
             struct task_struct___ptop *task, int group, int result)
{
    __u64 t0 = cost_begin(NODE_SIGNAL);
    node_signal(sig, info, task, result);
    cost_end(NODE_SIGNAL, t0);
    return 0;
}

struct mark_victim_args {
    unsigned long long _pad;
    int pid;
};
struct trace_event_raw_mark_victim___ptop {
    unsigned long total_vm;
    unsigned long anon_rss;
    unsigned long file_rss;
    unsigned long shmem_rss;
    unsigned long pgtables;
    short oom_score_adj;
} __attribute__((preserve_access_index));

// The OOM killer chose a task. The current one is whichever ran out, so nothing
// is read from it.
static __always_inline int node_oom(struct mark_victim_args *ctx)
{
    __u32 pid = ctx->pid;
    struct node_event *e = bpf_ringbuf_reserve(&node_events, NODE_FIXED, 0);
    if (!e) {
        lost(NODE_OOM);
        return 0;
    }
    begin(e, NODE_OOM);
    e->pid = pid;
    struct victim *v = bpf_map_lookup_elem(&node_victims, &pid);
    if (v) {
        e->flags |= NODE_F_VICTIM;
        e->cgroup_id = v->cgroup_id;
        e->pid = v->tgid;
        e->uid = v->uid;
        __builtin_memcpy(e->comm, v->comm, sizeof(e->comm));
        bpf_map_delete_elem(&node_victims, &pid);
    }
    struct trace_event_raw_mark_victim___ptop *m = (void *)ctx;
    if (bpf_core_field_exists(m->anon_rss)) {
        e->flags |= NODE_F_COMPOSITION;
        e->v[0] = m->anon_rss;
        e->v[1] = m->file_rss;
        e->v[2] = m->shmem_rss;
        e->v[3] = m->total_vm;
        e->w[0] = m->pgtables;
        e->w[1] = m->oom_score_adj;
    }
    submit(e);
    return 0;
}

SEC("tracepoint/oom/mark_victim")
int handle_node_oom(struct mark_victim_args *ctx)
{
    __u64 t0 = cost_begin(NODE_OOM);
    node_oom(ctx);
    cost_end(NODE_OOM, t0);
    return 0;
}

// ── The machine's own (#239) ────────────────────────────────────────────────
//
// Each of these runs where something has already gone wrong, and none on the
// way of an I/O that works: block_rq_complete, all there is before 5.18, runs
// on every one. A disk's error is told in softirq, whatever was running, so it
// has no owner.

// block_rq_error's record is its class's. rwbs moved
// when ioprio came, between 6.6 and 6.12.
struct trace_event_raw_block_rq_completion___ptop {
    __u32 dev;
    int   error;
    char  rwbs[8];
} __attribute__((preserve_access_index));

static __always_inline int node_block_error(struct trace_event_raw_block_rq_completion___ptop *ctx)
{
    struct agg_key k = { .kind = NODE_BLOCK_ERROR };
    k.a = ctx->dev;
    k.b = -ctx->error;
    // The operation's letter. A flush asked for before it comes first, and is
    // the same one as a flush's own.
    char op = ctx->rwbs[0], next = ctx->rwbs[1];
    if (op == 'F' && (next == 'W' || next == 'R' || next == 'D' || next == 'N'))
        op = next;
    k.c = op;
    count(&k);
    return 0;
}

SEC("tracepoint/block/block_rq_error")
int handle_node_block_error(struct trace_event_raw_block_rq_completion___ptop *ctx)
{
    __u64 t0 = cost_begin(NODE_BLOCK_ERROR);
    node_block_error(ctx);
    cost_end(NODE_BLOCK_ERROR, t0);
    return 0;
}

struct ext4_error_args {
    unsigned long long _pad;
    unsigned int dev;
};

SEC("tracepoint/ext4/ext4_error")
int handle_node_fs_error(struct ext4_error_args *ctx)
{
    __u64 t0 = cost_begin(NODE_FS_ERROR);
    struct agg_key k = { .kind = NODE_FS_ERROR };
    k.a = ctx->dev;
    count(&k);
    cost_end(NODE_FS_ERROR, t0);
    return 0;
}

// The detector's own thread is the current task, and the one it found is the
// argument. It is reported again at every check it is still blocked at.
static __always_inline int node_hung_task(const struct task_struct___ptop *task)
{
    struct node_event *e = bpf_ringbuf_reserve(&node_events, NODE_FIXED, 0);
    if (!e) {
        lost(NODE_HUNG_TASK);
        return 0;
    }
    begin(e, NODE_HUNG_TASK);
    e->cgroup_id = task_cgroup_id(task);
    e->pid  = BPF_CORE_READ(task, tgid);
    e->ppid = BPF_CORE_READ(task, real_parent, tgid);
    e->uid  = BPF_CORE_READ(task, cred, uid.val);
    BPF_CORE_READ_STR_INTO(&e->comm, task, group_leader, comm);
    BPF_CORE_READ_STR_INTO(&e->pcomm, task, comm);
    e->w[0] = BPF_CORE_READ(task, pid);
    submit(e);
    return 0;
}

SEC("tp_btf/sched_process_hang")
int BPF_PROG(handle_node_hung_task, struct task_struct___ptop *task)
{
    __u64 t0 = cost_begin(NODE_HUNG_TASK);
    node_hung_task(task);
    cost_end(NODE_HUNG_TASK, t0);
    return 0;
}

// x86's alone. Its fields have moved with every one it gained.
struct trace_event_raw_mce_record___ptop {
    __u64 status;
    __u32 cpu;
    __u8  bank;
} __attribute__((preserve_access_index));

#define MCI_STATUS_UC (1ULL << 61) // arch/x86/include/asm/mce.h

SEC("tracepoint/mce/mce_record")
int handle_node_machine_check(struct trace_event_raw_mce_record___ptop *ctx)
{
    __u64 t0 = cost_begin(NODE_MACHINE_CHECK);
    struct agg_key k = { .kind = NODE_MACHINE_CHECK };
    k.a = ctx->cpu;
    k.b = ctx->bank;
    k.c = !!(ctx->status & MCI_STATUS_UC);
    count(&k);
    cost_end(NODE_MACHINE_CHECK, t0);
    return 0;
}

// Who sets the clock. Whether it moved, and by how much, ptop measures: the
// call has not been made yet, and may fail.
static __always_inline int node_clock_set(void)
{
    struct node_event *e = bpf_ringbuf_reserve(&node_events, NODE_FIXED, 0);
    if (!e) {
        lost(NODE_CLOCK_SET);
        return 0;
    }
    begin(e, NODE_CLOCK_SET);
    by_current(e);
    submit(e);
    return 0;
}

SEC("kprobe/do_settimeofday64")
int handle_node_clock_set(void *ctx)
{
    __u64 t0 = cost_begin(NODE_CLOCK_SET);
    node_clock_set();
    cost_end(NODE_CLOCK_SET, t0);
    return 0;
}

struct __kernel_timex___ptop {
    unsigned int modes;
} __attribute__((preserve_access_index));

#define ADJ_SETOFFSET 0x0100 // include/uapi/linux/timex.h

SEC("kprobe/do_adjtimex")
int BPF_KPROBE(handle_node_clock_adjust, struct __kernel_timex___ptop *txc)
{
    __u64 t0 = cost_begin(NODE_CLOCK_SET);
    if (BPF_CORE_READ(txc, modes) & ADJ_SETOFFSET)
        node_clock_set();
    cost_end(NODE_CLOCK_SET, t0);
    return 0;
}

// ── Volumes the kubelet replaced (#245) ─────────────────────────────────────
//
// A ConfigMap, a Secret or a projected volume is a directory with a link,
// ..data, to its payload. The kubelet's writer puts a new payload beside it and
// renames a new link, ..data_tmp, over it, and only when the content changed.
//
// d_move is where every filesystem tells a rename that is done, with both names
// still what they were. A volume's first payload has no ..data to take the place
// of, and replaces nothing.

struct qstr___ptop {
    __u32 len;
    const unsigned char *name;
} __attribute__((preserve_access_index));
struct super_block___ptop { __u32 s_dev; } __attribute__((preserve_access_index));
struct dentry___ptop {
    struct dentry___ptop *d_parent;
    struct qstr___ptop d_name;
    struct inode___ptop *d_inode;
    struct super_block___ptop *d_sb;
} __attribute__((preserve_access_index));

// The directories above the link, the nearest first, each in a slot of the path:
// <volume>, kubernetes.io~configmap, volumes, <pod>, pods. A Secret is a tmpfs of
// its own, and has none: the mount table says where it is.
#define CONFIG_DIRS 5
#define CONFIG_NAME 64 // a volume's name is 63 bytes at most
_Static_assert(CONFIG_DIRS * CONFIG_NAME <= PATH_LEN, "the directories fit the path");

static __always_inline int node_config(const struct dentry___ptop *link, const struct dentry___ptop *over)
{
    // Every rename of the machine comes here: the length alone ends most.
    if (BPF_CORE_READ(link, d_name.len) != sizeof("..data_tmp") - 1 ||
        BPF_CORE_READ(over, d_name.len) != sizeof("..data") - 1)
        return 0;
    char name[16] = {};
    bpf_probe_read_kernel(name, sizeof("..data_tmp") - 1, BPF_CORE_READ(link, d_name.name));
    if (__builtin_memcmp(name, "..data_tmp", sizeof("..data_tmp") - 1))
        return 0;
    __builtin_memset(name, 0, sizeof(name));
    bpf_probe_read_kernel(name, sizeof("..data") - 1, BPF_CORE_READ(over, d_name.name));
    if (__builtin_memcmp(name, "..data", sizeof("..data") - 1) || !BPF_CORE_READ(over, d_inode))
        return 0;
    struct node_event *e = bpf_ringbuf_reserve(&node_events, sizeof(*e), 0);
    if (!e) {
        lost(NODE_CONFIG_REPLACED);
        return 0;
    }
    begin(e, NODE_CONFIG_REPLACED);
    by_current(e);
    e->v[0] = BPF_CORE_READ(link, d_sb, s_dev);
    const struct dentry___ptop *dir = BPF_CORE_READ(link, d_parent);
    for (int i = 0; i < CONFIG_DIRS; i++) {
        const struct dentry___ptop *above = BPF_CORE_READ(dir, d_parent);
        if (above == dir)
            break; // the filesystem's root has no name
        bpf_probe_read_kernel_str(e->path + i * CONFIG_NAME, CONFIG_NAME, BPF_CORE_READ(dir, d_name.name));
        e->path_len = (i + 1) * CONFIG_NAME;
        dir = above;
    }
    submit(e);
    return 0;
}

SEC("kprobe/d_move")
int BPF_KPROBE(handle_node_config, struct dentry___ptop *link, struct dentry___ptop *over)
{
    __u64 t0 = cost_begin(NODE_CONFIG_REPLACED);
    node_config(link, over);
    cost_end(NODE_CONFIG_REPLACED, t0);
    return 0;
}
