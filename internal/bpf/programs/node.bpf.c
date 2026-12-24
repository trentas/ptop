// SPDX-License-Identifier: GPL-2.0
// Node mode's security core (#214): what every process on the machine
// executed, connected to, accepted, and changed its credentials to.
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
//
// Nothing here is on the path of a syscall, a packet or a context switch.

#include <linux/bpf.h>
#include <linux/ptrace.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

char LICENSE[] SEC("license") = "GPL";

// Mirrored in internal/bpf/node_spec.go.
#define NODE_EXEC    1
#define NODE_CONNECT 2
#define NODE_ACCEPT  3
#define NODE_CRED    4
#define NODE_MKDIR   5
#define NODE_KINDS   6

#define NODE_F_TTY        (1u << 0) // the process has a controlling terminal
#define NODE_F_UNLINKED   (1u << 1) // the executed file has no name left (memfd, deleted)
#define NODE_F_PATH_CUT   (1u << 2) // the path did not fit
#define NODE_F_CHILD_NS   (1u << 3) // cred: in a user namespace below the host's

#define AF_INET  2
#define AF_INET6 10
#define IPPROTO_TCP 6
#define TCP_ESTABLISHED 1
#define TCP_SYN_SENT    2
#define TCP_SYN_RECV    3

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
struct signal_struct___ptop {
    struct tty_struct___ptop *tty;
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
struct task_struct___ptop {
    int tgid;
    char comm[16];
    __u64 start_boottime;
    struct task_struct___ptop *real_parent;
    struct task_struct___ptop *group_leader;
    struct signal_struct___ptop *signal;
    struct pid___ptop *thread_pid;
    struct mm_struct___ptop *mm;
    const struct cred___ptop *cred;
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
    __u64 v[4];      // exec: ctime ns, the pid namespace's start; cred: caps before, after
    __u32 w[4];      // exec: pid in its namespace, the namespace's level; cred: uid, euid before, after; net: family, sport, dport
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

// What each program costs, for the budget (#220): every run counted, and one in
// 64 timed. The gap to the next timed run is drawn at random, since a
// connection's transitions repeat and a fixed one could time the same step of
// every connection.
struct node_cost {
    __u64 runs;
    __u64 timed;
    __u64 timed_ns;
    __u64 left; // runs until the next one timed
};
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, NODE_KINDS);
    __type(key, __u32);
    __type(value, struct node_cost);
} node_cost SEC(".maps");

static __always_inline __u64 cost_begin(__u32 prog)
{
    struct node_cost *c = bpf_map_lookup_elem(&node_cost, &prog);
    if (!c)
        return 0;
    c->runs++;
    if (c->left) {
        c->left--;
        return 0;
    }
    c->left = bpf_get_prandom_u32() & 127; // 63.5 on average
    return bpf_ktime_get_ns();
}

static __always_inline void cost_end(__u32 prog, __u64 t0)
{
    if (!t0)
        return;
    struct node_cost *c = bpf_map_lookup_elem(&node_cost, &prog);
    if (!c)
        return;
    c->timed++;
    c->timed_ns += bpf_ktime_get_ns() - t0;
}

static __always_inline void lost(__u32 kind)
{
    __u64 *n = bpf_map_lookup_elem(&node_lost, &kind);
    if (n)
        __sync_fetch_and_add(n, 1);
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
    struct pid___ptop *pid = BPF_CORE_READ(task, thread_pid);
    __u32 level = BPF_CORE_READ(pid, level);
    if (level > 0 && level <= 32) {
        struct upid___ptop *up = (void *)pid + bpf_core_field_offset(pid->numbers)
                                 + level * bpf_core_type_size(struct upid___ptop);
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

static __always_inline int node_tcp(struct sock_set_state_args *ctx)
{
    __u32 kind;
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
