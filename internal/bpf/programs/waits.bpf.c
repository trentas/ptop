// SPDX-License-Identifier: GPL-2.0
//
// waits.bpf.c — the target's threads as they are right now, for the waits
// snapshot (#244).
//
// Two iterators. A task iterator: each read of its link runs waits_task once
// for every task it walks, and it writes one record for each thread of the
// target:
//
//   - its id inside the target's pid namespace, the key tid_state uses;
//   - its state, and whether it sleeps in I/O wait (in_iowait);
//   - the syscall it is in, with its first three arguments, or none;
//   - the registers a frame-pointer walk starts from: pc, sp, fp, and the
//     link register on arm64.
//
// And a task_file iterator, waits_sock: one record for each TCP socket the
// target holds an fd to, with the stamps and sequence numbers the kernel
// keeps on it. They say, for a thread blocked on a socket, who the peer is
// and how long each way has been quiet, and for every connection, whether the
// target sent last and nothing has answered. Nothing is added to the packet
// path: the kernel already keeps each stamp (tcp_info reads the same ones).
//
// That is everything /proc does not give: /proc/<tid>/syscall has the
// syscall, the stack pointer and the pc, but no frame pointer, and a stack
// cannot be walked without one. Nor can a user stack be walked here: the
// kernel refuses a user stack of a task other than the current one, and this
// program runs in the reader's context.
//
// Nothing here reads user memory. The collector walks the stack and reads the
// futex word through /proc/<pid>/mem, where the kernel's ptrace check decides
// who may read the target. A thread that went to sleep before ptop attached is
// read the same way as one that went to sleep after: a hang is usually older
// than the capture that looks at it.
//
// The target is named as the target filter names it (target.bpf.h): the
// inode of its pid namespace and its tgid there. pid_is_target() asks about
// the current task, which is the reader here, so the program compares each
// task's own innermost namespace and number instead.

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>

char LICENSE[] SEC("license") = "GPL";

struct waits_cfg {
    __u32 ns_inum; // the inode of the target's pid namespace
    __u32 tgid;    // the target's tgid inside it; 0 writes nothing
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct waits_cfg);
} waits_cfg SEC(".maps");

#define WAITS_F_IOWAIT 0x1

// One thread. Mirrored by WaitsTask in internal/bpf/waits_spec.go.
struct waits_task {
    __u32 tid;   // inside the target's pid namespace
    __u32 state; // task->__state
    __u32 flags; // WAITS_F_*
    __s32 nr;    // the syscall it is in, or -1
    __u64 args[3];
    __u64 pc;
    __u64 sp;
    __u64 fp;
    __u64 lr; // arm64's x30; 0 on x86
    char comm[16];
    __u64 jiffies; // the kernel's tick count when the record was written
    // How often it was switched out. A thread asleep in two readings with the
    // same count slept from one to the other: node mode's only clock for a
    // wait, with no hook on the scheduler (#235).
    __u64 switches;
};

// The collector copies each record into bpf.WaitsTask byte for byte; its test
// checks the same numbers.
_Static_assert(sizeof(struct waits_task) == 104, "waits_task: bpf.WaitsTask is 104 bytes");
_Static_assert(__builtin_offsetof(struct waits_task, args) == 16, "waits_task.args");
_Static_assert(__builtin_offsetof(struct waits_task, pc) == 40, "waits_task.pc");
_Static_assert(__builtin_offsetof(struct waits_task, lr) == 64, "waits_task.lr");
_Static_assert(__builtin_offsetof(struct waits_task, comm) == 72, "waits_task.comm");
_Static_assert(__builtin_offsetof(struct waits_task, jiffies) == 88, "waits_task.jiffies");
_Static_assert(__builtin_offsetof(struct waits_task, switches) == 96, "waits_task.switches");

// One TCP socket the target holds. Mirrored by WaitsSock in
// internal/bpf/waits_spec.go. The stamps are the kernel's own, in jiffies
// truncated to 32 bits (tcp_jiffies32); the record carries the tick count it
// was written at, so the collector reads each as an age.
struct waits_sock {
    __u32 fd;
    __u16 family;
    __u8 state;       // skc_state: TCP_ESTABLISHED, TCP_LISTEN…
    __u8 retransmits; // icsk_retransmits: RTOs since the peer last acknowledged new data
    __u16 sport;      // host order
    __u16 dport;      // host order
    __u32 lsndtime;   // the last data segment sent, retransmissions included
    __u32 lrcvtime;   // the last data segment received
    __u32 rcv_tstamp; // the last ACK received
    __u32 snd_una;    // the first byte sent and not acknowledged
    __u32 snd_nxt;    // the next byte to send
    __u32 write_seq;  // the next byte the target writes
    __u32 copied_seq; // the next byte the target reads
    __u32 rcv_nxt;    // the next byte expected from the peer
    __u32 data_segs_in;
    __u32 data_segs_out;
    __u8 saddr[16];   // an IPv4 address in the first 4 bytes
    __u8 daddr[16];
    __u32 snd_wl1;    // the sequence of the peer's segment that last moved the ack or the window
    __u64 ino;        // the socket's inode: socket:[ino] in /proc
    __u64 jiffies;
};

_Static_assert(sizeof(struct waits_sock) == 104, "waits_sock: bpf.WaitsSock is 104 bytes");
_Static_assert(__builtin_offsetof(struct waits_sock, lsndtime) == 12, "waits_sock.lsndtime");
_Static_assert(__builtin_offsetof(struct waits_sock, data_segs_in) == 44, "waits_sock.data_segs_in");
_Static_assert(__builtin_offsetof(struct waits_sock, saddr) == 52, "waits_sock.saddr");
_Static_assert(__builtin_offsetof(struct waits_sock, snd_wl1) == 84, "waits_sock.snd_wl1");
_Static_assert(__builtin_offsetof(struct waits_sock, ino) == 88, "waits_sock.ino");

// The context of a task iterator: the kernel's struct bpf_iter__task, two
// pointers. Declared plain: its layout is the iterator's ABI.
struct seq_file;
struct bpf_iter_meta___waits {
    struct seq_file *seq;
};
struct bpf_iter__task___waits {
    struct bpf_iter_meta___waits *meta;
    void *task;
};
// struct bpf_iter__task_file: each pointer is 8 bytes on every architecture
// (__bpf_md_ptr), and fd sits between two of them.
struct bpf_iter__task_file___waits {
    struct bpf_iter_meta___waits *meta;
    void *task;
    __u32 fd;
    void *file;
};

struct pid_namespace___waits;
struct upid___waits {
    int nr;
    struct pid_namespace___waits *ns;
} __attribute__((preserve_access_index));

struct pid___waits {
    unsigned int level;
    struct upid___waits numbers[1];
} __attribute__((preserve_access_index));

struct ns_common___waits {
    unsigned int inum;
} __attribute__((preserve_access_index));

struct pid_namespace___waits {
    struct ns_common___waits ns;
} __attribute__((preserve_access_index));

struct task_struct___waits {
    unsigned int __state;
    unsigned int in_iowait:1;
    int exit_state;
    unsigned long nvcsw;
    unsigned long nivcsw;
    struct task_struct___waits *group_leader;
    struct pid___waits *thread_pid;
    char comm[16];
} __attribute__((preserve_access_index));

// Before 5.14 the state was a long named state.
struct task_struct___waits_old {
    long state;
} __attribute__((preserve_access_index));

#if defined(__TARGET_ARCH_arm64)
struct pt_regs___waits {
    __u64 regs[31];
    __u64 sp;
    __u64 pc;
    __u64 orig_x0;
    int syscallno;
} __attribute__((preserve_access_index));
#elif defined(__TARGET_ARCH_x86)
struct pt_regs___waits {
    unsigned long bp;
    unsigned long ax;
    unsigned long dx;
    unsigned long si;
    unsigned long di;
    unsigned long orig_ax;
    unsigned long ip;
    unsigned long sp;
} __attribute__((preserve_access_index));
#define PTOP_ENOSYS 38
#else
#error "waits.bpf.c reads pt_regs: define __TARGET_ARCH_arm64 or __TARGET_ARCH_x86"
#endif

// MAX_PID_NS_LEVEL in the kernel.
#define WAITS_MAX_LEVEL 32

// upid_at reads numbers[level] of a struct pid: a flexible array, so the
// offset is computed from the relocated field offset and element size.
static __always_inline int upid_at(struct pid___waits *pid, unsigned int level, int *nr, struct pid_namespace___waits **ns)
{
    if (level > WAITS_MAX_LEVEL)
        return -1;
    void *up = (void *)pid + bpf_core_field_offset(struct pid___waits, numbers) +
               level * bpf_core_type_size(struct upid___waits);
    if (bpf_probe_read_kernel(nr, sizeof(*nr), up + bpf_core_field_offset(struct upid___waits, nr)))
        return -1;
    if (bpf_probe_read_kernel(ns, sizeof(*ns), up + bpf_core_field_offset(struct upid___waits, ns)))
        return -1;
    return 0;
}

static __always_inline unsigned int task_state(struct task_struct___waits *t)
{
    if (bpf_core_field_exists(t->__state))
        return BPF_CORE_READ(t, __state);
    struct task_struct___waits_old *old = (void *)t;
    return (unsigned int)BPF_CORE_READ(old, state);
}

// target_tid is the task's id inside the target's pid namespace when it is a
// live thread of the target, and 0 otherwise: the task's own innermost
// namespace and numbers against the target's.
static __always_inline int target_tid(struct task_struct___waits *task)
{
    __u32 zero = 0;
    struct waits_cfg *cfg = bpf_map_lookup_elem(&waits_cfg, &zero);
    if (!cfg || !cfg->tgid)
        return 0;
    struct pid___waits *tp = BPF_CORE_READ(task, thread_pid);
    if (!tp)
        return 0;
    unsigned int level = BPF_CORE_READ(tp, level);
    int tid = 0;
    struct pid_namespace___waits *ns = 0;
    if (upid_at(tp, level, &tid, &ns) || !ns)
        return 0;
    if (BPF_CORE_READ(ns, ns.inum) != cfg->ns_inum)
        return 0;
    struct task_struct___waits *leader = BPF_CORE_READ(task, group_leader);
    struct pid___waits *lp = leader ? BPF_CORE_READ(leader, thread_pid) : 0;
    if (!lp)
        return 0;
    int tgid = 0;
    struct pid_namespace___waits *lns = 0;
    if (upid_at(lp, level, &tgid, &lns) || lns != ns || (__u32)tgid != cfg->tgid)
        return 0;
    if (BPF_CORE_READ(task, exit_state))
        return 0;
    return tid;
}

SEC("iter/task")
int waits_task(struct bpf_iter__task___waits *ctx)
{
    struct task_struct___waits *task = ctx->task;
    if (!task)
        return 0;
    int tid = target_tid(task);
    if (tid <= 0)
        return 0;

    struct waits_task rec = {};
    rec.tid = (__u32)tid;
    rec.jiffies = bpf_jiffies64();
    // The count before the state: a thread that wakes in between reads as
    // awake, or with the count of the sleep that is over.
    rec.switches = BPF_CORE_READ(task, nvcsw) + BPF_CORE_READ(task, nivcsw);
    rec.state = task_state(task);
    if (bpf_core_field_exists(task->in_iowait) && BPF_CORE_READ_BITFIELD_PROBED(task, in_iowait))
        rec.flags |= WAITS_F_IOWAIT;
    BPF_CORE_READ_INTO(&rec.comm, task, comm);
    rec.nr = -1;

    struct pt_regs___waits *regs = (void *)bpf_task_pt_regs((void *)task);
    if (regs) {
#if defined(__TARGET_ARCH_arm64)
        // syscallno is NO_SYSCALL (-1) for every entry from user space but an
        // SVC; orig_x0 keeps the first argument, which the return overwrites
        // in x0.
        rec.nr = BPF_CORE_READ(regs, syscallno);
        rec.args[0] = BPF_CORE_READ(regs, orig_x0);
        rec.args[1] = BPF_CORE_READ(regs, regs[1]);
        rec.args[2] = BPF_CORE_READ(regs, regs[2]);
        rec.pc = BPF_CORE_READ(regs, pc);
        rec.sp = BPF_CORE_READ(regs, sp);
        rec.fp = BPF_CORE_READ(regs, regs[29]);
        rec.lr = BPF_CORE_READ(regs, regs[30]);
#else
        // The syscall entry stores -ENOSYS in ax, and the call's return
        // replaces it: a fault's error code in orig_ax is not a syscall.
        if ((long)BPF_CORE_READ(regs, ax) == -PTOP_ENOSYS)
            rec.nr = (__s32)BPF_CORE_READ(regs, orig_ax);
        rec.args[0] = BPF_CORE_READ(regs, di);
        rec.args[1] = BPF_CORE_READ(regs, si);
        rec.args[2] = BPF_CORE_READ(regs, dx);
        rec.pc = BPF_CORE_READ(regs, ip);
        rec.sp = BPF_CORE_READ(regs, sp);
        rec.fp = BPF_CORE_READ(regs, bp);
#endif
    }
    bpf_seq_write(ctx->meta->seq, &rec, sizeof(rec));
    return 0;
}

// ─── the target's TCP sockets ───────────────────────────────────────────────

// The slice of the socket structs waits_sock reads, relocated by CO-RE.
struct inode___waits {
    unsigned short i_mode;
    unsigned long i_ino;
} __attribute__((preserve_access_index));

struct file___waits {
    struct inode___waits *f_inode;
    void *private_data; // a socket's file: its struct socket
} __attribute__((preserve_access_index));

struct socket___waits {
    void *sk;
} __attribute__((preserve_access_index));

struct in6_addr___waits {
    __u8 b[16];
};

struct sock_common___waits {
    __be32 skc_daddr;
    __be32 skc_rcv_saddr;
    __be16 skc_dport;
    __u16 skc_num;
    unsigned short skc_family;
    volatile unsigned char skc_state;
    struct in6_addr___waits skc_v6_daddr;
    struct in6_addr___waits skc_v6_rcv_saddr;
} __attribute__((preserve_access_index));

// sk_type and sk_protocol were bitfields before 5.6: read through the
// bitfield relocations, which take a plain field too.
struct sock___waits {
    struct sock_common___waits __sk_common;
    __u16 sk_type;
    __u16 sk_protocol;
} __attribute__((preserve_access_index));

// icsk_ack is an anonymous struct: CO-RE matches it by the member's name.
struct inet_connection_sock___waits {
    __u8 icsk_retransmits;
    struct {
        __u32 lrcvtime;
    } icsk_ack;
} __attribute__((preserve_access_index));

struct tcp_sock___waits {
    __u32 rcv_nxt;
    __u32 copied_seq;
    __u32 snd_wl1;
    __u32 snd_una;
    __u32 snd_nxt;
    __u32 write_seq;
    __u32 lsndtime;
    __u32 rcv_tstamp;
    __u32 data_segs_in;
    __u32 data_segs_out;
} __attribute__((preserve_access_index));

#define WAITS_S_IFMT   0170000
#define WAITS_S_IFSOCK 0140000
#define WAITS_AF_INET  2
#define WAITS_AF_INET6 10
#define WAITS_SOCK_STREAM 1
#define WAITS_IPPROTO_TCP 6

// The last task the file iterator asked about, and the answer: its files come
// in a run, so the namespace walk runs once a task, not once an fd.
struct waits_seen {
    __u64 task;
    __s32 tid;
    __u32 _pad;
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct waits_seen);
} waits_seen SEC(".maps");

SEC("iter/task_file")
int waits_sock(struct bpf_iter__task_file___waits *ctx)
{
    struct task_struct___waits *task = ctx->task;
    struct file___waits *file = ctx->file;
    if (!task || !file)
        return 0;
    __u32 zero = 0;
    struct waits_seen *seen = bpf_map_lookup_elem(&waits_seen, &zero);
    if (!seen)
        return 0;
    if (seen->task != (__u64)task) {
        seen->task = (__u64)task;
        seen->tid = target_tid(task);
    }
    if (seen->tid <= 0)
        return 0;

    unsigned short mode = BPF_CORE_READ(file, f_inode, i_mode);
    if ((mode & WAITS_S_IFMT) != WAITS_S_IFSOCK)
        return 0;
    struct socket___waits *sock = BPF_CORE_READ(file, private_data);
    struct sock___waits *sk = sock ? BPF_CORE_READ(sock, sk) : 0;
    if (!sk)
        return 0;
    __u16 family = BPF_CORE_READ(sk, __sk_common.skc_family);
    if (family != WAITS_AF_INET && family != WAITS_AF_INET6)
        return 0;
    if (BPF_CORE_READ_BITFIELD_PROBED(sk, sk_type) != WAITS_SOCK_STREAM ||
        BPF_CORE_READ_BITFIELD_PROBED(sk, sk_protocol) != WAITS_IPPROTO_TCP)
        return 0;

    struct waits_sock rec = {};
    rec.fd = ctx->fd;
    rec.family = family;
    rec.state = BPF_CORE_READ(sk, __sk_common.skc_state);
    rec.sport = BPF_CORE_READ(sk, __sk_common.skc_num);
    rec.dport = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
    if (family == WAITS_AF_INET) {
        __be32 s = BPF_CORE_READ(sk, __sk_common.skc_rcv_saddr);
        __be32 d = BPF_CORE_READ(sk, __sk_common.skc_daddr);
        __builtin_memcpy(rec.saddr, &s, 4);
        __builtin_memcpy(rec.daddr, &d, 4);
    } else {
        BPF_CORE_READ_INTO(&rec.saddr, sk, __sk_common.skc_v6_rcv_saddr);
        BPF_CORE_READ_INTO(&rec.daddr, sk, __sk_common.skc_v6_daddr);
    }
    struct inet_connection_sock___waits *icsk = (void *)sk;
    if (bpf_core_field_exists(icsk->icsk_retransmits))
        rec.retransmits = BPF_CORE_READ(icsk, icsk_retransmits);
    rec.lrcvtime = BPF_CORE_READ(icsk, icsk_ack.lrcvtime);
    struct tcp_sock___waits *tp = (void *)sk;
    rec.lsndtime = BPF_CORE_READ(tp, lsndtime);
    rec.rcv_tstamp = BPF_CORE_READ(tp, rcv_tstamp);
    rec.snd_una = BPF_CORE_READ(tp, snd_una);
    rec.snd_nxt = BPF_CORE_READ(tp, snd_nxt);
    rec.write_seq = BPF_CORE_READ(tp, write_seq);
    rec.copied_seq = BPF_CORE_READ(tp, copied_seq);
    rec.rcv_nxt = BPF_CORE_READ(tp, rcv_nxt);
    rec.snd_wl1 = BPF_CORE_READ(tp, snd_wl1);
    rec.data_segs_in = BPF_CORE_READ(tp, data_segs_in);
    rec.data_segs_out = BPF_CORE_READ(tp, data_segs_out);
    rec.ino = BPF_CORE_READ(file, f_inode, i_ino);
    rec.jiffies = bpf_jiffies64();
    bpf_seq_write(ctx->meta->seq, &rec, sizeof(rec));
    return 0;
}
