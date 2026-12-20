// SPDX-License-Identifier: GPL-2.0
//
// waits.bpf.c — the target's threads as they are right now, for the waits
// snapshot (#244).
//
// A task iterator. Each read of its link runs waits_task once for every task
// on the host, and it writes one record for each thread of the target:
//
//   - its id inside the target's pid namespace, the key tid_state uses;
//   - its state, and whether it sleeps in I/O wait (in_iowait);
//   - the syscall it is in, with its first three arguments, or none;
//   - the registers a frame-pointer walk starts from: pc, sp, fp, and the
//     link register on arm64.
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
};

// The collector copies each record into bpf.WaitsTask byte for byte; its test
// checks the same numbers.
_Static_assert(sizeof(struct waits_task) == 88, "waits_task: bpf.WaitsTask is 88 bytes");
_Static_assert(__builtin_offsetof(struct waits_task, args) == 16, "waits_task.args");
_Static_assert(__builtin_offsetof(struct waits_task, pc) == 40, "waits_task.pc");
_Static_assert(__builtin_offsetof(struct waits_task, lr) == 64, "waits_task.lr");
_Static_assert(__builtin_offsetof(struct waits_task, comm) == 72, "waits_task.comm");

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

SEC("iter/task")
int waits_task(struct bpf_iter__task___waits *ctx)
{
    struct task_struct___waits *task = ctx->task;
    if (!task)
        return 0;
    __u32 zero = 0;
    struct waits_cfg *cfg = bpf_map_lookup_elem(&waits_cfg, &zero);
    if (!cfg || !cfg->tgid)
        return 0;

    // The task's own innermost pid namespace, and its numbers there.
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

    struct waits_task rec = {};
    rec.tid = (__u32)tid;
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
