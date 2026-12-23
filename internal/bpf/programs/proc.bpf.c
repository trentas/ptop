// SPDX-License-Identifier: GPL-2.0
//
// proc.bpf.c — exec lineage (#60): reconstructs the process tree the target
// spawns via the scheduler's fork/exec/exit tracepoints.
//
//   sched/sched_process_fork  → a fork/clone (parent_pid → child_pid)
//   sched/sched_process_exec  → an execve (pid + the executed filename)
//   sched/sched_process_exit  → a task exit (pid)
//
// Target filtering — like signal.bpf.c (#58), NOT like the per-subsystem
// programs. These tracepoints report task pids in the INITIAL (global) pid
// namespace, and at fork/exec/exit the relevant task is not necessarily the
// "current" task in a projectable way, so bpf_get_ns_current_pid_tgid() /
// pid_is_target() don't apply. Instead we keep a `proc_tracked` set of GLOBAL
// pids, seeded by the Go loader with the target's global pid (from
// /proc/<pid>/status NSpid) and grown on every fork whose PARENT is tracked —
// so the whole descendant subtree is captured. A tracked pid is removed on its
// exit.
//
// Threads vs processes: sched_process_fork fires for clone(CLONE_THREAD) too, so
// "fork" events include thread creation and the tracked set holds thread pids as
// well as process pids. That is deliberate — it both matches the issue's
// "execve / clone / fork" wording and makes the subtree filter robust (a child
// forked by a worker thread of the target is still attributed, because the
// worker thread's pid is tracked). Consumers that want only processes can filter
// on pid==tgid downstream.
//
// The loader seeds the set with the target and every task of its subtree that
// exists at attach: its threads, and its children's, down the tree (#241).
// Seeding the target's pid alone missed every fork from any other thread, and
// a Go program forks from whichever thread runs the call.
//
// A command's tree (#226). `ptop -- <command>` starts the command in a cgroup
// of its own, after every probe has attached, so the tree has no pid to seed
// until it exists, and its root is forked by ptop, which is no part of it. So
// in that scope (in_cgroup) a fork, an exec or an exit also counts when the
// task it runs in is inside the target cgroup: the parent at a fork, the task
// itself at an exec and an exit. The kernel puts a task in its cgroup at birth
// (CLONE_INTO_CGROUP), so a process that starts and ends within a millisecond
// is in it for its whole life. The task joins proc_tracked there too, for the
// two events that run in another task's context: a signal names its receiver,
// and an OOM mark its victim.
//
// A command's tree without a cgroup (#226, tree_tracking). Where ptop cannot
// make the command a cgroup of its own (a container whose cgroup tree is read
// only), the tree is proc_tracked itself, and ptop hands the same map to every
// other program as their filter (target.bpf.h's ptop_tree). Its root is the
// command, which ptop forks: ptop arms proc_tree_arm with the thread that
// starts the command, named in ptop's own pid namespace, since that is how
// ptop knows itself. A fork that thread makes while armed notes its child,
// and that child's exec makes it the root: tracked from the exec on, before
// its first instruction, and disarmed. A fork of the launcher that never
// execs (Go checks clone's pidfd support with one) is a note the next fork
// replaces. Every fork of a member after that is a member at birth, as in pid
// mode. tree_census counts the members still running when the command exits.
//
// Why a process died (#241). At sched_process_exit the current task is the
// exiting one, and do_exit() has set its exit_code before the tracepoint
// fires. The exit of a thread group's LAST thread carries the status its
// parent's wait() will read: the group's exit code when the group is exiting
// together (exit_group, a fatal signal), the leader's own otherwise. Which
// exit is the last one is the tracepoint's group_dead (6.16+), relocated by
// CO-RE; before 6.16 it is derived from signal->live, which do_exit() has
// already decremented, and two threads exiting together can both read 0. The
// collector keeps the first per process.
//
// Two more tracepoints, both rare:
//   signal/signal_generate  the first SIGTERM to a tracked process, and
//                           whether a SIGKILL followed: the grace window.
//                           The first SIGTERM is also a record, so the
//                           collector can read what the process waits on
//                           from then until its exit (#241)
//   oom/mark_victim         the OOM killer chose a tracked task; from 6.9 the
//                           event carries the victim's memory composition
//
// Maps:
//   proc_tracked  HASH      __u32 global pid → __u8 (seeded with the target)
//   proc_term     LRU_HASH  __u32 global tgid → its first SIGTERM
//   proc_events   RINGBUF   per-event channel → user-space
//   proc_lost     PERCPU    what was not recorded: a full ring, a full set
//   proc_tree_arm ARRAY     the command's launch, for a tree followed here

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>

#include "target.bpf.h" // ptop_target_cgroup, for a command's tree (#226)

char LICENSE[] SEC("license") = "GPL";

#define PROC_FORK 0
#define PROC_EXEC 1
#define PROC_EXIT 2
#define PROC_OOM  3
#define PROC_TERM 4 // the first SIGTERM to a tracked process (#241)

// exit_flags bits, mirrored in pkg/collector/proclifecycle_decode.go.
#define EXIT_GROUP_DEAD     (1u << 0) // the last thread of its process
#define EXIT_GROUP_DEAD_TP  (1u << 1) // ...as the tracepoint said, not derived
#define EXIT_TERM_SEEN      (1u << 2) // a SIGTERM reached the process first
#define EXIT_KILL_AFTER     (1u << 3) // ...and a SIGKILL after it
#define OOM_COMPOSITION     (1u << 4) // the oom record carries the composition

#define SIGNAL_GROUP_EXIT 0x00000004 // include/linux/sched/signal.h
#define SIG_KILL 9
#define SIG_TERM 15

// Set by the selftest to grade the pre-6.16 path on a kernel that has the
// field (bpf.DeriveGroupDeadForSelftest).
const volatile __u32 derive_group_dead = 0;

// Set by the loader for a command's tree (#226): ptop_target_cgroup holds the
// cgroup the command was started in.
const volatile __u32 in_cgroup = 0;

// Set by the loader for a command's tree followed here (#226): proc_tracked
// is the tree, every other program filters on it, and proc_tree_arm says
// which fork of ptop's is the command.
const volatile __u32 tree_tracking = 0;

// proc_lost's slots, mirrored in internal/bpf/proc.go.
#define LOST_RING      0 // a record the ring had no room for
#define LOST_UNTRACKED 1 // a task proc_tracked had no room for

#define COMM_LEN 16
#define FILENAME_LEN 128

// Tracepoint layouts, hand-laid from the `format` files (offsets after the
// 8-byte common header common_type/flags/preempt_count/pid). The loader checks
// each against the running kernel's before it loads the program (#210,
// tplayout.go), so a field that moved refuses the program instead of reading
// the wrong bytes.
//
// sched/sched_process_fork is the one that moved. Until 6.15 its comms were
// char[16], and child_pid was at offset 44. 6.16 made them __data_loc (a
// 4-byte offset/len descriptor), and child_pid moved to 20. The program read
// it at 20, so on every kernel before 6.16 a child's pid was four bytes of its
// parent's name, usually 0. CO-RE reads it where this kernel puts it. The
// parent pid and comm come from offset-free helpers (current == parent at
// fork).
struct trace_event_raw_sched_process_fork___ptop {
    int child_pid;
} __attribute__((preserve_access_index));

// sched/sched_process_exec: __data_loc filename@8 (u32: low16 offset, high16
// len), pid@12, old_pid@16. old_pid differs from pid when a thread other than
// the leader execs: it takes the leader's pid, and its own is released with
// no exit of its own.
struct sched_process_exec_args {
    unsigned long long _pad;
    unsigned int filename; // __data_loc
    int pid;
    int old_pid;
};

// sched/sched_process_exit: comm[16]@8, pid@24, prio@28.
struct sched_process_exit_args {
    unsigned long long _pad;
    char comm[COMM_LEN];
    int pid;
};

// The kernel's own layouts, to the depth read, relocated by CO-RE.
struct signal_struct___ptop {
    struct { int counter; } live; // atomic_t: threads not yet exited
    int group_exit_code;
    unsigned int flags;
} __attribute__((preserve_access_index));

struct task_struct___ptop {
    int pid;
    int tgid;
    int exit_code;
    struct task_struct___ptop *group_leader;
    struct signal_struct___ptop *signal;
} __attribute__((preserve_access_index));

// sched_process_exit's own record from 6.16, which added group_dead. Before
// that the event shared sched_process_template, and this type is absent.
struct trace_event_raw_sched_process_exit___ptop {
    _Bool group_dead;
} __attribute__((preserve_access_index));

// oom/mark_victim: pid at 8 on every kernel; the rest from 6.9, in kB.
struct mark_victim_args {
    unsigned long long _pad;
    int pid;
};

struct trace_event_raw_mark_victim___ptop {
    __u32 __data_loc_comm;
    unsigned long total_vm;
    unsigned long anon_rss;
    unsigned long file_rss;
    unsigned long shmem_rss;
    unsigned int uid;
    unsigned long pgtables;
    short oom_score_adj;
} __attribute__((preserve_access_index));

// signal/signal_generate, as signal.bpf.c lays it out.
struct signal_generate_args {
    unsigned long long _pad;
    int sig;
    int _errno;
    int _code;
    char _comm[16];
    int pid;   // the receiver, global
};

// proc_event is published via the proc_events ring buffer. Fixed 240-byte
// layout — keep in sync with ProcRecord in internal/bpf/proc.go.
struct proc_event {
    __u64 ts_ns;
    __u32 kind; // PROC_FORK | PROC_EXEC | PROC_EXIT | PROC_OOM | PROC_TERM
    __s32 pid;  // subject: child for fork, the task itself for exec/exit, the victim for oom, the receiver for term
    __s32 ppid; // parent (fork only; 0 otherwise)
    __u32 _pad;
    char comm[COMM_LEN];
    char filename[FILENAME_LEN]; // exec only; "" otherwise
    // exit
    __s32 tgid;        // the exiting task's process, global
    __s32 exit_code;   // wait-status encoding: status << 8, or signal | 0x80 core
    __u32 flags;       // EXIT_* | OOM_COMPOSITION
    __s32 oom_score_adj;
    __u64 term_ns;     // first SIGTERM → exit, with EXIT_TERM_SEEN
    // oom, with OOM_COMPOSITION, in kB
    __u64 total_vm;
    __u64 anon_rss;
    __u64 file_rss;
    __u64 shmem_rss;
    __u64 pgtables;
    __u32 uid;
    __u32 _pad2;
};

struct term_note {
    __u64 ts_ns;
    __u32 killed;
    __u32 _pad;
};

// The command's launch, for a tree followed here (#226). 32 bytes; keep
// treeArm in internal/bpf/tree.go identical.
struct tree_arm {
    __u64 dev;   // ptop's pid namespace, for bpf_get_ns_current_pid_tgid
    __u64 ino;
    __u32 tid;   // the thread that starts the command, in that namespace; 0 disarmed
    __u32 child; // the global pid of its last fork while armed
    __u32 root;  // the global pid of the root, once its exec took it in
    __u32 _pad;
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, __u32);  // global pid
    __type(value, __u8); // present == tracked
    __uint(max_entries, 4096);
} proc_tracked SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, __u32); // global tgid
    __type(value, struct term_note);
    __uint(max_entries, 1024);
} proc_term SEC(".maps");

// Replaced by ptop's own for a tree followed here, which ptop arms and reads.
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, struct tree_arm);
    __uint(max_entries, 1);
} proc_tree_arm SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 18); // 256KB — lifecycle events are low-rate
} proc_events SEC(".maps");

// Nothing is dropped silently (#226). A build forks in storms, and a ring
// whose reader is behind refuses a record. A full proc_tracked refuses a
// task: in pid mode its whole subtree goes unseen, and in a command's tree
// its signals and its OOM mark do. Per CPU, so a count is a plain add.
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, __u32);
    __type(value, __u64);
    __uint(max_entries, 2);
} proc_lost SEC(".maps");

static __always_inline void count_lost(__u32 slot)
{
    __u64 *n = bpf_map_lookup_elem(&proc_lost, &slot);
    if (n)
        *n += 1;
}

static __always_inline int is_tracked(__u32 pid)
{
    return bpf_map_lookup_elem(&proc_tracked, &pid) != 0;
}

// in_tree: the current task is in the command's cgroup (#226). Only in that
// scope; a pid target is its tracked set alone.
static __always_inline int in_tree(void)
{
    return in_cgroup && cgroup_is_target();
}

static __always_inline void track(__u32 pid)
{
    __u8 one = 1;
    if (bpf_map_update_elem(&proc_tracked, &pid, &one, BPF_ANY) != 0)
        count_lost(LOST_UNTRACKED);
}

// note_launch: the current task forked child outside the tree. If it is the
// thread ptop armed, child may be the command (#226).
static __always_inline void note_launch(__u32 child)
{
    __u32 key = 0;
    struct tree_arm *a = bpf_map_lookup_elem(&proc_tree_arm, &key);
    if (!a || !a->tid)
        return;
    struct bpf_pidns_info ns = {};
    if (bpf_get_ns_current_pid_tgid(a->dev, a->ino, &ns, sizeof(ns)) != 0 || ns.pid != a->tid)
        return;
    a->child = child;
}

// take_root: pid execs outside the tree. It is the root when it is the
// launcher's last fork: tracked, and the arm spent.
static __always_inline int take_root(__u32 pid)
{
    __u32 key = 0;
    struct tree_arm *a = bpf_map_lookup_elem(&proc_tree_arm, &key);
    if (!a || !a->tid || a->child != pid)
        return 0;
    __u8 one = 1;
    if (bpf_map_update_elem(&proc_tracked, &pid, &one, BPF_ANY) != 0) {
        count_lost(LOST_UNTRACKED);
        return 0;
    }
    a->root = pid;
    a->tid = 0;
    return 1;
}

static __always_inline struct proc_event *reserve(void)
{
    struct proc_event *e = bpf_ringbuf_reserve(&proc_events, sizeof(*e), 0);
    if (!e)
        count_lost(LOST_RING);
    return e;
}

SEC("tracepoint/sched/sched_process_fork")
int handle_fork(struct trace_event_raw_sched_process_fork___ptop *ctx)
{
    // current == parent at sched_process_fork, so the parent's global pid comes
    // from the helper (offset-free — avoids depending on the __data_loc layout).
    __u32 ppid = (__u32)bpf_get_current_pid_tgid();
    if (!is_tracked(ppid) && !in_tree()) {
        if (tree_tracking)
            note_launch((__u32)ctx->child_pid);
        return 0;
    }

    // The child (process or thread) is a descendant — track it so its own
    // forks are attributed too.
    __u32 child = (__u32)ctx->child_pid;
    track(child);

    struct proc_event *e = reserve();
    if (!e)
        return 0;
    __builtin_memset(e, 0, sizeof(*e));
    e->ts_ns = bpf_ktime_get_ns();
    e->kind = PROC_FORK;
    e->pid = ctx->child_pid;
    e->ppid = (__s32)ppid;
    // The child inherits the parent's comm at fork (the post-exec name shows in
    // the subsequent exec event); bpf_get_current_comm gives it offset-free.
    bpf_get_current_comm(e->comm, sizeof(e->comm));
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("tracepoint/sched/sched_process_exec")
int handle_exec(struct sched_process_exec_args *ctx)
{
    __u32 pid = (__u32)ctx->pid;
    if (!is_tracked(pid)) {
        // The root of a command's tree: ptop forked it, so no fork of a
        // tracked task or of the tree's added it (#226).
        if (in_tree())
            track(pid);
        else if (!tree_tracking || !take_root(pid))
            return 0;
    }
    // A thread that execs takes its leader's pid, and its own goes with no
    // exit to remove it.
    __u32 old = (__u32)ctx->old_pid;
    if (old != pid)
        bpf_map_delete_elem(&proc_tracked, &old);

    struct proc_event *e = reserve();
    if (!e)
        return 0;
    __builtin_memset(e, 0, sizeof(*e));
    e->ts_ns = bpf_ktime_get_ns();
    e->kind = PROC_EXEC;
    e->pid = ctx->pid;
    bpf_get_current_comm(e->comm, sizeof(e->comm));
    // Read the executed path from the tracepoint's __data_loc field: the low 16
    // bits are the byte offset of the string within the record (relative to
    // ctx). The size is the CONSTANT sizeof(filename), so the verifier accepts
    // the read directly (no variable-length mask needed).
    unsigned short off = (unsigned short)(ctx->filename & 0xFFFF);
    bpf_probe_read_kernel_str(e->filename, sizeof(e->filename), (void *)ctx + off);
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("tracepoint/sched/sched_process_exit")
int handle_exit(struct sched_process_exit_args *ctx)
{
    __u32 pid = (__u32)ctx->pid;
    if (!is_tracked(pid) && !in_tree())
        return 0;

    __u32 tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    struct task_struct___ptop *task = (void *)bpf_get_current_task();
    struct signal_struct___ptop *sig = BPF_CORE_READ(task, signal);
    __u32 flags = 0;
    int group_dead;
    if (!derive_group_dead &&
        bpf_core_field_exists(((struct trace_event_raw_sched_process_exit___ptop *)ctx)->group_dead)) {
        group_dead = ((struct trace_event_raw_sched_process_exit___ptop *)ctx)->group_dead;
        flags |= EXIT_GROUP_DEAD_TP;
    } else {
        group_dead = BPF_CORE_READ(sig, live.counter) == 0;
    }

    // A thread leaves the set at its exit, but the leader's pid stays until
    // the process ends: the OOM killer sends its SIGKILL before it marks the
    // victim, by the leader's pid, and a leader that exits at once would
    // otherwise be gone from the set when the mark is filtered (#241).
    if (pid != tgid)
        bpf_map_delete_elem(&proc_tracked, &pid);
    if (group_dead)
        bpf_map_delete_elem(&proc_tracked, &tgid);

    struct proc_event *e = reserve();
    if (!e)
        return 0;
    __builtin_memset(e, 0, sizeof(*e));
    e->ts_ns = bpf_ktime_get_ns();
    e->kind = PROC_EXIT;
    e->pid = ctx->pid;
    __builtin_memcpy(e->comm, ctx->comm, sizeof(e->comm));
    e->tgid = (__s32)tgid;
    e->flags = flags;
    e->exit_code = BPF_CORE_READ(task, exit_code);
    if (group_dead) {
        e->flags |= EXIT_GROUP_DEAD;
        // What wait() reads (wait_task_zombie): the group's code when the
        // group exited together, else the leader's own.
        if (BPF_CORE_READ(sig, flags) & SIGNAL_GROUP_EXIT)
            e->exit_code = BPF_CORE_READ(sig, group_exit_code);
        else
            e->exit_code = BPF_CORE_READ(task, group_leader, exit_code);
        struct term_note *tn = bpf_map_lookup_elem(&proc_term, &tgid);
        if (tn) {
            e->flags |= EXIT_TERM_SEEN;
            if (tn->killed)
                e->flags |= EXIT_KILL_AFTER;
            e->term_ns = e->ts_ns - tn->ts_ns;
            bpf_map_delete_elem(&proc_term, &tgid);
        }
    }
    bpf_ringbuf_submit(e, 0);
    return 0;
}

// The grace window: the first SIGTERM a tracked process is sent, and whether a
// SIGKILL followed it. Keyed by the receiver the event names, which is the
// process (its leader's pid) for a signal sent to the process; a SIGTERM sent
// to one thread with tgkill is not noted. The first one is a record too: the
// collector reads the target's off-CPU waits there, and again at the exit
// (#241). A later SIGTERM finds the note and sends nothing.
SEC("tracepoint/signal/signal_generate")
int handle_signal(struct signal_generate_args *ctx)
{
    if (ctx->sig != SIG_TERM && ctx->sig != SIG_KILL)
        return 0;
    __u32 pid = (__u32)ctx->pid;
    if (!is_tracked(pid))
        return 0;
    if (ctx->sig == SIG_TERM) {
        struct term_note n = { .ts_ns = bpf_ktime_get_ns() };
        if (bpf_map_update_elem(&proc_term, &pid, &n, BPF_NOEXIST) != 0)
            return 0;
        struct proc_event *e = reserve();
        if (!e)
            return 0;
        __builtin_memset(e, 0, sizeof(*e));
        e->ts_ns = n.ts_ns;
        e->kind = PROC_TERM;
        e->pid = (__s32)pid;
        bpf_ringbuf_submit(e, 0);
        return 0;
    }
    struct term_note *n = bpf_map_lookup_elem(&proc_term, &pid);
    if (n)
        n->killed = 1;
    return 0;
}

// The OOM killer chose a tracked task. The current task is whichever task's
// allocation ran out, so nothing is read from it.
SEC("tracepoint/oom/mark_victim")
int handle_oom(struct mark_victim_args *ctx)
{
    __u32 pid = (__u32)ctx->pid;
    if (!is_tracked(pid))
        return 0;
    struct proc_event *e = reserve();
    if (!e)
        return 0;
    __builtin_memset(e, 0, sizeof(*e));
    e->ts_ns = bpf_ktime_get_ns();
    e->kind = PROC_OOM;
    e->pid = ctx->pid;
    struct trace_event_raw_mark_victim___ptop *v = (void *)ctx;
    if (bpf_core_field_exists(v->anon_rss)) {
        e->flags |= OOM_COMPOSITION;
        e->total_vm = v->total_vm;
        e->anon_rss = v->anon_rss;
        e->file_rss = v->file_rss;
        e->shmem_rss = v->shmem_rss;
        e->pgtables = v->pgtables;
        e->uid = v->uid;
        e->oom_score_adj = v->oom_score_adj;
        unsigned short off = (unsigned short)(v->__data_loc_comm & 0xFFFF);
        bpf_probe_read_kernel_str(e->comm, sizeof(e->comm), (void *)ctx + off);
    }
    bpf_ringbuf_submit(e, 0);
    return 0;
}

// The members of a command's tree followed here that still run: each live
// process whose leader is in proc_tracked, written as its global pid (#226).
// A leader leaves the set when its process ends, so a zombie is not counted.
// The context is the kernel's struct bpf_iter__task, two pointers, declared
// plain as waits.bpf.c declares it. Loaded only for such a tree.
struct seq_file;
struct bpf_iter_meta___proc {
    struct seq_file *seq;
};
struct bpf_iter__task___proc {
    struct bpf_iter_meta___proc *meta;
    void *task;
};

SEC("iter/task")
int tree_census(struct bpf_iter__task___proc *ctx)
{
    struct task_struct___ptop *task = ctx->task;
    if (!task)
        return 0;
    __u32 pid = (__u32)BPF_CORE_READ(task, pid);
    if (pid != (__u32)BPF_CORE_READ(task, tgid) || !is_tracked(pid))
        return 0;
    bpf_seq_write(ctx->meta->seq, &pid, sizeof(pid));
    return 0;
}
