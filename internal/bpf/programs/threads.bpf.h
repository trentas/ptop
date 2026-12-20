/* SPDX-License-Identifier: GPL-2.0 */
/*
 * threads.bpf.h — what threads.bpf.c and offcpu.bpf.c share (#228).
 *
 * offcpu.bpf.c holds one program, offcpu_classify, which threads.bpf.c's
 * sched_switch program tail-calls when a target thread goes to sleep. It is a
 * separate object so the threads probe stays what it was: no BTF needed, and
 * nothing more on the switch path when the offcpu probe is off. The Go side
 * loads the classifier with this header's maps replaced by the threads
 * object's (MapReplacements), so both read and write the same entries.
 */
#ifndef PTOP_THREADS_BPF_H
#define PTOP_THREADS_BPF_H

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

// Stable layout of the sched:sched_switch tracepoint.
// /sys/kernel/debug/tracing/events/sched/sched_switch/format
struct sched_switch_args {
    unsigned long long _pad;     // common_type/flags/preempt_count/pid (8B)
    char prev_comm[16];          // offset 8
    int prev_pid;                // offset 24
    int prev_prio;               // offset 28
    long prev_state;             // offset 32
    char next_comm[16];          // offset 40
    int next_pid;                // offset 56
    int next_prio;               // offset 60
};

// Field order matters, and it is the CPU tracer's rule (#108): the totals come
// first and the program writes a stamp BEFORE the total it closes into. A map
// lookup that copies in address order then reads a total before the stamps, so
// it cannot see an interval in a total and still open on its stamp — that read
// would count it twice. Nothing guarantees the copy order, or the store order
// on arm64, so the collector also keeps a per-thread high-water mark: a torn
// read moves a slice into the next window, it never counts it twice in sum.
//
// off_class and off_stack say what the open asleep interval waits on, when
// the offcpu probe runs (#228). The classifier writes them after the stamps;
// 0 is a wait it has not classified.
struct thread_state {
    __u64 on_cpu_ns_total;
    __u64 off_cpu_ns_total;    // asleep (S, D, T...)
    __u64 runq_ns_total;       // runnable, waiting for a CPU after a preemption
    __u64 ctx_switches;
    __u64 last_on_cpu_ns;      // the later of the two stamps is the open interval
    __u64 last_off_cpu_ns;
    __u64 off_kind;            // OFF_* for the interval that began at last_off_cpu_ns
    __u32 off_class;           // OFFCPU_* class of the asleep interval; 0 unclassified
    __s32 off_stack;           // its user stack id, or OFFCPU_STACK_*
};

// ─── The class of a wait (#228) ─────────────────────────────────────────────
//
// The classifier records what the kernel says about the sleeping thread, and
// the collector turns it into a reason (lock, disk, net, poll, sleep, fault,
// other) by a table in Go, where it is tested and versioned:
//
//   bits  0-15  the syscall the thread sleeps in, or OFFCPU_NO_SYSCALL
//   bits 16-19  the fd class of its first argument (FD_CLASS_*), for the
//               read/write family only
//   bit  20     the task's in_iowait: the kernel accounts the sleep as I/O wait
//   bit  21     TASK_UNINTERRUPTIBLE at the switch-out
//   bit  22     stopped or traced (T, t) at the switch-out
//   bit  31     set on every class, so a class is never 0
#define OFFCPU_NR_MASK           0xffffu
#define OFFCPU_NO_SYSCALL        0xffffu
#define OFFCPU_FD_SHIFT          16
#define OFFCPU_FD_MASK           0xfu
#define OFFCPU_F_IOWAIT          (1u << 20)
#define OFFCPU_F_UNINTERRUPTIBLE (1u << 21)
#define OFFCPU_F_STOPPED         (1u << 22)
#define OFFCPU_CLASSIFIED        (1u << 31)

// off_stack when it holds no stack id.
#define OFFCPU_STACK_NONE  -1 // none taken: a futex wait (the futex probe owns its sites), or unclassified
#define OFFCPU_STACK_LOST  -2 // the walk failed or the stack map refused it: counted

// tid_state is keyed by the target's namespace-local tid.
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, __u32);
    __type(value, struct thread_state);
    __uint(max_entries, 8192);
} tid_state SEC(".maps");

// offcpu_pending hands the classifier the thread to classify: the sched_switch
// program fills it on this CPU right before the tail call.
struct offcpu_pending {
    __u32 ns_tid;
};

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, __u32);
    __type(value, struct offcpu_pending);
    __uint(max_entries, 1);
} offcpu_pending SEC(".maps");

#endif /* PTOP_THREADS_BPF_H */
