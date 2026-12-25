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
    __u32 off_class;           // the asleep interval's class (waitclass.bpf.h); 0 unclassified
    __s32 off_stack;           // its user stack id, or OFFCPU_STACK_*
    __u64 off_copy;            // the copy of that stack (stackcopy.bpf.h), 0 for none
};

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
