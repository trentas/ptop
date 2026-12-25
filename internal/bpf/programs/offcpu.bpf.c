// SPDX-License-Identifier: GPL-2.0
//
// offcpu.bpf.c — what a target thread going to sleep waits on, and where (#228).
//
// One program, offcpu_classify, never attached: threads.bpf.c's sched_switch
// program tail-calls it at the switch-out of a target thread that goes to
// sleep, with the thread's namespace tid in offcpu_pending. prev is current
// there, so everything the classifier reads is the sleeping thread's own:
//
//   - the syscall it sleeps in, from its saved user registers (pt_regs), or
//     none: a sleep outside a syscall is a page fault's;
//   - for the read/write family, the class of the fd it reads or writes, so a
//     read that waits on a socket is not taken for one that waits on a file;
//   - in_iowait, which the kernel sets for the sleeps it accounts as I/O wait
//     (io_schedule), and whether the sleep is uninterruptible or a stop;
//   - its user stack, except in a futex wait, whose sites the futex probe
//     already has (and so walks already), and in a stop.
//
// It records them in the thread's tid_state entry, which the threads program
// charges when the sleep ends. The collector turns the class into a reason by
// a table in Go (pkg/collector/offcpu.go). The other candidate, classifying by
// the top kernel frames at the switch-out, was measured against this one: see
// bench/results/2026-12-19-aarch64-offcpu-cost.txt.
//
// Its own object, because it reads the task through CO-RE (the kernel's BTF)
// and walks the user stack, and the threads probe needs neither. The Go side
// loads it with tid_state and offcpu_pending replaced by the threads object's.

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <asm/unistd.h>
#include "threads.bpf.h"
#include "waitclass.bpf.h"
#include "target.bpf.h"
#define STACKCOPY_TASK_REGS
#include "stackcopy.bpf.h"

char LICENSE[] SEC("license") = "GPL";

// User-stack depth per wait. Matches FUTEX_STACK_DEPTH; offcpuStackDepth in
// internal/bpf/offcpu.go.
#define OFFCPU_STACK_DEPTH 32

// A stack map is a hash with no chaining: a stack whose bucket holds another
// stack is refused (-EEXIST) and its wait is counted lost, never given the
// other stack's id. So the map is sized like the heap's and cpuprof's, where
// the few dozen stacks a process waits in rarely collide: ~4 MiB, allocated
// at load.
struct {
    __uint(type, BPF_MAP_TYPE_STACK_TRACE);
    __uint(key_size, sizeof(__u32));
    __uint(value_size, OFFCPU_STACK_DEPTH * sizeof(__u64));
    __uint(max_entries, 16384);
} offcpu_stacks SEC(".maps");

// futex_family is the calls the futex probe takes its stacks at.
static __always_inline int futex_family(long nr)
{
    switch (nr) {
    case __NR_futex:
#ifdef __NR_futex_waitv
    case __NR_futex_waitv:
#endif
#ifdef __NR_futex_wait
    case __NR_futex_wait:
#endif
        return 1;
    default:
        return 0;
    }
}

// Layout of the sched:sched_switch tracepoint, up to the one field this
// program reads. A member named with a leading _ is not read, so the layout
// check (#210) does not compare it.
// The threads program's own filter, shared by the loader. The task was matched
// before the tail call; it is asked again only before its memory is read, so
// the check of the bytecode (#211) holds for this object by itself.
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, struct target_filter);
    __uint(max_entries, 1);
} threads_target_pid SEC(".maps");

struct offcpu_switch_args {
    unsigned long long _pad;     // common_type/flags/preempt_count/pid (8B)
    char _prev_comm[16];         // offset 8
    int _prev_pid;               // offset 24
    int _prev_prio;              // offset 28
    long prev_state;             // offset 32
};

SEC("tracepoint/sched/sched_switch")
int offcpu_classify(struct offcpu_switch_args *ctx)
{
    __u32 key = 0;
    struct offcpu_pending *p = bpf_map_lookup_elem(&offcpu_pending, &key);
    if (!p || !p->ns_tid)
        return 0;
    __u32 tid = p->ns_tid;
    p->ns_tid = 0;
    struct thread_state *s = bpf_map_lookup_elem(&tid_state, &tid);
    if (!s)
        return 0;

    long nr, arg0;
    __u32 cls = wait_class(ctx->prev_state, &nr, &arg0);
    int stopped = (cls & OFFCPU_F_STOPPED) != 0;

    __s32 stack = OFFCPU_STACK_NONE;
    if (!stopped && !futex_family(nr)) {
        long id = bpf_get_stackid(ctx, &offcpu_stacks, BPF_F_USER_STACK);
        stack = id < 0 ? OFFCPU_STACK_LOST : (__s32)id;
    }
    // The copy does not need the kernel's walk. A program that keeps no frame
    // pointer can walk to another stack at every sleep, until the map refuses
    // them all: the copies are then all there is.
    __u64 copy = 0;
    if (stack != OFFCPU_STACK_NONE) {
        struct stackcopy_state *sc = stackcopy_begin();
        if (sc) {
            __u32 prob = stackcopy_draw(sc, 0);
            if (prob && pid_is_target(&threads_target_pid))
                copy = stackcopy_take(sc, ctx, prob, cls, stack);
        }
    }
    // The class last: a reader that sees it sees the stack it goes with.
    s->off_copy = copy;
    s->off_stack = stack;
    s->off_class = cls;
    return 0;
}
