// SPDX-License-Identifier: GPL-2.0
//
// stackcopy.bpf.h — a sampled copy of the user stack, beside the kernel's
// frame-pointer walk (#221). Shared by futex, offcpu, heap and security.
//
// Those programs count in the kernel by the stack bpf_get_stackid walked,
// which follows frame pointers alone: past a frame that keeps none, the
// callers are skipped or missing, and two of them share one id. cpuprof
// copies the stack of every sample, 99 a second. These events come hundreds
// of thousands a second, and a copy is 12 KiB, so they are sampled.
//
// The counters do not change. They stay exact, keyed by the frame-pointer
// stack. A copy is evidence beside them: ptop unwinds it, and divides each
// frame-pointer stack's row among the full stacks its copies showed
// (pkg/collector/stackshare.go).
//
//   - Which events. Each CPU has a budget of `cap` copies per 100ms. An event
//     under the budget is copied, so a target below it (most locks, most
//     sleeps) is a census and its division exact. Past it, an event is taken
//     with probability p, drawn at random: taking the first ones, or every
//     nth, would lock onto a periodic workload's phase (goalloc.bpf.c).
//   - p follows the busier of the last window and this one so far. It rides
//     the record, and ptop weighs the copy 1/p.
//   - Where the event has a size (an allocation), half the budget is drawn by
//     count and half by bytes. By count alone, the one large block a second
//     beside a million small ones is never copied, and its live bytes would
//     be credited to the small ones' callers.
//   - A burst out of nothing has no last window to pace it. Its i-th event is
//     taken with p = cap/i, so its copies grow with the logarithm of its
//     length: ~230 of 100,000 events. A hard limit of 12 × cap a window is
//     past that. Set at 4 × cap, it was reached 500 events in, and the rest of
//     the window had no evidence.
//   - The ring wakes nobody: ptop drains it every 50ms. Full, it refuses the
//     copy, which counts in `lost`, and the event is counted as ever.
//
// cap is 0 until the loader writes it, and stays 0 outside pid mode: a cgroup
// or a tree spans processes, and there is no one memory map to unwind
// against.
//
// The includer defines STACKCOPY_TASK_REGS when its context is not the user's
// registers (a tracepoint): they are then the ones the task saved entering
// the kernel, bpf_task_pt_regs, 5.15+. A uretprobe's context is them.
//
// The caller must have proven the current task is the target's before it
// takes a copy: helperguard.go checks the bytecode (#211).

#ifndef PTOP_STACKCOPY_BPF_H
#define PTOP_STACKCOPY_BPF_H

#include <linux/bpf.h>
#include <linux/ptrace.h>
#include <linux/bpf_perf_event.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#define STACKCOPY_PAGE      4096
#define STACKCOPY_PAGES     3
#define STACKCOPY_MAX_CAPS  12
#define STACKCOPY_WINDOW_NS 100000000ULL
#define STACKCOPY_P_SHIFT   24
#define STACKCOPY_P_ONE     (1ULL << STACKCOPY_P_SHIFT)

// One copy. Mirrored by StackCopy's decoder in internal/bpf/stackcopy.go.
struct stack_copy {
    __u64 id;       // never 0, never reused in a capture
    __u64 aux;      // what the event was about: a futex word, a class, a size
    __s32 fp_stack; // the frame-pointer stack the event is counted under
    __u32 p;        // the probability it was taken with, × 2^24
    __u32 copied;   // bytes of stack copied: whole pages
    __u32 _pad;
    __u64 pc, sp, fp, lr;
    __u64 base;     // the user address of stack[0]: sp's page
    __u8 stack[STACKCOPY_PAGES * STACKCOPY_PAGE];
};

// Per CPU, and written without a lock: a uprobe program can be preempted by
// another on its CPU, and what a race loses is a little of the pacing. An id
// must be unique, so it is not counted here: see stackcopy_take.
struct stackcopy_state {
    __u32 cap;        // copies per window, written by the loader; 0: off
    __u32 taken;      // this window's
    __u64 started;    // when this window began
    __u64 n, prev_n;  // events this window, and the last
    __u64 bytes, prev_bytes;
    __u64 taken_total;
    __u64 lost;       // drawn, and refused by the ring
};

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, __u32);
    __type(value, struct stackcopy_state);
    __uint(max_entries, 1);
} stackcopy_state SEC(".maps");

// Sized by the loader. One page where copies are off.
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 4096);
} stack_copies SEC(".maps");

#ifdef STACKCOPY_TASK_REGS
// Load-time constant: the kernel has bpf_task_pt_regs. The verifier never
// sees the call where it is 0.
const volatile __u32 stackcopy_task_regs = 0;
#endif

// stackcopy_draw decides whether this event's stack is copied: the
// probability it was taken with, or 0.
static __always_inline __u32 stackcopy_draw(struct stackcopy_state *st, __u64 size)
{
    __u64 now = bpf_ktime_get_ns();
    __u64 age = now - st->started;
    if (age >= STACKCOPY_WINDOW_NS) {
        int idle = age >= 2 * STACKCOPY_WINDOW_NS;
        st->prev_n = idle ? 0 : st->n;
        st->prev_bytes = idle ? 0 : st->bytes;
        st->n = 0;
        st->bytes = 0;
        st->taken = 0;
        st->started = now;
    }
    if (size > 0xffffffffULL)
        size = 0xffffffffULL; // keeps the product below in 64 bits
    st->n += 1;
    st->bytes += size;
    __u64 n = st->n > st->prev_n ? st->n : st->prev_n;
    __u64 bytes = st->bytes > st->prev_bytes ? st->bytes : st->prev_bytes;
    __u64 cap = st->cap & 0xff;
    __u64 p = STACKCOPY_P_ONE;
    if (n > cap && n) {
        if (size && bytes) {
            p = (cap << (STACKCOPY_P_SHIFT - 1)) / n +
                ((cap * size) << (STACKCOPY_P_SHIFT - 1)) / bytes;
        } else {
            p = (cap << STACKCOPY_P_SHIFT) / n;
        }
        if (p > STACKCOPY_P_ONE)
            p = STACKCOPY_P_ONE;
        if (p < 1)
            p = 1;
    }
    if (st->taken >= STACKCOPY_MAX_CAPS * cap)
        return 0;
    if (p < STACKCOPY_P_ONE && (bpf_get_prandom_u32() & (STACKCOPY_P_ONE - 1)) >= p)
        return 0;
    st->taken += 1;
    return (__u32)p;
}

// stackcopy_begin is this CPU's state when copies are on, or NULL.
static __always_inline struct stackcopy_state *stackcopy_begin(void)
{
    __u32 key = 0;
    struct stackcopy_state *st = bpf_map_lookup_elem(&stackcopy_state, &key);
    return st && st->cap ? st : 0;
}

// stackcopy_take copies the top of the user stack of a drawn event, and
// returns the copy's id, 0 when the ring had no room. regs is a uretprobe's
// context, and unused where STACKCOPY_TASK_REGS is defined.
static __always_inline __u64 stackcopy_take(struct stackcopy_state *st, void *regs,
                                            __u32 p, __u64 aux, __s32 fp_stack)
{
    __u64 pc, sp, fp, lr = 0;
#ifdef STACKCOPY_TASK_REGS
    if (!stackcopy_task_regs)
        return 0;
    bpf_user_pt_regs_t r;
    // The kernel's struct pt_regs begins with the user layout on both
    // architectures (cpuprof.bpf.c).
    void *saved = (void *)bpf_task_pt_regs(bpf_get_current_task_btf());
    if (!saved || bpf_probe_read_kernel(&r, sizeof(r), saved))
        return 0;
    pc = PT_REGS_IP(&r);
    sp = PT_REGS_SP(&r);
    fp = PT_REGS_FP(&r);
#if defined(__TARGET_ARCH_arm64)
    lr = r.regs[30];
#endif
#else
    struct pt_regs *r = regs;
    pc = PT_REGS_IP(r);
    sp = PT_REGS_SP(r);
    fp = PT_REGS_FP(r);
#if defined(__TARGET_ARCH_arm64)
    lr = ((struct user_pt_regs *)r)->regs[30];
#endif
#endif
    struct stack_copy *c = bpf_ringbuf_reserve(&stack_copies, sizeof(*c), 0);
    if (!c) {
        st->lost += 1;
        return 0;
    }
    // The thread, and the clock: a thread takes one copy at a time, and each
    // lasts longer than a tick. A counter would need an atomic that returns the
    // value, which no kernel before 5.12 loads. A pid has at most 22 bits, and
    // 42 of the clock come round in 73 minutes, long after a copy is read.
    __u64 id = (bpf_get_current_pid_tgid() << 42) | (bpf_ktime_get_ns() & ((1ULL << 42) - 1));
    c->id = id;
    c->aux = aux;
    c->fp_stack = fp_stack;
    c->p = p;
    c->copied = 0;
    c->_pad = 0;
    c->pc = pc;
    c->sp = sp;
    c->fp = fp;
    c->lr = lr;
    c->base = sp & ~(__u64)(STACKCOPY_PAGE - 1);
    __u64 base = c->base;
#pragma unroll
    for (int i = 0; i < STACKCOPY_PAGES; i++) {
        if (bpf_probe_read_user(&c->stack[i * STACKCOPY_PAGE], STACKCOPY_PAGE,
                                (void *)(base + (__u64)i * STACKCOPY_PAGE)))
            break;
        c->copied += STACKCOPY_PAGE;
    }
    bpf_ringbuf_submit(c, BPF_RB_NO_WAKEUP);
    st->taken_total += 1;
    return id;
}

#endif /* PTOP_STACKCOPY_BPF_H */
