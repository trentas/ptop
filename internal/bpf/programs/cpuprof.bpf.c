// SPDX-License-Identifier: GPL-2.0
//
// cpuprof.bpf.c — WHERE the target's CPU time goes, sampled.
//
// Maps:
//   cpuprof_target_pid  ARRAY[1]      struct target_filter (written by Go)
//   cpuprof_samples     RINGBUF       one record per target sample: registers + a copy of the stack
//   cpuprof_rate        PERCPU_ARRAY  {fired, hit, lost} — the ACHIEVED sampling rate
//
// ─── Why this exists next to cpu.bpf.c, and not instead of it (#125) ────────
//
// cpu.bpf.c answers HOW MUCH: it brackets the target's slices at sched_switch
// and sums nanoseconds, which is the quantity /proc reports as utime+stime.
// That axis is a magnitude and it has no address — a hot loop shows up as "p99
// CPU rose" and never names the function. Every other axis in the stream
// carries one: heap has a call site with func/file:line, locks have a
// symbolized acquire site, syscalls have a name.
//
// This program answers WHERE, and it answers it by sampling, because sampling
// is the right instrument for that question and the wrong one for the other.
// Read the header of cpu.bpf.c for the long version; the short version is that
// a count of samples is not a measurement of time (a process at 2.5% of a core
// draws 2.5 Bernoulli trials a second, and three runs of one binary measured
// 0, 1 and 19 percent), while the scheduler already knows the exact answer. So
// the nanoseconds stay there and the addresses come from here, and the two
// NEVER meet in one field — that conflation is precisely what #108 undid.
//
// What a consumer multiplies is its own business: share × on-CPU nanoseconds
// gives time-in-function, and it inherits this program's sampling uncertainty
// when it does. Userspace publishes the sample COUNT beside every share so
// that inference can be refused when the counts are too thin to carry it.
//
// ─── The rate is asked for, and then it is measured ─────────────────────────
//
// `fired` counts every sample the PMU delivers on this CPU, target or not;
// `hit` counts the ones where the target was the task running. Two adds on a
// per-CPU cache line, and they buy the one thing #108 proved cannot be
// assumed: in freq mode the kernel re-derives the sampling period from what it
// observes at scheduler ticks, and ticks do not run on an idle CPU, so the
// event fires well below the requested rate — measured at 80-90Hz per CPU
// where 100 was asked, drifting window to window. The old sampler divided by
// the number it had asked for. This one reports fired/(ncpu·Δt) as the rate it
// actually got, beside the rate it wanted, and lets the reader see the gap.
//
// The requested rate defaults to 99Hz rather than 100, as insurance against the
// shape of problem goalloc.bpf.c draws its threshold at random to avoid: a
// sampler whose period divides a periodic workload's would land at the same
// point of every cycle, and one function would take every sample.
//
// Insurance, not a repair: the attempt to reproduce it failed. An 8ms/2ms duty
// cycle sampled at exactly 100Hz measured 80/77/79/85 against a true 80. Freq
// mode re-derives the period from the observed rate — the same behaviour #108
// found underdelivering — so the phase dithers rather than locking, and a real
// workload's own jitter does likewise. A FIXED-period sampler would have no
// such dithering, which is why the choice stays.
//
// ─── Scope ──────────────────────────────────────────────────────────────────
//
// USER stacks only. Time spent inside a syscall is
// attributed to the userspace frame that made the call, which is true and
// cross-references the syscall axis; naming the kernel function would need
// /proc/kallsyms and a kptr_restrict conversation.
//
// That absence is declared on the wire, not only here (#152): CpuProfile says
// stack_scope USER, and every count carries how many of its samples caught the
// CPU in KERNEL mode. A target spending 40% of its time in sendmsg otherwise
// reads as 40% in the wrapper that called it, and anything ranking application
// code by share ranks the wrapper. The mode comes from the interrupted
// instruction pointer: kernel text sits in the upper half of the address space
// on x86_64 and arm64, user code in the lower, so bit 63 says which. No kernel
// unwinding, no kallsyms.
//
// ─── The stack is copied, and unwound in user space (#221) ───────────────────
//
// This program used to take bpf_get_stackid(BPF_F_USER_STACK): the kernel's
// frame-pointer walk. The leaf comes from the interrupted registers either
// way, so the ranking by function never depended on it. Its callers did, and
// a function built without frame pointers (most optimised C, C++ and Rust, and
// many distribution libraries) ended the walk there: "who called this" had no
// answer.
//
// So each sample is a ring record carrying the user registers and a copy of
// the top of the user stack, and ptop unwinds the copy with each module's
// .eh_frame (pkg/symbol/unwind.go). That is the method perf's --call-graph
// dwarf has used since Linux 3.7; docs/unwinding.md records why it is this
// and not unwind tables in the kernel or another profiler's unwinder. The
// copy never leaves ptop: what reaches the wire is the addresses it unwound.
//
//   - The user registers. In user mode they are the ones the sample
//     interrupted. In kernel mode they are the ones the task saved entering
//     the kernel (bpf_task_pt_regs, 5.15+). Before that, a kernel-mode sample
//     falls back to the kernel's frame-pointer walk (bpf_get_stack), and its
//     record says so.
//   - The copy is CPUPROF_STACK_PAGES pages from the page holding sp, read a
//     page at a time: one read across the top of the stack mapping would fail
//     whole. A page at a time stops at the first one that cannot be read, and
//     keeps the pages before it.
//   - A record the ring has no room for is a sample counted (hit) and lost
//     (lost): its stack is unknown, never a stack of one frame.
//   - The reader is not woken per record. Woken by each sample, it was put on
//     another CPU just as that CPU's sample fired: the CPUs' sampling timers
//     run in phase, so ptop's reader was what the next samples found running.
//     A target at 395.7% of 4 CPUs, measured exactly by the cpu probe, drew
//     83 to 84% of the samples its CPU time should have, against 100% for the
//     sampler before. So a record wakes the reader only when the ring is half
//     full, and the reader otherwise reads every 50ms (cpuprofPoll in
//     cpuprof.go).
//
// It costs the target a copy per sample, 20 KiB at 99Hz per busy CPU, in the
// timer interrupt that took the sample: +0.9 to +1.2µs a sample inside the
// program, 0.01% of each CPU the target runs on
// (bench/results/2026-12-23-aarch64-cpuprof-stack-copy-cost.txt).

#include <linux/bpf.h>
#include <linux/bpf_perf_event.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "target.bpf.h"

char LICENSE[] SEC("license") = "GPL";

// The copy: whole pages from the one holding sp. 4 KiB pages are read one
// at a time whatever the kernel's page size, since a 4 KiB-aligned read never
// crosses a larger page either.
#define CPUPROF_PAGE        4096
#define CPUPROF_STACK_PAGES 5

// The kernel's frame-pointer walk, for a kernel-mode sample with no saved
// registers to copy from.
#define CPUPROF_FP_DEPTH 32

#define CPUPROF_F_KERNEL 1 // the sample interrupted the CPU in kernel mode (#152)
#define CPUPROF_F_REGS   2 // pc, sp, fp, lr are the user registers; stack holds the copy
#define CPUPROF_F_FP     4 // fpstack holds the kernel's frame-pointer walk instead

// Load-time constant: the kernel has bpf_task_pt_regs (5.15+), so a
// kernel-mode sample reads the registers the task saved. The verifier never
// sees the call where it is 0.
const volatile __u32 have_task_regs = 0;

// Load-time constant: half the ring, set by the loader with the ring's size.
// Past it a record wakes the reader.
const volatile __u64 wake_bytes = 2 << 20;

// One sample. Mirrored by cpuProfSampleHeader in internal/bpf/cpuprof.go.
struct cpuprof_sample {
    __u32 flags;
    __u32 copied;   // bytes of stack copied: whole pages
    __u64 pc, sp, fp, lr;
    __u64 base;     // the user address of stack[0]: sp's page
    __u32 fp_bytes; // bytes of fpstack filled
    __u32 _pad;
    __u64 fpstack[CPUPROF_FP_DEPTH];
    __u8 stack[CPUPROF_STACK_PAGES * CPUPROF_PAGE];
};

// Per-CPU sampling bookkeeping. Per-CPU because a BPF program runs with
// preemption disabled, so the adds are contention-free; a global counter here
// would put an atomic on the machine's hottest shared line at 99Hz × ncpu.
struct cpuprof_rate_stat {
    __u64 fired; // every sample delivered on this CPU, whoever was running
    __u64 hit;   // those where the running task belonged to the target
    __u64 lost;  // of hit, those the ring had no room for
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, struct target_filter);
    __uint(max_entries, 1);
} cpuprof_target_pid SEC(".maps");

// Sized by the loader from the CPUs and the rate: 4 MiB at least, ~190
// records.
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 4 << 20);
} cpuprof_samples SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, __u32);
    __type(value, struct cpuprof_rate_stat);
    __uint(max_entries, 1);
} cpuprof_rate SEC(".maps");

// user_regs fills the sample's user registers, and says whether it could.
static __always_inline int user_regs(struct bpf_perf_event_data *ctx, struct cpuprof_sample *s)
{
    bpf_user_pt_regs_t regs;
    if (s->flags & CPUPROF_F_KERNEL) {
        if (!have_task_regs)
            return 0;
        // The registers the task saved entering the kernel. The kernel's
        // struct pt_regs begins with the user layout on both architectures:
        // x86-64's is the same struct, arm64's embeds struct user_pt_regs.
        void *saved = (void *)bpf_task_pt_regs(bpf_get_current_task_btf());
        if (!saved || bpf_probe_read_kernel(&regs, sizeof(regs), saved))
            return 0;
    } else {
        __builtin_memcpy(&regs, &ctx->regs, sizeof(regs));
    }
    s->pc = PT_REGS_IP(&regs);
    s->sp = PT_REGS_SP(&regs);
    s->fp = PT_REGS_FP(&regs);
#if defined(__TARGET_ARCH_arm64)
    s->lr = regs.regs[30];
#else
    s->lr = 0;
#endif
    return 1;
}

// handle_cpu_sample fires on the perf_event the Go loader opens per online CPU
// (PERF_TYPE_SOFTWARE / PERF_COUNT_SW_CPU_CLOCK, freq mode). `current` is the
// task the sample interrupted, so pid_is_target() answers for it directly — in
// PID mode through the target's pid namespace, in CGROUP mode through the
// target cgroup. Software clock rather than hardware cycles so it works
// in a VM or a container with no PMU exposed.
//
// ctx is the interrupted register state: in kernel mode when the sample landed
// inside a syscall, a fault or an interrupt taken on the target's behalf.
SEC("perf_event")
int handle_cpu_sample(struct bpf_perf_event_data *ctx)
{
    __u32 key = 0;
    struct cpuprof_rate_stat *r = bpf_map_lookup_elem(&cpuprof_rate, &key);
    if (!r)
        return 0;
    r->fired += 1;

    if (!pid_is_target(&cpuprof_target_pid))
        return 0;
    r->hit += 1;

    struct cpuprof_sample *s = bpf_ringbuf_reserve(&cpuprof_samples, sizeof(*s), 0);
    if (!s) {
        r->lost += 1;
        return 0;
    }
    s->flags = 0;
    s->copied = 0;
    s->fp_bytes = 0;
    s->base = 0;
    if ((__u64)PT_REGS_IP(&ctx->regs) >> 63)
        s->flags |= CPUPROF_F_KERNEL;

    if (user_regs(ctx, s)) {
        s->flags |= CPUPROF_F_REGS;
        __u64 base = s->sp & ~(__u64)(CPUPROF_PAGE - 1);
        s->base = base;
#pragma unroll
        for (int i = 0; i < CPUPROF_STACK_PAGES; i++) {
            if (bpf_probe_read_user(&s->stack[i * CPUPROF_PAGE], CPUPROF_PAGE,
                                    (void *)(base + (__u64)i * CPUPROF_PAGE)))
                break;
            s->copied += CPUPROF_PAGE;
        }
    } else {
        long n = bpf_get_stack(ctx, s->fpstack, sizeof(s->fpstack), BPF_F_USER_STACK);
        if (n > 0) {
            s->fp_bytes = (__u32)n;
            s->flags |= CPUPROF_F_FP;
        }
    }
    __u64 wake = bpf_ringbuf_query(&cpuprof_samples, BPF_RB_AVAIL_DATA) >= wake_bytes
                     ? BPF_RB_FORCE_WAKEUP : BPF_RB_NO_WAKEUP;
    bpf_ringbuf_submit(s, wake);
    return 0;
}
