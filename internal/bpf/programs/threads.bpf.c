// SPDX-License-Identifier: GPL-2.0
//
// threads.bpf.c — tracks scheduler transitions (on-CPU ↔ off-CPU) of the
// target PID's threads via the sched:sched_switch tracepoint.
//
// Why sched_switch and not /proc/<pid>/task/<tid>/stat?
//   /proc gives cumulative utime+stime sampled at 1Hz — bad granularity
//   for threads that oscillate quickly between running/blocked. The
//   tracepoint fires on EVERY context switch, so on_cpu_ns reflects
//   exactly what the kernel measured, in real time.
//
// Maps:
//   threads_target_pid  ARRAY[1]   struct target_filter (written by Go)
//   root2ns             LRU_HASH   root-ns tid → namespace-local tid
//   tid_state           HASH       ns-local tid → struct thread_state (threads.bpf.h)
//   runq_hist           PERCPU_ARRAY[1]  log2(µs) histogram of run-queue waits (#151)
//   offcpu_*            the offcpu probe's, used only while it runs (#228): see below
//
// PID-namespace handling:
//   sched_switch delivers prev_pid/next_pid as ROOT-namespace TIDs, but
//   tid_state is keyed by the tid in the TARGET's namespace. At the
//   tracepoint `current` == prev, so pid_target_ns() resolves prev's
//   namespace-local tid; that {root_tid → ns_tid} pair is cached in root2ns.
//   The Go side lists threads from its own /proc, numbered in ptop's
//   namespace; when the target lives below it (#197), the collector
//   translates each tid through NSpid before it looks tid_state up.
//   The `next` side then recovers the ns-local tid by looking up next_pid in
//   root2ns (learned the previous time that thread was scheduled out). A
//   brand-new thread is learned the first time it is `prev` — one context
//   switch of warm-up, which the UI tolerates.
//
// Three kinds of time, and the interval still open (#150):
//   A thread is on a CPU, switched out asleep, or switched out still runnable.
//   Each switch closes the interval it ends into one of three totals: on-CPU,
//   off-CPU (asleep: S, D, T...) and run-queue (runnable, waiting for a CPU).
//   Which off it is comes from prev_state at the switch-out. It used to be one
//   off total, so a preempted thread's wait for a CPU read as blocked: the two
//   point at opposite fixes (more CPU or fewer threads, against the code or
//   the dependency it waits on).
//
//   The totals only grow when an interval ENDS, so a thread asleep for the
//   whole window had nothing to add in it and read 0% off-CPU, then the whole
//   sleep landed in the window it woke in. The stamps below say which interval
//   is open and since when, and the Go side adds the open part at read time
//   (ThreadsTracer.Totals), the way cpu_on_since does for the CPU axis.
//
//   A sleep ends at the wakeup, not at the switch-in that follows it: the
//   sched_wakeup handler closes the asleep interval there and opens a runnable
//   one, so the wait for a CPU after a wakeup is run-queue time like the wait
//   after a preemption (#151). Every runnable interval that ends at a switch-in
//   also goes into runq_hist, a log2 histogram of how long the target's threads
//   waited for a CPU.

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include "target.bpf.h"
#include "threads.bpf.h"

char LICENSE[] SEC("license") = "GPL";

// prev_state as sched_switch reports it (the event's print fmt in
// /sys/kernel/tracing/events/sched/sched_switch/format): the task state bits
// in the low byte, 0 for runnable, and 0x100 on its own when the switch was a
// preemption ("R+"). Runnable at the switch-out is the low byte at 0, which
// covers a preemption and a yield alike.
#define PREV_STATE_MASK   0xff
// X (EXIT_DEAD) and Z (EXIT_ZOMBIE): the switch-out is the thread's last. It is
// not asleep, and an interval left open would grow for as long as /proc keeps
// the zombie listed.
#define PREV_STATE_EXITED 0x30

// Layout of the sched:sched_switch tracepoint.
// /sys/kernel/tracing/events/sched/sched_switch/format
// A member named with a leading _ is one this program does not read, so the
// layout check (#210) does not compare it: only what is read can be wrong.
struct sched_switch_args {
    unsigned long long _pad;     // common_type/flags/preempt_count/pid (8B)
    char _prev_comm[16];         // offset 8
    int prev_pid;                // offset 24
    int _prev_prio;              // offset 28
    long prev_state;             // offset 32
    char _next_comm[16];         // offset 40
    int next_pid;                // offset 56
};

// Layout of the sched:sched_wakeup tracepoint. pid is the woken task's, in
// the root namespace; `current` is the waker, so the filter is root2ns.
// /sys/kernel/tracing/events/sched/sched_wakeup/format
// target_cpu, unread, sits at 36 before 5.14 (after `success`), at 32 from it.
struct sched_wakeup_args {
    unsigned long long _pad;
    char _comm[16];  // offset 8
    int pid;         // offset 24
};

#define RUNQ_BUCKETS 32

// runq_hist counts the target's run-queue waits by length: bucket i holds the
// waits of [2^i, 2^(i+1)) µs, and bucket 0 those under 2 µs. Per CPU, summed
// by the Go side; cumulative since the attach.
struct runq_hist {
    __u64 bucket[RUNQ_BUCKETS];
    __u64 count;
    __u64 sum_ns;
};

#define OFF_ASLEEP   0
#define OFF_RUNNABLE 1
#define OFF_EXITED   2

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, struct target_filter);
    __uint(max_entries, 1);
} threads_target_pid SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, __u32);
    __type(value, struct runq_hist);
    __uint(max_entries, 1);
} runq_hist SEC(".maps");

// root2ns maps a root-namespace TID to the target's namespace-local TID.
// Self-populated from the `prev` side of sched_switch; LRU evicts dead TIDs.
// Only target-process threads are ever inserted, so 8192 entries comfortably
// covers any realistic thread count.
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, __u32);
    __type(value, __u32);
    __uint(max_entries, 8192);
} root2ns SEC(".maps");

// ─── Off-CPU time by what the thread waits on (#228) ────────────────────────
//
// While the offcpu probe runs, every asleep interval of a target thread is
// charged, when it ends, to the class of wait it was (threads.bpf.h) and, when
// the classifier took one, to its user stack. The interval ends where
// off_cpu_ns_total closes it: at the wakeup, or at the switch-in when no wakeup
// was seen. So the classes add up to the asleep total, and run-queue time,
// preemption included, never enters them.
//
// The classifier is offcpu.bpf.c's offcpu_classify, tail-called from the
// switch-out of a target thread that goes to sleep. It is its own object: it
// reads the task through CO-RE, which needs the kernel's BTF, and walks the
// user stack, and the threads probe needs neither. With the probe off,
// offcpu_cfg says so and the switch path does what it did before.
//
// The stack is taken at the switch-out, where the thread is current: a stack
// of a thread that is not current cannot be walked in user space, and the
// kernel function that runs in the woken thread's context after the switch
// (finish_task_switch) is inlined on some builds, arm64 7.3's among them.
// So a wait's length is not known when its stack is taken.
//
//   offcpu_cfg      ARRAY[1]       enabled, written by the Go side
//   offcpu_progs    PROG_ARRAY[1]  the classifier
//   offcpu_classes  HASH           class → count, time, log2(µs) histogram, and
//                                  the waits whose stack was lost or did not fit
//   offcpu_sites    HASH           (class, stack id) → count, time
//   offcpu_zero     ARRAY[1]       zeroes, to create an offcpu_classes entry from

#define OFFCPU_BUCKETS 32

// OFFCPU_CLASS_FULL is where a wait goes when offcpu_classes is full. The Go
// side creates it before the probe runs; no real class sets bits 23-30.
#define OFFCPU_CLASS_FULL 0xffffffffu

struct offcpu_config {
    __u32 enabled;
};

struct offcpu_stat {
    __u64 count;
    __u64 sum_ns;
    __u64 bucket[OFFCPU_BUCKETS];
    __u64 lost_count;      // a stack was due and the walk failed
    __u64 lost_ns;
    __u64 overflow_count;  // a stack was taken and offcpu_sites was full
    __u64 overflow_ns;
};

struct offcpu_site_key {
    __u32 cls;
    __s32 stack;
};

struct offcpu_site {
    __u64 count;
    __u64 sum_ns;
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, struct offcpu_config);
    __uint(max_entries, 1);
} offcpu_cfg SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PROG_ARRAY);
    __type(key, __u32);
    __type(value, __u32);
    __uint(max_entries, 1);
} offcpu_progs SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, __u32);
    __type(value, struct offcpu_stat);
    __uint(max_entries, 512);
} offcpu_classes SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, struct offcpu_site_key);
    __type(value, struct offcpu_site);
    __uint(max_entries, 4096);
} offcpu_sites SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, struct offcpu_stat);
    __uint(max_entries, 1);
} offcpu_zero SEC(".maps");

// offcpu_copies is how long each wait whose stack was copied lasted (#221),
// by the copy's id: written once, when the wait ends, and deleted by ptop when
// it has read it. The rows above count these waits as they count the rest.
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, __u64);
    __type(value, __u64);
    __uint(max_entries, 16384);
} offcpu_copies SEC(".maps");

static __always_inline int offcpu_on(void)
{
    __u32 key = 0;
    struct offcpu_config *c = bpf_map_lookup_elem(&offcpu_cfg, &key);
    return c && c->enabled;
}

// Get-or-create entry in tid_state. Returns ptr (always non-null on success).
// On update failure (pathological case), returns NULL.
static __always_inline struct thread_state *get_or_create_state(__u32 tid)
{
    struct thread_state *s = bpf_map_lookup_elem(&tid_state, &tid);
    if (s)
        return s;
    struct thread_state zero = {};
    bpf_map_update_elem(&tid_state, &tid, &zero, BPF_ANY);
    return bpf_map_lookup_elem(&tid_state, &tid);
}

static __always_inline __u32 log2_u32(__u32 v)
{
    __u32 r, shift;
    r = (v > 0xFFFF) << 4; v >>= r;
    shift = (v > 0xFF) << 3; v >>= shift; r |= shift;
    shift = (v > 0xF) << 2; v >>= shift; r |= shift;
    shift = (v > 0x3) << 1; v >>= shift; r |= shift;
    r |= (v >> 1);
    return r;
}

static __always_inline __u32 log2_u64(__u64 v)
{
    __u32 hi = v >> 32;
    return hi ? log2_u32(hi) + 32 : log2_u32((__u32)v);
}

// record_runq puts one finished wait for a CPU into the histogram.
static __always_inline void record_runq(__u64 ns)
{
    __u32 key = 0;
    struct runq_hist *h = bpf_map_lookup_elem(&runq_hist, &key);
    if (!h)
        return;
    __u64 us = ns / 1000;
    __u32 b = us ? log2_u64(us) : 0;
    if (b >= RUNQ_BUCKETS)
        b = RUNQ_BUCKETS - 1;
    h->bucket[b]++;  // per-CPU value: no other CPU writes it
    h->count++;
    h->sum_ns += ns;
}

// charge_off closes an off interval into the total its kind belongs to.
static __always_inline void charge_off(struct thread_state *s, __u64 kind, __u64 ns)
{
    if (kind == OFF_RUNNABLE)
        __sync_fetch_and_add(&s->runq_ns_total, ns);
    else if (kind == OFF_ASLEEP)
        __sync_fetch_and_add(&s->off_cpu_ns_total, ns);
}

// offcpu_stat_of is a class's entry, created at zero the first time (#251:
// created once, then counted into, so two CPUs creating it together lose
// nothing), or the full map's entry when there is no room for it.
static __always_inline struct offcpu_stat *offcpu_stat_of(__u32 cls)
{
    struct offcpu_stat *st = bpf_map_lookup_elem(&offcpu_classes, &cls);
    if (st)
        return st;
    __u32 key = 0;
    struct offcpu_stat *zero = bpf_map_lookup_elem(&offcpu_zero, &key);
    if (zero)
        bpf_map_update_elem(&offcpu_classes, &cls, zero, BPF_NOEXIST);
    st = bpf_map_lookup_elem(&offcpu_classes, &cls);
    if (st)
        return st;
    __u32 full = OFFCPU_CLASS_FULL;
    return bpf_map_lookup_elem(&offcpu_classes, &full);
}

// charge_wait charges an asleep interval of ns, which just ended, to the class
// and stack the classifier recorded when it began.
static __always_inline void charge_wait(struct thread_state *s, __u64 ns)
{
    __u32 cls = s->off_class;
    __s32 stack = s->off_stack;
    struct offcpu_stat *st = offcpu_stat_of(cls);
    if (!st)
        return;
    __u64 us = ns / 1000;
    __u32 b = us ? log2_u64(us) : 0;
    if (b >= OFFCPU_BUCKETS)
        b = OFFCPU_BUCKETS - 1;
    __sync_fetch_and_add(&st->count, 1);
    __sync_fetch_and_add(&st->sum_ns, ns);
    __sync_fetch_and_add(&st->bucket[b], 1);
    if (cls == 0 || stack == OFFCPU_STACK_NONE)
        return;
    struct offcpu_site_key k = {.cls = cls, .stack = stack};
    struct offcpu_site *site = 0;
    if (stack >= 0) {
        site = bpf_map_lookup_elem(&offcpu_sites, &k);
        if (!site) {
            struct offcpu_site zero = {};
            bpf_map_update_elem(&offcpu_sites, &k, &zero, BPF_NOEXIST);
            site = bpf_map_lookup_elem(&offcpu_sites, &k);
        }
    }
    // A wait with no row is counted by its class alone, and ptop divides that
    // count by the copies as it divides a row.
    if (site) {
        __sync_fetch_and_add(&site->count, 1);
        __sync_fetch_and_add(&site->sum_ns, ns);
    } else if (stack < 0) {
        __sync_fetch_and_add(&st->lost_count, 1);
        __sync_fetch_and_add(&st->lost_ns, ns);
    } else {
        __sync_fetch_and_add(&st->overflow_count, 1);
        __sync_fetch_and_add(&st->overflow_ns, ns);
    }
    // After the row: a reader that reads the rows first then has the copies of
    // every wait in them.
    __u64 copy = s->off_copy;
    if (copy)
        bpf_map_update_elem(&offcpu_copies, &copy, &ns, BPF_ANY);
}

SEC("tracepoint/sched/sched_switch")
int handle_sched_switch(struct sched_switch_args *ctx)
{
    __u64 now = bpf_ktime_get_ns();
    int offcpu = offcpu_on();
    __u32 classify = 0; // the ns tid of a thread going to sleep, for the classifier

    // prev == current at sched_switch. If it belongs to the target process,
    // cache its root→ns TID mapping and close the slice it just ended.
    struct bpf_pidns_info ns = {};
    if (pid_target_ns(&threads_target_pid, &ns)) {
        __u32 root_tid = (__u32)ctx->prev_pid;
        __u32 ns_tid = ns.pid;
        bpf_map_update_elem(&root2ns, &root_tid, &ns_tid, BPF_ANY);

        struct thread_state *s = get_or_create_state(ns_tid);
        if (s) {
            __u64 on = s->last_on_cpu_ns, off = s->last_off_cpu_ns;
            __u64 was = s->off_kind;
            __u64 state = (__u64)ctx->prev_state;
            __u64 kind = OFF_RUNNABLE;
            if (state & PREV_STATE_EXITED)
                kind = OFF_EXITED;
            else if (state & PREV_STATE_MASK)
                kind = OFF_ASLEEP;

            s->off_kind = kind;
            s->last_off_cpu_ns = now;
            if (on > off) {
                // The slice we saw begin. on == 0 is a thread first seen
                // here: its slice began before we knew it (the warm-up).
                __sync_fetch_and_add(&s->on_cpu_ns_total, now - on);
            } else if (off != 0) {
                // We never saw it switch back in (root2ns lost it). The reader
                // has been counting the open off interval; keep it there
                // rather than take back what was already reported.
                charge_off(s, was, now - off);
                if (offcpu && was == OFF_ASLEEP)
                    charge_wait(s, now - off);
            }
            __sync_fetch_and_add(&s->ctx_switches, 1);
            // The interval that begins here is unclassified until the
            // classifier, called last, says what it waits on.
            if (offcpu) {
                s->off_class = 0;
                s->off_stack = OFFCPU_STACK_NONE;
                s->off_copy = 0;
                if (kind == OFF_ASLEEP)
                    classify = ns_tid;
            }
        }
    }

    // next entering CPU: recover its ns-local TID from root2ns (learned the
    // last time it was scheduled out).
    __u32 next_root = (__u32)ctx->next_pid;
    __u32 *next_ns = bpf_map_lookup_elem(&root2ns, &next_root);
    if (next_ns) {
        struct thread_state *s = get_or_create_state(*next_ns);
        if (s) {
            __u64 on = s->last_on_cpu_ns, off = s->last_off_cpu_ns;
            __u64 was = s->off_kind;
            s->last_on_cpu_ns = now;
            if (off > on) {
                charge_off(s, was, now - off);
                if (was == OFF_RUNNABLE)
                    record_runq(now - off);
                else if (offcpu && was == OFF_ASLEEP)
                    charge_wait(s, now - off);
            }
        }
    }

    // Last, since a tail call does not return: an empty slot falls through.
    if (classify) {
        __u32 key = 0;
        struct offcpu_pending *p = bpf_map_lookup_elem(&offcpu_pending, &key);
        if (p) {
            p->ns_tid = classify;
            bpf_tail_call(ctx, &offcpu_progs, 0);
        }
    }
    return 0;
}

// A target thread asleep becomes runnable: its sleep ends here, and the wait
// for a CPU that follows is run-queue time (#151). The handler runs in the
// waker's context with the woken task's runqueue locked, so it cannot race the
// switch-in that ends the wait. A wakeup of a thread not asleep (already
// runnable, or never switched out) changes nothing.
SEC("tracepoint/sched/sched_wakeup")
int handle_sched_wakeup(struct sched_wakeup_args *ctx)
{
    __u32 root = (__u32)ctx->pid;
    __u32 *ns_tid = bpf_map_lookup_elem(&root2ns, &root);
    if (!ns_tid)
        return 0;
    struct thread_state *s = bpf_map_lookup_elem(&tid_state, ns_tid);
    if (!s)
        return 0;
    __u64 on = s->last_on_cpu_ns, off = s->last_off_cpu_ns;
    if (off <= on || s->off_kind != OFF_ASLEEP)
        return 0;
    __u64 now = bpf_ktime_get_ns();
    s->last_off_cpu_ns = now;
    s->off_kind = OFF_RUNNABLE;
    __sync_fetch_and_add(&s->off_cpu_ns_total, now - off);
    if (offcpu_on())
        charge_wait(s, now - off);
    return 0;
}
