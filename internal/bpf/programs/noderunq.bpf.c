// SPDX-License-Identifier: GPL-2.0
//
// noderunq.bpf.c — how long each cgroup's threads wait for a CPU, and which cgroups had it
// meanwhile (#238). Node mode's; it follows no target.
//
//   tp_btf/sched_switch        → a wait ends: its length, and what ran since it began
//   tp_btf/sched_migrate_task  → a task is moved while it sleeps: its mark will be false
//   kprobe/unthrottle_cfs_rq   → a cgroup's CPU quota had held its threads on this CPU
//
// The wait is the kernel's own: sched_info.last_queued is when the task was put on the queue
// of THIS CPU, by that queue's clock, and it is still there when sched_switch fires. No
// wakeup is hooked, and nothing is kept of a task. A task that is moved to another CPU is
// queued again there, so a wait is of one CPU, and so is who ran on it.
//
// From 6.12 a task that goes to sleep can stay on the queue for a while (delayed dequeue). One
// that is moved to another CPU then is marked as queued, asleep, and the mark stays until it
// next runs: the whole sleep would read as a wait. Such a wait is not measured, and is counted.
//
// Maps:
//   runq_cfg      ARRAY[1]       the interval rows go to, and what is on; ptop writes it
//   runq_waits    PERCPU_HASH    (cgroup, interval) → waits, their time, a log2(µs) histogram
//   runq_pairs    HASH           (waiter, occupant, interval) → ns, of waits past the threshold
//   runq_ran      PERCPU_ARRAY   the last RAN switches of the CPU: since when, and whose
//   runq_quota    LRU            cfs_rq → the last time its quota held it
//   runq_moved    HASH           pid → its pcount as it was moved asleep
//   runq_lost     PERCPU_ARRAY   waits, and ns of occupants, that found no room

#include <linux/bpf.h>
#include <linux/ptrace.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "target.bpf.h"

char LICENSE[] SEC("license") = "GPL";

#define RUNQ_BUCKETS 22
#define RAN 256  // a power of two
#define WALK 128 // switches a wait is charged back over, at most
#define SLEPT_NS 50000 // a shorter wait is not looked up in runq_moved
#define LEVELS 8 // cgroups above a task whose quota is looked for

// Of runq_pairs.occupant, beside a cgroup's id.
#define OCC_UNATTRIBUTED 0ULL
#define OCC_QUOTA (~0ULL)

struct kernfs_node___rq { __u64 id; } __attribute__((preserve_access_index));
struct cgroup___rq { struct kernfs_node___rq *kn; } __attribute__((preserve_access_index));
struct css_set___rq { struct cgroup___rq *dfl_cgrp; } __attribute__((preserve_access_index));
struct sched_info___rq { unsigned long pcount; unsigned long long last_queued; } __attribute__((preserve_access_index));
struct rq___rq { __u64 clock; } __attribute__((preserve_access_index));
struct cfs_rq___rq { struct rq___rq *rq; __u64 throttled_clock; } __attribute__((preserve_access_index));
struct sched_entity___rq {
    struct sched_entity___rq *parent;
    struct cfs_rq___rq *cfs_rq;
    unsigned char sched_delayed;
} __attribute__((preserve_access_index));
struct task_struct___rq {
    int pid;
    struct sched_info___rq sched_info;
    struct sched_entity___rq se;
    struct css_set___rq *cgroups;
} __attribute__((preserve_access_index));

struct runq_cfg {
    __u32 slot;
    __u32 who;          // charge the occupants
    __u64 threshold_ns; // of the waits that are charged
};

struct runq_key { __u64 cgroup; __u64 slot; };

struct runq_wait {
    __u64 count;
    __u64 ns;
    __u64 long_ns; // of the waits past the threshold
    __u32 hist[RUNQ_BUCKETS];
};

struct runq_pair { __u64 waiter; __u64 occupant; __u64 slot; };

struct ran_entry { __u64 at; __u64 cgroup; };
struct ran { __u64 n; __u64 since; struct ran_entry e[RAN]; };

struct quota { __u64 from; __u64 to; };

struct lost {
    __u64 waits;
    __u64 pair_ns;
    __u64 false_marks; // waits not measured: the task slept in them
    __u64 unmarked;    // moved asleep, with no room to say so: a false wait may be counted
};

struct { __uint(type, BPF_MAP_TYPE_ARRAY); __type(key, __u32); __type(value, struct runq_cfg); __uint(max_entries, 1); } runq_cfg SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_PERCPU_HASH); __type(key, struct runq_key); __type(value, struct runq_wait); __uint(max_entries, 2048); } runq_waits SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_HASH); __type(key, struct runq_pair); __type(value, __u64); __uint(max_entries, 16384); } runq_pairs SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY); __type(key, __u32); __type(value, struct ran); __uint(max_entries, 1); } runq_ran SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_LRU_HASH); __type(key, __u64); __type(value, struct quota); __uint(max_entries, 16384); } runq_quota SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY); __type(key, __u32); __type(value, struct lost); __uint(max_entries, 1); } runq_lost SEC(".maps");

struct { __uint(type, BPF_MAP_TYPE_HASH); __type(key, __u32); __type(value, __u64); __uint(max_entries, 8192); } runq_moved SEC(".maps");

extern struct rq___rq runqueues __ksym __weak;

static __always_inline struct lost *lost(void)
{
    __u32 zero = 0;
    return bpf_map_lookup_elem(&runq_lost, &zero);
}

static __always_inline void charge(__u64 waiter, __u64 occupant, __u32 slot, __u64 ns)
{
    if (!ns)
        return;
    struct runq_pair k = {.waiter = waiter, .occupant = occupant, .slot = slot};
    __u64 *v = bpf_map_lookup_elem(&runq_pairs, &k);
    if (!v) {
        __u64 zero = 0;
        bpf_map_update_elem(&runq_pairs, &k, &zero, BPF_NOEXIST);
        v = bpf_map_lookup_elem(&runq_pairs, &k);
    }
    if (v) {
        ATOMIC_ADD(v, ns);
        return;
    }
    struct lost *l = lost();
    if (l)
        l->pair_ns += ns;
}

static __always_inline __u32 bucket_of(__u64 ns)
{
    __u64 us = ns / 1000;
    __u32 b = 0;
    if (us >> 16) { us >>= 16; b += 16; }
    if (us >> 8) { us >>= 8; b += 8; }
    if (us >> 4) { us >>= 4; b += 4; }
    if (us >> 2) { us >>= 2; b += 2; }
    if (us >> 1) b += 1;
    return b < RUNQ_BUCKETS ? b : RUNQ_BUCKETS - 1;
}

// held is the last time a quota held the task on this CPU: its cgroup's, or that of one above.
static __always_inline struct quota held(struct task_struct___rq *t)
{
    struct quota q = {};
    struct sched_entity___rq *se = (void *)t + bpf_core_field_offset(t->se);
    for (int i = 0; i < LEVELS && se; i++) {
        __u64 k = (__u64)(unsigned long)BPF_CORE_READ(se, cfs_rq);
        struct quota *v = bpf_map_lookup_elem(&runq_quota, &k);
        if (v && v->to > q.to)
            q = *v;
        se = BPF_CORE_READ(se, parent);
    }
    return q;
}

// occupants charges the wait [from, now) of a thread to whoever ran in it. The part a quota
// held it for is the quota's; before that, whose it was is not told.
static __always_inline void occupants(struct task_struct___rq *t, struct ran *r, __u64 waiter, __u32 slot, __u64 from, __u64 now)
{
    struct quota q = held(t);
    if (q.to > from) {
        __u64 begin = q.from > from ? q.from : from;
        __u64 to = q.to < now ? q.to : now;
        if (begin < to) {
            charge(waiter, OCC_QUOTA, slot, to - begin);
            charge(waiter, OCC_UNATTRIBUTED, slot, begin - from);
            from = to;
        }
    }
    __u64 end = now, n = r->n;
    for (int i = 1; i <= WALK && end > from; i++) {
        if (n < i)
            break;
        struct ran_entry *e = &r->e[(n - i) & (RAN - 1)];
        __u64 at = e->at > from ? e->at : from;
        if (at < end) {
            charge(waiter, e->cgroup, slot, end - at);
            end = at;
        }
    }
    if (end > from)
        charge(waiter, OCC_UNATTRIBUTED, slot, end - from);
}

// slept reports whether the wait is a sleep: the task was moved asleep, and has not run since.
static __always_inline int slept(struct task_struct___rq *t, __u32 pid)
{
    __u64 *at = bpf_map_lookup_elem(&runq_moved, &pid);
    if (!at)
        return 0;
    int is = *at == BPF_CORE_READ(t, sched_info.pcount);
    bpf_map_delete_elem(&runq_moved, &pid);
    return is;
}

SEC("tp_btf/sched_migrate_task")
int BPF_PROG(handle_node_runq_move, struct task_struct___rq *t, int cpu)
{
    if (!bpf_core_field_exists(t->se.sched_delayed) || !BPF_CORE_READ(t, se.sched_delayed))
        return 0;
    __u32 pid = BPF_CORE_READ(t, pid);
    __u64 n = BPF_CORE_READ(t, sched_info.pcount);
    if (bpf_map_update_elem(&runq_moved, &pid, &n, BPF_ANY)) {
        struct lost *l = lost();
        if (l)
            l->unmarked++;
    }
    return 0;
}

SEC("tp_btf/sched_switch")
int BPF_PROG(handle_node_runq, int preempt, struct task_struct___rq *prev, struct task_struct___rq *next)
{
    __u32 zero = 0;
    struct runq_cfg *cfg = bpf_map_lookup_elem(&runq_cfg, &zero);
    struct ran *r = bpf_map_lookup_elem(&runq_ran, &zero);
    struct rq___rq *rq = bpf_this_cpu_ptr(&runqueues);
    if (!cfg || !r || !rq)
        return 0;
    __u64 now = BPF_CORE_READ(rq, clock);
    __u64 cgroup = BPF_CORE_READ(next, cgroups, dfl_cgrp, kn, id);
    __u64 from = BPF_CORE_READ(next, sched_info.last_queued);
    __u32 pid = BPF_CORE_READ(next, pid);
    // The first switch of a CPU: a mark from before it may be false, and nothing says so.
    if (!r->since)
        r->since = now;
    if (pid && from && from < now) {
        __u64 ns = now - from;
        if (from < r->since || (ns >= SLEPT_NS && slept(next, pid))) {
            struct lost *l = lost();
            if (l)
                l->false_marks++;
            goto ran;
        }
        struct runq_key k = {.cgroup = cgroup, .slot = cfg->slot};
        struct runq_wait *w = bpf_map_lookup_elem(&runq_waits, &k);
        if (!w) {
            struct runq_wait none = {};
            bpf_map_update_elem(&runq_waits, &k, &none, BPF_NOEXIST);
            w = bpf_map_lookup_elem(&runq_waits, &k);
        }
        if (w) {
            __u32 b = bucket_of(ns);
            w->count++;
            w->ns += ns;
            if (b < RUNQ_BUCKETS)
                w->hist[b]++;
            if (ns >= cfg->threshold_ns)
                w->long_ns += ns;
        } else {
            struct lost *l = lost();
            if (l)
                l->waits++;
        }
        if (cfg->who && ns >= cfg->threshold_ns)
            occupants(next, r, cgroup, cfg->slot, from, now);
    }
    struct ran_entry *e;
ran:
    e = &r->e[r->n & (RAN - 1)];
    e->at = now;
    e->cgroup = cgroup;
    r->n++;
    return 0;
}

// The quota is given back: the threads it held here wait for the CPU like any from now on.
SEC("kprobe/unthrottle_cfs_rq")
int BPF_KPROBE(handle_node_unthrottle, struct cfs_rq___rq *cfs_rq)
{
    __u64 k = (__u64)(unsigned long)cfs_rq;
    struct quota q = {.from = BPF_CORE_READ(cfs_rq, throttled_clock), .to = BPF_CORE_READ(cfs_rq, rq, clock)};
    if (q.from && q.from < q.to)
        bpf_map_update_elem(&runq_quota, &k, &q, BPF_ANY);
    return 0;
}
