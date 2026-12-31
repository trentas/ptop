// SPDX-License-Identifier: GPL-2.0
//
// nodestall.bpf.c — what holds up a workload's threads beside the queue for the CPU (#238):
// the memory they had to free before they got any, and the softirqs that ran on top of them.
// Node mode's; it follows no target.
//
//   tp_btf/mm_vmscan_direct_reclaim_{begin,end}  → the machine was short of memory
//   tp_btf/mm_vmscan_memcg_reclaim_{begin,end}   → a cgroup was at its own limit
//   tp_btf/mm_vmscan_kswapd_wake                 → the kernel began to free memory by itself
//   tp_btf/softirq_{entry,exit}                  → a softirq's time, by vector
//
// Both reclaims run in the thread that asked for the memory, so that `current` is the one that
// is held up. A softirq runs on whatever thread is on the CPU: `current` is the one that it
// was taken from, and says nothing of whose packet or disk request it was for.
//
// Maps:
//   stall_cfg      ARRAY[1]      the interval rows go to; ptop writes it
//   stall_open     HASH          tid → the reclaim it is in: it can last, and ptop reads it
//   stall_reclaim  HASH          (cgroup, interval, kind) → stalls and their time
//   stall_softirq  PERCPU_HASH   (cgroup, interval) → ns by vector
//   stall_cpu      PERCPU_ARRAY  the softirq that runs, what ran on no thread, and what was lost

#include <linux/bpf.h>
#include <linux/ptrace.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "target.bpf.h"

char LICENSE[] SEC("license") = "GPL";

#define VECTORS 10 // NR_SOFTIRQS

enum { RECLAIM_GLOBAL, RECLAIM_MEMCG };

struct task_struct___stall { int pid; } __attribute__((preserve_access_index));

struct stall_open { __u64 at; __u64 cgroup; __u32 kind; __u32 pad; };
struct reclaim_key { __u64 cgroup; __u32 slot; __u32 kind; };
struct reclaim { __u64 count; __u64 ns; };
struct softirq_key { __u64 cgroup; __u64 slot; };
struct softirq { __u64 ns[VECTORS]; };

struct stall_cpu {
    __u64 at; // the softirq that runs began then. 0: none
    __u64 idle_ns[VECTORS];   // the CPU had nothing to run
    __u64 thread_ns[VECTORS]; // ksoftirqd's: it waits its turn like any thread
    __u64 kswapd_wakes;
    __u64 lost_softirq_ns;
    __u64 lost_reclaim; // stalls not counted
};

struct { __uint(type, BPF_MAP_TYPE_ARRAY); __type(key, __u32); __type(value, __u32); __uint(max_entries, 1); } stall_cfg SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_HASH); __type(key, __u32); __type(value, struct stall_open); __uint(max_entries, 8192); } stall_open SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_HASH); __type(key, struct reclaim_key); __type(value, struct reclaim); __uint(max_entries, 4096); } stall_reclaim SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_PERCPU_HASH); __type(key, struct softirq_key); __type(value, struct softirq); __uint(max_entries, 2048); } stall_softirq SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY); __type(key, __u32); __type(value, struct stall_cpu); __uint(max_entries, 1); } stall_cpu SEC(".maps");

extern struct task_struct___stall *ksoftirqd __ksym __weak;

static __always_inline struct stall_cpu *this_cpu(void)
{
    __u32 zero = 0;
    return bpf_map_lookup_elem(&stall_cpu, &zero);
}

static __always_inline int begin(__u32 kind)
{
    __u32 tid = (__u32)bpf_get_current_pid_tgid();
    struct stall_open o = {.at = bpf_ktime_get_ns(), .cgroup = bpf_get_current_cgroup_id(), .kind = kind};
    if (bpf_map_update_elem(&stall_open, &tid, &o, BPF_ANY)) {
        struct stall_cpu *c = this_cpu();
        if (c)
            c->lost_reclaim++;
    }
    return 0;
}

static __always_inline int end(void)
{
    __u32 zero = 0, tid = (__u32)bpf_get_current_pid_tgid();
    struct stall_open *o = bpf_map_lookup_elem(&stall_open, &tid);
    __u32 *slot = bpf_map_lookup_elem(&stall_cfg, &zero);
    if (!o || !slot)
        return 0; // it began before ptop did, or was lost
    __u64 ns = bpf_ktime_get_ns() - o->at;
    struct reclaim_key k = {.cgroup = o->cgroup, .slot = *slot, .kind = o->kind};
    bpf_map_delete_elem(&stall_open, &tid);
    struct reclaim *r = bpf_map_lookup_elem(&stall_reclaim, &k);
    if (!r) {
        struct reclaim none = {};
        bpf_map_update_elem(&stall_reclaim, &k, &none, BPF_NOEXIST);
        r = bpf_map_lookup_elem(&stall_reclaim, &k);
    }
    if (r) {
        ATOMIC_ADD(&r->count, 1);
        ATOMIC_ADD(&r->ns, ns);
        return 0;
    }
    struct stall_cpu *c = this_cpu();
    if (c)
        c->lost_reclaim++;
    return 0;
}

SEC("tp_btf/mm_vmscan_direct_reclaim_begin")
int BPF_PROG(handle_node_reclaim_begin) { return begin(RECLAIM_GLOBAL); }

SEC("tp_btf/mm_vmscan_direct_reclaim_end")
int BPF_PROG(handle_node_reclaim_end) { return end(); }

SEC("tp_btf/mm_vmscan_memcg_reclaim_begin")
int BPF_PROG(handle_node_memcg_begin) { return begin(RECLAIM_MEMCG); }

SEC("tp_btf/mm_vmscan_memcg_reclaim_end")
int BPF_PROG(handle_node_memcg_end) { return end(); }

SEC("tp_btf/mm_vmscan_kswapd_wake")
int BPF_PROG(handle_node_kswapd)
{
    struct stall_cpu *c = this_cpu();
    if (c)
        c->kswapd_wakes++;
    return 0;
}

SEC("tp_btf/softirq_entry")
int BPF_PROG(handle_node_softirq_entry)
{
    struct stall_cpu *c = this_cpu();
    if (c)
        c->at = bpf_ktime_get_ns();
    return 0;
}

SEC("tp_btf/softirq_exit")
int BPF_PROG(handle_node_softirq_exit, unsigned int vec_nr)
{
    __u64 vec = vec_nr;
    barrier_var(vec); // or the bound below is of a copy, which the verifier does not follow
    __u32 zero = 0;
    struct stall_cpu *c = this_cpu();
    __u32 *slot = bpf_map_lookup_elem(&stall_cfg, &zero);
    if (!c || !slot || !c->at || vec >= VECTORS)
        return 0;
    __u64 ns = bpf_ktime_get_ns() - c->at;
    c->at = 0;
    if (!(__u32)bpf_get_current_pid_tgid()) {
        c->idle_ns[vec] += ns;
        return 0;
    }
    struct task_struct___stall **own = bpf_this_cpu_ptr(&ksoftirqd);
    if (own && (__u64)*own == bpf_get_current_task()) {
        c->thread_ns[vec] += ns;
        return 0;
    }
    struct softirq_key k = {.cgroup = bpf_get_current_cgroup_id(), .slot = *slot};
    struct softirq *s = bpf_map_lookup_elem(&stall_softirq, &k);
    if (!s) {
        struct softirq none = {};
        bpf_map_update_elem(&stall_softirq, &k, &none, BPF_NOEXIST);
        s = bpf_map_lookup_elem(&stall_softirq, &k);
    }
    if (s)
        s->ns[vec] += ns;
    else
        c->lost_softirq_ns += ns;
    return 0;
}
