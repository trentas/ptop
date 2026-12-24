// SPDX-License-Identifier: GPL-2.0
// nodecost.bpf.h — node mode's programs account for themselves (#220).
#ifndef PTOP_NODECOST_BPF_H
#define PTOP_NODECOST_BPF_H

#define NODE_COST_PROGS 12 // NODE_KINDS

// What each program costs, for the budget (#220): every run counted, and one in
// 64 timed. The gap to the next timed run is drawn at random, since a
// connection's transitions repeat and a fixed one could time the same step of
// every connection.
struct node_cost {
    __u64 runs;
    __u64 timed;
    __u64 timed_ns;
    __u64 left; // runs until the next one timed
};
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, NODE_COST_PROGS);
    __type(key, __u32);
    __type(value, struct node_cost);
} node_cost SEC(".maps");

static __always_inline __u64 cost_begin(__u32 prog)
{
    struct node_cost *c = bpf_map_lookup_elem(&node_cost, &prog);
    if (!c)
        return 0;
    c->runs++;
    if (c->left) {
        c->left--;
        return 0;
    }
    c->left = bpf_get_prandom_u32() & 127; // 63.5 on average
    return bpf_ktime_get_ns();
}

static __always_inline void cost_end(__u32 prog, __u64 t0)
{
    if (!t0)
        return;
    struct node_cost *c = bpf_map_lookup_elem(&node_cost, &prog);
    if (!c)
        return;
    c->timed++;
    c->timed_ns += bpf_ktime_get_ns() - t0;
}

#endif
