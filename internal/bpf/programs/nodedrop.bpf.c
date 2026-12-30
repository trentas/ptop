// SPDX-License-Identifier: GPL-2.0
// nodedrop.bpf.c — the packets the kernel threw away, and why (#232): counted by
// whose they were, the reason and the place, over an interval, in maps ptop reads.
//
// skb:kfree_skb fires for a packet that is dropped. It fires as well for one that is
// only let go: a connection that closes well frees a packet or more by it, with the
// reason QUEUE_PURGE, or with none in the older kernels. Those are a kind of their
// own, with no addresses: a machine that is well makes thousands a second of them.
//
// It runs in any context, and mostly in softirq: `current` proves nothing, and is not
// read. Whose a packet is comes from its socket, or else from its network namespace
// and its addresses, which userspace knows the owners of.
//
// A flood from outside can make as many as it likes. On a CPU that makes more than
// DROP_FULL of a kind in a tick, one in DROP_SAMPLE stands for the rest.

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include "nodecost.bpf.h"
#include "drop.bpf.h"

char LICENSE[] SEC("license") = "GPL";

// Mirrored in internal/bpf/nodedrop_spec.go.
#define DROP_RECEIVED  1 // it had come in by an interface
#define DROP_NO_ENDS   2 // its addresses had no room
#define DROP_TO_MANY   4 // a broadcast, a multicast, or a frame for another machine

struct drop_key {
    __u64 cgroup_id; // of the packet's socket; 0: it has none
    __u64 location;  // in the kernel's text
    __u32 slot;      // CLOCK_BOOTTIME / agg_interval_ns
    __u32 netns;     // of the socket, or else of the interface
    __u32 reason;
    __u16 protocol;  // an ETH_P_
    __u8  transport; // an IPPROTO_
    __u8  flags;
    __u8  from[16];  // IPv4 as ::ffff:a.b.c.d; zero: not an IP packet, or not told
    __u8  to[16];
    __u16 port;      // the one it was for
    __u16 kind;
    __u32 pad;
};
struct drop_val {
    __u64 count;
    __u64 stands; // for how many, with those that were not looked at
    __u64 first;
    __u64 last;
};

// Plain hashes, not LRU. A packet past the first's room is counted in the second
// without its addresses, and what neither has room for is in drop_lost.
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 2048);
    __type(key, struct drop_key);
    __type(value, struct drop_val);
} node_drops SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, struct drop_key);
    __type(value, struct drop_val);
} node_drops_rest SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 2);
    __type(key, __u32); // the kind
    __type(value, __u64);
} drop_lost SEC(".maps");

const volatile __u64 agg_interval_ns = 10000000000ULL;
// The tracepoint has the receiving socket since 6.11.
const volatile __u32 has_rx_sk = 0;

static __always_inline int row(void *rows, const struct drop_key *k, __u64 now, __u32 stands)
{
    struct drop_val *v = bpf_map_lookup_elem(rows, k);
    if (!v) { // at zero, and then added to: two CPUs that make it at once lose nothing (#251)
        struct drop_val zero = {.first = now, .last = now};
        bpf_map_update_elem(rows, k, &zero, BPF_NOEXIST);
        v = bpf_map_lookup_elem(rows, k);
        if (!v)
            return 0;
    }
    __sync_fetch_and_add(&v->count, 1);
    __sync_fetch_and_add(&v->stands, stands);
    if (now < v->first)
        v->first = now;
    if (now > v->last)
        v->last = now;
    return 1;
}

// owner reads whose the socket is. One of a handshake or in TIME_WAIT is a small one,
// which has a namespace and no cgroup.
static __always_inline int owner(const struct sock___drop *sk, struct drop_key *k)
{
    if (!sk)
        return 0;
    __u16 family = BPF_CORE_READ(sk, __sk_common.skc_family);
    if (!family)
        return 0;
    k->netns = BPF_CORE_READ(sk, __sk_common.skc_net.net, ns.inum);
    __u8 state = BPF_CORE_READ(sk, __sk_common.skc_state);
    if ((family != AF_INET && family != AF_INET6) || (state != TCP_TIME_WAIT && state != TCP_NEW_SYN_RECV))
        k->cgroup_id = BPF_CORE_READ((const struct sock___dropcg *)sk, sk_cgrp_data.cgroup, kn, id);
    return k->netns != 0;
}

static __always_inline void dropped(const struct sk_buff___drop *skb, __u64 location, __u32 reason, const struct sock___drop *rx)
{
    __u32 kind = drop_kind(reason);
    __u64 now = bpf_ktime_get_boot_ns();
    __u32 stands = drop_stands(kind, now);
    if (!stands)
        return;

    struct drop_key k = {.location = location, .slot = now / agg_interval_ns, .reason = reason, .kind = kind};
    k.protocol = bpf_ntohs(BPF_CORE_READ(skb, protocol));
    if (BPF_CORE_READ(skb, skb_iif))
        k.flags = DROP_RECEIVED;
    __u8 type = BPF_CORE_READ_BITFIELD_PROBED(skb, pkt_type);
    if (type >= 1 && type <= 3) // PACKET_BROADCAST, PACKET_MULTICAST, PACKET_OTHERHOST
        k.flags |= DROP_TO_MANY;
    if (!owner(rx, &k) && !owner(BPF_CORE_READ(skb, sk), &k)) {
        k.cgroup_id = 0;
        k.netns = BPF_CORE_READ(skb, dev, nd_net.net, ns.inum);
    }
    if (kind == DROP_LOST) {
        struct packet_ends e = {};
        packet_ends(skb, k.protocol, &e);
        __builtin_memcpy(k.from, e.from, 16);
        __builtin_memcpy(k.to, e.to, 16);
        k.transport = e.transport;
        k.port = e.to_port;
    }
    if (row(&node_drops, &k, now, stands))
        return;
    k.port = 0;
    k.flags |= DROP_NO_ENDS;
    __builtin_memset(k.from, 0, sizeof(k.from));
    __builtin_memset(k.to, 0, sizeof(k.to));
    if (row(&node_drops_rest, &k, now, stands))
        return;
    __u64 *n = bpf_map_lookup_elem(&drop_lost, &kind);
    if (n)
        __sync_fetch_and_add(n, stands);
}

// kfree_skb(struct sk_buff *skb, void *location, enum skb_drop_reason reason
// [, const struct sock *rx_sk]): a kernel without the reason is not attached to.
SEC("tp_btf/kfree_skb")
int handle_node_drop(__u64 *ctx)
{
    __u64 t0 = cost_begin(0);
    dropped((const void *)ctx[0], ctx[1], (__u32)ctx[2], has_rx_sk ? (const void *)ctx[3] : 0);
    cost_end(0, t0);
    return 0;
}
