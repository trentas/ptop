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

char LICENSE[] SEC("license") = "GPL";

#define ETH_P_IP   0x0800
#define ETH_P_IPV6 0x86DD
#define IPPROTO_TCP  6
#define IPPROTO_UDP  17
#define IPPROTO_SCTP 132
#define AF_INET    2
#define AF_INET6   10
#define TCP_TIME_WAIT    6
#define TCP_NEW_SYN_RECV 12

struct net___drop { struct { unsigned int inum; } ns; } __attribute__((preserve_access_index));
struct possible_net___drop { struct net___drop *net; } __attribute__((preserve_access_index));
struct net_device___drop { struct possible_net___drop nd_net; } __attribute__((preserve_access_index));
struct sock_common___drop {
    unsigned short skc_family;
    volatile unsigned char skc_state;
    struct possible_net___drop skc_net;
} __attribute__((preserve_access_index));
struct sock___drop { struct sock_common___drop __sk_common; } __attribute__((preserve_access_index));
struct kernfs_node___drop { __u64 id; } __attribute__((preserve_access_index));
struct cgroup___drop { struct kernfs_node___drop *kn; } __attribute__((preserve_access_index));
struct sock_cgroup_data___drop { struct cgroup___drop *cgroup; } __attribute__((preserve_access_index));
struct sock___dropcg { struct sock_cgroup_data___drop sk_cgrp_data; } __attribute__((preserve_access_index));
struct sk_buff___drop {
    struct net_device___drop *dev;
    struct sock___drop *sk;
    unsigned char *head;
    unsigned int tail;
    int skb_iif;
    __be16 protocol;
    __u16 network_header;
    __u8 pkt_type : 3;
} __attribute__((preserve_access_index));

// Mirrored in internal/bpf/nodedrop_spec.go.
#define DROP_LOST  0 // the kernel gave a reason
#define DROP_FREED 1 // it gave none, or a queue was emptied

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

struct drop_pace {
    __u64 tick;    // of the clock, and the packets of it on this CPU
    __u32 seen[2]; // by kind
    __u64 left[2]; // all that were not looked at
};
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct drop_pace);
} drop_pace SEC(".maps");

const volatile __u64 agg_interval_ns = 10000000000ULL;
const volatile __u32 drop_full = 256; // packets of a CPU in a tick: 15,000 a second
#define DROP_TICK 24                  // 2^24 ns, 16.8ms
#define DROP_SAMPLE 16

// The kernel's own numbers for the two that say no cause. ~0: it does not have it.
const volatile __u32 reason_none = ~0U;
const volatile __u32 reason_purge = ~0U;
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

// ends reads the packet's addresses, and the port it was for, where the kernel has the
// headers in one piece. A packet on its way out can have none yet.
static __always_inline void ends(const struct sk_buff___drop *skb, struct drop_key *k)
{
    __u32 at = BPF_CORE_READ(skb, network_header), tail = BPF_CORE_READ(skb, tail);
    const unsigned char *ip = (const unsigned char *)BPF_CORE_READ(skb, head) + at;
    __u32 l4;
    if (!at)
        return;
    if (k->protocol == ETH_P_IP) {
        __u32 h[5];
        if (at + sizeof(h) > tail || bpf_probe_read_kernel(h, sizeof(h), ip))
            return;
        const __u8 *b = (const void *)h;
        if (b[0] >> 4 != 4)
            return;
        *(__u16 *)&k->from[10] = *(__u16 *)&k->to[10] = 0xffff;
        *(__u32 *)&k->from[12] = h[3];
        *(__u32 *)&k->to[12] = h[4];
        k->transport = b[9];
        if ((b[6] & 0x1f) || b[7]) // a later fragment has no port
            return;
        l4 = (b[0] & 0xf) * 4;
    } else if (k->protocol == ETH_P_IPV6) {
        __u8 h[40];
        if (at + sizeof(h) > tail || bpf_probe_read_kernel(h, sizeof(h), ip))
            return;
        if (h[0] >> 4 != 6)
            return;
        __builtin_memcpy(k->from, h + 8, 16);
        __builtin_memcpy(k->to, h + 24, 16);
        k->transport = h[6]; // or an extension header's
        l4 = sizeof(h);
    } else {
        return;
    }
    if (k->transport != IPPROTO_TCP && k->transport != IPPROTO_UDP && k->transport != IPPROTO_SCTP)
        return;
    __be16 port = 0;
    if (at + l4 + 4 <= tail && !bpf_probe_read_kernel(&port, sizeof(port), ip + l4 + 2))
        k->port = bpf_ntohs(port);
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
    __u32 zero = 0, kind = reason == reason_none || reason == reason_purge ? DROP_FREED : DROP_LOST;
    struct drop_pace *p = bpf_map_lookup_elem(&drop_pace, &zero);
    if (!p)
        return;
    __u64 now = bpf_ktime_get_boot_ns();
    __u32 stands = 1;
    if (p->tick != now >> DROP_TICK) {
        p->tick = now >> DROP_TICK;
        p->seen[0] = p->seen[1] = 0;
    }
    if (p->seen[kind] >= drop_full) {
        if (bpf_get_prandom_u32() % DROP_SAMPLE) {
            p->left[kind]++;
            return;
        }
        stands = DROP_SAMPLE;
    } else {
        p->seen[kind]++;
    }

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
    if (kind == DROP_LOST)
        ends(skb, &k);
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

// What ptop asks for the name of: the kernel's table of symbols takes 0.2s of a CPU to
// read, and it can look one up itself.
struct drop_place {
    __u64 at;
    char name[96]; // "nft_do_chain [nf_tables]"
};
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct drop_place);
} drop_place SEC(".maps");

SEC("syscall")
int name_node_drop_place(void *ctx)
{
    static const char fmt[] = "%ps";
    __u32 zero = 0;
    struct drop_place *p = bpf_map_lookup_elem(&drop_place, &zero);
    if (!p)
        return 1;
    __u64 at = p->at;
    return bpf_snprintf(p->name, sizeof(p->name), fmt, &at, sizeof(at)) < 0;
}
