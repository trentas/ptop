/* SPDX-License-Identifier: GPL-2.0 */
/*
 * drop.bpf.h — a packet the kernel threw away, as skb:kfree_skb has it (#232): what is
 * read of it, which of the two kinds it is, how many are looked at in a flood, and the
 * name of the function that dropped it. Node mode's program and a target's share it.
 */
#ifndef PTOP_DROP_BPF_H
#define PTOP_DROP_BPF_H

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

const volatile __u32 drop_full = 256; // packets of a CPU in a tick: 15,000 a second
#define DROP_TICK 24                  // 2^24 ns, 16.8ms
#define DROP_SAMPLE 16

// The kernel's own numbers for the two that say no cause. ~0: it does not have it.
const volatile __u32 reason_none = ~0U;
const volatile __u32 reason_purge = ~0U;

static __always_inline __u32 drop_kind(__u32 reason)
{
    return reason == reason_none || reason == reason_purge ? DROP_FREED : DROP_LOST;
}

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

// drop_stands is for how many packets this one is counted. 0: it is not looked at.
static __always_inline __u32 drop_stands(__u32 kind, __u64 now)
{
    __u32 zero = 0;
    struct drop_pace *p = bpf_map_lookup_elem(&drop_pace, &zero);
    if (!p || kind > 1)
        return 0;
    if (p->tick != now >> DROP_TICK) {
        p->tick = now >> DROP_TICK;
        p->seen[0] = p->seen[1] = 0;
    }
    if (p->seen[kind] < drop_full) {
        p->seen[kind]++;
        return 1;
    }
    if (bpf_get_prandom_u32() % DROP_SAMPLE) {
        p->left[kind]++;
        return 0;
    }
    return DROP_SAMPLE;
}

struct packet_ends {
    __u8  from[16]; // IPv4 as ::ffff:a.b.c.d; both zero: not an IP packet, or not told
    __u8  to[16];
    __u16 from_port;
    __u16 to_port;
    __u8  transport; // an IPPROTO_
};

// packet_ends reads the packet's addresses and ports, where the kernel has the headers in
// one piece. A packet on its way out can have none yet. It says whether it read them.
static __always_inline int packet_ends(const struct sk_buff___drop *skb, __u16 protocol, struct packet_ends *e)
{
    __u32 at = BPF_CORE_READ(skb, network_header), tail = BPF_CORE_READ(skb, tail);
    const unsigned char *ip = (const unsigned char *)BPF_CORE_READ(skb, head) + at;
    __u32 l4;
    if (!at)
        return 0;
    if (protocol == ETH_P_IP) {
        __u32 h[5];
        if (at + sizeof(h) > tail || bpf_probe_read_kernel(h, sizeof(h), ip))
            return 0;
        const __u8 *b = (const void *)h;
        if (b[0] >> 4 != 4)
            return 0;
        *(__u16 *)&e->from[10] = *(__u16 *)&e->to[10] = 0xffff;
        *(__u32 *)&e->from[12] = h[3];
        *(__u32 *)&e->to[12] = h[4];
        e->transport = b[9];
        if ((b[6] & 0x1f) || b[7]) // a later fragment has no port
            return 1;
        l4 = (b[0] & 0xf) * 4;
    } else if (protocol == ETH_P_IPV6) {
        __u8 h[40];
        if (at + sizeof(h) > tail || bpf_probe_read_kernel(h, sizeof(h), ip))
            return 0;
        if (h[0] >> 4 != 6)
            return 0;
        __builtin_memcpy(e->from, h + 8, 16);
        __builtin_memcpy(e->to, h + 24, 16);
        e->transport = h[6]; // or an extension header's
        l4 = sizeof(h);
    } else {
        return 0;
    }
    if (e->transport != IPPROTO_TCP && e->transport != IPPROTO_UDP && e->transport != IPPROTO_SCTP)
        return 1;
    __be16 ports[2] = {};
    if (at + l4 + 4 <= tail && !bpf_probe_read_kernel(ports, sizeof(ports), ip + l4)) {
        e->from_port = bpf_ntohs(ports[0]);
        e->to_port = bpf_ntohs(ports[1]);
    }
    return 1;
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
int name_drop_place(void *ctx)
{
    static const char fmt[] = "%ps";
    __u32 zero = 0;
    struct drop_place *p = bpf_map_lookup_elem(&drop_place, &zero);
    if (!p)
        return 1;
    __u64 at = p->at;
    return bpf_snprintf(p->name, sizeof(p->name), fmt, &at, sizeof(at)) < 0;
}

#endif /* PTOP_DROP_BPF_H */
