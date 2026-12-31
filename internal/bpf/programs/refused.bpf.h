/* SPDX-License-Identifier: GPL-2.0 */
/*
 * refused.bpf.h: a connect to a port nobody listens on, as the kernel answers it
 * (#236). Shared by node mode (node.bpf.c) and a capture of one target
 * (network.bpf.c).
 *
 * tcp_v4_send_reset and tcp_v6_send_reset answer what no socket takes. The
 * tracepoint in them says nothing of one without a socket before 6.10. Of those, a
 * SYN is a connect: the rest are pieces of connections that are gone.
 */
#ifndef PTOP_REFUSED_BPF_H
#define PTOP_REFUSED_BPF_H

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>

// Where the client is: NodeClient in internal/bpf/node_spec.go.
#define FROM_UNKNOWN 0
#define FROM_NODE    1
#define FROM_ITSELF  2
#define FROM_OTHER   3

// An address, an IPv4 one mapped into IPv6.
struct addr { __u8 b[16]; };

struct net___node { struct { unsigned int inum; } ns; } __attribute__((preserve_access_index));
struct possible_net_t___node { struct net___node *net; } __attribute__((preserve_access_index));
struct net_device___node { struct possible_net_t___node nd_net; } __attribute__((preserve_access_index));
struct sk_buff___in {
    struct net_device___node *dev;
    unsigned char *head;
    __u16 transport_header;
    __u16 network_header;
} __attribute__((preserve_access_index));

// client_of is where a client is. addrs has the machine's own addresses, without
// loopback's, and all of them when known.
static __always_inline __u32 client_of(const struct addr *from, const struct addr *to, __u32 netns,
                                       void *addrs, __u32 known, __u32 machine_netns)
{
    const __u32 *f = (const void *)from, *t = (const void *)to;
    int v4 = !f[0] && !f[1] && f[2] == bpf_htonl(0xffff);
    int own = v4 ? from->b[12] == 127 : !f[0] && !f[1] && !f[2] && f[3] == bpf_htonl(1);
    if (own || (f[0] == t[0] && f[1] == t[1] && f[2] == t[2] && f[3] == t[3]))
        return machine_netns && netns == machine_netns ? FROM_NODE : FROM_ITSELF;
    if (bpf_map_lookup_elem(addrs, from))
        return FROM_NODE;
    return known ? FROM_OTHER : FROM_UNKNOWN;
}

// refused_netns is the network namespace a refused segment came to.
static __always_inline __u32 refused_netns(const struct sk_buff___in *skb)
{
    return BPF_CORE_READ(skb, dev, nd_net.net, ns.inum);
}

// refused_syn reads the ends (from, to) of a refused segment that is a connect, and
// the port it was for. 0 for any other.
static __always_inline int refused_syn(const struct sk_buff___in *skb, int v6, struct addr *ends, __u32 *port)
{
    unsigned char *head = BPF_CORE_READ(skb, head);
    unsigned char tcp[14];
    if (bpf_probe_read_kernel(tcp, sizeof(tcp), head + BPF_CORE_READ(skb, transport_header)) ||
        (tcp[13] & 0x16) != 0x02) // SYN, without RST or ACK
        return 0;
    unsigned char *ip = head + BPF_CORE_READ(skb, network_header);
    if (v6) {
        if (bpf_probe_read_kernel(ends, 2 * sizeof(*ends), ip + 8))
            return 0;
    } else {
        __u32 v4[2];
        if (bpf_probe_read_kernel(v4, sizeof(v4), ip + 12))
            return 0;
        *(__u32 *)&ends[0].b[8] = *(__u32 *)&ends[1].b[8] = bpf_htonl(0xffff);
        *(__u32 *)&ends[0].b[12] = v4[0];
        *(__u32 *)&ends[1].b[12] = v4[1];
    }
    *port = (__u32)tcp[2] << 8 | tcp[3];
    return 1;
}

#endif
