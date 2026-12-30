// SPDX-License-Identifier: GPL-2.0
// drops.bpf.c — the packets of the target's that the kernel threw away, and why (#232).
//
// skb:kfree_skb runs in any context, mostly in softirq, so `current` proves nothing
// there. Whose a packet was is told from what the target did before, where `current` is
// the evidence:
//
//   kprobe tcp_connect                      a connection it opened, with its port by then
//   kprobe security_sock_graft              one it accepted
//   kprobe + kretprobe inet_csk_listen_start  a port it listens on
//   kprobe + kretprobe udp_lib_get_port     a UDP port it has
//
// Each runs once in a socket's life, and never for a packet. The collector adds those
// older than the capture, from /proc. A packet is the target's when its addresses are of
// one of these. kprobes and not fentry: arm64 has no fentry before 6.4.

#include <linux/bpf.h>
#include <linux/ptrace.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include "target.bpf.h"
#include "drop.bpf.h"

char LICENSE[] SEC("license") = "GPL";

#define TCP_LISTEN 10

struct in6_addr___own { __u8 b[16]; }; // read whole: the kernel's has no such member
struct sock_common___own {
    __be32 skc_daddr;
    __be32 skc_rcv_saddr;
    __be16 skc_dport;
    __u16 skc_num;
    unsigned short skc_family;
    volatile unsigned char skc_state;
    unsigned char skc_reuse : 4;
    unsigned char skc_reuseport : 1;
    struct possible_net___drop skc_net;
    struct in6_addr___own skc_v6_daddr;
    struct in6_addr___own skc_v6_rcv_saddr;
} __attribute__((preserve_access_index));
struct sock___own {
    struct sock_common___own __sk_common;
    __u16 sk_protocol;
    void *sk_socket;
} __attribute__((preserve_access_index));

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, struct target_filter);
    __uint(max_entries, 1);
} drops_target_pid SEC(".maps");

// ─── What is the target's ───────────────────────────────────────────────────
// Mirrored in internal/bpf/drops_spec.go.

#define PORT_OWN  1 // the target chose it, or accepted there: it says what was asked for
#define PORT_PEER 2 // the kernel chose it: the other end's says it

struct drops_conn { // TCP's; without a peer, a UDP port of the kernel's choice
    __u8  peer[16];
    __u32 netns;
    __u16 port;
    __u16 peer_port;
};
struct drops_port { // a listener's, or a UDP one the target chose
    __u32 netns;
    __u16 port;
    __u8  transport;
    __u8  pad;
};
// Nothing takes a connection out as it closes: a packet can come after. The next one with
// the same addresses does, whoever's it is, or 32,768 newer ones.
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 32768);
    __type(key, struct drops_conn);
    __type(value, __u32);
} drops_conns SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 2048);
    __type(key, struct drops_port);
    __type(value, __u32);
} drops_ports SEC(".maps");
// The network namespaces of its sockets, and which has an address: a packet that is
// dropped on its way through another namespace, as a pod's in the machine's, has nothing
// else to be known by.
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 64);
    __type(key, __u32);
    __type(value, __u32);
} drops_netns SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 256);
    __uint(key_size, 16);
    __uint(value_size, 4);
} drops_addrs SEC(".maps");

// ─── What was dropped ───────────────────────────────────────────────────────

#define ROLE_FOR   1 // it was for the target
#define ROLE_FROM  2 // the target sent it
#define ROLE_NOBODY 3 // in the target's network namespace, and of no socket that is known

#define DROPS_NO_PEER  1 // the other end had no room
#define DROPS_OWN_PORT 2 // the port is the target's, and not the other end's

struct drops_key {
    __u64 location;
    __u32 reason;
    __u16 protocol; // an ETH_P_
    __u16 port;
    __u8  peer[16]; // zero: not told
    __u8  kind;
    __u8  role;
    __u8  transport;
    __u8  flags;
    __u32 pad;
};
struct drops_val {
    __u64 count;
    __u64 stands;
};
// Plain hashes, not LRU, as node mode's: past the first's room a packet is counted in the
// second without the other end, and past that in drops_lost.
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 2048);
    __type(key, struct drops_key);
    __type(value, struct drops_val);
} drops_rows SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 512);
    __type(key, struct drops_key);
    __type(value, struct drops_val);
} drops_rest SEC(".maps");

#define LOST_CLAIM 2 // after the two kinds': a port or an address there was no room for
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 3);
    __type(key, __u32);
    __type(value, __u64);
} drops_lost SEC(".maps");

// The tracepoint has the receiving socket since 6.11.
const volatile __u32 has_rx_sk = 0;

static __always_inline void lose(__u32 what, __u64 n)
{
    __u64 *v = bpf_map_lookup_elem(&drops_lost, &what);
    if (v)
        ATOMIC_ADD(v, n);
}

// ─── The sockets ────────────────────────────────────────────────────────────

static __always_inline int inet(__u16 family) { return family == AF_INET || family == AF_INET6; }

static __always_inline __u32 netns_of(const struct sock___own *sk)
{
    return BPF_CORE_READ(sk, __sk_common.skc_net.net, ns.inum);
}

static __always_inline void address(const struct sock___own *sk, int peer, __u8 *out)
{
    if (BPF_CORE_READ(sk, __sk_common.skc_family) == AF_INET) {
        *(__u16 *)&out[10] = 0xffff;
        *(__u32 *)&out[12] = peer ? BPF_CORE_READ(sk, __sk_common.skc_daddr) : BPF_CORE_READ(sk, __sk_common.skc_rcv_saddr);
    } else if (bpf_core_field_exists(sk->__sk_common.skc_v6_daddr)) {
        if (peer)
            bpf_core_read(out, 16, &sk->__sk_common.skc_v6_daddr);
        else
            bpf_core_read(out, 16, &sk->__sk_common.skc_v6_rcv_saddr);
    }
}

// everywhere: no address, or one that every namespace has.
static __always_inline int everywhere(const __u8 *a)
{
    const __u32 *w = (const void *)a;
    if (w[0] || w[1])
        return 0;
    if (w[2] == bpf_htonl(0xffff))
        return !w[3] || a[12] == 127;
    return !w[2] && (!w[3] || w[3] == bpf_htonl(1));
}

static __always_inline void known(void *map, const void *key, __u32 value)
{
    if (!bpf_map_lookup_elem(map, key) && bpf_map_update_elem(map, key, &value, BPF_ANY))
        lose(LOST_CLAIM, 1);
}

static __always_inline void lives_in(const struct sock___own *sk, __u32 netns)
{
    __u8 a[16] __attribute__((aligned(8))) = {};
    known(&drops_netns, &netns, 1);
    address(sk, 0, a);
    if (!everywhere(a))
        known(&drops_addrs, a, netns);
}

static __always_inline int connection(const struct sock___own *sk, __u32 port)
{
    if (!inet(BPF_CORE_READ(sk, __sk_common.skc_family)) || BPF_CORE_READ(sk, sk_protocol) != IPPROTO_TCP)
        return 0;
    struct drops_conn k = {.netns = netns_of(sk), .port = BPF_CORE_READ(sk, __sk_common.skc_num),
                           .peer_port = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport))};
    address(sk, 1, k.peer);
    if (pid_is_target(&drops_target_pid)) {
        bpf_map_update_elem(&drops_conns, &k, &port, BPF_ANY);
        lives_in(sk, k.netns);
    } else if (bpf_map_lookup_elem(&drops_conns, &k)) {
        bpf_map_delete_elem(&drops_conns, &k); // the target's of before is gone
    }
    return 0;
}

SEC("kprobe/tcp_connect")
int BPF_KPROBE(handle_drops_connect, struct sock___own *sk)
{
    return connection(sk, PORT_PEER);
}

SEC("kprobe/security_sock_graft")
int BPF_KPROBE(handle_drops_accept, struct sock___own *sk)
{
    return connection(sk, PORT_OWN);
}

// A socket's port is there as the function returns, which its return does not say of whom.
struct drops_call {
    struct sock___own *sk;
    __u32 port;
    __u32 pad;
};
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, __u64); // the thread
    __type(value, struct drops_call);
} drops_calls SEC(".maps");

static __always_inline int port_begin(struct sock___own *sk, __u32 port)
{
    struct drops_call c = {.sk = sk, .port = port};
    __u64 id = bpf_get_current_pid_tgid();
    if (bpf_map_update_elem(&drops_calls, &id, &c, BPF_ANY) && pid_is_target(&drops_target_pid))
        lose(LOST_CLAIM, 1);
    return 0;
}

static __always_inline int port_end(int failed, __u8 transport)
{
    __u64 id = bpf_get_current_pid_tgid();
    struct drops_call *c = bpf_map_lookup_elem(&drops_calls, &id);
    if (!c)
        return 0;
    struct sock___own *sk = c->sk;
    __u32 port = c->port;
    bpf_map_delete_elem(&drops_calls, &id);
    if (failed)
        return 0;
    struct drops_port k = {.netns = netns_of(sk), .port = BPF_CORE_READ(sk, __sk_common.skc_num), .transport = transport};
    struct drops_conn any = {.netns = k.netns, .port = k.port};
    if (pid_is_target(&drops_target_pid)) {
        lives_in(sk, k.netns);
        if (port == PORT_PEER) { // a client makes one a question: they would fill the other
            bpf_map_update_elem(&drops_conns, &any, &port, BPF_ANY);
            bpf_map_delete_elem(&drops_ports, &k);
            return 0;
        }
        if (bpf_map_update_elem(&drops_ports, &k, &port, BPF_ANY))
            lose(LOST_CLAIM, 1);
        return 0;
    }
    // Another's: the target's of before is gone, unless the two share the port.
    if (BPF_CORE_READ_BITFIELD_PROBED(sk, __sk_common.skc_reuseport) ||
        (transport == IPPROTO_UDP && BPF_CORE_READ_BITFIELD_PROBED(sk, __sk_common.skc_reuse)))
        return 0;
    if (bpf_map_lookup_elem(&drops_ports, &k))
        bpf_map_delete_elem(&drops_ports, &k);
    if (transport == IPPROTO_UDP && bpf_map_lookup_elem(&drops_conns, &any))
        bpf_map_delete_elem(&drops_conns, &any);
    return 0;
}

SEC("kprobe/inet_csk_listen_start")
int BPF_KPROBE(handle_drops_listen, struct sock___own *sk)
{
    return port_begin(sk, PORT_OWN);
}

SEC("kretprobe/inet_csk_listen_start")
int BPF_KRETPROBE(handle_drops_listening, int ret)
{
    return port_end(ret, IPPROTO_TCP);
}

// udp_lib_get_port(sk, snum, …): snum 0 is a port of the kernel's choice.
SEC("kprobe/udp_lib_get_port")
int BPF_KPROBE(handle_drops_bind, struct sock___own *sk, unsigned short snum)
{
    return port_begin(sk, snum ? PORT_OWN : PORT_PEER);
}

SEC("kretprobe/udp_lib_get_port")
int BPF_KRETPROBE(handle_drops_bound, int ret)
{
    return port_end(ret, IPPROTO_UDP);
}

// ─── The packets ────────────────────────────────────────────────────────────

// owns says whether one end of a packet is the target's: PORT_, or 0. any: a port it has is
// enough, and not only a connection it is known to have.
static __always_inline __u32 owns(__u32 netns, const struct packet_ends *e, int to, int any)
{
    __u32 *v;
    if (e->transport != IPPROTO_TCP && e->transport != IPPROTO_UDP)
        return 0;
    struct drops_port p = {.netns = netns, .port = to ? e->to_port : e->from_port, .transport = e->transport};
    struct drops_conn c = {.netns = netns, .port = p.port};
    if (!p.port) // not read
        return 0;
    if (e->transport == IPPROTO_TCP) {
        c.peer_port = to ? e->from_port : e->to_port;
        __builtin_memcpy(c.peer, to ? e->from : e->to, 16);
    } else {
        any = 1;
    }
    v = any ? bpf_map_lookup_elem(&drops_ports, &p) : 0;
    if (!v)
        v = bpf_map_lookup_elem(&drops_conns, &c);
    return v ? *v : 0;
}

static __always_inline int row(void *rows, const struct drops_key *k, __u32 stands)
{
    struct drops_val *v = bpf_map_lookup_elem(rows, k);
    if (!v) { // at zero, and then added to: two CPUs that make it at once lose nothing (#251)
        struct drops_val zero = {};
        bpf_map_update_elem(rows, k, &zero, BPF_NOEXIST);
        v = bpf_map_lookup_elem(rows, k);
        if (!v)
            return 0;
    }
    ATOMIC_ADD(&v->count, 1);
    ATOMIC_ADD(&v->stands, stands);
    return 1;
}

static __always_inline void dropped(const struct sk_buff___drop *skb, __u64 location, __u32 reason, const struct sock___own *rx)
{
    __u32 kind = drop_kind(reason), stands = drop_stands(kind, bpf_ktime_get_ns());
    if (!stands)
        return;
    const struct sock___own *sk = rx;
    __u16 family = sk ? BPF_CORE_READ(sk, __sk_common.skc_family) : 0;
    if (!family) {
        sk = (const void *)BPF_CORE_READ(skb, sk);
        family = sk ? BPF_CORE_READ(sk, __sk_common.skc_family) : 0;
    }
    if (family && !inet(family))
        return; // a unix socket's, or the kernel's own talk
    struct drops_key k = {.location = location, .reason = reason, .kind = kind};
    struct packet_ends e = {};
    __u32 netns = family ? netns_of(sk) : BPF_CORE_READ(skb, dev, nd_net.net, ns.inum);
    k.protocol = bpf_ntohs(BPF_CORE_READ(skb, protocol));
    int read = packet_ends(skb, k.protocol, &e), any = 1;
    if (family) {
        __u8 state = BPF_CORE_READ(sk, __sk_common.skc_state);
        int small = state == TCP_TIME_WAIT || state == TCP_NEW_SYN_RECV;
        // A connection some process has accepted and the target is not known to have is
        // another's that shares the listener. One nobody has yet is the listener's.
        any = small || state == TCP_LISTEN || !BPF_CORE_READ(sk, sk_socket);
        if (!read) { // no headers yet, or no more
            __u8 peer[16] __attribute__((aligned(8))) = {};
            __u16 port = BPF_CORE_READ(sk, __sk_common.skc_num), peer_port = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
            address(sk, 1, peer);
            e.transport = small ? IPPROTO_TCP : BPF_CORE_READ(sk, sk_protocol);
            if (BPF_CORE_READ(skb, skb_iif)) {
                __builtin_memcpy(e.from, peer, 16);
                e.from_port = peer_port;
                e.to_port = port;
            } else {
                __builtin_memcpy(e.to, peer, 16);
                e.to_port = peer_port;
                e.from_port = port;
            }
        }
    }
    k.transport = e.transport;
    __u32 which = owns(netns, &e, 1, any);
    k.role = ROLE_FOR;
    if (!which) {
        which = owns(netns, &e, 0, any);
        k.role = ROLE_FROM;
    }
    int here = bpf_map_lookup_elem(&drops_netns, &netns) != 0;
    if (!which && !family && !here && read) { // on its way through another namespace
        __u32 *of = bpf_map_lookup_elem(&drops_addrs, e.to);
        if (of) {
            which = owns(*of, &e, 1, 1);
            k.role = ROLE_FOR;
        }
        if (!which && (of = bpf_map_lookup_elem(&drops_addrs, e.from))) {
            which = owns(*of, &e, 0, 1);
            k.role = ROLE_FROM;
        }
    }
    if (!which) {
        if (family || !here)
            return; // another's
        k.role = ROLE_NOBODY;
    } else if (kind == DROP_LOST) {
        int own = which == PORT_OWN, to = k.role == ROLE_FOR;
        __builtin_memcpy(k.peer, to ? e.from : e.to, 16);
        k.port = own == to ? e.to_port : e.from_port;
        if (own)
            k.flags = DROPS_OWN_PORT;
    }
    if (row(&drops_rows, &k, stands))
        return;
    k.port = 0;
    k.flags = DROPS_NO_PEER;
    __builtin_memset(k.peer, 0, sizeof(k.peer));
    if (!row(&drops_rest, &k, stands))
        lose(kind, stands);
}

// kfree_skb(struct sk_buff *skb, void *location, enum skb_drop_reason reason
// [, const struct sock *rx_sk]): a kernel without the reason is not attached to.
SEC("tp_btf/kfree_skb")
int handle_drops(__u64 *ctx)
{
    dropped((const void *)ctx[0], ctx[1], (__u32)ctx[2], has_rx_sk ? (const void *)ctx[3] : 0);
    return 0;
}
