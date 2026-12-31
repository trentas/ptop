// SPDX-License-Identifier: GPL-2.0
//
// nodeflow.bpf.c — node mode: who talks to whom, and how much (#222).
//
// The kernel keeps the bytes of each TCP connection in its socket, so nothing here runs
// at a send, a read or a packet. What runs:
//
//   inet_sock_set_state      a TCP transition; a connection's beginning and its end
//   __nf_conntrack_confirm   once a tracked connection, when its translation is
//                            decided: where one to a Service's address really goes
//
// and two iterators, when ptop reads: one over the connections known, for the bytes of
// those still open, and one over the machine's descriptors, once an attach, for the
// connections that are older than it.
//
// A connection that ends before a reading had it is added up here, in its flow's row.
// Any other ends in a record of its own: ptop knows what of it was already counted, and
// is the only one to subtract. Two sides that did could both count the same bytes.

#include <linux/bpf.h>
#include <linux/ptrace.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include "nodecost.bpf.h"

char LICENSE[] SEC("license") = "GPL";

#define AF_INET___fl  2
#define AF_INET6___fl 10
#define IPPROTO_TCP___fl 6
#define TCP_ESTABLISHED___fl 1
#define TCP_SYN_SENT___fl    2
#define TCP_FIN_WAIT1___fl   4
#define TCP_FIN_WAIT2___fl   5
#define TCP_CLOSE___fl       7
#define TCP_CLOSE_WAIT___fl  8
#define TCP_LAST_ACK___fl    9
#define TCP_LISTEN___fl      10
#define TCP_CLOSING___fl     11

// The programs, in node_cost.
#define COST_TCP 0
#define COST_NAT 1

// Mirrored in internal/bpf/nodeflow_spec.go.
#define FLOW_UNKNOWN 0 // older than the attach, and nobody listens on its port
#define FLOW_OUT     1
#define FLOW_IN      2

#define DST_UNRESOLVED 0
#define DST_SOCKET     1 // no translation was made of it
#define DST_POST_NAT   2

struct addr { __u8 b[16]; }; // an IPv4 one mapped into IPv6

struct flow_key {
    __u64 cgroup_id;
    struct addr peer;    // where it really goes, or who came
    struct addr service; // what the socket asked for, where that is not the peer
    __u16 port;          // the peer's; of FLOW_IN, the listener's
    __u16 service_port;
    __u8  direction;
    __u8  dst;
    __u8  rest;          // of the flows past the table: the cgroup and direction alone
    __u8  _pad;
};

struct row_key {
    __u64 slot; // CLOCK_BOOTTIME / agg_interval_ns
    struct flow_key flow;
};
struct flow_row {
    __u64 sent, received, begun;
    __u64 first, last;
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16384);
    __type(key, struct row_key);
    __type(value, struct flow_row);
} flow_rows SEC(".maps");

// The flows past that, by cgroup and direction, so that a workload's totals stay whole.
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, struct row_key);
    __type(value, struct flow_row);
} flow_rest SEC(".maps");

// The connections open. It takes memory as they come, and not for all it can hold.
struct flow_conn {
    __u64 id;               // when it was first seen: a socket's address is used again
    __u64 base_sent, base_received; // of before the attach
    __u64 seen_sent, seen_received; // as a reading last told them
    struct flow_key flow;
    __u32 told;             // a reading had it, and its end is a record of its own
    __u32 _pad;
};
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, __u64); // the socket
    __type(value, struct flow_conn);
} flow_conns SEC(".maps");

// Connections that a reading had, and that have ended since.
struct ended_key { __u64 sk, id; };
struct ended_conn {
    __u64 slot, last;
    __u64 base_sent, base_received;
    __u64 sent, received;
    struct flow_key flow;
};
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct ended_key);
    __type(value, struct ended_conn);
} flow_ended SEC(".maps");

// Translations of connections that are not established yet, by what the socket has.
struct nat_key {
    struct addr src, dst;
    __u16 sport, dport;
    __u32 _pad;
};
struct nat_to {
    struct addr dst;
    __u64 at;
    __u16 dport;
    __u16 _pad[3];
};
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16384);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct nat_key);
    __type(value, struct nat_to);
} flow_nat SEC(".maps");

// Where somebody on this machine connects to. The machine translates what others send
// through it too: an ingress node would fill flow_nat with connections whose sockets are
// elsewhere. An LRU: one is put back at each connect.
struct dst_key { struct addr dst; __u16 port, _pad; };
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 16384);
    __type(key, struct dst_key);
    __type(value, __u8);
} flow_asked SEC(".maps");

// The connects seen to begin while an older one can still be on its way: nothing of them
// was missed. An LRU, since one that is not here is only not known.
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 16384);
    __type(key, __u64); // the socket
    __type(value, __u8);
} flow_connects SEC(".maps");

// Ports somebody listens on, for the connections older than the attach.
struct listen_key { __u32 netns, port; };
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16384);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct listen_key);
    __type(value, __u8);
} flow_listening SEC(".maps");

// Connections whose bytes are not known: there was no room, or they are older than the
// attach and no descriptor had them.
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} flow_lost SEC(".maps");

const volatile __u64 agg_interval_ns = 10000000000ULL;

// Where nf_conn has its two tuples, from the BTF of whoever has the type. 0: not known.
volatile __u32 tuples_at;
volatile __u32 nat_told;    // translations are seen, or the kernel can make none
volatile __u64 nat_blind;   // until when one of before the watch can come up, CLOCK_BOOTTIME
volatile __u64 nat_full;    // until when one there was no room for can
volatile __u32 walk_listeners; // what walk_sockets looks for
volatile __u32 walked;      // and it has been over them all
volatile __u32 walked_at;   // when it began, in jiffies. 0: it has not

// The SYN is repeated for about two minutes before a connect gives up.
#define NAT_WAIT_NS 130000000000ULL

static __always_inline void lost(void)
{
    __u32 zero = 0;
    __u64 *n = bpf_map_lookup_elem(&flow_lost, &zero);
    if (n)
        __sync_fetch_and_add(n, 1);
}

static __always_inline struct flow_row *row_of(void *rows, struct row_key *k, __u64 now)
{
    struct flow_row *r = bpf_map_lookup_elem(rows, k);
    if (r)
        return r;
    // Created at zero and then added to: two CPUs that make it at once lose nothing.
    struct flow_row zero = {.first = now, .last = now};
    bpf_map_update_elem(rows, k, &zero, BPF_NOEXIST);
    return bpf_map_lookup_elem(rows, k);
}

static __always_inline void add(const struct flow_key *flow, __u64 begun, __u64 sent, __u64 received)
{
    __u64 now = bpf_ktime_get_boot_ns();
    struct row_key k = {.slot = now / agg_interval_ns, .flow = *flow};
    struct flow_row *r = row_of(&flow_rows, &k, now);
    if (!r) {
        struct row_key rest = {.slot = k.slot};
        rest.flow.cgroup_id = flow->cgroup_id;
        rest.flow.direction = flow->direction;
        rest.flow.rest = 1;
        r = row_of(&flow_rest, &rest, now);
        if (!r) {
            lost();
            return;
        }
    }
    if (begun)
        __sync_fetch_and_add(&r->begun, begun);
    if (sent)
        __sync_fetch_and_add(&r->sent, sent);
    if (received)
        __sync_fetch_and_add(&r->received, received);
    if (now > r->last)
        r->last = now;
}

struct kernfs_node___fl { __u64 id; } __attribute__((preserve_access_index));
struct cgroup___fl { struct kernfs_node___fl *kn; } __attribute__((preserve_access_index));
// A socket's cgroup: a pointer since 5.15, and before it a word that holds either that
// pointer or, with bit 0 set, the v1 controllers' ids.
struct sock_cgroup_data___flptr { struct cgroup___fl *cgroup; } __attribute__((preserve_access_index));
struct sock_cgroup_data___flval { __u64 val; } __attribute__((preserve_access_index));
struct sock___flptr { struct sock_cgroup_data___flptr sk_cgrp_data; } __attribute__((preserve_access_index));
struct sock___flval { struct sock_cgroup_data___flval sk_cgrp_data; } __attribute__((preserve_access_index));

static __always_inline __u64 sock_cgroup_id(const void *sk)
{
    struct cgroup___fl *cg;
    const struct sock___flptr *p = sk;
    if (bpf_core_field_exists(struct sock_cgroup_data___flptr, cgroup)) {
        cg = BPF_CORE_READ(p, sk_cgrp_data.cgroup);
    } else {
        const struct sock___flval *v = sk;
        __u64 val = BPF_CORE_READ(v, sk_cgrp_data.val);
        if (val & 1)
            return 0;
        cg = (void *)val;
    }
    return BPF_CORE_READ(cg, kn, id);
}

struct net___fl { struct { unsigned int inum; } ns; } __attribute__((preserve_access_index));
struct possible_net___fl { struct net___fl *net; } __attribute__((preserve_access_index));
struct in6_addr___fl { __u8 b[16]; };
struct sock_common___fl {
    __u32 skc_daddr;
    __u32 skc_rcv_saddr;
    __u16 skc_dport;
    __u16 skc_num;
    __u16 skc_family;
    volatile unsigned char skc_state;
    struct possible_net___fl skc_net;
    unsigned long skc_flags;
    struct in6_addr___fl skc_v6_daddr;
    struct in6_addr___fl skc_v6_rcv_saddr;
} __attribute__((preserve_access_index));
struct sock___fl {
    struct sock_common___fl __sk_common;
} __attribute__((preserve_access_index));
// Until 5.6 it was a bitfield; every kernel with the iterators has it whole.
struct sock___flproto { __u16 sk_protocol; } __attribute__((preserve_access_index));
struct tcp_sock___fl {
    __u64 bytes_sent;
    __u64 bytes_retrans;
    __u64 bytes_received;
    __u32 lsndtime;
} __attribute__((preserve_access_index));

struct inet_connection_sock___fl {
    struct { __u32 lrcvtime; } icsk_ack;
} __attribute__((preserve_access_index));

enum sock_flags___fl { SOCK_DONE___fl = 1 };

// The payload each way. What is sent again was counted again, and the peer's FIN counts
// as a byte received.
static __always_inline void totals(const void *sk, __u64 *sent, __u64 *received)
{
    const struct tcp_sock___fl *tp = sk;
    const struct sock___fl *s = sk;
    *sent = BPF_CORE_READ(tp, bytes_sent) - BPF_CORE_READ(tp, bytes_retrans);
    *received = BPF_CORE_READ(tp, bytes_received);
    if (*received && BPF_CORE_READ(s, __sk_common.skc_flags) & (1UL << bpf_core_enum_value(enum sock_flags___fl, SOCK_DONE___fl)))
        *received -= 1;
}

static __always_inline void mapped(struct addr *a, const void *v4)
{
    __builtin_memset(a, 0, sizeof(*a));
    a->b[10] = a->b[11] = 0xff;
    __builtin_memcpy(&a->b[12], v4, 4);
}

static __always_inline int is_tcp(const struct sock___fl *s)
{
    const struct sock___flproto *p = (const void *)s;
    return BPF_CORE_READ(p, sk_protocol) == IPPROTO_TCP___fl;
}

static __always_inline void remote(struct addr *out, const struct sock___fl *s)
{
    if (BPF_CORE_READ(s, __sk_common.skc_family) == AF_INET___fl) {
        __u32 v4 = BPF_CORE_READ(s, __sk_common.skc_daddr);
        mapped(out, &v4);
    } else {
        BPF_CORE_READ_INTO(out, s, __sk_common.skc_v6_daddr);
    }
}

static __always_inline void local(struct addr *out, const struct sock___fl *s)
{
    if (BPF_CORE_READ(s, __sk_common.skc_family) == AF_INET___fl) {
        __u32 v4 = BPF_CORE_READ(s, __sk_common.skc_rcv_saddr);
        mapped(out, &v4);
    } else {
        BPF_CORE_READ_INTO(out, s, __sk_common.skc_v6_rcv_saddr);
    }
}

static __always_inline void connecting(const struct sock___fl *s)
{
    __u64 sk = (__u64)s;
    __u8 one = 1;
    struct dst_key to = {.port = bpf_ntohs(BPF_CORE_READ(s, __sk_common.skc_dport))};
    remote(&to.dst, s);
    if (!bpf_map_lookup_elem(&flow_asked, &to))
        bpf_map_update_elem(&flow_asked, &to, &one, BPF_ANY);
    if (bpf_ktime_get_boot_ns() < nat_blind)
        bpf_map_update_elem(&flow_connects, &sk, &one, BPF_ANY);
}

static __always_inline void begun(const struct sock___fl *s, int out)
{
    __u64 now = bpf_ktime_get_boot_ns(), sk = (__u64)s;
    struct flow_conn c = {.id = now};
    struct nat_key k = {};
    local(&k.src, s);
    remote(&k.dst, s);
    k.sport = BPF_CORE_READ(s, __sk_common.skc_num);
    k.dport = bpf_ntohs(BPF_CORE_READ(s, __sk_common.skc_dport));
    c.flow.cgroup_id = sock_cgroup_id(s);
    c.flow.peer = k.dst;
    if (!out) {
        c.flow.direction = FLOW_IN;
        c.flow.port = k.sport;
    } else {
        c.flow.direction = FLOW_OUT;
        c.flow.port = k.dport;
        struct nat_to *to = bpf_map_lookup_elem(&flow_nat, &k);
        if (to) {
            c.flow.dst = DST_POST_NAT;
            c.flow.service = k.dst;
            c.flow.service_port = k.dport;
            c.flow.peer = to->dst;
            c.flow.port = to->dport;
            bpf_map_delete_elem(&flow_nat, &k);
        } else if (nat_told && now >= nat_full && (now >= nat_blind || bpf_map_lookup_elem(&flow_connects, &sk))) {
            c.flow.dst = DST_SOCKET;
        }
        if (now < nat_blind)
            bpf_map_delete_elem(&flow_connects, &sk);
    }
    // Over whatever a socket that had this address left.
    if (bpf_map_update_elem(&flow_conns, &sk, &c, BPF_ANY))
        lost();
    add(&c.flow, 1, 0, 0);
}

// Whether the last data the socket sent, or got, was after the walk began.
static __always_inline int carried_since(const void *sk)
{
    const struct tcp_sock___fl *tp = sk;
    const struct inet_connection_sock___fl *ic = sk;
    __u32 at = walked_at;
    return (__s32)(BPF_CORE_READ(tp, lsndtime) - at) >= 0 || (__s32)(BPF_CORE_READ(ic, icsk_ack.lrcvtime) - at) >= 0;
}

static __always_inline void ended(const struct sock___fl *s)
{
    __u64 sk = (__u64)s;
    struct flow_conn *c = bpf_map_lookup_elem(&flow_conns, &sk);
    if (!c) {
        // Older than the attach, and no descriptor had it: one its process has closed, or
        // that nobody accepted. Most of them carried nothing since.
        if (walked && carried_since(s))
            lost();
        return;
    }
    struct ended_key k = {.sk = sk, .id = c->id};
    struct ended_conn e = {.base_sent = c->base_sent, .base_received = c->base_received, .flow = c->flow};
    __u32 told = c->told;
    // At once: a reading that marks it from here on finds nothing at the next.
    bpf_map_delete_elem(&flow_conns, &sk);
    totals(s, &e.sent, &e.received);
    if (!told) {
        add(&e.flow, 0, e.sent, e.received);
        return;
    }
    e.last = bpf_ktime_get_boot_ns();
    e.slot = e.last / agg_interval_ns;
    if (bpf_map_update_elem(&flow_ended, &k, &e, BPF_ANY))
        lost();
}

// Not the classic tracepoint, whose programs share one counter per CPU with every kprobe
// and tracepoint program: a transition in a softirq that interrupted any of them would be
// skipped, and with it a connection's bytes.
SEC("tp_btf/inet_sock_set_state")
int BPF_PROG(handle_node_flow, const struct sock___fl *s, int oldstate, int newstate)
{
    __u64 t0 = cost_begin(COST_TCP);
    if (newstate == TCP_ESTABLISHED___fl) {
        if (is_tcp(s))
            begun(s, oldstate == TCP_SYN_SENT___fl);
    } else if (newstate == TCP_SYN_SENT___fl) { // its SYN is not sent yet
        if (is_tcp(s))
            connecting(s);
    } else if (newstate == TCP_CLOSE___fl) {
        switch (oldstate) { // the others were never established
        case TCP_ESTABLISHED___fl:
        case TCP_FIN_WAIT1___fl:
        case TCP_FIN_WAIT2___fl:
        case TCP_CLOSE_WAIT___fl:
        case TCP_LAST_ACK___fl:
        case TCP_CLOSING___fl:
            if (is_tcp(s))
                ended(s);
        }
    }
    cost_end(COST_TCP, t0);
    return 0;
}

struct sk_buff___fl { unsigned long _nfct; } __attribute__((preserve_access_index));

// struct nf_conntrack_tuple_hash, which ptop checks against the kernel's: both ways of a
// connection, the second as its answers have it.
struct tuple_hash {
    __u8 _node[16];
    struct addr src;
    __u16 sport; // network order
    __u16 l3num;
    struct addr dst;
    __u16 dport;
    __u8 protonum;
    __u8 dir;
};

static __always_inline void tuple_addr(struct addr *out, const struct addr *in, __u16 l3num)
{
    if (l3num == AF_INET___fl)
        mapped(out, in);
    else
        *out = *in;
}

// In the namespace that translates, which for a pod is the machine's: the packet has no
// socket there any more. The first tuple is the socket's own four, which is the join.
SEC("kprobe/__nf_conntrack_confirm")
int BPF_KPROBE(handle_node_flow_nat, const struct sk_buff___fl *skb)
{
    __u64 t0 = cost_begin(COST_NAT);
    __u32 at = tuples_at;
    unsigned long ct = BPF_CORE_READ(skb, _nfct) & ~7UL; // the low bits are its state
    struct tuple_hash way[2];
    if (at && ct && !bpf_probe_read_kernel(way, sizeof(way), (void *)ct + at) && way[0].protonum == IPPROTO_TCP___fl &&
        (way[0].dport != way[1].sport || __builtin_memcmp(&way[0].dst, &way[1].src, sizeof(struct addr)))) {
        struct nat_key k = {.sport = bpf_ntohs(way[0].sport), .dport = bpf_ntohs(way[0].dport)};
        struct nat_to to = {.at = bpf_ktime_get_boot_ns(), .dport = bpf_ntohs(way[1].sport)};
        tuple_addr(&k.src, &way[0].src, way[0].l3num);
        tuple_addr(&k.dst, &way[0].dst, way[0].l3num);
        tuple_addr(&to.dst, &way[1].src, way[0].l3num);
        struct dst_key asked = {.dst = k.dst, .port = k.dport};
        if (bpf_map_lookup_elem(&flow_asked, &asked) && bpf_map_update_elem(&flow_nat, &k, &to, BPF_ANY))
            nat_full = to.at + NAT_WAIT_NS;
    }
    cost_end(COST_NAT, t0);
    return 0;
}

struct seq_file;
struct bpf_iter_meta___fl { struct seq_file *seq; };

struct bpf_iter__bpf_map_elem___fl {
    struct bpf_iter_meta___fl *meta;
    void *map;
    void *key;
    void *value;
};

// Mirrored in internal/bpf/nodeflow_spec.go.
struct open_conn {
    struct ended_key conn;
    __u64 base_sent, base_received;
    __u64 sent, received;
    struct flow_key flow;
};

// The connections with bytes that no reading has told. One that a reading finds for the
// first time is only marked: its end may be on its way into its row at this instant. By
// the next reading it is not, and its end is told apart from then on.
SEC("iter/bpf_map_elem")
int read_node_flows(struct bpf_iter__bpf_map_elem___fl *ctx)
{
    __u64 *key = ctx->key;
    if (!key || !ctx->value)
        return 0;
    __u64 sk = *key;
    struct flow_conn *c = bpf_map_lookup_elem(&flow_conns, &sk);
    if (!c)
        return 0;
    if (!c->told) {
        c->told = 1;
        return 0;
    }
    struct open_conn out = {.conn = {.sk = sk, .id = c->id}, .base_sent = c->base_sent, .base_received = c->base_received, .flow = c->flow};
    totals((void *)sk, &out.sent, &out.received);
    if (out.sent == c->seen_sent && out.received == c->seen_received)
        return 0;
    // It is in the table until its CLOSE, and its socket is the same till then.
    struct flow_conn *still = bpf_map_lookup_elem(&flow_conns, &sk);
    if (!still || still->id != out.conn.id)
        return 0;
    still->seen_sent = out.sent;
    still->seen_received = out.received;
    bpf_seq_write(ctx->meta->seq, &out, sizeof(out));
    return 0;
}

struct bpf_iter__task_file___fl {
    struct bpf_iter_meta___fl *meta;
    void *task;
    __u32 fd;
    void *file;
};
struct inode___fl { unsigned short i_mode; } __attribute__((preserve_access_index));
struct file___fl {
    struct inode___fl *f_inode;
    void *private_data;
} __attribute__((preserve_access_index));
struct proto_ops___fl { int family; } __attribute__((preserve_access_index));
struct socket___fl {
    short type;
    struct sock___fl *sk;
    const struct proto_ops___fl *ops;
} __attribute__((preserve_access_index));

// The connections open as the programs attach: what they had by then is not counted, nor
// whether they are new. Who opened one is told by a listener on its port alone.
SEC("iter/task_file")
int walk_sockets(struct bpf_iter__task_file___fl *ctx)
{
    struct file___fl *file = ctx->file;
    if (!ctx->task || !file)
        return 0;
    if (!walked_at)
        walked_at = (__u32)bpf_jiffies64() ?: 1;
    if ((BPF_CORE_READ(file, f_inode, i_mode) & 0170000) != 0140000) // S_IFSOCK
        return 0;
    struct socket___fl *sock = BPF_CORE_READ(file, private_data);
    struct sock___fl *s = BPF_CORE_READ(sock, sk);
    if (!s)
        return 0;
    __u16 family = BPF_CORE_READ(s, __sk_common.skc_family);
    if (family != AF_INET___fl && family != AF_INET6___fl)
        return 0;
    if (!is_tcp(s))
        return 0;
    __u8 state = BPF_CORE_READ(s, __sk_common.skc_state);
    struct listen_key on = {.netns = BPF_CORE_READ(s, __sk_common.skc_net.net, ns.inum), .port = BPF_CORE_READ(s, __sk_common.skc_num)};
    if (walk_listeners) {
        __u8 one = 1;
        if (state == TCP_LISTEN___fl)
            bpf_map_update_elem(&flow_listening, &on, &one, BPF_ANY);
        return 0;
    }
    switch (state) {
    case TCP_ESTABLISHED___fl:
    case TCP_FIN_WAIT1___fl:
    case TCP_FIN_WAIT2___fl:
    case TCP_CLOSE_WAIT___fl:
    case TCP_LAST_ACK___fl:
    case TCP_CLOSING___fl:
        break;
    default:
        return 0;
    }
    __u64 sk = (__u64)s;
    struct flow_conn c = {.id = bpf_ktime_get_boot_ns(), .told = 1};
    totals(s, &c.base_sent, &c.base_received);
    c.seen_sent = c.base_sent;
    c.seen_received = c.base_received;
    c.flow.cgroup_id = sock_cgroup_id(s);
    remote(&c.flow.peer, s);
    if (bpf_map_lookup_elem(&flow_listening, &on)) {
        c.flow.direction = FLOW_IN;
        c.flow.port = on.port;
    } else {
        c.flow.port = bpf_ntohs(BPF_CORE_READ(s, __sk_common.skc_dport));
    }
    // One that began since the attach is there already, and knows more.
    if (bpf_map_update_elem(&flow_conns, &sk, &c, BPF_NOEXIST) && !bpf_map_lookup_elem(&flow_conns, &sk))
        lost();
    // Its CLOSE may have come and gone meanwhile.
    if (BPF_CORE_READ(s, __sk_common.skc_state) == TCP_CLOSE___fl)
        bpf_map_delete_elem(&flow_conns, &sk);
    return 0;
}
