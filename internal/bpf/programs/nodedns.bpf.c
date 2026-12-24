// SPDX-License-Identifier: GPL-2.0
// nodedns.bpf.c — the DNS queries of every process on the machine, and the
// answers they read, for node mode's dns_failure (#237).
//
//   fentry/udp_sendmsg, udpv6_sendmsg   a query is sent
//   fexit/udp_recvmsg, udpv6_recvmsg    an answer was read, or the read failed
//
// Why here. Measured (bench/dnshook): a cgroup socket-buffer program runs for
// every packet of the machine, TCP's too, and could drop one; raw_syscalls runs
// for every system call. These run for UDP alone, a TCP packet costs nothing,
// and current is the process that asked, so the cgroup and the pid are its own.
// A datagram that is not DNS stops at its port.
//
// What is read is what dns.bpf.c reads of a target: the header and the question,
// a label at a time, and never an answer's records. There is no target here, so
// the port is the filter: every read of user memory is behind a lookup in
// node_dns_ports, which ptop fills with 53 alone and the helper guard checks
// (#211).
//
// Past dns_limit queries a second a part of them is followed, and says how many
// each stands for. The part is drawn by the workload, the name's first label and
// the second, so that a walk of a search list is followed whole or not at all.
//
// Not seen: DNS over TCP, TLS or HTTPS, and a cache inside a process.

#include <linux/bpf.h>
#include <linux/ptrace.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "dnsmsg.bpf.h"
#include "nodecost.bpf.h"

char LICENSE[] SEC("license") = "GPL";

#define AF_INET  2
#define AF_INET6 10
#define DNS_PORT bpf_htons(53)

#define MSG_PEEK     0x2
#define MSG_ERRQUEUE 0x2000
#define EINTR        4
#define EAGAIN       11
#define ERESTARTSYS  512 // and the kernel's own codes past it

#define COST_SEND 0
#define COST_RECV 1

// Mirrored in internal/bpf/nodedns_spec.go.
struct node_dns_event {
    __u64 cgroup_id;
    __u32 factor; // how many queries this one stands for
    __u32 _pad;
    struct dns_event m; // ts_ns is CLOCK_BOOTTIME's
};
_Static_assert(sizeof(struct node_dns_event) == 336, "node_dns_event: bpf.nodeDNSEventSize");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 20); // ~3,000 messages, and the reader polls every 100ms
} node_dns_events SEC(".maps");

// The one port whose messages are read. Written by the Go loader.
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1);
    __type(key, __be16);
    __type(value, __u8);
} node_dns_ports SEC(".maps");

// The queries followed: an answer to any other is let go.
struct asked_key {
    __u64 sock;
    __u64 id;
};
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 32768);
    __type(key, struct asked_key);
    __type(value, __u32); // the factor
} node_dns_asked SEC(".maps");

// Where a socket last sent a query that is followed: for a read that does not
// ask who answered, and for one that failed.
struct resolver {
    __u8  addr[16];
    __u16 family;
};
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 16384);
    __type(key, __u64);
    __type(value, struct resolver);
} node_dns_socks SEC(".maps");

struct dns_counts {
    __u64 lost;     // messages the ring had no room for, or that could not be read
    __u64 left_out; // queries not followed: the rate was over the limit
    __u64 second;   // of the rate below
    __u64 seen;     // queries in it
    __u64 before;   // queries in the one before
};
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct dns_counts);
} node_dns_counts SEC(".maps");

const volatile __u64 dns_limit = 1000; // queries a second followed whole
const volatile __u64 wake_bytes = 1 << 18;
const volatile __u32 recv_args = 4;  // of udp_recvmsg, 6 before 5.19
const volatile __u32 recv6_args = 4; // of udpv6_recvmsg

struct inode___ptop { unsigned long i_ino; } __attribute__((preserve_access_index));
struct file___ptop { struct inode___ptop *f_inode; } __attribute__((preserve_access_index));
struct socket___ptop { struct file___ptop *file; } __attribute__((preserve_access_index));
struct in6_addr___ptop { __u8 b[16]; };
struct sock_common___ptop {
    __be32 skc_daddr;
    __be16 skc_dport;
    struct in6_addr___ptop skc_v6_daddr;
} __attribute__((preserve_access_index));
struct sock___ptop {
    struct sock_common___ptop __sk_common;
    struct socket___ptop *sk_socket;
} __attribute__((preserve_access_index));

struct iovec___ptop { __u64 iov_base; __u64 iov_len; };
// The iterator over a call's buffers: iter_type was type, a bit field, before
// 5.14, __iov was iov before 6.4, and one buffer is ITER_UBUF since 6.0.
struct iov_iter___ptop {
    __u8 iter_type;
    __u64 iov_offset;
    __u64 count;
    const struct iovec___ptop *__iov;
    void *ubuf;
} __attribute__((preserve_access_index));
struct iov_iter___old {
    unsigned int type;
    const struct iovec___ptop *iov;
} __attribute__((preserve_access_index));
enum iter_type___ptop { ITER_IOVEC___ptop, ITER_UBUF___ptop };
struct msghdr___ptop {
    void *msg_name;
    struct iov_iter___ptop msg_iter;
} __attribute__((preserve_access_index));

struct name {
    __u16  family;
    __be16 port;
    __u8   v4[4]; // sin6_flowinfo
    __u8   v6[16];
};

static __always_inline struct dns_counts *counts(void)
{
    __u32 zero = 0;
    return bpf_map_lookup_elem(&node_dns_counts, &zero);
}

static __always_inline void lost(void)
{
    struct dns_counts *n = counts();
    if (n)
        __sync_fetch_and_add(&n->lost, 1);
}

static __always_inline void submit(struct node_dns_event *e)
{
    __u64 held = bpf_ringbuf_query(&node_dns_events, BPF_RB_AVAIL_DATA);
    bpf_ringbuf_submit(e, held >= wake_bytes ? BPF_RB_FORCE_WAKEUP : BPF_RB_NO_WAKEUP);
}

// The socket's inode number: a freed struct sock's address is reused. 0 for one
// the kernel made for itself.
static __always_inline __u64 sock_id(const struct sock___ptop *sk)
{
    return BPF_CORE_READ(sk, sk_socket, file, f_inode, i_ino);
}

// buffer finds the user memory of a call's message: of a send before it moved
// anything (moved 0), of a receive once it has. It returns how many bytes of it
// lie at src, and 0 when that is not known or is not a process's.
static __always_inline __u64 buffer(const struct msghdr___ptop *m, __u64 moved, __u64 *src)
{
    const struct iovec___ptop *iov;
    __u32 type, vec = bpf_core_enum_value(enum iter_type___ptop, ITER_IOVEC___ptop);
    __u64 off = BPF_CORE_READ(m, msg_iter.iov_offset), base, len;
    const struct iov_iter___old *old = (void *)&m->msg_iter;

    if (bpf_core_field_exists(m->msg_iter.iter_type))
        type = BPF_CORE_READ(m, msg_iter.iter_type);
    else
        type = BPF_CORE_READ(old, type) & ~1u; // bit 0 is the direction
    if (bpf_core_enum_value_exists(enum iter_type___ptop, ITER_UBUF___ptop) &&
        type == bpf_core_enum_value(enum iter_type___ptop, ITER_UBUF___ptop)) {
        base = (__u64)BPF_CORE_READ(m, msg_iter.ubuf);
        if (!moved) {
            *src = base + off;
            return BPF_CORE_READ(m, msg_iter.count);
        }
        if (off < moved)
            return 0;
        *src = base + off - moved;
        return moved;
    }
    if (type != vec)
        return 0;
    if (bpf_core_field_exists(m->msg_iter.__iov))
        iov = BPF_CORE_READ(m, msg_iter.__iov);
    else
        iov = BPF_CORE_READ(old, iov);
    struct iovec___ptop v = {};
    if (moved && off == 0)
        iov--; // the message filled it, and the iterator went on
    if (bpf_probe_read_kernel(&v, sizeof(v), iov) != 0)
        return 0;
    base = v.iov_base;
    len = v.iov_len;
    if (!moved) {
        *src = base + off;
        return len > off ? len - off : 0;
    }
    if (off == 0)
        off = len;
    if (off < moved)
        return 0; // spread over several
    *src = base + off - moved;
    return moved;
}

// factor is how many queries one that is followed stands for now: a power of
// two, so that what is followed at one is followed at every lower one.
static __always_inline __u32 factor(struct dns_counts *n, __u64 second)
{
    // Racy across CPUs, which moves the pace a little. What is left out is
    // counted apart.
    if (n->second != second) {
        n->before = n->second + 1 == second ? n->seen : 0;
        n->seen = 0;
        n->second = second;
    }
    __sync_fetch_and_add(&n->seen, 1);
    __u64 rate = n->seen > n->before ? n->seen : n->before;
    __u32 f = 1;
#pragma clang loop unroll(full)
    for (int i = 0; i < 10; i++) {
        if (rate > f * dns_limit)
            f <<= 1;
    }
    return f;
}

// followed draws by the workload, the name's first label and the second. The
// bytes are the question's first 16, of which the label is as many as its own
// length says.
static __always_inline int followed(__u32 f, __u64 cgroup_id, __u64 second, __u64 *w)
{
    __u32 n = (w[0] & 63) + 1;
    if (n < 8)
        w[0] &= (1ULL << (n * 8)) - 1;
    if (n <= 8)
        w[1] = 0;
    else if (n < 16)
        w[1] &= (1ULL << ((n - 8) * 8)) - 1;
    __u64 h = (w[0] | 0x2020202020202000ULL) * 0x9e3779b97f4a7c15ULL; // either case
    h = (h ^ (h >> 32) ^ (w[1] | 0x2020202020202020ULL)) * 0xbf58476d1ce4e5b9ULL;
    h = (h ^ (h >> 32) ^ cgroup_id) * 0x94d049bb133111ebULL;
    h = (h ^ (h >> 32) ^ second) * 0x9e3779b97f4a7c15ULL;
    return ((h >> 40) & (f - 1)) == 0;
}

static __always_inline void fill(struct node_dns_event *e, __u64 sock, __u32 f, __u8 kind, __s32 ret)
{
    __u64 pt = bpf_get_current_pid_tgid();
    e->cgroup_id = bpf_get_current_cgroup_id();
    e->factor = f;
    e->_pad = 0;
    e->m.ts_ns = bpf_ktime_get_boot_ns();
    e->m.sock = sock;
    e->m.tgid = pt >> 32;
    e->m.tid = (__u32)pt;
    e->m.ret = ret;
    e->m.family = 0;
    e->m.flags = 0;
    __builtin_memset(e->m.addr, 0, 16);
    e->m.id = 0;
    e->m.ancount = 0;
    e->m.qlen = 0;
    e->m.kind = kind;
    e->m.tcp = 0;
    e->m.index = 0;
}

static __always_inline int without_message(__u64 sock, __u8 kind, __s32 ret)
{
    struct node_dns_event *e = bpf_ringbuf_reserve(&node_dns_events, sizeof(*e), 0);
    if (!e) {
        lost();
        return 0;
    }
    fill(e, sock, 1, kind, ret);
    submit(e);
    return 0;
}

static __always_inline int mapped(const __u8 *a)
{
    const __u32 *w = (const void *)a;
    return w[0] == 0 && w[1] == 0 && w[2] == bpf_htonl(0xffff);
}

// connected_to is the peer of a connected socket.
static __always_inline void connected_to(const struct sock___ptop *sk, int v6, struct resolver *r)
{
    if (v6) {
        r->family = AF_INET6;
        BPF_CORE_READ_INTO(&r->addr, sk, __sk_common.skc_v6_daddr);
    } else {
        __be32 a = BPF_CORE_READ(sk, __sk_common.skc_daddr);
        r->family = AF_INET;
        __builtin_memcpy(r->addr, &a, 4);
    }
}

// named reads an address the kernel holds for the call, and returns its port.
static __always_inline __be16 named(const void *at, struct resolver *r)
{
    struct name sa = {};
    if (bpf_probe_read_kernel(&sa, 8, at) != 0)
        return 0;
    r->family = sa.family;
    if (sa.port != DNS_PORT)
        return sa.port;
    if (sa.family == AF_INET)
        __builtin_memcpy(r->addr, sa.v4, 4);
    else if (sa.family != AF_INET6 || bpf_probe_read_kernel(r->addr, 16, at + 8) != 0)
        return 0;
    return sa.port;
}

static __always_inline int dns_send(const struct sock___ptop *sk, const struct msghdr___ptop *m, int v6)
{
    __be16 port = BPF_CORE_READ(sk, __sk_common.skc_dport);
    if (port != 0 && port != DNS_PORT)
        return 0;
    struct resolver r = {};
    const void *to = BPF_CORE_READ(m, msg_name);
    if (to)
        port = named(to, &r);
    else if (port)
        connected_to(sk, v6, &r);
    if (port != DNS_PORT || !bpf_map_lookup_elem(&node_dns_ports, &port))
        return 0;
    // The kernel hands an IPv4 address on an IPv6 socket to udp_sendmsg.
    if (v6 && (r.family != AF_INET6 || mapped(r.addr)))
        return 0;

    __u64 src = 0, avail = buffer(m, 0, &src);
    if (avail < DNS_HEADER + 5) {
        if (BPF_CORE_READ(m, msg_iter.count) >= DNS_HEADER + 5)
            lost(); // in pieces, or in memory that is not the process's
        return 0;
    }
    __be16 h[6];
    __u64 w[2] = {};
    __u32 head = avail - DNS_HEADER > 16 ? 16 : avail - DNS_HEADER;
    if (bpf_probe_read_user(h, sizeof(h), (void *)src) != 0 ||
        bpf_probe_read_user(w, head & 31, (void *)(src + DNS_HEADER)) != 0) {
        lost();
        return 0;
    }
    __u16 flags = bpf_ntohs(h[1]);
    // A resolver's answer goes out of its port 53, not to one. The opcode is 0,
    // a standard query.
    if ((flags & 0xf800) != 0 || h[2] != bpf_htons(1))
        return 0;

    struct dns_counts *n = counts();
    if (!n)
        return 0;
    __u64 second = bpf_ktime_get_boot_ns() / 1000000000ULL;
    __u32 f = factor(n, second);
    if (f > 1 && !followed(f, bpf_get_current_cgroup_id(), second, w)) {
        __sync_fetch_and_add(&n->left_out, 1);
        return 0;
    }

    struct node_dns_event *e = bpf_ringbuf_reserve(&node_dns_events, sizeof(*e), 0);
    if (!e) {
        lost();
        return 0;
    }
    __u64 sock = sock_id(sk);
    fill(e, sock, f, DNS_QUERY, 0);
    __u32 qlen = question(&e->m, src + DNS_HEADER, avail - DNS_HEADER);
    if (!qlen) {
        bpf_ringbuf_discard(e, BPF_RB_NO_WAKEUP);
        lost();
        return 0;
    }
    e->m.family = r.family;
    __builtin_memcpy(e->m.addr, r.addr, 16);
    e->m.flags = flags;
    e->m.id = bpf_ntohs(h[0]);
    e->m.qlen = qlen;
    struct asked_key k = { .sock = sock, .id = e->m.id };
    bpf_map_update_elem(&node_dns_asked, &k, &f, BPF_ANY);
    bpf_map_update_elem(&node_dns_socks, &sock, &r, BPF_ANY);
    submit(e);
    return 0;
}

// arg reads one of ctx's words. In C, clang loads the ones below through a
// pointer it moved, which the verifier refuses up to 6.6 at least.
#define arg(ctx, n) ({ __u64 v; \
    asm volatile("%0 = *(u64 *)(%1 + %2)" : "=r"(v) : "r"(ctx), "i"((n) * 8)); v; })

// ctx is the function's arguments, and then what it returned.
static __always_inline int dns_recv(const __u64 *ctx, __u32 nargs, int v6)
{
    const struct sock___ptop *sk = (void *)arg(ctx, 0);
    const struct msghdr___ptop *m = (void *)arg(ctx, 1);
    __be16 port = BPF_CORE_READ(sk, __sk_common.skc_dport);
    if (port != 0 && port != DNS_PORT)
        return 0;
    __s32 ret;
    __u32 flags;
    __u64 sock = 0;
    if (nargs == 6) { // sk, msg, len, noblock, flags, addr_len
        flags = arg(ctx, 4);
        ret = arg(ctx, 6);
    } else if (nargs == 5) {
        flags = arg(ctx, 3);
        ret = arg(ctx, 5);
    } else {
        flags = arg(ctx, 3);
        ret = arg(ctx, 4);
    }
    if (flags & (MSG_PEEK | MSG_ERRQUEUE))
        return 0;
    if (ret < 0) {
        // Nothing to read yet, or a signal: the wait goes on. Of a socket that
        // is not connected the kernel says no error.
        if (!port || ret == -EAGAIN || ret == -EINTR || ret <= -ERESTARTSYS)
            return 0;
        sock = sock_id(sk);
        if (!bpf_map_lookup_elem(&node_dns_socks, &sock))
            return 0;
        return without_message(sock, DNS_BROKEN, ret);
    }
    struct resolver r = {};
    if (port) {
        connected_to(sk, v6, &r);
    } else {
        const void *from = BPF_CORE_READ(m, msg_name);
        if (from) {
            port = named(from, &r);
            if (port != DNS_PORT)
                return 0;
        } else {
            sock = sock_id(sk);
            struct resolver *last = bpf_map_lookup_elem(&node_dns_socks, &sock);
            if (!last)
                return 0;
            r = *last;
            port = DNS_PORT;
        }
    }
    if (!bpf_map_lookup_elem(&node_dns_ports, &port))
        return 0;
    if (!sock)
        sock = sock_id(sk);

    if (ret < DNS_HEADER)
        return 0;
    __be16 h[6];
    __u64 src = 0, avail = buffer(m, ret, &src);
    if (avail < DNS_HEADER || bpf_probe_read_user(h, sizeof(h), (void *)src) != 0)
        return without_message(sock, DNS_OPAQUE, -1);
    __u16 fl = bpf_ntohs(h[1]);
    struct asked_key k = { .sock = sock, .id = bpf_ntohs(h[0]) };
    __u32 *f = bpf_map_lookup_elem(&node_dns_asked, &k);
    if (!f || !(fl & 0x8000))
        return 0;
    struct node_dns_event *e = bpf_ringbuf_reserve(&node_dns_events, sizeof(*e), 0);
    if (!e) {
        lost();
        return 0;
    }
    fill(e, sock, *f, DNS_RESPONSE, 0);
    __u32 qlen = 0;
    if (h[2] != 0) {
        if (h[2] == bpf_htons(1))
            qlen = question(&e->m, src + DNS_HEADER, avail - DNS_HEADER);
        if (!qlen) {
            bpf_ringbuf_discard(e, BPF_RB_NO_WAKEUP);
            return without_message(sock, DNS_OPAQUE, k.id);
        }
    }
    e->m.family = r.family;
    __builtin_memcpy(e->m.addr, r.addr, 16);
    e->m.flags = fl;
    e->m.id = k.id;
    e->m.ancount = bpf_ntohs(h[3]);
    e->m.qlen = qlen;
    submit(e);
    return 0;
}

SEC("fentry/udp_sendmsg")
int BPF_PROG(handle_node_dns_send, struct sock___ptop *sk, struct msghdr___ptop *m)
{
    __u64 t0 = cost_begin(COST_SEND);
    dns_send(sk, m, 0);
    cost_end(COST_SEND, t0);
    return 0;
}

SEC("fentry/udpv6_sendmsg")
int BPF_PROG(handle_node_dns_send6, struct sock___ptop *sk, struct msghdr___ptop *m)
{
    __u64 t0 = cost_begin(COST_SEND);
    dns_send(sk, m, 1);
    cost_end(COST_SEND, t0);
    return 0;
}

SEC("fexit/udp_recvmsg")
int handle_node_dns_recv(__u64 *ctx)
{
    __u64 t0 = cost_begin(COST_RECV);
    dns_recv(ctx, recv_args, 0);
    cost_end(COST_RECV, t0);
    return 0;
}

SEC("fexit/udpv6_recvmsg")
int handle_node_dns_recv6(__u64 *ctx)
{
    __u64 t0 = cost_begin(COST_RECV);
    dns_recv(ctx, recv6_args, 1);
    cost_end(COST_RECV, t0);
    return 0;
}
