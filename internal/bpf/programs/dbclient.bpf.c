// SPDX-License-Identifier: GPL-2.0
// dbclient.bpf.c — how long each database the target is a client of takes to answer (#230).
//
//   kprobe tcp_sendmsg              a request goes out; a connection's first says which protocol
//   tp_btf tcp:tcp_rcv_space_adjust the program takes what came, and the kernel knows when it did
//   sock:inet_sock_set_state        the connection ends
//
// An exchange is the last send of a request to the first bytes that came for it. A program
// can be long in reading them, and that is not the database's time, so the two are apart:
// until the answer came, and how long it lay there.
//
// WHEN THE ANSWER CAME. tcp_sock.tcp_mstamp is the clock at the last packet, in µs, but a
// send, an ACK of ptop's own machine and, before 7.0, the read itself move it too.
// tcp_rcv_space_adjust is hit in the reader's context with the bytes copied and before the
// read moves it. icsk_ack.lrcvtime is moved by data that came and by nothing else, and is in
// ticks. So the stamp is taken where it agrees with lrcvtime to a tick, and elsewhere
// lrcvtime is, and the exchange is counted as known to a tick (estimated).
//
// WHICH DATABASE. The first bytes a client sends of PostgreSQL's and of MySQL's protocol
// are its own, with TLS too, which both ask for in the clear. They are compared here and
// leave the kernel in no form. Of a connection that was in use before the capture they are
// gone: it is told by its port, or by what the user said (--db-peer).
//
// SEVERAL AT ONCE. A send with an earlier one unanswered is a request in pieces, or a second
// request, and nothing outside of the protocol tells which. Such an exchange is `overlapped`.
// It is `early` when the answer had to be to an earlier send: it came before the last one, or
// from a machine that had none of the last one's bytes yet.

#include <linux/bpf.h>
#include <linux/ptrace.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include "target.bpf.h"
#include "msgbuf.bpf.h"

char LICENSE[] SEC("license") = "GPL";

#define AF_INET  2
#define AF_INET6 10
#define TCP_ESTABLISHED 1
#define TCP_FIN_WAIT1   4
#define TCP_CLOSE       7
#define TCP_CLOSE_WAIT  8
#define TCP_LAST_ACK    9

struct in6_addr___db { __u8 in6_u[16]; };
struct sock_common___db {
    __be32 skc_daddr;
    __be16 skc_dport;
    unsigned short skc_family;
    struct in6_addr___db skc_v6_daddr;
} __attribute__((preserve_access_index));
struct sock___db {
    struct sock_common___db __sk_common;
    int sk_err;
} __attribute__((preserve_access_index));
struct tcp_sock___db {
    __u64 tcp_mstamp;
    __u64 bytes_sent;
    __u64 bytes_received;
    __u32 rcv_nxt;
    __u32 copied_seq;
    __u32 write_seq;
    __u32 snd_una;
    __u32 srtt_us;
} __attribute__((preserve_access_index));
struct inet_connection_sock___db {
    struct { __u32 lrcvtime; } icsk_ack;
} __attribute__((preserve_access_index));

// Mirrored in internal/bpf/dbclient_spec.go.
#define KIND_NONE     0 // on a database's port, and what it sent is not the protocol's
#define KIND_POSTGRES 1
#define KIND_MYSQL    2
#define KIND_USER     3 // and up: what --db-peer names

#define BY_PROTOCOL 1
#define BY_CONFIG   2
#define BY_PORT     3

#define PORT_POSTGRES 5432
#define PORT_MYSQL    3306

#define DB_BUCKETS 32 // of µs: i counts [2^i, 2^(i+1)), 0 also under 1, the last all above
#define DB_RTT_EVERY_NS 100000000ULL
// The exchanges that begin a TLS connection send twice in a row by themselves.
#define DB_TLS_SETUP 4

struct db_peer {
    __u8  addr[16]; // IPv4 as ::ffff:
    __u16 port;
    __u8  kind;
    __u8  by;
    __u32 pad;
};
struct db_counts {
    __u64 connections;
    __u64 older; // of them, those in use before the capture
    __u64 exchanges;
    __u64 answer_ns;
    __u64 unread_ns;
    __u64 estimated;
    __u64 setup;      // not looked at for overlap: a TLS connection's first
    __u64 overlapped;
    __u64 early;
    __u64 failed;     // the connection broke with a request unanswered
    __u64 tx;
    __u64 rx;
    __u64 rtt_samples;
    __u64 rtt_us;
    __u64 answer[DB_BUCKETS];
    __u64 unread[DB_BUCKETS];
    __u64 rtt[DB_BUCKETS];
};
struct db_conn {
    struct db_peer peer;
    __u64 first_ns; // the request's first send, and its last
    __u64 last_ns;
    __u64 rtt_ns;   // when the round trip was read
    __u32 sends;    // of the request that is out. 0: none is
    __u32 mark;     // rcv_nxt at the first: what comes after it is the answer
    __u32 last_seq; // write_seq before the last
    __u32 tx_seen;
    __u32 rx_seen;
    __u16 setup;    // exchanges of it still to come
    __u8  early;
    __u8  pad;
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, struct target_filter);
    __uint(max_entries, 1);
} db_target_pid SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 8192);
    __type(key, __u64); // the socket: it is taken out as it closes, before its address is used again
    __type(value, struct db_conn);
} db_conns SEC(".maps");
// Plain hashes, not LRU: past their room it is counted in db_lost.
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, struct db_peer);
    __type(value, struct db_counts);
} db_peers SEC(".maps");
// What the user said: addr and port → a kind. addr zero is any.
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 256);
    __type(key, struct db_peer); // kind and by zero
    __type(value, __u32);
} db_config SEC(".maps");

#define LOST_CONNS 0 // connections there was no room for
#define LOST_PEERS 1 // connections whose peer there was none for
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 2);
    __type(key, __u32);
    __type(value, __u64);
} db_lost SEC(".maps");

// The clock and the tick, for the loader to measure a tick by, and how long it is.
struct db_clock { __u64 ns, jiffies, tick_ns; };
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct db_clock);
} db_clock SEC(".maps");

const volatile __u32 configured = 0; // db_config has something

static const struct db_counts db_zero;

static __always_inline void lose(__u32 what)
{
    __u64 *v = bpf_map_lookup_elem(&db_lost, &what);
    if (v)
        __sync_fetch_and_add(v, 1);
}

static __always_inline __u32 time_bucket(__u64 ns)
{
    __u64 v = ns / 1000;
    __u32 r = 0;
    if (v >> 32) return DB_BUCKETS - 1;
    if (v >> 16) { v >>= 16; r += 16; }
    if (v >> 8)  { v >>= 8;  r += 8; }
    if (v >> 4)  { v >>= 4;  r += 4; }
    if (v >> 2)  { v >>= 2;  r += 2; }
    if (v >> 1)  r += 1;
    return r;
}

// ─── Which database ─────────────────────────────────────────────────────────

#define NOT_READ 0xff

#define PG_SSL    80877103
#define PG_GSS    80877104
#define PG_CANCEL 80877102
#define MY_PROTOCOL_41 0x200
#define MY_SSL         0x800

// protocol says what a connection's first send is: a KIND_, or NOT_READ where that is not
// told. *setup: it asks for TLS. The bytes stay on this stack.
static __always_inline __u32 protocol(const struct msghdr___ptop *msg, __u64 size, __u16 *setup)
{
    union {
        __u8 b[36];
        __u32 w[9];
    } f = {};
    __u64 src = 0, have = buffer(msg, 0, &src);
    if (have < 8 || bpf_probe_read_user(f.b, 8, (void *)src))
        return NOT_READ;
    // PostgreSQL: a length and a code, both big-endian, and the length is the message's.
    __u32 len = bpf_ntohl(f.w[0]), code = bpf_ntohl(f.w[1]);
    if (len == size) {
        if (len == 8 && (code == PG_SSL || code == PG_GSS)) {
            *setup = DB_TLS_SETUP;
            return KIND_POSTGRES;
        }
        if (len > 8 && code >> 16 == 3)
            return KIND_POSTGRES;
        if (code == PG_CANCEL) // it asks nothing, and nothing answers it
            return KIND_NONE;
    }
    // A client that begins with TLS says no more than its port does.
    if (f.b[0] == 22 && f.b[1] == 3)
        return NOT_READ;
    // MySQL: the server spoke first, and the client's packet is number 1: its length, what
    // it can do, the largest packet, a character set, and 19 bytes that are zero.
    if (f.b[3] != 1 || size < 36)
        return KIND_NONE;
    if (have < 36 || bpf_probe_read_user(f.b, 36, (void *)src))
        return NOT_READ;
    len = f.b[0] | f.b[1] << 8 | f.b[2] << 16;
    __u32 can = f.b[4] | f.b[5] << 8 | f.b[6] << 16 | (__u32)f.b[7] << 24;
    if (len + 4 != size || !(can & MY_PROTOCOL_41))
        return KIND_NONE;
    if (f.b[13] | f.b[14] | f.b[15] | f.w[4] | f.w[5] | f.w[6] | f.w[7])
        return KIND_NONE;
    if (len == 32) {
        if (!(can & MY_SSL))
            return KIND_NONE;
        *setup = DB_TLS_SETUP;
    }
    return KIND_MYSQL;
}

static __always_inline void address(const struct sock___db *sk, __u8 *out)
{
    if (BPF_CORE_READ(sk, __sk_common.skc_family) == AF_INET) {
        *(__u16 *)&out[10] = 0xffff;
        *(__u32 *)&out[12] = BPF_CORE_READ(sk, __sk_common.skc_daddr);
    } else if (bpf_core_field_exists(sk->__sk_common.skc_v6_daddr)) {
        bpf_core_read(out, 16, &sk->__sk_common.skc_v6_daddr);
    }
}

static __always_inline __u32 said(const struct db_peer *p)
{
    if (!configured)
        return 0;
    struct db_peer k = *p;
    __u32 *v = bpf_map_lookup_elem(&db_config, &k);
    if (!v) {
        __builtin_memset(k.addr, 0, sizeof(k.addr));
        v = bpf_map_lookup_elem(&db_config, &k);
    }
    return v ? *v : 0;
}

static __always_inline struct db_counts *counts_of(const struct db_peer *p)
{
    struct db_counts *n = bpf_map_lookup_elem(&db_peers, p);
    if (n)
        return n;
    bpf_map_update_elem(&db_peers, p, &db_zero, BPF_NOEXIST);
    return bpf_map_lookup_elem(&db_peers, p);
}

// taken_so_far is copied_seq before anything was read: a server that speaks first has.
static __always_inline __u32 taken_so_far(const struct tcp_sock___db *tp, __u32 copied)
{
    __u32 unread = BPF_CORE_READ(tp, rcv_nxt) - copied;
    return copied - ((__u32)BPF_CORE_READ(tp, bytes_received) - unread);
}

// begin looks at a socket of the target's that is not followed, as it sends.
static __always_inline struct db_conn *begin(struct sock___db *sk, const struct msghdr___ptop *msg, __u64 size)
{
    const struct tcp_sock___db *tp = (void *)sk;
    __u16 family = BPF_CORE_READ(sk, __sk_common.skc_family);
    if (family != AF_INET && family != AF_INET6)
        return 0;
    struct db_conn c = {};
    __u32 older = BPF_CORE_READ(tp, bytes_sent) != 0, kind = NOT_READ;
    c.peer.port = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
    __u32 at_port = c.peer.port == PORT_POSTGRES ? KIND_POSTGRES : c.peer.port == PORT_MYSQL ? KIND_MYSQL : 0;
    if (!older)
        kind = protocol(msg, size, &c.setup);
    else if (!at_port && !configured)
        return 0;
    address(sk, c.peer.addr);
    if (kind != KIND_NONE && kind != NOT_READ) {
        c.peer.kind = kind;
        c.peer.by = BY_PROTOCOL;
    } else if ((c.peer.kind = said(&c.peer))) {
        c.peer.by = BY_CONFIG;
    } else if (!at_port) {
        return 0;
    } else if (kind == NOT_READ) {
        c.peer.kind = at_port;
        c.peer.by = BY_PORT;
    }
    // KIND_NONE stays, so that its next send is not taken for an older connection's.
    c.tx_seen = BPF_CORE_READ(tp, write_seq);
    c.rx_seen = BPF_CORE_READ(tp, copied_seq);
    if (!older)
        c.rx_seen = taken_so_far(tp, c.rx_seen);
    __u64 id = (__u64)(unsigned long)sk;
    if (bpf_map_update_elem(&db_conns, &id, &c, BPF_NOEXIST)) {
        lose(LOST_CONNS);
        return 0;
    }
    if (c.peer.kind) {
        struct db_counts *n = counts_of(&c.peer);
        if (n) {
            __sync_fetch_and_add(&n->connections, 1);
            if (older)
                __sync_fetch_and_add(&n->older, 1);
        } else {
            lose(LOST_PEERS);
        }
    }
    return bpf_map_lookup_elem(&db_conns, &id);
}

// ─── The exchanges ──────────────────────────────────────────────────────────

// sent and taken count the bytes that went each way since the last look. What the program
// takes is counted as it does: at the close copied_seq can have the FIN in it.
static __always_inline void sent(struct db_conn *c, struct db_counts *n, const struct tcp_sock___db *tp)
{
    __u32 wrote = BPF_CORE_READ(tp, write_seq);
    ATOMIC_ADD(&n->tx, (__u32)(wrote - c->tx_seen));
    c->tx_seen = wrote;
}
static __always_inline void taken(struct db_conn *c, struct db_counts *n, __u32 copied)
{
    ATOMIC_ADD(&n->rx, (__u32)(copied - c->rx_seen));
    c->rx_seen = copied;
}

// tcp_sendmsg(sk, msg, size). A send by a second thread of the target's on the same
// connection is not kept from this one: what they write of the row can be either's.
SEC("kprobe/tcp_sendmsg")
int BPF_KPROBE(handle_db_send, struct sock___db *sk, const struct msghdr___ptop *msg, __u64 size)
{
    __u64 id = (__u64)(unsigned long)sk;
    struct db_conn *c = bpf_map_lookup_elem(&db_conns, &id);
    if (!size)
        return 0;
    if (!c) {
        if (!pid_is_target(&db_target_pid))
            return 0;
        c = begin(sk, msg, size);
        if (!c)
            return 0;
    }
    if (!c->peer.kind)
        return 0;
    const struct tcp_sock___db *tp = (void *)sk;
    __u32 seq = BPF_CORE_READ(tp, write_seq), nxt = BPF_CORE_READ(tp, rcv_nxt);
    __u64 now = bpf_ktime_get_ns();
    if (c->sends && c->last_seq == seq) // the one before queued nothing: this is it again
        c->sends -= 1;
    if (!c->sends) {
        c->first_ns = now;
        c->mark = nxt;
        c->early = 0;
    } else if ((__s32)(nxt - c->mark) > 0) {
        c->early = 1; // an answer lies there, and a request goes out
    }
    c->sends += 1;
    c->last_seq = seq;
    c->last_ns = now;
    return 0;
}

SEC("tp_btf/tcp_rcv_space_adjust")
int BPF_PROG(handle_db_read, struct sock___db *sk)
{
    __u64 id = (__u64)(unsigned long)sk;
    struct db_conn *c = bpf_map_lookup_elem(&db_conns, &id);
    if (!c || !c->peer.kind)
        return 0;
    struct db_counts *n = bpf_map_lookup_elem(&db_peers, &c->peer);
    if (!n)
        return 0;
    const struct tcp_sock___db *tp = (void *)sk;
    __u32 copied = BPF_CORE_READ(tp, copied_seq);
    sent(c, n, tp);
    taken(c, n, copied);
    __u32 sends = c->sends;
    if (!sends || (__s32)(copied - c->mark) <= 0) // unasked, or from before the request
        return 0;
    c->sends = 0;

    __u32 zero = 0;
    struct db_clock *clock = bpf_map_lookup_elem(&db_clock, &zero);
    if (!clock)
        return 0;
    __u64 now = bpf_ktime_get_ns(), tick = clock->tick_ns;
    __u64 came = BPF_CORE_READ(tp, tcp_mstamp) * 1000;
    __u32 ticks = (__u32)bpf_jiffies64() - BPF_CORE_READ((struct inet_connection_sock___db *)sk, icsk_ack.lrcvtime);
    __u64 lay = now > came ? now - came : 0;
    if (lay + tick < ticks * tick || lay > (ticks + 1) * tick) {
        came = now - ticks * tick;
        __sync_fetch_and_add(&n->estimated, 1);
    }
    if (c->setup) {
        c->setup -= 1;
        __sync_fetch_and_add(&n->setup, 1);
    } else if (sends > 1) {
        // An answer has the acknowledgement of all that its sender had by then.
        int early = c->early || came < c->last_ns || (__s32)(BPF_CORE_READ(tp, snd_una) - c->last_seq) <= 0;
        __sync_fetch_and_add(&n->overlapped, 1);
        if (early)
            __sync_fetch_and_add(&n->early, 1);
        c->early = early;
    }
    __u64 asked = sends > 1 && (c->early || came < c->last_ns) ? c->first_ns : c->last_ns;
    if (came < asked)
        came = asked;
    __u64 answer = came - asked, unread = now > came ? now - came : 0;
    __u32 a = time_bucket(answer), u = time_bucket(unread);
    if (a >= DB_BUCKETS || u >= DB_BUCKETS)
        return 0;
    __sync_fetch_and_add(&n->exchanges, 1);
    __sync_fetch_and_add(&n->answer_ns, answer);
    __sync_fetch_and_add(&n->unread_ns, unread);
    __sync_fetch_and_add(&n->answer[a], 1);
    __sync_fetch_and_add(&n->unread[u], 1);

    if (now - c->rtt_ns < DB_RTT_EVERY_NS)
        return 0;
    __u64 rtt = BPF_CORE_READ(tp, srtt_us) >> 3;
    __u32 r = time_bucket(rtt * 1000);
    if (!rtt || r >= DB_BUCKETS)
        return 0;
    c->rtt_ns = now;
    __sync_fetch_and_add(&n->rtt_samples, 1);
    __sync_fetch_and_add(&n->rtt_us, rtt);
    __sync_fetch_and_add(&n->rtt[r], 1);
    return 0;
}

struct set_state_args { // stable since 4.16
    unsigned long long _pad;
    void *skaddr;
    int oldstate;
    int newstate;
};

SEC("tracepoint/sock/inet_sock_set_state")
int handle_db_state(struct set_state_args *ctx)
{
    int to = ctx->newstate, from = ctx->oldstate;
    if (to != TCP_CLOSE && to != TCP_FIN_WAIT1 && to != TCP_LAST_ACK)
        return 0;
    struct sock___db *sk = ctx->skaddr;
    __u64 id = (__u64)(unsigned long)sk;
    struct db_conn *c = bpf_map_lookup_elem(&db_conns, &id);
    if (!c)
        return 0;
    struct db_counts *n = c->peer.kind ? bpf_map_lookup_elem(&db_peers, &c->peer) : 0;
    if (n) {
        sent(c, n, (void *)sk);
        // The target's own close is no failure, and what it says before it is not answered.
        if (to == TCP_CLOSE && c->sends && (from == TCP_ESTABLISHED || from == TCP_CLOSE_WAIT) &&
            BPF_CORE_READ(sk, sk_err))
            __sync_fetch_and_add(&n->failed, 1);
    }
    bpf_map_delete_elem(&db_conns, &id);
    return 0;
}

// Run by the loader before anything is attached.
SEC("socket")
int read_db_clock(void *ctx)
{
    __u32 zero = 0;
    struct db_clock *c = bpf_map_lookup_elem(&db_clock, &zero);
    if (c) {
        c->jiffies = bpf_jiffies64();
        c->ns = bpf_ktime_get_ns();
    }
    return 0;
}
