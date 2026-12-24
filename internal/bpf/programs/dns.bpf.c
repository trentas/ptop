// SPDX-License-Identifier: GPL-2.0
//
// dns.bpf.c — the DNS questions the target asks and the answers it reads
// (#237), at the system calls that carry them.
//
//   raw_syscalls/sys_enter → a query is sent: its header and question
//   raw_syscalls/sys_exit  → a response was read, or the call failed
//
// Why the system calls and not a packet hook. A cgroup socket-buffer program
// needs CAP_NET_ADMIN on top of ptop's grant, runs for every packet of the
// cgroup, sees a TCP segment and not a message, and on the way in runs in
// softirq, where nothing says whose the packet is. The call has the process,
// and the whole message. What it does not see is a socket driven by io_uring.
//
// What is copied is the header and the question, a label at a time: no byte
// past the question is read. The answers hold addresses, and only their number
// (ANCOUNT, in the header) is taken.
//
// A query's record goes out at the entry: its answer can be read on another
// CPU before the sender's call returns, and a ring keeps the order of its
// reservations. A send that fails sends a second record, which takes back what
// the entry said was sent.
//
// Only DNS on port 53. Calls on a socket to port 853 (DNS over TLS or QUIC)
// are counted and not read: there is nothing in the clear there.
//
// Maps:
//   dns_target_pid  ARRAY[1]  struct target_filter (written by the Go loader)
//   dns_inflight    LRU HASH  pid_tgid → the send or receive under way
//   dns_socks       LRU HASH  socket inode → where its queries go; its TCP streams
//   dns_counters    PERCPU    what was not read, and why
//   dns_events      RINGBUF   struct dns_event

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include <asm/unistd.h>
#include "target.bpf.h"
#include "fdfile.bpf.h"

char LICENSE[] SEC("license") = "GPL";

#define DNS_PORT       53
#define DNS_CRYPT_PORT 853
#define DNS_AF_INET    2
#define DNS_AF_INET6   10
#define DNS_STREAM     1
#define DNS_DGRAM      2
#define DNS_TCP        6
#define DNS_UDP        17
#define DNS_MSG_PEEK   0x2
#define DNS_ERRQUEUE   0x2000

#define DNS_EAGAIN   11
#define DNS_EINTR    4
#define DNS_RESTARTS 512 // the kernel's own codes, from ERESTARTSYS on

#define DNS_HEADER 12
// A name has 255 bytes at most, and the type and class follow it.
#define DNS_QUESTION 259
// An address in ip6.arpa has 34 labels, and a search list adds to that. A name
// of more is counted as not read.
#define DNS_LABELS 48
// glibc sends a name's A and AAAA questions in one sendmmsg.
#define DNS_MESSAGES 4

#define DNS_QUERY    0 // a query, as the call that sends it was entered
#define DNS_RESPONSE 1 // a response, as the call that read it returned
#define DNS_UNSENT   2 // the send of the queries with this ts and tid failed
#define DNS_BROKEN   3 // a read of this socket failed: no answer comes on it
#define DNS_OPAQUE   4 // an answer was read and not understood

struct dns_event {
    __u64 ts_ns; // the send's entry, the receive's return
    __u64 sock;  // the socket's inode number, for matching
    __u32 tgid;
    __u32 tid;
    __s32 ret;   // DNS_UNSENT: the errno negated, or how many messages went.
                 // DNS_BROKEN: the errno negated, or 0: the peer closed.
                 // DNS_OPAQUE: the answer's id, or -1: not known
    __u16 family;
    __u16 flags; // the header's, host order
    __u8  addr[16]; // the resolver's
    __u16 id;
    __u16 ancount;
    __u16 qlen; // bytes of question; 0: the message had none
    __u8  kind;
    __u8  tcp;
    __u8  index; // of a query, in its call
    __u8  question[DNS_QUESTION];
};

_Static_assert(sizeof(struct dns_event) == 320, "dns_event: bpf.dnsEventSize");
_Static_assert(__builtin_offsetof(struct dns_event, tgid) == 16, "dns_event.tgid");
_Static_assert(__builtin_offsetof(struct dns_event, tid) == 20, "dns_event.tid");
_Static_assert(__builtin_offsetof(struct dns_event, ret) == 24, "dns_event.ret");
_Static_assert(__builtin_offsetof(struct dns_event, family) == 28, "dns_event.family");
_Static_assert(__builtin_offsetof(struct dns_event, flags) == 30, "dns_event.flags");
_Static_assert(__builtin_offsetof(struct dns_event, addr) == 32, "dns_event.addr");
_Static_assert(__builtin_offsetof(struct dns_event, id) == 48, "dns_event.id");
_Static_assert(__builtin_offsetof(struct dns_event, ancount) == 50, "dns_event.ancount");
_Static_assert(__builtin_offsetof(struct dns_event, qlen) == 52, "dns_event.qlen");
_Static_assert(__builtin_offsetof(struct dns_event, kind) == 54, "dns_event.kind");
_Static_assert(__builtin_offsetof(struct dns_event, tcp) == 55, "dns_event.tcp");
_Static_assert(__builtin_offsetof(struct dns_event, index) == 56, "dns_event.index");
_Static_assert(__builtin_offsetof(struct dns_event, question) == 57, "dns_event.question");

// How a call's buffers are given.
#define FORM_BUF  0 // address, length
#define FORM_IOV  1 // iovec, count
#define FORM_MSG  2 // msghdr
#define FORM_MMSG 3 // mmsghdr, count

struct dns_call {
    __u64 ts;
    __u64 sock; // its inode number: a freed struct sock's address is reused
    __u64 ptr;  // the buffer, iovec, msghdr or mmsghdr
    __u64 len;  // its length or count
    __u64 name; // FORM_BUF: the sockaddr, or 0
    __u64 bytes; // a TCP send: what it was given to send
    __u8  form;
    __u8  send;
    __u8  tcp;
    __u8  asked; // the socket is connected to port 53
};

// A TCP connection carries each message behind its length, and the calls may
// cut it anywhere. One state a direction.
struct dns_stream {
    __u32 left; // bytes of a message still to come: skipped
    __u16 len;  // a length read on its own: the message is next
    __u8  body;
    __u8  lost; // the framing is: nothing more is read
};

struct dns_sock {
    struct dns_stream dir[2]; // by dns_call.send
    __u8  addr[16]; // where its last query went
    __u16 family;
};

struct dns_counts {
    __u64 ring_lost; // records the ring had no room for
    __u64 unread;    // messages on port 53 that were not understood
    __u64 encrypted; // sends to port 853
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, struct target_filter);
    __uint(max_entries, 1);
} dns_target_pid SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, __u64); // pid_tgid
    __type(value, struct dns_call);
    __uint(max_entries, 10240);
} dns_inflight SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, __u64); // the socket's inode number
    __type(value, struct dns_sock);
    __uint(max_entries, 4096);
} dns_socks SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, __u32);
    __type(value, struct dns_counts);
    __uint(max_entries, 1);
} dns_counters SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 21); // 2 MiB: ~6,400 messages
} dns_events SEC(".maps");

// Load-time constant, set from the ring's size: past a quarter of it a record
// wakes the reader, and short of it the reader's poll finds it (#216).
const volatile __u64 wake_bytes = 1 << 19;

struct file___dns {
    void *private_data;
} __attribute__((preserve_access_index));

struct socket___dns {
    void *sk;
} __attribute__((preserve_access_index));

struct in6_addr___dns {
    __u8 b[16];
};

struct sock_common___dns {
    __be32 skc_daddr;
    __be16 skc_dport;
    unsigned short skc_family;
    struct in6_addr___dns skc_v6_daddr;
} __attribute__((preserve_access_index));

// Bitfields before 5.6: read through relocations that take a plain field too.
struct sock___dns {
    struct sock_common___dns __sk_common;
    __u16 sk_type;
    __u16 sk_protocol;
} __attribute__((preserve_access_index));

struct user_iovec {
    __u64 base;
    __u64 len;
};

struct user_msghdr {
    __u64 name;
    __u32 namelen;
    __u32 _pad;
    __u64 iov;
    __u64 iovlen;
    __u64 control;
    __u64 controllen;
    __u32 flags;
    __u32 _pad2;
};

struct user_mmsghdr {
    struct user_msghdr hdr;
    __u32 len;
    __u32 _pad;
};

struct user_sockaddr {
    __u16 family;
    __be16 port;
    __u8 v4[4]; // sin_addr; sin6_flowinfo
    __u8 v6[16];
};

static __always_inline struct dns_counts *counts(void)
{
    __u32 zero = 0;
    return bpf_map_lookup_elem(&dns_counters, &zero);
}

static __always_inline void submit(struct dns_event *e)
{
    __u64 held = bpf_ringbuf_query(&dns_events, BPF_RB_AVAIL_DATA);
    bpf_ringbuf_submit(e, held >= wake_bytes ? BPF_RB_FORCE_WAKEUP : BPF_RB_NO_WAKEUP);
}

// failure records what became of a call with no message in it.
static __always_inline void failure(struct dns_call *c, __u8 kind, __s32 ret)
{
    struct dns_event *e = bpf_ringbuf_reserve(&dns_events, sizeof(*e), 0);
    if (!e) {
        struct dns_counts *n = counts();
        if (n)
            n->ring_lost++;
        return;
    }
    __u64 pt = bpf_get_current_pid_tgid();
    e->ts_ns = kind == DNS_UNSENT ? c->ts : bpf_ktime_get_ns();
    e->sock = c->sock;
    e->tgid = pt >> 32;
    e->tid = (__u32)pt;
    e->ret = ret;
    e->family = 0;
    e->flags = 0;
    __builtin_memset(e->addr, 0, 16);
    e->id = 0;
    e->ancount = 0;
    e->qlen = 0;
    e->kind = kind;
    e->tcp = c->tcp;
    e->index = 0;
    submit(e);
}

// not_read counts a message that was not understood. An answer's query must
// not read as one that had none: its id says which, and with no id, or on a
// stream whose framing is lost, it is every one the socket has open.
static __always_inline void not_read(struct dns_call *c, __s32 id)
{
    struct dns_counts *n = counts();
    if (n)
        n->unread++;
    if (!c->send)
        failure(c, DNS_OPAQUE, id);
}

// question copies the question at src, a label at a time, and returns its
// length: 0 when it does not end within avail bytes, or is no question. Each
// read takes a label and the length of the next, which are in the question
// too.
static __always_inline __u32 question(struct dns_event *e, __u64 src, __u64 avail)
{
    __u32 off = 0;
    if (avail < 5 || bpf_probe_read_user(&e->question[0], 1, (void *)src) != 0)
        return 0;
    for (int i = 0; i < DNS_LABELS; i++) {
        __u32 at = off & 0xff;
        __u32 n = e->question[at];
        if (n == 0) {
            if (off + 5 > avail || bpf_probe_read_user(&e->question[at + 1 > 255 ? 255 : at + 1], 4, (void *)(src + off + 1)) != 0)
                return 0;
            return off + 5;
        }
        // 0xc0 is a pointer to an earlier name, and a question has none.
        if (n > 63 || off + n + 1 > 254 || off + n + 2 > avail)
            return 0;
        __u32 to = (off + 1) & 0xff;
        __u32 size = (n & 63) + 1;
        if (to > DNS_QUESTION - 64)
            return 0;
        if (bpf_probe_read_user(&e->question[to], size, (void *)(src + off + 1)) != 0)
            return 0;
        off += n + 1;
    }
    return 0;
}

// message records the DNS message at src, of which avail bytes lie there.
static __always_inline int message(struct dns_call *c, __u64 src, __u64 avail, __u32 index,
                                   __u16 family, const __u8 *addr)
{
    __be16 h[6];
    if (avail < DNS_HEADER || bpf_probe_read_user(h, sizeof(h), (void *)src) != 0) {
        not_read(c, -1);
        return 0;
    }
    __s32 id = bpf_ntohs(h[0]);
    __u16 flags = bpf_ntohs(h[1]);
    __u16 qd = bpf_ntohs(h[2]);
    // A query goes out and a response comes in: anything else is a server's
    // work, or not DNS. The opcode is 0, a standard query.
    if (!!(flags & 0x8000) == !!c->send) {
        struct dns_counts *n = counts();
        if (n)
            n->unread++;
        return 0;
    }
    if ((flags & 0x7800) != 0 || qd > 1 || (c->send && qd == 0)) {
        not_read(c, id);
        return 0;
    }
    struct dns_event *e = bpf_ringbuf_reserve(&dns_events, sizeof(*e), 0);
    if (!e) {
        struct dns_counts *n = counts();
        if (n)
            n->ring_lost++;
        return 0;
    }
    __u32 qlen = 0;
    if (qd) {
        qlen = question(e, src + DNS_HEADER, avail - DNS_HEADER);
        if (!qlen) {
            bpf_ringbuf_discard(e, BPF_RB_NO_WAKEUP);
            not_read(c, id);
            return 0;
        }
    }
    __u64 pt = bpf_get_current_pid_tgid();
    e->ts_ns = c->send ? c->ts : bpf_ktime_get_ns();
    e->sock = c->sock;
    e->tgid = pt >> 32;
    e->tid = (__u32)pt;
    e->ret = 0;
    e->family = family;
    e->flags = flags;
    __builtin_memcpy(e->addr, addr, 16);
    e->id = id;
    e->ancount = bpf_ntohs(h[3]);
    e->qlen = qlen;
    e->kind = c->send ? DNS_QUERY : DNS_RESPONSE;
    e->tcp = c->tcp;
    e->index = index;
    submit(e);
    return 1;
}

// tcp_message finds the message in n bytes of a stream, the first `here` of
// which are at src and the rest, in a second buffer, at next.
static __always_inline int tcp_message(struct dns_call *c, struct dns_sock *s, __u64 src, __u64 here,
                                       __u64 next, __u64 n)
{
    struct dns_stream *st = &s->dir[c->send & 1];
    if (st->lost) {
        not_read(c, -1);
        return 0;
    }
    if (st->left) {
        if (n > st->left) {
            st->left = 0;
            st->lost = 1; // another message behind it, at no place known here
            not_read(c, -1);
        } else {
            st->left -= (__u32)n;
        }
        return 0;
    }
    __u32 len = st->len;
    if (st->body) {
        st->body = 0;
    } else {
        __be16 l;
        if (here < 2 || n < 2 || bpf_probe_read_user(&l, 2, (void *)src) != 0) {
            st->lost = 1;
            not_read(c, -1);
            return 0;
        }
        len = bpf_ntohs(l);
        n -= 2;
        if (n == 0) {
            st->len = len;
            st->body = 1;
            return 0;
        }
        if (here == 2) {
            src = next;
            here = n;
        } else {
            src += 2;
            here -= 2;
        }
    }
    int more = n > len;
    if (more) {
        st->lost = 1; // pipelined: the first is read, and the rest are not
    } else {
        st->left = len - (__u32)n;
    }
    if (here > n)
        here = n;
    if (here > len)
        here = len;
    int found = message(c, src, here, 0, s->family, s->addr);
    if (more)
        not_read(c, -1);
    return found;
}

// name_of reads a sockaddr the caller gave. It returns 1 when it names port 53.
static __always_inline int name_of(__u64 name, __u16 *family, __u8 *addr)
{
    struct user_sockaddr sa = {};
    if (bpf_probe_read_user(&sa, 8, (void *)name) != 0 || sa.port != bpf_htons(DNS_PORT))
        return 0;
    __builtin_memset(addr, 0, 16);
    if (sa.family == DNS_AF_INET)
        __builtin_memcpy(addr, sa.v4, 4);
    else if (sa.family != DNS_AF_INET6 || bpf_probe_read_user(addr, 16, (void *)(name + 8)) != 0)
        return 0;
    *family = sa.family;
    return 1;
}

static __always_inline struct dns_sock *sock_row(__u64 sock)
{
    struct dns_sock *s = bpf_map_lookup_elem(&dns_socks, &sock);
    if (s)
        return s;
    struct dns_sock fresh = {};
    bpf_map_update_elem(&dns_socks, &sock, &fresh, BPF_NOEXIST);
    return bpf_map_lookup_elem(&dns_socks, &sock);
}

// carry records the messages of one call: the queries it is about to send, or
// the responses it read. n is the bytes it moved (the messages, for FORM_MMSG).
static __always_inline __u32 carry(struct dns_call *c, __u64 n)
{
    __u32 found = 0;
    __u64 msg = c->ptr;
    // Unrolled for the verifiers before 6.2 or so: they refuse a loop whose first
    // instruction is reached by falling through from its last, which is how
    // clang lays this one out ("back-edge", on 5.10, 5.15 and 6.1).
#pragma clang loop unroll(full)
    for (__u32 i = 0; i < DNS_MESSAGES; i++) {
        struct user_iovec v[2] = {};
        __u64 iov = 0, vecs = 0, bytes = n, name = 0;
        switch (c->form) {
        case FORM_BUF:
            v[0].base = c->ptr;
            v[0].len = c->len;
            name = c->name;
            break;
        case FORM_IOV:
            iov = c->ptr;
            vecs = c->len;
            break;
        default: {
            struct user_mmsghdr h = {};
            if (c->form == FORM_MMSG && i >= n)
                return found;
            if (bpf_probe_read_user(&h, c->form == FORM_MMSG ? sizeof(h) : sizeof(h.hdr), (void *)msg) != 0)
                return found;
            msg += sizeof(h);
            iov = h.hdr.iov;
            vecs = h.hdr.iovlen;
            name = h.hdr.name;
            if (c->form == FORM_MMSG)
                bytes = h.len;
        }
        }
        if (iov) {
            if (vecs == 0 || bpf_probe_read_user(v, vecs > 1 ? sizeof(v) : sizeof(v[0]), (void *)iov) != 0)
                return found;
        }
        // At a send's entry nothing has moved yet: it is what the call was
        // given, of which the first two buffers are enough to find a question.
        if (c->send)
            bytes = v[0].len + v[1].len;

        c->bytes = bytes;

        struct dns_sock *s = bpf_map_lookup_elem(&dns_socks, &c->sock);
        __u16 family = 0; // not port 53
        __u8 addr[16] = {};
        if (name && name_of(name, &family, addr)) {
            if (c->send) {
                s = sock_row(c->sock);
                if (!s)
                    return found;
                __builtin_memcpy(s->addr, addr, 16);
                s->family = family;
            }
        } else if (s && (c->asked || (!c->send && !name))) {
            __builtin_memcpy(addr, s->addr, 16);
            family = s->family;
        }
        if (family && s) {
            if (c->tcp)
                return tcp_message(c, s, v[0].base, v[0].len, v[1].base, bytes);
            __u64 here = v[0].len < bytes ? v[0].len : bytes;
            found += message(c, v[0].base, here, i, family, addr);
        }
        if (c->form != FORM_MMSG)
            return found;
    }
    return found;
}

struct sys_enter_args {
    unsigned long long _common;
    long id;
    unsigned long args[6];
};

struct sys_exit_args {
    unsigned long long _common;
    long _id;
    long ret;
};

SEC("tracepoint/raw_syscalls/sys_enter")
int handle_dns_enter(struct sys_enter_args *ctx)
{
    struct dns_call c = {};
    __u64 flags = 0;
    // The number first: this runs for every syscall on the host.
    switch (ctx->id) {
    case __NR_sendto:
        c.send = 1;
        c.name = ctx->args[4];
        break;
    case __NR_recvfrom:
        c.name = ctx->args[4];
        flags = ctx->args[3];
        break;
    case __NR_write:
        c.send = 1;
        break;
    case __NR_read:
        break;
    case __NR_writev:
        c.send = 1;
        c.form = FORM_IOV;
        break;
    case __NR_readv:
        c.form = FORM_IOV;
        break;
    case __NR_sendmsg:
        c.send = 1;
        c.form = FORM_MSG;
        break;
    case __NR_recvmsg:
        c.form = FORM_MSG;
        flags = ctx->args[2];
        break;
    case __NR_sendmmsg:
        c.send = 1;
        c.form = FORM_MMSG;
        break;
    case __NR_recvmmsg:
        c.form = FORM_MMSG;
        flags = ctx->args[3];
        break;
    default:
        return 0;
    }
    if (!pid_is_target(&dns_target_pid))
        return 0;
    // A peek leaves the message for the call that takes it.
    if (flags & (DNS_MSG_PEEK | DNS_ERRQUEUE))
        return 0;

    struct file___ptop *f = fd_file((__s32)ctx->args[0]);
    if (!f || file_class(f) != FD_CLASS_SOCKET)
        return 0;
    struct socket___dns *so = BPF_CORE_READ((struct file___dns *)f, private_data);
    struct sock___dns *sk = so ? BPF_CORE_READ(so, sk) : 0;
    if (!sk)
        return 0;
    __u16 family = BPF_CORE_READ(sk, __sk_common.skc_family);
    if (family != DNS_AF_INET && family != DNS_AF_INET6)
        return 0;
    __u16 type = BPF_CORE_READ_BITFIELD_PROBED(sk, sk_type);
    __u16 proto = BPF_CORE_READ_BITFIELD_PROBED(sk, sk_protocol);
    c.tcp = type == DNS_STREAM && proto == DNS_TCP;
    if (!c.tcp && !(type == DNS_DGRAM && proto == DNS_UDP))
        return 0;
    __u16 port = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
    if (port == DNS_CRYPT_PORT) {
        struct dns_counts *n = counts();
        if (n && c.send)
            n->encrypted++;
        return 0;
    }
    // A UDP socket that is not connected may be a resolver's: the address says.
    if (port != DNS_PORT && (port != 0 || c.tcp))
        return 0;
    c.ts = bpf_ktime_get_ns();
    c.sock = BPF_CORE_READ(f, f_inode, i_ino);
    c.ptr = ctx->args[1];
    c.len = ctx->args[2];
    if (port == DNS_PORT) {
        c.asked = 1;
        struct dns_sock *s = sock_row(c.sock);
        if (!s)
            return 0;
        __u8 addr[16] = {};
        if (family == DNS_AF_INET) {
            __be32 a = BPF_CORE_READ(sk, __sk_common.skc_daddr);
            __builtin_memcpy(addr, &a, 4);
        } else {
            BPF_CORE_READ_INTO(&addr, sk, __sk_common.skc_v6_daddr);
        }
        __builtin_memcpy(s->addr, addr, 16);
        s->family = family;
    } else if (!c.send && !bpf_map_lookup_elem(&dns_socks, &c.sock)) {
        return 0; // it has asked nothing: a busy UDP server stops here
    }
    __u64 pt = bpf_get_current_pid_tgid();
    if (c.send && !carry(&c, c.form == FORM_MMSG ? c.len : 0) && !c.tcp)
        return 0;
    bpf_map_update_elem(&dns_inflight, &pt, &c, BPF_ANY);
    return 0;
}

SEC("tracepoint/raw_syscalls/sys_exit")
int handle_dns_exit(struct sys_exit_args *ctx)
{
    __u64 pt = bpf_get_current_pid_tgid();
    struct dns_call *p = bpf_map_lookup_elem(&dns_inflight, &pt);
    if (!p)
        return 0;
    struct dns_call c = *p;
    bpf_map_delete_elem(&dns_inflight, &pt);
    long ret = ctx->ret;
    if (!c.send) {
        if (ret > 0)
            carry(&c, ret);
        // Nothing to read yet, or a signal: the wait goes on.
        else if (ret == 0 ? c.tcp : ret != -DNS_EAGAIN && ret != -DNS_EINTR && ret > -DNS_RESTARTS)
            failure(&c, DNS_BROKEN, ret);
        return 0;
    }
    if (c.tcp) {
        // Less went than the entry took for sent: the framing is lost.
        if (ret >= 0 && (__u64)ret >= c.bytes)
            return 0;
        struct dns_sock *s = bpf_map_lookup_elem(&dns_socks, &c.sock);
        if (s)
            s->dir[1].lost = 1;
        if (ret >= 0)
            return 0;
    } else if (ret >= 0 && (c.form != FORM_MMSG || (__u64)ret >= c.len)) {
        return 0;
    }
    failure(&c, DNS_UNSENT, ret);
    return 0;
}
