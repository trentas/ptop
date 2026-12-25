// SPDX-License-Identifier: GPL-2.0
//
// tlsmeta.bpf.c — how the target negotiates TLS (#215): the handshake's own
// records, at the system calls that carry them, whatever library wrote them.
//
//   raw_syscalls/sys_enter → a send or a receive on a TCP socket still looked at
//   raw_syscalls/sys_exit  → what it moved, record by record
//
// A TLS connection begins in the clear: the ClientHello and the ServerHello
// always, and up to TLS 1.2 the certificate and the key exchange too. Those
// are records of type handshake (22), alert (21) and change_cipher_spec (20),
// and they are what is copied. The first change_cipher_spec or application_data
// (23) record of a direction ends it: what follows is encrypted, and nothing of
// it is read, not even as ciphertext. Once both directions have ended, a socket
// costs its calls one lookup.
//
// A connection that opens with an HTTP request in the clear is one record with
// no byte of it: the method is compared here.
//
// Not seen: DTLS and QUIC, a socket driven by io_uring, a handshake older than
// the attach (counted, when the first thing seen is application data).
//
// Maps:
//   tm_target_pid  ARRAY[1]  struct target_filter (written by the Go loader)
//   tm_inflight    LRU HASH  pid_tgid → the send or receive under way
//   tm_socks       LRU HASH  socket inode → how far its handshake has been read
//   tm_scratch     PERCPU    a record being built
//   tm_counters    PERCPU    what was not read, and why
//   tm_events      RINGBUF   struct tm_head, and what it carries
//   tv_*           what the TLS library was told, and by whom (tlsverify.bpf.h)

#include <linux/bpf.h>
#include <linux/ptrace.h>
#include <linux/bpf_perf_event.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include <asm/unistd.h>
#include "target.bpf.h"
#include "fdfile.bpf.h"
#include "tlsmeta.bpf.h"
#include "tlsverify.bpf.h"

char LICENSE[] SEC("license") = "GPL";

#define TM_AF_INET  2
#define TM_AF_INET6 10
#define TM_STREAM   1
#define TM_TCP      6
#define TM_PEEK     0x2
#define TM_ERRQUEUE 0x2000

#define TM_EAGAIN   11
#define TM_EINTR    4
#define TM_RESTARTS 512 // the kernel's own codes, from ERESTARTSYS on

#define REC_CCS       20
#define REC_ALERT     21
#define REC_HANDSHAKE 22
#define REC_DATA      23
#define REC_HEADER    5
#define REC_MAX       (16384 + 2048) // TLS 1.2's bound on a record

#define TM_CHUNK  4095
#define TM_BUDGET (24 << 10) // of one direction: a certificate chain and more
// Calls before TLS begins: 16, SMTP takes 6 to STARTTLS. One too short to hold
// a record's header weighs a 64th: curl reads a proxy's answer to CONNECT a byte
// at a time.
#define TM_LOOKS  (16 * 64)
#define TM_STEPS  10         // records, chunks and buffers of one call
#define TM_VECS   4

struct tm_event {
    struct tm_head h;
    __u8 data[TM_CHUNK];
};

#define TM_EVENT_HEADER sizeof(struct tm_head)

#define FORM_BUF 0 // address, length
#define FORM_IOV 1 // iovec, count
#define FORM_MSG 2 // msghdr

struct tm_call {
    __u64 sock;
    __u64 ptr;
    __u64 len; // the buffer's length, or the iovec's count
    __u8  form;
    __u8  send;
};

struct tm_dir {
    __u32 left;   // bytes of the record under way still to come
    __u32 copied;
    __u8  done;   // encrypted from here on
    __u8  _pad[7];
};

struct tm_sock {
    struct tm_dir dir[2]; // by tm_call.send
    __u8  raddr[16];
    __u16 family;
    __be16 rport;
    __u16 lport;
    __u8  tls;   // a record of it was recognized
    __u8  over;  // nothing more is looked at
    __u16 looks; // calls that were not TLS, by weight
    __u8  _pad[6];
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, struct target_filter);
    __uint(max_entries, 1);
} tm_target_pid SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, __u64); // pid_tgid
    __type(value, struct tm_call);
    __uint(max_entries, 10240);
} tm_inflight SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, __u64);
    __type(value, struct tm_sock);
    __uint(max_entries, 16384);
} tm_socks SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, __u32);
    __type(value, struct tm_event);
    __uint(max_entries, 1);
} tm_scratch SEC(".maps");

// Load-time constant, set from the ring's size: past a quarter of it a record
// wakes the reader, and short of it the reader's poll finds it (#216).
const volatile __u64 wake_bytes = 1 << 19;

// Load-time constant: the kernel has bpf_task_pt_regs (5.15), which says what
// goroutine a system call is made on. The verifier never sees the call where it
// is 0.
const volatile __u32 tm_task_regs = 0;

struct file___tm {
    void *private_data;
} __attribute__((preserve_access_index));

struct socket___tm {
    void *sk;
} __attribute__((preserve_access_index));

struct in6_addr___tm {
    __u8 b[16];
};

struct sock_common___tm {
    __be32 skc_daddr;
    __be16 skc_dport;
    __u16 skc_num;
    unsigned short skc_family;
    struct in6_addr___tm skc_v6_daddr;
} __attribute__((preserve_access_index));

struct sock___tm {
    struct sock_common___tm __sk_common;
    __u16 sk_type;
    __u16 sk_protocol;
} __attribute__((preserve_access_index));

struct tm_iovec {
    __u64 base;
    __u64 len;
};

struct tm_msghdr {
    __u64 name;
    __u64 namelen;
    __u64 iov;
    __u64 iovlen;
};

static __always_inline void output(struct tm_event *e, __u32 len)
{
    __u32 zero = 0;
    __u64 held = bpf_ringbuf_query(&tm_events, BPF_RB_AVAIL_DATA);
    __u64 size = TM_EVENT_HEADER + (__u64)len;
    if (bpf_ringbuf_output(&tm_events, e, size, held >= wake_bytes ? BPF_RB_FORCE_WAKEUP : BPF_RB_NO_WAKEUP) == 0)
        return;
    struct tm_counts *n = bpf_map_lookup_elem(&tm_counters, &zero);
    if (n)
        n->ring_lost++;
}

static __always_inline void head(struct tm_event *e, struct tm_call *c, struct tm_sock *s, __u8 kind, __s32 ret, __u32 len)
{
    e->h.ts_ns = bpf_ktime_get_ns();
    e->h.sock = c->sock;
    e->h.tgid = bpf_get_current_pid_tgid() >> 32;
    e->h.ret = ret;
    e->h.len = len;
    e->h.family = s->family;
    e->h.rport = s->rport;
    e->h.lport = s->lport;
    e->h.kind = kind;
    e->h.send = c->send;
    e->h._pad = 0;
    __builtin_memcpy(e->h.raddr, s->raddr, 16);
}

static __always_inline void emit(struct tm_call *c, struct tm_sock *s, __u8 kind, __s32 ret, __u64 at, __u32 len)
{
    __u32 zero = 0;
    struct tm_event *e = bpf_map_lookup_elem(&tm_scratch, &zero);
    if (!e)
        return;
    if (len > TM_CHUNK)
        len = TM_CHUNK;
    // The bound again, on the register that is used: the verifiers before 7 or so
    // do not carry it from one copy of len to another.
    asm volatile("%[len] &= 4095" : [len] "+r"(len));
    if (len && bpf_probe_read_user(e->data, len, (void *)at) != 0) {
        kind = TM_LOST;
        len = 0;
        s->over = 1;
    }
    head(e, c, s, kind, ret, len);
    if (kind == TM_LOST) {
        struct tm_counts *n = bpf_map_lookup_elem(&tm_counters, &zero);
        if (n)
            n->unread++;
    }
    output(e, len);
}

// goroutine is the runtime.g the current thread runs, 0 where it cannot be said.
static __always_inline __u64 goroutine(void)
{
    if (!tm_task_regs)
        return 0;
    bpf_user_pt_regs_t r;
    void *saved = (void *)bpf_task_pt_regs(bpf_get_current_task_btf());
    if (!saved || bpf_probe_read_kernel(&r, sizeof(r), saved))
        return 0;
#if defined(__TARGET_ARCH_x86)
    return r.r14;
#elif defined(__TARGET_ARCH_arm64)
    return r.regs[28];
#endif
}

// link gives the socket on which a ClientHello was just sent to the handshake
// the library began on this thread, or this goroutine (tlsverify.bpf.c).
static __always_inline void link(struct tm_call *c, struct tm_sock *s)
{
    struct tv_info info;
    __u64 key = bpf_get_current_pid_tgid();
    struct tv_call *v = bpf_map_lookup_elem(&tv_threads, &key);
    if (v) {
        info = v->info;
        struct tv_ssl *x = bpf_map_lookup_elem(&tv_ssls, &v->ssl);
        if (!x)
            return;
        x->linked = 1;
    } else {
        key = goroutine();
        if (!key)
            return;
        v = bpf_map_lookup_elem(&tv_goroutines, &key);
        if (!v)
            return;
        info = v->info;
        bpf_map_delete_elem(&tv_goroutines, &key);
    }
    __u32 zero = 0;
    struct tm_event *e = bpf_map_lookup_elem(&tm_scratch, &zero);
    if (!e)
        return;
    head(e, c, s, TM_VERIFY, 0, sizeof(info));
    __builtin_memcpy(e->data, &info, sizeof(info));
    output(e, sizeof(info));
}

// http_method says whether nine bytes begin an HTTP request in the clear: a
// method, and what may follow it. CONNECT is not one: what it opens is a
// tunnel, and TLS usually comes next on the same socket.
static __always_inline int http_method(const __u8 *b)
{
    __u8 next;
    if (b[0] == 'G' && b[1] == 'E' && b[2] == 'T' && b[3] == ' ')
        next = b[4];
    else if (b[0] == 'P' && b[1] == 'U' && b[2] == 'T' && b[3] == ' ')
        next = b[4];
    else if (b[0] == 'P' && b[1] == 'O' && b[2] == 'S' && b[3] == 'T' && b[4] == ' ')
        next = b[5];
    else if (b[0] == 'H' && b[1] == 'E' && b[2] == 'A' && b[3] == 'D' && b[4] == ' ')
        next = b[5];
    else if (b[0] == 'P' && b[1] == 'A' && b[2] == 'T' && b[3] == 'C' && b[4] == 'H' && b[5] == ' ')
        next = b[6];
    else if (b[0] == 'D' && b[1] == 'E' && b[2] == 'L' && b[3] == 'E' && b[4] == 'T' && b[5] == 'E' && b[6] == ' ')
        next = b[7];
    else if (b[0] == 'O' && b[1] == 'P' && b[2] == 'T' && b[3] == 'I' && b[4] == 'O' && b[5] == 'N' && b[6] == 'S' && b[7] == ' ')
        next = b[8];
    else
        // HTTP/2 with prior knowledge: "PRI * HTTP/2.0".
        return b[0] == 'P' && b[1] == 'R' && b[2] == 'I' && b[3] == ' ' && b[4] == '*' && b[5] == ' ' &&
               b[6] == 'H' && b[7] == 'T' && b[8] == 'T';
    return next == '/' || next == '*' || next == 'h';
}

// not_tls looks at a call of a socket on which no TLS has begun.
static __always_inline void not_tls(struct tm_call *c, struct tm_sock *s, __u64 at, __u64 here)
{
    __u8 b[9] = {};
    if (c->send && here >= sizeof(b) && bpf_probe_read_user(b, sizeof(b), (void *)at) == 0 && http_method(b)) {
        s->over = 1;
        emit(c, s, TM_HTTP, 0, 0, 0);
        return;
    }
    s->looks += here < REC_HEADER ? 1 : 64;
    if (s->looks >= TM_LOOKS)
        s->over = 1;
}

// follow walks the n bytes a call moved, and copies the records of the
// handshake.
static __always_inline void follow(struct tm_call *c, struct tm_sock *s, __u64 n)
{
    struct tm_iovec v[TM_VECS] = {};
    __u64 iov = 0, vecs = 1;
    if (c->form == FORM_BUF) {
        v[0].base = c->ptr;
        v[0].len = n;
    } else if (c->form == FORM_IOV) {
        iov = c->ptr;
        vecs = c->len;
    } else {
        struct tm_msghdr h = {};
        if (bpf_probe_read_user(&h, sizeof(h), (void *)c->ptr) != 0)
            return;
        iov = h.iov;
        vecs = h.iovlen;
    }
    if (iov) {
        __u64 have = vecs > TM_VECS ? TM_VECS : vecs;
        if (have == 0 || bpf_probe_read_user(v, have * sizeof(v[0]), (void *)iov) != 0)
            return;
    }
    struct tm_dir *d = &s->dir[c->send & 1];
    __u32 vec = 0;
    __u64 at = v[0].base, here = v[0].len < n ? v[0].len : n;
    n -= here;
    // Unrolled for the verifiers before 6.2 or so (see dns.bpf.c).
#pragma clang loop unroll(full)
    for (int i = 0; i < TM_STEPS; i++) {
        if (here == 0) {
            if (n == 0)
                return;
            if (++vec >= TM_VECS)
                break;
            at = v[vec & (TM_VECS - 1)].base;
            here = v[vec & (TM_VECS - 1)].len;
            if (here > n)
                here = n;
            n -= here;
            continue;
        }
        if (d->left == 0) {
            __u8 h[REC_HEADER];
            if (here < REC_HEADER) {
                if (!s->tls) {
                    not_tls(c, s, at, here);
                    return;
                }
                break;
            }
            if (bpf_probe_read_user(h, sizeof(h), (void *)at) != 0)
                break;
            __u32 len = ((__u32)h[3] << 8) | h[4];
            if (h[0] < REC_CCS || h[0] > REC_DATA || h[1] != 3 || h[2] > 4 || len == 0 || len > REC_MAX) {
                if (s->tls)
                    break;
                not_tls(c, s, at, here);
                return;
            }
            if (!s->tls && h[0] != REC_HANDSHAKE) {
                s->over = 1;
                if (h[0] == REC_DATA)
                    emit(c, s, TM_LATE, 0, 0, 0);
                return;
            }
            s->tls = 1;
            if (h[0] == REC_DATA || d->copied >= TM_BUDGET) {
                d->done = 1;
                break;
            }
            // Its header is enough: a library that reads that first leaves the
            // body to a call nobody looks at.
            if (h[0] == REC_CCS) {
                d->done = 1;
                len = 0;
            }
            d->left = REC_HEADER + len;
        }
        __u64 m = here < d->left ? here : d->left;
        if (m > TM_CHUNK)
            m = TM_CHUNK;
        emit(c, s, TM_BYTES, 0, at, m);
        if (s->over)
            return;
        d->copied += m;
        d->left -= m;
        at += m;
        here -= m;
        if (d->done && d->left == 0)
            break;
    }
    if (!d->done) {
        if (here == 0 && n == 0)
            return; // the last step took the last of it
        // More in one call than it is followed for, a header cut across two
        // calls, or no TLS record where one was due.
        s->over = 1;
        emit(c, s, TM_LOST, 0, 0, 0);
        return;
    }
    if (s->dir[0].done && s->dir[1].done)
        s->over = 1;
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
int handle_tlsmeta_enter(struct sys_enter_args *ctx)
{
    struct tm_call c = {};
    __u64 flags = 0;
    // The number first: this runs for every syscall on the host.
    switch (ctx->id) {
    case __NR_sendto:
    case __NR_write:
        c.send = 1;
        break;
    case __NR_recvfrom:
        flags = ctx->args[3];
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
    default:
        return 0;
    }
    if (!pid_is_target(&tm_target_pid))
        return 0;
    if (flags & (TM_PEEK | TM_ERRQUEUE))
        return 0;
    struct file___ptop *f = fd_file((__s32)ctx->args[0]);
    if (!f || file_class(f) != FD_CLASS_SOCKET)
        return 0;
    c.sock = BPF_CORE_READ(f, f_inode, i_ino);
    struct tm_sock *s = bpf_map_lookup_elem(&tm_socks, &c.sock);
    if (s && (s->over || s->dir[c.send & 1].done))
        return 0;
    if (!s) {
        struct socket___tm *so = BPF_CORE_READ((struct file___tm *)f, private_data);
        struct sock___tm *sk = so ? BPF_CORE_READ(so, sk) : 0;
        if (!sk)
            return 0;
        struct tm_sock fresh = {};
        fresh.family = BPF_CORE_READ(sk, __sk_common.skc_family);
        if (fresh.family != TM_AF_INET && fresh.family != TM_AF_INET6)
            return 0;
        __u16 type = BPF_CORE_READ_BITFIELD_PROBED(sk, sk_type);
        __u16 proto = BPF_CORE_READ_BITFIELD_PROBED(sk, sk_protocol);
        if (type != TM_STREAM || proto != TM_TCP)
            return 0;
        fresh.rport = BPF_CORE_READ(sk, __sk_common.skc_dport);
        fresh.lport = BPF_CORE_READ(sk, __sk_common.skc_num);
        if (fresh.family == TM_AF_INET) {
            __be32 a = BPF_CORE_READ(sk, __sk_common.skc_daddr);
            __builtin_memcpy(fresh.raddr, &a, 4);
        } else {
            BPF_CORE_READ_INTO(&fresh.raddr, sk, __sk_common.skc_v6_daddr);
        }
        bpf_map_update_elem(&tm_socks, &c.sock, &fresh, BPF_NOEXIST);
    }
    c.ptr = ctx->args[1];
    c.len = ctx->args[2];
    __u64 pt = bpf_get_current_pid_tgid();
    bpf_map_update_elem(&tm_inflight, &pt, &c, BPF_ANY);
    return 0;
}

SEC("tracepoint/raw_syscalls/sys_exit")
int handle_tlsmeta_exit(struct sys_exit_args *ctx)
{
    __u64 pt = bpf_get_current_pid_tgid();
    struct tm_call *p = bpf_map_lookup_elem(&tm_inflight, &pt);
    if (!p)
        return 0;
    struct tm_call c = *p;
    bpf_map_delete_elem(&tm_inflight, &pt);
    struct tm_sock *s = bpf_map_lookup_elem(&tm_socks, &c.sock);
    if (!s || s->over)
        return 0;
    long ret = ctx->ret;
    if (ret > 0) {
        __u8 was = s->tls;
        follow(&c, s, ret);
        if (c.send && !was && s->tls)
            link(&c, s);
        return 0;
    }
    // Nothing yet, or a signal: the wait goes on. A read of no bytes at the end
    // of a stream is the peer's close, and a buffer of none is neither.
    if (!s->tls || ret == -TM_EAGAIN || ret == -TM_EINTR || ret <= -TM_RESTARTS ||
        (ret == 0 && (c.send || (c.form == FORM_BUF && c.len == 0))))
        return 0;
    s->over = 1;
    emit(&c, s, TM_END, ret, 0, 0);
    return 0;
}
