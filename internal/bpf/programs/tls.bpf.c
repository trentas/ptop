// SPDX-License-Identifier: GPL-2.0
//
// tls.bpf.c — pre-encryption / post-decryption TLS payload capture (#55), and
// the plaintext --tls-classify counts in ptop without emitting it (#216).
//
// Uprobes the target's TLS library (OpenSSL/BoringSSL libssl) to observe the
// PLAINTEXT around encryption, attached by symbol from the Go loader (see
// internal/bpf/tls.go), exactly like the heap collector uprobes libc:
//   uprobe    SSL_{write,read}(ssl, buf, num)         → the call is open
//   uprobe    SSL_{write,read}_ex(ssl, buf, num, *n)  → the same; OpenSSL 1.1.1+
//   uretprobe each of the four                        → it moved this many bytes
//   uprobe    SSL_set_fd(ssl, fd)             → remember ssl→fd
//   uprobe    SSL_free(ssl)                   → forget it (#216)
//   tracepoint raw_syscalls:sys_enter         → the socket an open call uses (#297)
//
// Every call is counted at its return, by what it moved: a non-blocking
// SSL_write that ends in WANT_WRITE sent nothing yet, and is made again.
//
// The _ex calls are a library's other entry points, not wrappers of the
// plain ones: CPython's ssl module (3.10+) makes no other call, and OpenSSL
// runs both on ssl_{read,write}_internal. BoringSSL builds the _ex calls on
// the plain ones, so a plain call made inside an _ex call on the same thread
// is skipped, or each would count twice.
//
// Each record carries the endpoints of the socket behind the call's fd, read
// from the kernel's socket at the call (#216). The fd is SSL_set_fd's, or for
// an SSL that was given its socket before the attach, or through a BIO, that
// of the first stream socket the thread reads or writes inside the SSL call
// (#297). An SSL call on a memory BIO (Node, some curl builds) touches no
// socket, and the record says so.
//
// PRIVACY: this captures plaintext (credentials, PII). It is OFF unless the
// user passes --tls or --tls-classify, and bytes are copied only when tls_cfg
// holds a cap: --tls-bytes N, or --tls-classify, whose collector counts the
// bytes and emits none. With a cap of 0 only metadata (direction, fd, byte
// count) is emitted — never the payload. See #55, #216, README.
//
// Maps:
//   tls_target_pid    ARRAY[1]  struct target_filter (Go loader writes it)
//   tls_cfg           ARRAY[1]  __u32 — max plaintext bytes to copy (0 = none)
//   tls_ssl_fd        HASH      ssl_ptr → fd, and whether SSL_set_fd gave it
//   tls_threads       HASH      pid_tgid → the SSL calls open on the thread
//   tls_lost          PERCPU    calls and bytes the ring had no room for
//   tls_events        RINGBUF   per-call payload events → user-space
//   tls_woken         ARRAY     when a record last forced the reader awake

#include <linux/bpf.h>
#include <linux/ptrace.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include <asm/unistd.h>
#include "target.bpf.h"
#include "fdfile.bpf.h"

char LICENSE[] SEC("license") = "GPL";

#define TLS_DIR_WRITE 0 // SSL_write — plaintext being sent (pre-encryption)
#define TLS_DIR_READ  1 // SSL_read  — plaintext received (post-decryption)

// Hard cap on bytes copied per call. The configured --tls-bytes is clamped to
// this; the event carries a fixed buffer of this size (only `captured` valid).
#define TLS_MAX_DATA 4096

// What the record says of the socket behind the call (#216).
#define TLS_SOCK_NO_FD 0 // the library was given no fd: a BIO of its own
#define TLS_SOCK_INET  1 // an inet socket: family, ports and addresses are read
#define TLS_SOCK_OTHER 2 // the fd is no inet socket, or could not be read

#define TLS_AF_INET  2
#define TLS_AF_INET6 10
#define TLS_SOCK_STREAM 1

// An SSL call open on a thread. They nest: a TLS connection through an HTTPS
// proxy writes its records with another SSL's SSL_write.
struct tls_call {
    __u64 sp;    // the caller's stack pointer: the same at entry and return
    __u64 ssl;
    __u64 buf;
    __u64 num;
    __u64 count; // _ex: the size_t the library writes the count to
    __s32 fd;    // the socket, or -1 while it is not known
    __u8  dir;   // TLS_DIR_*
    __u8  ex;    // an _ex call
    __u8  known; // fd is settled: SSL_set_fd's, or seen in this call
    __u8  learned; // fd was seen in this call, and is not what tls_ssl_fd has
};

#define TLS_MAX_DEPTH 4 // a power of two: the index is masked

struct tls_thread {
    __u64 depth;
    struct tls_call call[TLS_MAX_DEPTH];
};

// The socket of an SSL. One SSL_set_fd gave is trusted. One seen in a syscall
// is checked against the next call's: SSL_set_bio can change it unseen.
struct tls_ssl_sock {
    __s32 fd;
    __u32 set;
};

// tls_event is published to user-space via the tls_events ring buffer. Fixed
// layout, read with binary.LittleEndian by ParseTLSHeader in
// internal/bpf/tls_spec.go. Every member's offset is asserted below, and
// TestTLSRecordLayoutMatchesTheSource reads the asserts back. Only the first
// `captured` bytes of data are valid.
struct tls_event {
    __u64 ts_ns;
    __u32 tgid;
    __u32 pid; // tid
    __s32 fd;  // owning socket fd (−1 if not known)
    __u32 dir; // TLS_DIR_*
    __s32 len; // plaintext byte count for the call (num / read retval)
    __u32 captured;
    __u16 family; // the socket's: AF_INET or AF_INET6, with TLS_SOCK_INET
    __u16 lport;  // host order
    __u16 rport;  // host order
    __u8  sock;   // TLS_SOCK_*
    __u8  _pad;
    __u8  laddr[16]; // network order; 4 bytes for IPv4
    __u8  raddr[16];
    char  data[TLS_MAX_DATA];
};

_Static_assert(sizeof(struct tls_event) == 4168, "tls_event: bpf.TLSEventRecord is 4168 bytes");
_Static_assert(__builtin_offsetof(struct tls_event, ts_ns) == 0, "tls_event.ts_ns");
_Static_assert(__builtin_offsetof(struct tls_event, tgid) == 8, "tls_event.tgid");
_Static_assert(__builtin_offsetof(struct tls_event, pid) == 12, "tls_event.pid");
_Static_assert(__builtin_offsetof(struct tls_event, fd) == 16, "tls_event.fd");
_Static_assert(__builtin_offsetof(struct tls_event, dir) == 20, "tls_event.dir");
_Static_assert(__builtin_offsetof(struct tls_event, len) == 24, "tls_event.len");
_Static_assert(__builtin_offsetof(struct tls_event, captured) == 28, "tls_event.captured");
_Static_assert(__builtin_offsetof(struct tls_event, family) == 32, "tls_event.family");
_Static_assert(__builtin_offsetof(struct tls_event, lport) == 34, "tls_event.lport");
_Static_assert(__builtin_offsetof(struct tls_event, rport) == 36, "tls_event.rport");
_Static_assert(__builtin_offsetof(struct tls_event, sock) == 38, "tls_event.sock");
_Static_assert(__builtin_offsetof(struct tls_event, laddr) == 40, "tls_event.laddr");
_Static_assert(__builtin_offsetof(struct tls_event, raddr) == 56, "tls_event.raddr");
_Static_assert(__builtin_offsetof(struct tls_event, data) == 72, "tls_event.data");

// What a call the ring had no room for leaves behind: its bytes went
// uninspected, and --tls-classify says how many.
struct tls_lost {
    __u64 calls[2]; // by TLS_DIR_*
    __u64 bytes[2];
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, struct target_filter);
    __uint(max_entries, 1);
} tls_target_pid SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, __u32); // max plaintext bytes to copy (0 = metadata only)
    __uint(max_entries, 1);
} tls_cfg SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, __u64);  // ssl pointer
    __type(value, struct tls_ssl_sock);
    __uint(max_entries, 4096);
} tls_ssl_fd SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, __u64); // pid_tgid
    __type(value, struct tls_thread);
    __uint(max_entries, 10240);
} tls_threads SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, __u32);
    __type(value, struct tls_lost);
    __uint(max_entries, 1);
} tls_lost SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 23); // 8 MiB: ~2,000 calls of 4,176 bytes, whatever their length
} tls_events SEC(".maps");

// Load-time constant: a quarter of the ring, set by the loader from the ring's
// size. Past it a record wakes the reader, at most once a millisecond
// (tls_woken); short of it the reader's poll finds it. A wakeup per record ran
// on the target's thread at every call: 1.6-2.6us a 64-byte SSL_write where
// the reader kept up and slept (#216), as the CPU sampler's did (#221). And
// every record past the mark forcing one cost 6-8us a 4 KiB call where the
// reader could not keep up: it was awake already.
// bench/results/2026-12-23-aarch64-tls-classify-cost.txt has each.
const volatile __u64 wake_bytes = 2 << 20;
#define TLS_WAKE_GAP_NS 1000000ULL

// When a record last forced a wakeup. Racy across CPUs, which costs at most
// one wakeup more.
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, __u64);
    __uint(max_entries, 1);
} tls_woken SEC(".maps");

// The slice of the socket structs the endpoints are read from, relocated by
// CO-RE as waits.bpf.c reads them: a socket's file holds its struct socket.
struct file___tls {
    void *private_data;
} __attribute__((preserve_access_index));

struct socket___tls {
    void *sk;
} __attribute__((preserve_access_index));

struct in6_addr___tls {
    __u8 b[16];
};

struct sock_common___tls {
    __be32 skc_daddr;
    __be32 skc_rcv_saddr;
    __be16 skc_dport;
    __u16 skc_num;
    unsigned short skc_family;
    struct in6_addr___tls skc_v6_daddr;
    struct in6_addr___tls skc_v6_rcv_saddr;
} __attribute__((preserve_access_index));

// sk_type was a bitfield before 5.6: read through the bitfield relocations,
// which take a plain field too.
struct sock___tls {
    struct sock_common___tls __sk_common;
    __u16 sk_type;
} __attribute__((preserve_access_index));

static __always_inline int is_tls_target(void)
{
    return pid_is_target(&tls_target_pid);
}

// fd_sock is the socket the task holds at fd, or 0.
static __always_inline struct sock___tls *fd_sock(__s32 fd)
{
    struct file___ptop *f = fd_file(fd);
    if (!f || file_class(f) != FD_CLASS_SOCKET)
        return 0;
    struct socket___tls *so = BPF_CORE_READ((struct file___tls *)f, private_data);
    return so ? BPF_CORE_READ(so, sk) : 0;
}

// read_endpoints fills the record with the endpoints of the socket at fd, as
// the kernel holds them at the call: no later reading of /proc can tell a
// socket closed since, or a number reused.
static __always_inline void read_endpoints(struct tls_event *e, __s32 fd)
{
    if (fd < 0) {
        e->sock = TLS_SOCK_NO_FD;
        return;
    }
    e->sock = TLS_SOCK_OTHER;
    struct sock___tls *sk = fd_sock(fd);
    if (!sk)
        return;
    __u16 family = BPF_CORE_READ(sk, __sk_common.skc_family);
    if (family != TLS_AF_INET && family != TLS_AF_INET6)
        return;
    e->sock = TLS_SOCK_INET;
    e->family = family;
    e->lport = BPF_CORE_READ(sk, __sk_common.skc_num);
    e->rport = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
    if (family == TLS_AF_INET) {
        __be32 l = BPF_CORE_READ(sk, __sk_common.skc_rcv_saddr);
        __be32 r = BPF_CORE_READ(sk, __sk_common.skc_daddr);
        __builtin_memcpy(e->laddr, &l, 4);
        __builtin_memcpy(e->raddr, &r, 4);
    } else {
        BPF_CORE_READ_INTO(&e->laddr, sk, __sk_common.skc_v6_rcv_saddr);
        BPF_CORE_READ_INTO(&e->raddr, sk, __sk_common.skc_v6_daddr);
    }
}

static __always_inline void count_lost(__u32 dir, __s64 len)
{
    __u32 zero = 0;
    struct tls_lost *l = bpf_map_lookup_elem(&tls_lost, &zero);
    if (!l)
        return;
    __u32 d = dir & 1;
    l->calls[d]++;
    l->bytes[d] += (__u64)len;
}

// emit_payload reserves a ring-buffer slot and publishes one TLS payload event.
// It copies up to min(len, configured-cap) plaintext bytes from buf — and zero
// bytes when the cap is 0 (metadata-only mode).
static __always_inline void emit_payload(__u32 dir, __s32 fd, __u64 buf, __s64 len)
{
    if (len <= 0)
        return;
    if (len > 0x7fffffff)
        len = 0x7fffffff;

    __u32 zero = 0;
    __u32 *cfgp = bpf_map_lookup_elem(&tls_cfg, &zero);
    __u64 cap = cfgp ? (__u64)*cfgp : 0; // map-derived → verifier can't bound it

    // captured = min(len, cap), then masked to [0, TLS_MAX_DATA-1]. The mask is
    // the SOLE bound — we deliberately do NOT clamp cap first, because clang
    // would then prove captured ≤ TLS_MAX_DATA-1 and eliminate the mask, leaving
    // the verifier with an unbounded length ("R2 min value is negative"). The Go
    // loader clamps tls_cfg to TLS_MAX_DATA-1, so the mask never truncates.
    __u32 captured = 0;
    if (len > 0) {
        __u64 n = (__u64)len;
        if (n > cap)
            n = cap;
        captured = (__u32)n & (TLS_MAX_DATA - 1);
    }

    struct tls_event *e = bpf_ringbuf_reserve(&tls_events, sizeof(*e), 0);
    if (!e) {
        count_lost(dir, len);
        return;
    }
    __u64 pt = bpf_get_current_pid_tgid();
    e->ts_ns    = bpf_ktime_get_ns();
    e->tgid     = (__u32)(pt >> 32);
    e->pid      = (__u32)pt;
    e->fd       = fd;
    e->dir      = dir;
    e->len      = (__s32)len;
    e->captured = captured;
    e->family   = 0;
    e->lport    = 0;
    e->rport    = 0;
    e->_pad     = 0;
    __builtin_memset(e->laddr, 0, sizeof(e->laddr));
    __builtin_memset(e->raddr, 0, sizeof(e->raddr));
    read_endpoints(e, e->fd);
    if (captured > 0)
        bpf_probe_read_user(e->data, captured, (const void *)buf);
    __u64 wake = BPF_RB_NO_WAKEUP;
    if (bpf_ringbuf_query(&tls_events, BPF_RB_AVAIL_DATA) >= wake_bytes) {
        __u64 *last = bpf_map_lookup_elem(&tls_woken, &zero);
        if (last && e->ts_ns - *last >= TLS_WAKE_GAP_NS) {
            *last = e->ts_ns;
            wake = BPF_RB_FORCE_WAKEUP;
        }
    }
    bpf_ringbuf_submit(e, wake);
}

// What a new thread's row starts as. On the BPF stack it would be 200 bytes.
static const struct tls_thread no_calls;

// ENTRY_SP is the stack pointer the caller has around the call, at its entry. On x86-64
// the call pushed the return address, and the return popped it.
#if defined(__TARGET_ARCH_x86)
#define ENTRY_SP(ctx) ((__u64)PT_REGS_SP(ctx) + 8)
#else
#define ENTRY_SP(ctx) ((__u64)PT_REGS_SP(ctx))
#endif

// drop_calls forgets the calls whose frames are gone from the stack: a return
// the probe did not see (a longjmp, a run the kernel skipped). The stack grows
// down, so a live outer call is above sp.
static __always_inline void drop_calls(struct tls_thread *t, __u64 sp)
{
    for (int i = 0; i < TLS_MAX_DEPTH; i++) {
        __u64 d = t->depth;
        if (d == 0 || t->call[(d - 1) & (TLS_MAX_DEPTH - 1)].sp >= sp)
            return;
        t->depth = d - 1;
    }
}

// open_call notes an SSL call at its entry. A call it cannot note is counted
// lost: nothing will be read at its return.
static __always_inline void open_call(__u64 sp, __u8 dir, __u8 ex, __u64 ssl, __u64 buf, __s64 num, __u64 count)
{
    __u64 pt = bpf_get_current_pid_tgid();
    struct tls_thread *t = bpf_map_lookup_elem(&tls_threads, &pt);
    if (!t) {
        bpf_map_update_elem(&tls_threads, &pt, &no_calls, BPF_ANY);
        t = bpf_map_lookup_elem(&tls_threads, &pt);
        if (!t) {
            count_lost(dir, dir == TLS_DIR_WRITE && num > 0 ? num : 0);
            return;
        }
    }
    drop_calls(t, sp + 1); // a call at this very sp has returned too
    __u64 d = t->depth;
    if (d > 0 && !ex) {
        struct tls_call *outer = &t->call[(d - 1) & (TLS_MAX_DEPTH - 1)];
        if (outer->ex && outer->ssl == ssl)
            return; // the plain call an _ex call is built on (BoringSSL)
    }
    if (d >= TLS_MAX_DEPTH) {
        count_lost(dir, dir == TLS_DIR_WRITE && num > 0 ? num : 0);
        return;
    }
    struct tls_ssl_sock *s = bpf_map_lookup_elem(&tls_ssl_fd, &ssl);
    struct tls_call *c = &t->call[d & (TLS_MAX_DEPTH - 1)];
    c->sp = sp;
    c->ssl = ssl;
    c->buf = buf;
    c->num = num;
    c->count = count;
    c->fd = s ? s->fd : -1;
    c->dir = dir;
    c->ex = ex;
    c->known = s && s->set;
    c->learned = 0;
    t->depth = d + 1;
}

// moved is how many bytes a call moved, from what it returned. An _ex call
// returns 1 and writes the count. Unreadable, a write moved all it was given;
// a read moved nothing this probe can tell.
static __always_inline __s64 moved(struct tls_call *c, int ret)
{
    if (!c->ex)
        return ret;
    if (ret != 1)
        return 0;
    __u64 n = 0;
    if (!c->count || bpf_probe_read_user(&n, sizeof(n), (const void *)c->count) != 0)
        return c->dir == TLS_DIR_WRITE ? (__s64)c->num : 0;
    return (__s64)n;
}

// close_call ends the call that entered with this stack pointer, and counts
// it. The buffer still holds the plaintext: a write's is the caller's, const,
// and a read's was just filled.
static __always_inline int close_call(__u64 sp, int ret)
{
    __u64 pt = bpf_get_current_pid_tgid();
    struct tls_thread *t = bpf_map_lookup_elem(&tls_threads, &pt);
    if (!t)
        return 0;
    drop_calls(t, sp);
    __u64 d = t->depth;
    if (d == 0) {
        bpf_map_delete_elem(&tls_threads, &pt);
        return 0;
    }
    struct tls_call c = t->call[(d - 1) & (TLS_MAX_DEPTH - 1)];
    if (c.sp != sp)
        return 0; // a plain call inside an _ex call
    if (d == 1)
        bpf_map_delete_elem(&tls_threads, &pt);
    else
        t->depth = d - 1;
    if (c.learned) {
        struct tls_ssl_sock s = {.fd = c.fd};
        bpf_map_update_elem(&tls_ssl_fd, &c.ssl, &s, BPF_ANY);
    }
    emit_payload(c.dir, c.fd, c.buf, moved(&c, ret));
    return 0;
}

// SSL_write(SSL *ssl, const void *buf, int num).
SEC("uprobe/SSL_write")
int BPF_KPROBE(uprobe_ssl_write, void *ssl, void *buf, int num)
{
    if (is_tls_target())
        open_call(ENTRY_SP(ctx), TLS_DIR_WRITE, 0, (__u64)ssl, (__u64)buf, num, 0);
    return 0;
}

SEC("uretprobe/SSL_write")
int BPF_KRETPROBE(uretprobe_ssl_write, int ret)
{
    return close_call(PT_REGS_SP(ctx), ret);
}

// SSL_read(SSL *ssl, void *buf, int num).
SEC("uprobe/SSL_read")
int BPF_KPROBE(uprobe_ssl_read, void *ssl, void *buf, int num)
{
    if (is_tls_target())
        open_call(ENTRY_SP(ctx), TLS_DIR_READ, 0, (__u64)ssl, (__u64)buf, num, 0);
    return 0;
}

SEC("uretprobe/SSL_read")
int BPF_KRETPROBE(uretprobe_ssl_read, int ret)
{
    return close_call(PT_REGS_SP(ctx), ret);
}

// SSL_write_ex(SSL *ssl, const void *buf, size_t num, size_t *written).
SEC("uprobe/SSL_write_ex")
int BPF_KPROBE(uprobe_ssl_write_ex, void *ssl, void *buf, __u64 num, void *written)
{
    if (is_tls_target())
        open_call(ENTRY_SP(ctx), TLS_DIR_WRITE, 1, (__u64)ssl, (__u64)buf, num, (__u64)written);
    return 0;
}

SEC("uretprobe/SSL_write_ex")
int BPF_KRETPROBE(uretprobe_ssl_write_ex, int ret)
{
    return close_call(PT_REGS_SP(ctx), ret);
}

// SSL_read_ex(SSL *ssl, void *buf, size_t num, size_t *readbytes).
SEC("uprobe/SSL_read_ex")
int BPF_KPROBE(uprobe_ssl_read_ex, void *ssl, void *buf, __u64 num, void *readbytes)
{
    if (is_tls_target())
        open_call(ENTRY_SP(ctx), TLS_DIR_READ, 1, (__u64)ssl, (__u64)buf, num, (__u64)readbytes);
    return 0;
}

SEC("uretprobe/SSL_read_ex")
int BPF_KRETPROBE(uretprobe_ssl_read_ex, int ret)
{
    return close_call(PT_REGS_SP(ctx), ret);
}

// raw_syscalls/sys_enter layout: common header (8B), the syscall number and
// its arguments.
struct sys_enter_args {
    unsigned long long _common;
    long id;
    unsigned long args[6];
};

// The socket an SSL call uses (#297): the first stream socket its thread reads
// or writes while the call is open. The number is tested first, since this
// runs for every syscall on the host. A log file is no socket, and a syslog or
// statsd one, written from a callback, is no stream.
SEC("tracepoint/raw_syscalls/sys_enter")
int handle_enter_tls(struct sys_enter_args *ctx)
{
    switch (ctx->id) {
    case __NR_read:
    case __NR_readv:
    case __NR_recvfrom:
    case __NR_recvmsg:
    case __NR_write:
    case __NR_writev:
    case __NR_sendto:
    case __NR_sendmsg:
        break;
    default:
        return 0;
    }
    __u64 pt = bpf_get_current_pid_tgid();
    struct tls_thread *t = bpf_map_lookup_elem(&tls_threads, &pt);
    if (!t)
        return 0;
    __u64 d = t->depth;
    if (d == 0)
        return 0;
    struct tls_call *c = &t->call[(d - 1) & (TLS_MAX_DEPTH - 1)];
    if (c->known)
        return 0;
    __s32 fd = (__s32)ctx->args[0];
    if (fd == c->fd) {
        c->known = 1;
        return 0;
    }
    struct sock___tls *sk = fd_sock(fd);
    if (!sk || BPF_CORE_READ_BITFIELD_PROBED(sk, sk_type) != TLS_SOCK_STREAM)
        return 0;
    c->fd = fd;
    c->known = 1;
    c->learned = 1;
    return 0;
}

// SSL_set_fd(SSL *ssl, int fd): remember the socket fd for connection
// correlation (no SSL-struct offsets needed — purely symbol-based).
SEC("uprobe/SSL_set_fd")
int BPF_KPROBE(uprobe_ssl_set_fd, void *ssl, int fd)
{
    if (!is_tls_target())
        return 0;
    __u64 key = (__u64)(unsigned long)ssl;
    struct tls_ssl_sock v = {.fd = fd, .set = 1};
    bpf_map_update_elem(&tls_ssl_fd, &key, &v, BPF_ANY);
    return 0;
}

// SSL_free(SSL *ssl): the allocator hands the address to the next SSL, which
// may be given a BIO of its own and no fd. Kept, its calls would be credited
// to this one's socket (#216).
SEC("uprobe/SSL_free")
int BPF_KPROBE(uprobe_ssl_free, void *ssl)
{
    if (!is_tls_target())
        return 0;
    __u64 key = (__u64)(unsigned long)ssl;
    bpf_map_delete_elem(&tls_ssl_fd, &key);
    return 0;
}
