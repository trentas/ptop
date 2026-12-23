// SPDX-License-Identifier: GPL-2.0
//
// tls.bpf.c — pre-encryption / post-decryption TLS payload capture (#55), and
// the plaintext --tls-classify counts in ptop without emitting it (#216).
//
// Uprobes the target's TLS library (OpenSSL/BoringSSL libssl) to observe the
// PLAINTEXT around encryption, attached by symbol from the Go loader (see
// internal/bpf/tls.go), exactly like the heap collector uprobes libc:
//   uprobe    SSL_write(ssl, buf, num)        → plaintext is in buf at entry
//   uprobe    SSL_read(ssl, buf, num)         → stash buf; filled at return
//   uretprobe SSL_read(ret)                   → buf now holds `ret` bytes
//   uprobe    SSL_write_ex(ssl, buf, num, *w) → stash; OpenSSL 1.1.1+
//   uretprobe SSL_write_ex(ret)               → *w bytes of buf were written
//   uprobe    SSL_read_ex(ssl, buf, num, *r)  → stash
//   uretprobe SSL_read_ex(ret)                → buf now holds *r bytes
//   uprobe    SSL_set_fd(ssl, fd)             → remember ssl→fd
//   uprobe    SSL_free(ssl)                   → forget it (#216)
//
// The _ex calls are a library's other entry points, not wrappers of the
// plain ones: CPython's ssl module (3.10+) makes no other call, and OpenSSL
// runs both on ssl_{read,write}_internal. BoringSSL builds the _ex calls on
// the plain ones, so a plain call made inside an _ex call on the same thread
// is skipped, or each would count twice.
//
// Each record carries the endpoints of the socket behind the call's fd, read
// from the kernel's socket at the call (#216): the fd from SSL_set_fd. A
// library given a BIO of its own (curl, Node) sets no fd, and the record says
// so.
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
//   tls_ssl_fd        HASH      ssl_ptr → fd (from SSL_set_fd)
//   tls_read_args     HASH      pid_tgid → {ssl, buf} (SSL_read entry→ret)
//   tls_write_ex_args HASH      pid_tgid → SSL_write_ex's args, entry→ret
//   tls_read_ex_args  HASH      pid_tgid → SSL_read_ex's args, entry→ret
//   tls_lost          PERCPU    calls and bytes the ring had no room for
//   tls_events        RINGBUF   per-call payload events → user-space
//   tls_woken         ARRAY     when a record last forced the reader awake

#include <linux/bpf.h>
#include <linux/ptrace.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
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

struct read_args {
    __u64 ssl;
    __u64 buf;
};

// SSL_write_ex(ssl, buf, num, *written) and SSL_read_ex(ssl, buf, num,
// *readbytes): the count is written through the pointer, read at the return.
struct ex_args {
    __u64 ssl;
    __u64 buf;
    __u64 num;
    __u64 count; // the size_t the library writes the count to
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
    __s32 fd;  // owning socket fd (−1 if SSL_set_fd wasn't seen)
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
    __type(value, __s32); // fd
    __uint(max_entries, 4096);
} tls_ssl_fd SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, __u64); // pid_tgid
    __type(value, struct read_args);
    __uint(max_entries, 10240);
} tls_read_args SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, __u64); // pid_tgid
    __type(value, struct ex_args);
    __uint(max_entries, 10240);
} tls_write_ex_args SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, __u64); // pid_tgid
    __type(value, struct ex_args);
    __uint(max_entries, 10240);
} tls_read_ex_args SEC(".maps");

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

struct sock___tls {
    struct sock_common___tls __sk_common;
} __attribute__((preserve_access_index));

static __always_inline int is_tls_target(void)
{
    return pid_is_target(&tls_target_pid);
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
    struct file___ptop *f = fd_file(fd);
    if (!f || file_class(f) != FD_CLASS_SOCKET)
        return;
    struct socket___tls *so = BPF_CORE_READ((struct file___tls *)f, private_data);
    struct sock___tls *sk = so ? BPF_CORE_READ(so, sk) : 0;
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
static __always_inline void emit_payload(__u32 dir, __u64 ssl, __u64 buf, __s64 len)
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
    __s32 *fdp  = bpf_map_lookup_elem(&tls_ssl_fd, &ssl);
    e->fd       = fdp ? *fdp : -1;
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

// SSL_write(SSL *ssl, const void *buf, int num): the plaintext to send is in
// buf at entry. PARM1=ssl, PARM2=buf, PARM3=num.
SEC("uprobe/SSL_write")
int BPF_KPROBE(uprobe_ssl_write, void *ssl, void *buf, int num)
{
    if (!is_tls_target())
        return 0;
    __u64 pt = bpf_get_current_pid_tgid();
    if (bpf_map_lookup_elem(&tls_write_ex_args, &pt))
        return 0; // inside SSL_write_ex, which counts the call (BoringSSL)
    emit_payload(TLS_DIR_WRITE, (__u64)(unsigned long)ssl, (__u64)(unsigned long)buf, num);
    return 0;
}

// SSL_read(SSL *ssl, void *buf, int num): buf is filled by the time SSL_read
// returns, so we stash {ssl, buf} at entry and read it in the uretprobe.
SEC("uprobe/SSL_read")
int BPF_KPROBE(uprobe_ssl_read, void *ssl, void *buf, int num)
{
    if (!is_tls_target())
        return 0;
    __u64 pt = bpf_get_current_pid_tgid();
    if (bpf_map_lookup_elem(&tls_read_ex_args, &pt))
        return 0; // inside SSL_read_ex, which counts the call (BoringSSL)
    struct read_args ra = {
        .ssl = (__u64)(unsigned long)ssl,
        .buf = (__u64)(unsigned long)buf,
    };
    bpf_map_update_elem(&tls_read_args, &pt, &ra, BPF_ANY);
    return 0;
}

SEC("uretprobe/SSL_read")
int BPF_KRETPROBE(uretprobe_ssl_read, int ret)
{
    __u64 pt = bpf_get_current_pid_tgid();
    struct read_args *ra = bpf_map_lookup_elem(&tls_read_args, &pt);
    if (!ra)
        return 0;
    __u64 ssl = ra->ssl;
    __u64 buf = ra->buf;
    bpf_map_delete_elem(&tls_read_args, &pt);
    emit_payload(TLS_DIR_READ, ssl, buf, ret);
    return 0;
}

// stash_ex keeps an _ex call's arguments until its return, where the count
// it wrote says how many bytes the call moved.
static __always_inline void stash_ex(void *map, void *ssl, void *buf, __u64 num, void *count)
{
    __u64 pt = bpf_get_current_pid_tgid();
    struct ex_args a = {
        .ssl = (__u64)(unsigned long)ssl,
        .buf = (__u64)(unsigned long)buf,
        .num = num,
        .count = (__u64)(unsigned long)count,
    };
    bpf_map_update_elem(map, &pt, &a, BPF_ANY);
}

// ex_moved is the count an _ex call wrote, at its return: 1 is success, and
// the count is then where the call put it. Unreadable, a write moved all it
// was given; a read moved nothing this probe can tell.
static __always_inline __s64 ex_moved(struct ex_args *a, int ret, int write)
{
    if (ret != 1)
        return 0;
    __u64 n = 0;
    if (!a->count || bpf_probe_read_user(&n, sizeof(n), (const void *)a->count) != 0)
        return write ? (__s64)a->num : 0;
    return (__s64)n;
}

// SSL_write_ex(SSL *ssl, const void *buf, size_t num, size_t *written).
SEC("uprobe/SSL_write_ex")
int BPF_KPROBE(uprobe_ssl_write_ex, void *ssl, void *buf, __u64 num, void *written)
{
    if (!is_tls_target())
        return 0;
    stash_ex(&tls_write_ex_args, ssl, buf, num, written);
    return 0;
}

SEC("uretprobe/SSL_write_ex")
int BPF_KRETPROBE(uretprobe_ssl_write_ex, int ret)
{
    __u64 pt = bpf_get_current_pid_tgid();
    struct ex_args *p = bpf_map_lookup_elem(&tls_write_ex_args, &pt);
    if (!p)
        return 0;
    struct ex_args a = *p;
    bpf_map_delete_elem(&tls_write_ex_args, &pt);
    emit_payload(TLS_DIR_WRITE, a.ssl, a.buf, ex_moved(&a, ret, 1));
    return 0;
}

// SSL_read_ex(SSL *ssl, void *buf, size_t num, size_t *readbytes).
SEC("uprobe/SSL_read_ex")
int BPF_KPROBE(uprobe_ssl_read_ex, void *ssl, void *buf, __u64 num, void *readbytes)
{
    if (!is_tls_target())
        return 0;
    stash_ex(&tls_read_ex_args, ssl, buf, num, readbytes);
    return 0;
}

SEC("uretprobe/SSL_read_ex")
int BPF_KRETPROBE(uretprobe_ssl_read_ex, int ret)
{
    __u64 pt = bpf_get_current_pid_tgid();
    struct ex_args *p = bpf_map_lookup_elem(&tls_read_ex_args, &pt);
    if (!p)
        return 0;
    struct ex_args a = *p;
    bpf_map_delete_elem(&tls_read_ex_args, &pt);
    emit_payload(TLS_DIR_READ, a.ssl, a.buf, ex_moved(&a, ret, 0));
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
    __s32 v = fd;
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
