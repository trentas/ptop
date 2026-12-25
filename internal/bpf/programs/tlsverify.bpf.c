// SPDX-License-Identifier: GPL-2.0
//
// tlsverify.bpf.c — whether a TLS client verifies the server's certificate, and
// from where its handshake is begun (#215).
//
// Nothing of it is on the wire: a client that takes any certificate sends what a
// careful one sends. The library knows. Its setting is read when a handshake
// begins, not when it was set: a service sets it at its start, long before ptop
// attaches.
//
//   SSL_do_handshake, of OpenSSL: SSL_connect goes through it. The setting is two
//   fields of the SSL, and where they are the loader reads out of the library's
//   own accessors. A handshake that SSL_write or SSL_read makes by themselves,
//   after SSL_set_connect_state, does not go through it.
//
//   crypto/tls.(*Conn).clientHandshake, of a Go program: an ENTRY uprobe, as on
//   any Go code (#154). The setting is in the Conn's Config.
//
// tlsmeta.bpf.c finds the socket, at the ClientHello's send. A handshake through
// memory (a memory BIO) has none on the thread that makes it: it is reported at
// its end, with no peer.
//
// Maps, besides tlsverify.bpf.h's and tlsmeta.bpf.h's:
//   tv_target_pid  ARRAY[1]  struct target_filter
//   the stack copies (stackcopy.bpf.h)

#include <linux/bpf.h>
#include <linux/ptrace.h>
#include <linux/types.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "target.bpf.h"
#include "tlsmeta.bpf.h"
#include "tlsverify.bpf.h"
#include "stackcopy.bpf.h"

char LICENSE[] SEC("license") = "GPL";

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, struct target_filter);
    __uint(max_entries, 1);
} tv_target_pid SEC(".maps");

// Where the SSL keeps its verify mode, an int; its callback is 8 bytes on. From
// the library's own code (internal/bpf/openssl.go).
const volatile __u64 ssl_verify_at = 0;
// Where it says that it is a server's; 0: not known.
const volatile __u64 ssl_server_at = 0;
// The SSL begins with its type, and any but 0 is a QUIC object: from 3.2 on.
const volatile __u32 ssl_typed = 0;

// Where a Conn keeps its *Config, and its QUIC state (0: it has none), by the
// program's Go version.
const volatile __u64 go_config_at = 80;
const volatile __u64 go_quic_at = 32;

#define SSL_VERIFY_PEER 1

// Of crypto/tls.Config, the same from Go 1.15 on.
#define GO_VERIFY_PEER 80 // VerifyPeerCertificate, then VerifyConnection
#define GO_INSECURE    160

// A thread begins one handshake at a time, and each outlasts a tick.
static __always_inline __u64 new_id(void)
{
    return ((bpf_get_current_pid_tgid() << 42) | (bpf_ktime_get_ns() & ((1ULL << 42) - 1))) ?: 1;
}

// copy_stack takes the stack of a handshake that is worth naming.
static __always_inline __u64 copy_stack(struct pt_regs *ctx)
{
    struct stackcopy_state *st = stackcopy_begin();
    if (!st)
        return 0;
    __u32 p = stackcopy_draw(st, 0);
    return p ? stackcopy_take(st, ctx, p, 0, -1) : 0;
}

struct tv_record {
    struct tm_head h;
    struct tv_info info;
};

static __always_inline void report(__u8 kind, struct tv_info *info)
{
    struct tv_record r = {};
    r.h.ts_ns = bpf_ktime_get_ns();
    r.h.tgid = bpf_get_current_pid_tgid() >> 32;
    r.h.kind = kind;
    r.h.len = sizeof(r.info);
    r.info = *info;
    // tlsmeta's reader polls the ring: a record wakes nobody.
    if (bpf_ringbuf_output(&tm_events, &r, sizeof(r), BPF_RB_NO_WAKEUP) == 0)
        return;
    __u32 zero = 0;
    struct tm_counts *n = bpf_map_lookup_elem(&tm_counters, &zero);
    if (n)
        n->ring_lost++;
}

SEC("uprobe/SSL_do_handshake")
int uprobe_ssl_do_handshake(struct pt_regs *ctx)
{
    if (!pid_is_target(&tv_target_pid))
        return 0;
    __u64 ssl = PT_REGS_PARM1(ctx);
    struct {
        __u32 mode, pad;
        __u64 callback;
    } v = {};
    __u32 type = 0, server = 0;
    if (!ssl || !ssl_verify_at)
        return 0;
    if (ssl_typed && (bpf_probe_read_user(&type, sizeof(type), (void *)ssl) != 0 || type != 0))
        return 0;
    if (ssl_server_at && bpf_probe_read_user(&server, sizeof(server), (void *)(ssl + ssl_server_at)) == 0 && server == 1)
        return 0;
    if (bpf_probe_read_user(&v, sizeof(v), (void *)(ssl + ssl_verify_at)) != 0)
        return 0;
    struct tv_call c = {};
    c.ssl = ssl;
    c.info.lib = TV_OPENSSL;
    c.info.checks = !!(v.mode & SSL_VERIFY_PEER);
    // With no SSL_VERIFY_PEER the library goes on whatever the callback answers.
    // CPython sets one on every context, one that verifies or not.
    c.info.custom = c.info.checks && v.callback;
    struct tv_ssl *x = bpf_map_lookup_elem(&tv_ssls, &ssl);
    if (x && !x->done) {
        // The same handshake, called again: its socket was not ready.
        c.info.id = x->id;
        c.info.copy = x->copy;
    } else {
        struct tv_ssl fresh = {};
        fresh.id = c.info.id = new_id();
        if (!c.info.checks || c.info.custom)
            fresh.copy = c.info.copy = copy_stack(ctx);
        bpf_map_update_elem(&tv_ssls, &ssl, &fresh, BPF_ANY);
    }
    __u64 id = bpf_get_current_pid_tgid();
    bpf_map_update_elem(&tv_threads, &id, &c, BPF_ANY);
    return 0;
}

SEC("uretprobe/SSL_do_handshake")
int uretprobe_ssl_do_handshake(struct pt_regs *ctx)
{
    __u64 id = bpf_get_current_pid_tgid();
    struct tv_call *p = bpf_map_lookup_elem(&tv_threads, &id);
    if (!p)
        return 0;
    struct tv_call c = *p;
    bpf_map_delete_elem(&tv_threads, &id);
    struct tv_ssl *x = bpf_map_lookup_elem(&tv_ssls, &c.ssl);
    if (!x)
        return 0;
    if ((__s32)PT_REGS_RC(ctx) != 1) {
        // Through memory it would be reported, and a server's must not be.
        x->waited = ssl_server_at != 0;
        return 0;
    }
    // One that took a single call and touched no socket was over before it.
    if (!x->linked && x->waited && !x->done)
        report(TM_VERIFY, &c.info);
    x->done = 1;
    return 0;
}

SEC("uprobe/SSL_get_verify_result")
int uprobe_ssl_get_verify_result(struct pt_regs *ctx)
{
    __u64 ssl = PT_REGS_PARM1(ctx);
    struct tv_ssl *x = bpf_map_lookup_elem(&tv_ssls, &ssl);
    if (!x || x->asked)
        return 0;
    x->asked = 1;
    struct tv_info info = {};
    info.id = x->id;
    info.lib = TV_OPENSSL;
    report(TM_RESULT, &info);
    return 0;
}

SEC("uprobe/SSL_free")
int uprobe_ssl_free(struct pt_regs *ctx)
{
    __u64 ssl = PT_REGS_PARM1(ctx);
    // The next SSL at this address is another.
    bpf_map_delete_elem(&tv_ssls, &ssl);
    return 0;
}

// Go's own calling convention, and the register it keeps the goroutine in.
#if defined(__TARGET_ARCH_x86)
#define GO_ARG0(ctx) ((ctx)->rax)
#define GO_G(ctx)    ((ctx)->r14)
#elif defined(__TARGET_ARCH_arm64)
#define GO_ARG0(ctx) (((const volatile struct user_pt_regs *)(ctx))->regs[0])
#define GO_G(ctx)    (((const volatile struct user_pt_regs *)(ctx))->regs[28])
#endif

SEC("uprobe/go_client_handshake")
int uprobe_go_client_handshake(struct pt_regs *ctx)
{
    if (!pid_is_target(&tv_target_pid))
        return 0;
    __u64 conn = GO_ARG0(ctx), g = GO_G(ctx), quic = 0, config = 0;
    if (!conn || !g)
        return 0;
    if (go_quic_at && (bpf_probe_read_user(&quic, sizeof(quic), (void *)(conn + go_quic_at)) != 0 || quic))
        return 0;
    if (bpf_probe_read_user(&config, sizeof(config), (void *)(conn + go_config_at)) != 0)
        return 0;
    struct tv_call c = {};
    c.info.id = new_id();
    c.info.lib = TV_GO;
    c.info.checks = 1;
    if (config) { // nil is the default one, which verifies
        __u64 own[2] = {};
        __u8 insecure = 0;
        if (bpf_probe_read_user(own, sizeof(own), (void *)(config + GO_VERIFY_PEER)) != 0 ||
            bpf_probe_read_user(&insecure, sizeof(insecure), (void *)(config + GO_INSECURE)) != 0 || insecure > 1)
            return 0;
        c.info.checks = !insecure;
        c.info.custom = own[0] || own[1];
    }
    if (!c.info.checks || c.info.custom)
        c.info.copy = copy_stack(ctx);
    bpf_map_update_elem(&tv_goroutines, &g, &c, BPF_ANY);
    return 0;
}
