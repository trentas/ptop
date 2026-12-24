// SPDX-License-Identifier: GPL-2.0
//
// resolver.bpf.c — the names a process asked its resolver for, and the
// addresses it was given (#217).
//
// dns.bpf.c reads the answers on port 53. A name out of /etc/hosts, of DNS over
// TLS or HTTPS, of nscd or systemd-resolved's own socket, or of a cache is in
// none of them. Two places have the name and the address together, whatever is
// behind them:
//
//   getaddrinfo, of glibc and musl. The list it returns is read at its return,
//   before the caller can free it. struct addrinfo has one layout in both.
//
//   net.(*sysDialer).dialSingle, of a Go program: the address about to be
//   connected to, and the "host:port" that was dialled. An ENTRY uprobe: a
//   uretprobe on Go code breaks the runtime's stack walks (#154), and Go's
//   resolver only has its addresses at a return. An address a program resolved
//   and dialled itself, by its number, has no name here.
//
// Maps:
//   resolver_target_pid  ARRAY[1]      struct target_filter
//   resolver_calls       LRU_HASH      thread → its getaddrinfo in flight. LRU:
//                                      a thread killed inside one never returns
//   resolver_events      RINGBUF       struct resolver_event
//   resolver_counters    PERCPU_ARRAY  struct resolver_counters

#include <linux/bpf.h>
#include <linux/ptrace.h>
#include <linux/types.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "target.bpf.h"

char LICENSE[] SEC("license") = "GPL";

#define RESOLVER_NAME 272 // a name is 253 characters at most, and a port six
#define RESOLVER_NODES 48 // of the list: three to an address with no socktype asked for

#define KIND_LOOKUP 0
#define KIND_DIAL 1

#define AF_INET_ 2
#define AF_INET6_ 10

struct resolver_event {
    __u64 ts;   // a lookup's return; a dial's start
    __u64 took; // a lookup's
    __u32 tgid;
    __u32 tid;
    __s32 rc;       // getaddrinfo's: 0, or an EAI_ code
    __s16 name_len; // -1: it could not be read
    __u8 kind;
    __u8 nodes; // how many of the list are below
    __u8 more;  // the list goes on, or could not be read to its end
    __u8 pad[7];
    __u8 has[RESOLVER_NODES]; // addr[i] is one
    __u8 addr[RESOLVER_NODES][16]; // an IPv4 one is mapped
    char name[RESOLVER_NAME];
};

struct resolver_call {
    __u64 ts;
    __u64 node; // const char *
    __u64 res;  // struct addrinfo **
    __u32 tgid;
    __u32 tid;
};

struct resolver_counters {
    __u64 ring_lost;
    __u64 dial_unknown; // dials whose dialer is not laid out as the loader said
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, struct target_filter);
    __uint(max_entries, 1);
} resolver_target_pid SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, __u64);
    __type(value, struct resolver_call);
    __uint(max_entries, 8192);
} resolver_calls SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 20);
} resolver_events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, __u32);
    __type(value, struct resolver_counters);
    __uint(max_entries, 1);
} resolver_counters SEC(".maps");

// Where net.sysDialer keeps its network string, after the Dialer it embeds: the
// loader takes it from the target's Go version.
const volatile __u64 go_network_at = 144;

// A record wakes the reader only past this many bytes of the ring (#216).
const volatile __u64 wake_bytes = 1 << 18;

static __always_inline void count_lost(int unknown)
{
    __u32 zero = 0;
    struct resolver_counters *c = bpf_map_lookup_elem(&resolver_counters, &zero);
    if (!c)
        return;
    if (unknown)
        c->dial_unknown++;
    else
        c->ring_lost++;
}

static __always_inline void submit(struct resolver_event *e)
{
    __u64 held = bpf_ringbuf_query(&resolver_events, BPF_RB_AVAIL_DATA);
    bpf_ringbuf_submit(e, held >= wake_bytes ? BPF_RB_FORCE_WAKEUP : BPF_RB_NO_WAKEUP);
}

SEC("uprobe/getaddrinfo")
int uprobe_getaddrinfo(struct pt_regs *ctx)
{
    struct bpf_pidns_info ns = {};
    if (!pid_target_ns(&resolver_target_pid, &ns))
        return 0;
    struct resolver_call c = {
        .ts = bpf_ktime_get_ns(),
        .node = PT_REGS_PARM1(ctx),
        .res = PT_REGS_PARM4(ctx),
        .tgid = ns.tgid,
        .tid = ns.pid,
    };
    if (!c.node) // the wildcard address, or the loopback: no name was asked for
        return 0;
    __u64 id = bpf_get_current_pid_tgid();
    bpf_map_update_elem(&resolver_calls, &id, &c, BPF_ANY);
    return 0;
}

// struct addrinfo, on a 64-bit libc.
struct addrinfo_ptop {
    __s32 flags, family, socktype, protocol;
    __u32 addrlen, pad;
    __u64 addr, canonname, next;
};

SEC("uretprobe/getaddrinfo")
int uretprobe_getaddrinfo(struct pt_regs *ctx)
{
    __u64 id = bpf_get_current_pid_tgid();
    struct resolver_call *c = bpf_map_lookup_elem(&resolver_calls, &id);
    if (!c)
        return 0;
    struct resolver_event *e = bpf_ringbuf_reserve(&resolver_events, sizeof(*e), 0);
    if (!e) {
        count_lost(0);
        goto out;
    }
    e->ts = bpf_ktime_get_ns();
    e->took = e->ts - c->ts;
    e->tgid = c->tgid;
    e->tid = c->tid;
    e->rc = (__s32)PT_REGS_RC(ctx);
    e->kind = KIND_LOOKUP;
    e->nodes = 0;
    e->more = 0;
    __builtin_memset(e->pad, 0, sizeof(e->pad));
    long n = bpf_probe_read_user_str(e->name, sizeof(e->name), (void *)c->node);
    e->name_len = n > 0 ? n - 1 : -1;
    __builtin_memset(e->has, 0, sizeof(e->has));

    __u64 at = 0;
    if (e->rc == 0 && bpf_probe_read_user(&at, sizeof(at), (void *)c->res) != 0)
        e->more = 1;
#pragma unroll
    for (int i = 0; i < RESOLVER_NODES; i++) {
        struct addrinfo_ptop ai;
        if (!at)
            break;
        if (bpf_probe_read_user(&ai, sizeof(ai), (void *)at) != 0) {
            e->more = 1;
            at = 0;
            break;
        }
        e->nodes = i + 1;
        if (ai.family == AF_INET_) {
            *(__u64 *)&e->addr[i][0] = 0;
            *(__u32 *)&e->addr[i][8] = 0xffff0000; // little-endian: ::ffff:0:0/96
            e->has[i] = bpf_probe_read_user(&e->addr[i][12], 4, (void *)(ai.addr + 4)) == 0;
        } else if (ai.family == AF_INET6_) {
            e->has[i] = bpf_probe_read_user(&e->addr[i][0], 16, (void *)(ai.addr + 8)) == 0;
        }
        at = ai.next;
    }
    if (at)
        e->more = 1;
    submit(e);
out:
    bpf_map_delete_elem(&resolver_calls, &id);
    return 0;
}

// Go's own calling convention: the first integer registers, which are not the C
// ones on amd64 (see goalloc.bpf.c).
#if defined(__TARGET_ARCH_x86)
#define GO_ARG0(ctx) ((ctx)->rax)
#define GO_ARG4(ctx) ((ctx)->rsi)
#elif defined(__TARGET_ARCH_arm64)
#define GO_ARG0(ctx) (((const volatile struct user_pt_regs *)(ctx))->regs[0])
#define GO_ARG4(ctx) (((const volatile struct user_pt_regs *)(ctx))->regs[4])
#endif

struct go_string {
    __u64 ptr, len;
};

// func (sd *sysDialer) dialSingle(ctx context.Context, ra Addr): sd, the two
// words of ctx, the type and the value of ra. net.TCPAddr and net.UDPAddr both
// begin with their IP, a slice.
SEC("uprobe/go_dial_single")
int uprobe_go_dial_single(struct pt_regs *ctx)
{
    struct bpf_pidns_info ns = {};
    if (!pid_target_ns(&resolver_target_pid, &ns))
        return 0;
    __u64 sd = GO_ARG0(ctx), ra = GO_ARG4(ctx);
    struct go_string s[2] = {}, ip = {}; // the network, the address
    char net[4] = {};
    if (bpf_probe_read_user(s, sizeof(s), (void *)(sd + go_network_at)) != 0 || s[0].len < 2 || s[0].len > 10 ||
        bpf_probe_read_user(net, 2, (void *)s[0].ptr) != 0) {
        count_lost(1);
        return 0;
    }
    if (net[0] == 'i' && net[1] == 'p')
        return 0;
    if (net[0] == 'u' && net[1] == 'n') // unix, unixgram, unixpacket
        return 0;
    if (!(net[0] == 't' && net[1] == 'c') && !(net[0] == 'u' && net[1] == 'd')) {
        count_lost(1);
        return 0;
    }
    if (!ra || bpf_probe_read_user(&ip, sizeof(ip), (void *)ra) != 0 || (ip.len != 4 && ip.len != 16))
        return 0; // ":80": no host, and no address yet
    __u64 len = s[1].len;
    if (len == 0 || len >= RESOLVER_NAME)
        return 0;

    struct resolver_event *e = bpf_ringbuf_reserve(&resolver_events, sizeof(*e), 0);
    if (!e) {
        count_lost(0);
        return 0;
    }
    e->ts = bpf_ktime_get_ns();
    e->took = 0;
    e->tgid = ns.tgid;
    e->tid = ns.pid;
    e->rc = 0;
    e->kind = KIND_DIAL;
    e->nodes = 1;
    e->more = 0;
    __builtin_memset(e->pad, 0, sizeof(e->pad));
    __builtin_memset(e->has, 0, sizeof(e->has));
    if (ip.len == 4) {
        *(__u64 *)&e->addr[0][0] = 0;
        *(__u32 *)&e->addr[0][8] = 0xffff0000;
        e->has[0] = bpf_probe_read_user(&e->addr[0][12], 4, (void *)ip.ptr) == 0;
    } else {
        e->has[0] = bpf_probe_read_user(&e->addr[0][0], 16, (void *)ip.ptr) == 0;
    }
    asm volatile("" : "+r"(len)); // the verifier has to see the bound it is read by
    if (len >= RESOLVER_NAME)
        len = RESOLVER_NAME - 1;
    e->name_len = bpf_probe_read_user(e->name, len, (void *)s[1].ptr) == 0 ? (__s16)len : -1;
    submit(e);
    return 0;
}
