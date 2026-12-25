// SPDX-License-Identifier: GPL-2.0
// The places node mode could see DNS from (#237), each reduced to what it must
// do for every event on the host: tell a message on port 53 from the rest, and
// read its 12-byte header. bench/dnshook/run.sh measures them.
#include <linux/bpf.h>
#include <linux/ptrace.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

char LICENSE[] SEC("license") = "GPL";

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 2); // sent, received
    __type(key, __u32);
    __type(value, __u64);
} seen SEC(".maps");

static __always_inline void saw(__u32 dir)
{
    __u64 *n = bpf_map_lookup_elem(&seen, &dir);
    if (n)
        ++*n;
}

static __always_inline int packet(struct __sk_buff *skb, __u32 dir)
{
    __u8 vihl, proto;
    __u32 off;
    if (skb->protocol == bpf_htons(0x0800)) {
        if (bpf_skb_load_bytes(skb, 0, &vihl, 1) || bpf_skb_load_bytes(skb, 9, &proto, 1))
            return 1;
        off = (vihl & 15) * 4;
    } else {
        if (bpf_skb_load_bytes(skb, 6, &proto, 1))
            return 1;
        off = 40;
    }
    __be16 ports[2];
    if ((proto != 17 && proto != 6) || bpf_skb_load_bytes(skb, off, ports, 4))
        return 1;
    if (ports[dir ? 0 : 1] != bpf_htons(53))
        return 1;
    __u8 h[12];
    if (proto == 17 && bpf_skb_load_bytes(skb, off + 8, h, 12) == 0)
        saw(dir);
    return 1;
}

SEC("cgroup_skb/egress") int skb_out(struct __sk_buff *skb) { return packet(skb, 0); }
SEC("cgroup_skb/ingress") int skb_in(struct __sk_buff *skb) { return packet(skb, 1); }

struct sock_common___h { __be16 skc_dport; } __attribute__((preserve_access_index));
struct sock___h { struct sock_common___h __sk_common; } __attribute__((preserve_access_index));
struct iov_iter___h { void *ubuf; } __attribute__((preserve_access_index)); // 6.0+: this is a bench
struct msghdr___h { void *msg_name; struct iov_iter___h msg_iter; } __attribute__((preserve_access_index));

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 10240);
    __type(key, __u64);
    __type(value, __u64); // the buffer
} calls SEC(".maps");

static __always_inline int udp_send(struct sock___h *sk, struct msghdr___h *m)
{
    __be16 port = BPF_CORE_READ(sk, __sk_common.skc_dport);
    void *name = BPF_CORE_READ(m, msg_name);
    if (name)
        bpf_probe_read_kernel(&port, 2, name + 2);
    if (port != bpf_htons(53))
        return 0;
    __u8 h[12];
    if (bpf_probe_read_user(h, 12, BPF_CORE_READ(m, msg_iter.ubuf)) == 0)
        saw(0);
    return 0;
}

static __always_inline int udp_recv(struct sock___h *sk, struct msghdr___h *m)
{
    // A socket that is connected elsewhere stops here. One that is not
    // connected would be looked up in a map of those that have asked.
    if (BPF_CORE_READ(sk, __sk_common.skc_dport) != bpf_htons(53))
        return 0;
    __u64 id = bpf_get_current_pid_tgid(), buf = (__u64)BPF_CORE_READ(m, msg_iter.ubuf);
    bpf_map_update_elem(&calls, &id, &buf, BPF_ANY);
    return 0;
}

SEC("kprobe/udp_sendmsg") int BPF_KPROBE(k_send, struct sock___h *sk, struct msghdr___h *m) { return udp_send(sk, m); }
SEC("kprobe/udp_recvmsg") int BPF_KPROBE(k_recv, struct sock___h *sk, struct msghdr___h *m) { return udp_recv(sk, m); }
SEC("fentry/udp_sendmsg") int BPF_PROG(f_send, struct sock___h *sk, struct msghdr___h *m) { return udp_send(sk, m); }
// ctx is the function's arguments and then what it returned.
const volatile __u32 recv_args = 4;
SEC("fexit/udp_recvmsg") int f_got(__u64 *ctx)
{
    struct sock___h *sk = (void *)ctx[0];
    struct msghdr___h *m = (void *)ctx[1];
    if (BPF_CORE_READ(sk, __sk_common.skc_dport) != bpf_htons(53))
        return 0;
    int ret = recv_args == 4 ? ctx[4] : recv_args == 5 ? ctx[5] : ctx[6];
    __u8 h[12];
    if (ret >= 12 && bpf_probe_read_user(h, 12, BPF_CORE_READ(m, msg_iter.ubuf)) == 0)
        saw(1);
    return 0;
}

SEC("kretprobe/udp_recvmsg") int BPF_KRETPROBE(k_got, int ret)
{
    __u64 id = bpf_get_current_pid_tgid();
    __u64 *buf = bpf_map_lookup_elem(&calls, &id);
    if (!buf)
        return 0;
    __u8 h[12];
    if (ret >= 12 && bpf_probe_read_user(h, 12, (void *)*buf) == 0)
        saw(1);
    bpf_map_delete_elem(&calls, &id);
    return 0;
}

// A test of the syscall's number and no more: the least it can cost.
SEC("raw_tp/sys_enter") int s_in(struct bpf_raw_tracepoint_args *ctx)
{
    long id = ctx->args[1];
    if (id == 206 || id == 207)
        saw(0);
    return 0;
}
SEC("raw_tp/sys_exit") int s_out(struct bpf_raw_tracepoint_args *ctx) { return 0; }
