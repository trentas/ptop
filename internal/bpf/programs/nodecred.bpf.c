// SPDX-License-Identifier: GPL-2.0
// nodecred.bpf.c — which process fetched a cloud identity's credentials, for node mode (#225).
//
//   fentry/tcp_sendmsg    a request to a metadata address: its method and path
//   fexit/path_openat     a token or credential file was opened to be read
//
// What is never read: an answer, which is the credential. There is no hook on the receive side.
// Nor is a header, which can carry a token: the request line is read a byte at a time, and the
// reading ends at its first '?', space or end of line, so no byte past the path is touched.
//
// There is no target here, so the address is the filter: every read of user memory is behind a
// hit in cred_addrs, which ptop fills with the providers' own (internal/bpf/nodecred_set.go) and
// the helper guard checks (#211). A file is told by the kernel's own names of it, and of the
// directories it is in, with no user memory read: a path that is relative, or goes by a link, is
// the same file.

#include <linux/bpf.h>
#include <linux/ptrace.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "msgbuf.bpf.h"

char LICENSE[] SEC("license") = "GPL";

#define AF_INET   2
#define AF_INET6  10
#define HTTP_PORT bpf_htons(80)
#define FMODE_READ___ptop 1

#define PATH_BYTES 192
#define NAME_BYTES 44
#define MOST_STEPS 14 // names, and mounts crossed, from a file up

// How the reading of a path ended.
#define PATH_WHOLE  0
#define PATH_CUT    1 // longer than PATH_BYTES, or the rest was in another buffer
#define PATH_UNREAD 2

#define METHOD_GET  1
#define METHOD_PUT  2
#define METHOD_POST 3
#define METHOD_HEAD 4

// These are mirrored in internal/bpf/nodecred_spec.go.
struct cred_addr {
    __u8   addr[16]; // IPv4 mapped
    __be16 port;
    __u16  _pad;
};
struct request_key {
    __u64 slot;
    __u64 cgroup;
    __u32 netns;
    __u32 to; // cred_addrs' value
    char  comm[16];
    __u8  method, end;
    __u8  _pad[6];
    char  path[PATH_BYTES]; // zeros unless it is whole
};
struct open_key {
    __u64 slot;
    __u64 cgroup;
    __u32 netns;
    __u32 file; // cred_names' value
    char  comm[16];
};
struct seen {
    __u64 count;
    __u64 first, last; // CLOCK_BOOTTIME
};
struct name_key {
    __u32 state; // 0: the file's own name. Else, what the names up to here came to.
    char  name[NAME_BYTES];
};
struct name_step {
    __u32 state; // of the directory's name
    __u32 file;  // 0: more names to go
};
struct lost {
    __u64 requests, opens;
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} cred_cfg SEC(".maps"); // the slot

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 32);
    __type(key, struct cred_addr);
    __type(value, __u32);
} cred_addrs SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 128);
    __type(key, struct name_key);
    __type(value, struct name_step);
} cred_names SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, struct request_key);
    __type(value, struct seen);
} cred_requests SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, struct open_key);
    __type(value, struct seen);
} cred_opens SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct lost);
} cred_lost SEC(".maps");

struct ns_common___cred { unsigned int inum; } __attribute__((preserve_access_index));
struct net___cred { struct ns_common___cred ns; } __attribute__((preserve_access_index));
struct possible_net_t___cred { struct net___cred *net; } __attribute__((preserve_access_index));
struct in6_addr___cred { __u8 b[16]; };
struct sock_common___cred {
    __be32 skc_daddr;
    __be16 skc_dport;
    unsigned short skc_family;
    struct possible_net_t___cred skc_net;
    struct in6_addr___cred skc_v6_daddr;
} __attribute__((preserve_access_index));
struct sock___cred { struct sock_common___cred __sk_common; } __attribute__((preserve_access_index));

struct nsproxy___cred { struct net___cred *net_ns; } __attribute__((preserve_access_index));
struct task_struct___cred { struct nsproxy___cred *nsproxy; } __attribute__((preserve_access_index));

struct qstr___cred { const unsigned char *name; } __attribute__((preserve_access_index));
struct dentry___cred {
    struct dentry___cred *d_parent;
    struct qstr___cred d_name;
} __attribute__((preserve_access_index));
struct vfsmount___cred { struct dentry___cred *mnt_root; } __attribute__((preserve_access_index));
struct mount___cred {
    struct mount___cred *mnt_parent;
    struct dentry___cred *mnt_mountpoint;
    struct vfsmount___cred mnt;
} __attribute__((preserve_access_index));
struct path___cred {
    struct vfsmount___cred *mnt;
    struct dentry___cred *dentry;
} __attribute__((preserve_access_index));
struct file___cred {
    unsigned int f_mode;
    struct path___cred f_path;
} __attribute__((preserve_access_index));

static __always_inline __u64 slot(void)
{
    __u32 zero = 0;
    __u64 *s = bpf_map_lookup_elem(&cred_cfg, &zero);
    return s ? *s : 0;
}

static __always_inline struct lost *losses(void)
{
    __u32 zero = 0;
    return bpf_map_lookup_elem(&cred_lost, &zero);
}

// count adds one to a row, which it makes if there is none. 0: there was no room.
static __always_inline int count(void *map, const void *key)
{
    __u64 now = bpf_ktime_get_boot_ns();
    struct seen *s = bpf_map_lookup_elem(map, key);
    if (!s) {
        struct seen new = {.first = now, .last = now};
        bpf_map_update_elem(map, key, &new, BPF_NOEXIST); // another CPU may have made it
        s = bpf_map_lookup_elem(map, key);
        if (!s)
            return 0;
    }
    __sync_fetch_and_add(&s->count, 1);
    s->last = now;
    return 1;
}

SEC("fentry/tcp_sendmsg")
int BPF_PROG(handle_node_cred_send, const struct sock___cred *sk, const struct msghdr___ptop *msg)
{
    // Nearly every send ends here.
    if (sk->__sk_common.skc_dport != HTTP_PORT)
        return 0;
    struct cred_addr a = {.port = HTTP_PORT};
    if (sk->__sk_common.skc_family == AF_INET) {
        __be32 v4 = sk->__sk_common.skc_daddr;
        a.addr[10] = a.addr[11] = 0xff;
        __builtin_memcpy(&a.addr[12], &v4, 4);
    } else if (sk->__sk_common.skc_family == AF_INET6 && bpf_core_field_exists(sk->__sk_common.skc_v6_daddr)) {
        BPF_CORE_READ_INTO(&a.addr, sk, __sk_common.skc_v6_daddr);
    } else {
        return 0;
    }
    __u32 *to = bpf_map_lookup_elem(&cred_addrs, &a);
    if (!to)
        return 0;

    struct request_key k = {};
    __u64 src = 0, n = buffer(msg, 0, &src);
    char m[4] = {}, c = 0;
    __u32 skip = 4;

    if (n < 4)
        return 0; // a piece of something: no method is that short
#pragma clang loop unroll(full)
    for (int i = 0; i < 4; i++) {
        if (bpf_probe_read_user(&m[i], 1, (void *)(src + i)) != 0) {
            k.end = PATH_UNREAD;
            break;
        }
        // A body, or headers sent apart: nothing more of it is read.
        if (m[i] != "GET "[i] && m[i] != "PUT "[i] && m[i] != "POST"[i] && m[i] != "HEAD"[i])
            return 0;
    }
    if (k.end == PATH_WHOLE) {
        if (m[0] == 'G' && m[1] == 'E' && m[2] == 'T' && m[3] == ' ')
            k.method = METHOD_GET;
        else if (m[0] == 'P' && m[1] == 'U' && m[2] == 'T' && m[3] == ' ')
            k.method = METHOD_PUT;
        else if (m[0] == 'P' && m[1] == 'O' && m[2] == 'S' && m[3] == 'T')
            k.method = METHOD_POST;
        else if (m[0] == 'H' && m[1] == 'E' && m[2] == 'A' && m[3] == 'D')
            k.method = METHOD_HEAD;
        else
            return 0;
        if (k.method >= METHOD_POST) {
            if (n < 5 || bpf_probe_read_user(&c, 1, (void *)(src + 4)) != 0 || c != ' ')
                return 0;
            skip = 5;
        }
        k.end = PATH_CUT;
        for (__u32 i = 0; i < PATH_BYTES; i++) {
            if (skip + i >= n)
                break;
            if (bpf_probe_read_user(&c, 1, (void *)(src + skip + i)) != 0) {
                k.end = PATH_UNREAD;
                break;
            }
            // The query is not read: it can name what is asked for, and more.
            if (c == ' ' || c == '?' || c == '\r' || c == '\n') {
                k.end = PATH_WHOLE;
                break;
            }
            k.path[i] = c;
        }
    }
    if (k.end != PATH_WHOLE)
        __builtin_memset(k.path, 0, sizeof(k.path)); // a part of one says nothing
    k.slot = slot();
    k.cgroup = bpf_get_current_cgroup_id();
    k.netns = BPF_CORE_READ(sk, __sk_common.skc_net.net, ns.inum);
    k.to = *to;
    bpf_get_current_comm(k.comm, sizeof(k.comm));
    if (!count(&cred_requests, &k)) {
        struct lost *l = losses();
        if (l)
            l->requests++;
    }
    return 0;
}

SEC("fexit/path_openat")
int BPF_PROG(handle_node_cred_open, void *nd, void *op, unsigned int flags, long ret)
{
    if (ret == 0 || (unsigned long)ret >= (unsigned long)-4095L)
        return 0;
    const struct file___cred *f = (const void *)ret;
    if (!(BPF_CORE_READ(f, f_mode) & FMODE_READ___ptop))
        return 0; // who writes the tokens
    const struct vfsmount___cred *mnt = BPF_CORE_READ(f, f_path.mnt);
    const struct dentry___cred *d = BPF_CORE_READ(f, f_path.dentry);
    struct name_key at;
    __u32 state = 0, file = 0;

    for (int i = 0; i < MOST_STEPS; i++) {
        if (d == BPF_CORE_READ(mnt, mnt_root)) {
            // Its name is the one of where it is mounted.
            const struct mount___cred *m = (const void *)mnt - bpf_core_field_offset(struct mount___cred, mnt);
            const struct mount___cred *up = BPF_CORE_READ(m, mnt_parent);
            if (up == m || !up)
                return 0;
            d = BPF_CORE_READ(m, mnt_mountpoint);
            mnt = (const void *)up + bpf_core_field_offset(struct mount___cred, mnt);
            continue;
        }
        __builtin_memset(&at, 0, sizeof(at));
        at.state = state;
        if (bpf_probe_read_kernel_str(at.name, sizeof(at.name), BPF_CORE_READ(d, d_name.name)) <= 0)
            return 0;
        // kubelet's volumes: token is a link to ..data/token, and that to one in a
        // directory named ..<when>.
        if (state == 0 || at.name[0] != '.' || at.name[1] != '.') {
            struct name_step *s = bpf_map_lookup_elem(&cred_names, &at);
            if (!s)
                return 0; // nearly every open ends here, at its first name
            state = s->state;
            file = s->file;
            if (file)
                break;
        }
        d = BPF_CORE_READ(d, d_parent);
    }
    if (!file)
        return 0;
    struct task_struct___cred *task = (void *)bpf_get_current_task();
    struct open_key k = {
        .slot = slot(),
        .cgroup = bpf_get_current_cgroup_id(),
        .netns = BPF_CORE_READ(task, nsproxy, net_ns, ns.inum),
        .file = file,
    };
    bpf_get_current_comm(k.comm, sizeof(k.comm));
    if (!count(&cred_opens, &k)) {
        struct lost *l = losses();
        if (l)
            l->opens++;
    }
    return 0;
}
