// SPDX-License-Identifier: GPL-2.0
//
// inotify.bpf.c — who holds inotify instances, and the kernel's counts against its
// two ceilings (#231).
//
// The kernel counts a user's instances and watches in struct ucounts, one for each
// user of each user namespace, and shows neither count anywhere. A task_file
// iterator walks the descriptors of every task when ptop reads it, and writes a
// record for each that is an inotify instance: the task, its cgroup, the instance,
// and the counts it is held to. It attaches to nothing that fires.
//
// An instance is charged to who made it, which is not always who holds it, and in
// the user namespaces above too: each has a ceiling of its own.
//
// What a file is comes from the kernel's own name for it, "inotify" on the
// anonymous-inode file system, where no program can name a file.

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>

char LICENSE[] SEC("license") = "GPL";

#define ANON_INODE_FS_MAGIC 0x09041934
#define INOTIFY_LEVELS 4 // user namespaces, the innermost first

struct seq_file;
struct bpf_iter_meta___ino {
    struct seq_file *seq;
};
struct bpf_iter__task_file___ino {
    struct bpf_iter_meta___ino *meta;
    void *task;
    __u32 fd;
    void *file;
};

struct kernfs_node___ino { __u64 id; } __attribute__((preserve_access_index));
struct cgroup___ino { struct kernfs_node___ino *kn; } __attribute__((preserve_access_index));
struct css_set___ino { struct cgroup___ino *dfl_cgrp; } __attribute__((preserve_access_index));
struct task_struct___ino {
    int pid;
    struct css_set___ino *cgroups;
} __attribute__((preserve_access_index));

struct super_block___ino { unsigned long s_magic; } __attribute__((preserve_access_index));
struct inode___ino { struct super_block___ino *i_sb; } __attribute__((preserve_access_index));
struct qstr___ino { const unsigned char *name; } __attribute__((preserve_access_index));
struct dentry___ino { struct qstr___ino d_name; } __attribute__((preserve_access_index));
struct path___ino { struct dentry___ino *dentry; } __attribute__((preserve_access_index));
struct file___ino {
    struct path___ino f_path;
    struct inode___ino *f_inode;
    void *private_data; // struct fsnotify_group
} __attribute__((preserve_access_index));

enum ucount_type___ino {
    UCOUNT_INOTIFY_INSTANCES___ino = 1,
    UCOUNT_INOTIFY_WATCHES___ino = 2,
    UCOUNT_COUNTS___ino = 3,
};

struct ns_common___ino { unsigned int inum; } __attribute__((preserve_access_index));
struct ucounts___ino;
// The elements of both arrays are an int each in 5.10, and a long in 5.15.
struct user_namespace___ino {
    struct ns_common___ino ns;
    struct ucounts___ino *ucounts;
    long ucount_max[1];
} __attribute__((preserve_access_index));
typedef struct { unsigned int val; } kuid_t___ino;
typedef struct { long counter; } atomic_long_t___ino;
struct ucounts___ino {
    struct user_namespace___ino *ns;
    kuid_t___ino uid;
    atomic_long_t___ino ucount[1];
} __attribute__((preserve_access_index));

struct inotify_group_private_data___ino { struct ucounts___ino *ucounts; } __attribute__((preserve_access_index));
struct fsnotify_group___ino { struct inotify_group_private_data___ino inotify_data; } __attribute__((preserve_access_index));

// Mirrored in internal/bpf/inotify.go.
struct inotify_level {
    __u32 ns; // its inode; 0: there are no more
    __u32 uid; // as the machine's first user namespace numbers it
    __u64 instances, watches;
    __u64 most_instances, most_watches;
};
struct inotify_held {
    __u64 instance; // the kernel's address of it: tells one from another
    __u64 cgroup;
    __u32 tid;
    __u32 fd;
    struct inotify_level levels[INOTIFY_LEVELS];
    __u32 deeper; // namespaces past those
    __u32 _pad;
};

static __always_inline __u64 element(const void *array, __u32 size, __u32 of)
{
    __u64 wide = 0;
    __u32 narrow = 0;
    if (size == 8) {
        bpf_probe_read_kernel(&wide, sizeof(wide), array + of * 8);
        return wide;
    }
    bpf_probe_read_kernel(&narrow, sizeof(narrow), array + of * 4);
    return narrow;
}

SEC("iter/task_file")
int inotify_held(struct bpf_iter__task_file___ino *ctx)
{
    struct task_struct___ino *task = ctx->task;
    struct file___ino *file = ctx->file;
    if (!task || !file)
        return 0;
    if (BPF_CORE_READ(file, f_inode, i_sb, s_magic) != ANON_INODE_FS_MAGIC)
        return 0;
    char name[8] = {};
    const unsigned char *at = BPF_CORE_READ(file, f_path.dentry, d_name.name);
    bpf_probe_read_kernel(name, sizeof(name), at);
    if (name[0] != 'i' || name[1] != 'n' || name[2] != 'o' || name[3] != 't' || name[4] != 'i' ||
        name[5] != 'f' || name[6] != 'y' || name[7] != 0)
        return 0;
    struct fsnotify_group___ino *group = BPF_CORE_READ(file, private_data);
    if (!group)
        return 0;

    struct inotify_held rec = {};
    rec.instance = (__u64)group;
    rec.cgroup = BPF_CORE_READ(task, cgroups, dfl_cgrp, kn, id);
    rec.tid = BPF_CORE_READ(task, pid);
    rec.fd = ctx->fd;
    __u32 instances = bpf_core_enum_value(enum ucount_type___ino, UCOUNT_INOTIFY_INSTANCES___ino);
    __u32 watches = bpf_core_enum_value(enum ucount_type___ino, UCOUNT_INOTIFY_WATCHES___ino);
    struct ucounts___ino *uc = BPF_CORE_READ(group, inotify_data.ucounts);
    __u32 count_size = bpf_core_field_size(uc->ucount) / bpf_core_enum_value(enum ucount_type___ino, UCOUNT_COUNTS___ino);
    struct user_namespace___ino *ns = 0;
    __u32 most_size = bpf_core_field_size(ns->ucount_max) / bpf_core_enum_value(enum ucount_type___ino, UCOUNT_COUNTS___ino);
#pragma unroll
    for (int i = 0; i < INOTIFY_LEVELS; i++) {
        if (!uc)
            break;
        ns = BPF_CORE_READ(uc, ns);
        struct inotify_level *l = &rec.levels[i];
        l->ns = BPF_CORE_READ(ns, ns.inum);
        l->uid = BPF_CORE_READ(uc, uid.val);
        const void *counts = __builtin_preserve_access_index(&uc->ucount);
        const void *most = __builtin_preserve_access_index(&ns->ucount_max);
        l->instances = element(counts, count_size, instances);
        l->watches = element(counts, count_size, watches);
        l->most_instances = element(most, most_size, instances);
        l->most_watches = element(most, most_size, watches);
        uc = BPF_CORE_READ(ns, ucounts);
    }
    rec.deeper = uc != 0;
    bpf_seq_write(ctx->meta->seq, &rec, sizeof(rec));
    return 0;
}
