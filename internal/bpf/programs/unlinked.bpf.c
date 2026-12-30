// SPDX-License-Identifier: GPL-2.0
//
// unlinked.bpf.c — who holds files that have been deleted (#240).
//
// A file with no name left keeps its blocks until the last descriptor of it is closed,
// and no walk of a directory finds it. A task_file iterator goes through the
// descriptors of every task when ptop reads it, and writes a record for each regular
// file whose inode has no link. It attaches to nothing that fires.
//
// What a file takes is asked of the filesystem afterwards, by the descriptor: the inode
// of an overlay has no blocks of its own.

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>

char LICENSE[] SEC("license") = "GPL";

#define S_IFMT___ul 0170000
#define S_IFREG___ul 0100000
// Files in memory: shmem's (tmpfs, memfd, System V), and hugetlbfs.
#define TMPFS_MAGIC___ul 0x01021994
#define HUGETLBFS_MAGIC___ul 0x958458f6

struct seq_file;
struct bpf_iter_meta___ul {
    struct seq_file *seq;
};
struct bpf_iter__task_file___ul {
    struct bpf_iter_meta___ul *meta;
    void *task;
    __u32 fd;
    void *file;
};

struct kernfs_node___ul { __u64 id; } __attribute__((preserve_access_index));
struct cgroup___ul { struct kernfs_node___ul *kn; } __attribute__((preserve_access_index));
struct css_set___ul { struct cgroup___ul *dfl_cgrp; } __attribute__((preserve_access_index));
struct task_struct___ul {
    int pid;
    int tgid;
    struct css_set___ul *cgroups;
} __attribute__((preserve_access_index));

struct super_block___ul { unsigned long s_magic; } __attribute__((preserve_access_index));
struct inode___ul {
    unsigned short i_mode;
    unsigned int i_nlink;
    struct super_block___ul *i_sb;
} __attribute__((preserve_access_index));
struct file___ul { struct inode___ul *f_inode; } __attribute__((preserve_access_index));

// Mirrored in internal/bpf/unlinked_types.go.
struct unlinked_file {
    __u64 cgroup;
    __u32 tgid, tid;
    __u32 fd;
    __u32 _pad;
};

SEC("iter/task_file")
int unlinked_held(struct bpf_iter__task_file___ul *ctx)
{
    struct task_struct___ul *task = ctx->task;
    struct file___ul *file = ctx->file;
    if (!task || !file)
        return 0;
    struct inode___ul *inode = BPF_CORE_READ(file, f_inode);
    if (!inode || BPF_CORE_READ(inode, i_nlink) != 0)
        return 0;
    if ((BPF_CORE_READ(inode, i_mode) & S_IFMT___ul) != S_IFREG___ul)
        return 0;
    __u32 magic = BPF_CORE_READ(inode, i_sb, s_magic);
    if (magic == TMPFS_MAGIC___ul || magic == HUGETLBFS_MAGIC___ul)
        return 0;
    struct unlinked_file rec = {};
    rec.cgroup = BPF_CORE_READ(task, cgroups, dfl_cgrp, kn, id);
    rec.tgid = BPF_CORE_READ(task, tgid);
    rec.tid = BPF_CORE_READ(task, pid);
    rec.fd = ctx->fd;
    bpf_seq_write(ctx->meta->seq, &rec, sizeof(rec));
    return 0;
}
