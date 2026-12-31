// SPDX-License-Identifier: GPL-2.0
//
// cpudemand.bpf.c — how many threads of a cgroup are runnable right now (#223).
//
// A cgroup iterator (6.1+) linked to one cgroup, run when ptop reads it: it attaches to
// nothing that fires, and costs the target nothing. It sums the fair class's own count
// over the cgroup's run queue on each CPU, which the kernel keeps for the whole subtree.
//
// While a quota holds the cgroup back the count is not what it wants to run: from 6.18 a
// throttled thread leaves the queue. The CPUs held are counted beside it, and the reader
// leaves such a reading out.

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>

char LICENSE[] SEC("license") = "GPL";

#define MAX_CPUS___cd 1024

struct seq_file;
struct bpf_iter_meta___cd {
    struct seq_file *seq;
};
struct bpf_iter__cgroup___cd {
    struct bpf_iter_meta___cd *meta;
    void *cgroup;
};

enum cgroup_subsys_id___cd { cpu_cgrp_id___cd = 1 };

struct cgroup_subsys_state___cd { int id; } __attribute__((preserve_access_index));
struct cgroup___cd {
    struct cgroup_subsys_state___cd *subsys[1];
} __attribute__((preserve_access_index));

struct cfs_rq___cd {
    unsigned int h_nr_running;  // before 6.14
    unsigned int h_nr_delayed;  // 6.12 and 6.13: asleep, and still in the count above
    unsigned int h_nr_runnable; // 6.14+: without those
    int throttle_count;         // it, or a level above it, is throttled here
} __attribute__((preserve_access_index));

// cfs_rq: an array of pointers, one a CPU; a per-CPU pointer on 7.3.
struct task_group___cd {
    struct cgroup_subsys_state___cd css;
    void *cfs_rq;
} __attribute__((preserve_access_index));

// Set by the loader.
const volatile __u32 nr_cpus = 0;
const volatile __u32 percpu_cfs_rq = 0;

extern const void __per_cpu_offset __ksym __weak;

// Mirrored in internal/bpf/cpudemand_types.go.
struct runnable_reading {
    __u32 threads;
    __u32 held_cpus;
    __u32 has_group; // the cpu controller is enabled for the cgroup
    __u32 _pad;
};

SEC("iter/cgroup")
int cgroup_runnable(struct bpf_iter__cgroup___cd *ctx)
{
    struct cgroup___cd *cgrp = ctx->cgroup;
    if (!cgrp)
        return 0;

    struct runnable_reading rec = {};
    struct cgroup_subsys_state___cd *css = 0;
    __u32 id = bpf_core_enum_value(enum cgroup_subsys_id___cd, cpu_cgrp_id___cd);
    const void *at = (const void *)__builtin_preserve_access_index(&cgrp->subsys[0]);
    bpf_probe_read_kernel(&css, sizeof(css), at + id * sizeof(css));
    if (!css)
        goto out;
    const struct task_group___cd *tg =
        (const void *)css - bpf_core_field_offset(struct task_group___cd, css);
    const void *rqs = BPF_CORE_READ(tg, cfs_rq);
    if (!rqs)
        goto out;
    rec.has_group = 1;

    for (__u32 cpu = 0; cpu < MAX_CPUS___cd; cpu++) {
        if (cpu >= nr_cpus)
            break;
        const struct cfs_rq___cd *rq = 0;
        if (percpu_cfs_rq) {
            unsigned long off = 0;
            bpf_probe_read_kernel(&off, sizeof(off), &__per_cpu_offset + cpu * sizeof(off));
            if (!off)
                continue;
            rq = rqs + off;
        } else {
            bpf_probe_read_kernel(&rq, sizeof(rq), rqs + cpu * sizeof(rq));
        }
        if (!rq)
            continue;
        if (bpf_core_field_exists(rq->h_nr_runnable)) {
            rec.threads += BPF_CORE_READ(rq, h_nr_runnable);
        } else {
            __u32 n = BPF_CORE_READ(rq, h_nr_running), delayed = 0;
            if (bpf_core_field_exists(rq->h_nr_delayed))
                delayed = BPF_CORE_READ(rq, h_nr_delayed);
            rec.threads += n > delayed ? n - delayed : 0;
        }
        // Not in a kernel built with no CFS_BANDWIDTH, where nothing is throttled.
        if (bpf_core_field_exists(rq->throttle_count) && BPF_CORE_READ(rq, throttle_count) > 0)
            rec.held_cpus++;
    }
out:
    bpf_seq_write(ctx->meta->seq, &rec, sizeof(rec));
    return 0;
}
