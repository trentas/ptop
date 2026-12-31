// SPDX-License-Identifier: GPL-2.0
//
// nodeblock.bpf.c — how long the machine's disks take, and whose requests they are (#238).
// Node mode's; it follows no target.
//
//   tp_btf/block_rq_issue     → a request goes to the device; before that it was queued
//   tp_btf/block_rq_complete  → the device is done with it
//
// Whose a request is, is what the kernel's own io controller says: the cgroup its bio was
// charged to. `current` is not used. The thread at the issue can be another one, which runs the
// device's queue, and a write is issued long after it was made, by a thread of the kernel's.
// The kernel remembers whose page it was, on a filesystem that tells it. What is charged to the
// root cgroup is the machine's own, or could not be told.
//
// Maps:
//   blk_cfg     ARRAY[1]     the interval rows go to; ptop writes it
//   blk_open    HASH         request → when it was issued, and whose: until it is done
//   blk_owners  PERCPU_HASH  (cgroup, device, operation, interval) → requests, bytes, times
//   blk_disks   PERCPU_HASH  (device, operation, interval) → the same, and a log2(µs) histogram
//   blk_lost    PERCPU_ARRAY requests that found no room

#include <linux/bpf.h>
#include <linux/ptrace.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "target.bpf.h"

char LICENSE[] SEC("license") = "GPL";

#define BUCKETS 22

enum { OP_READ, OP_WRITE, OP_OTHER }; // the kernel's REQ_OP_READ and REQ_OP_WRITE are 0 and 1

struct kernfs_node___blk { __u64 id; } __attribute__((preserve_access_index));
struct cgroup___blk { struct kernfs_node___blk *kn; } __attribute__((preserve_access_index));
struct cgroup_subsys_state___blk { struct cgroup___blk *cgroup; } __attribute__((preserve_access_index));
struct blkcg___blk { struct cgroup_subsys_state___blk css; } __attribute__((preserve_access_index));
struct blkcg_gq___blk { struct blkcg___blk *blkcg; } __attribute__((preserve_access_index));
struct bio___blk { struct blkcg_gq___blk *bi_blkg; } __attribute__((preserve_access_index));
struct gendisk___blk { int major; int first_minor; } __attribute__((preserve_access_index));
struct request_queue___blk { struct gendisk___blk *disk; } __attribute__((preserve_access_index));
struct request___blk {
    struct request_queue___blk *q;
    struct gendisk___blk *rq_disk; // before 5.17
    __u32 cmd_flags;
    __u32 __data_len;
    struct bio___blk *bio;
    __u64 start_time_ns;
} __attribute__((preserve_access_index));

struct open { __u64 at; __u64 queued; __u64 cgroup; __u32 dev; __u32 op; };
struct owner_key { __u64 cgroup; __u32 dev; __u32 op; __u64 slot; };
struct disk_key { __u32 dev; __u32 op; __u64 slot; };
struct sum { __u64 count; __u64 bytes; __u64 queued_ns; __u64 device_ns; };
struct disk { struct sum sum; __u32 hist[BUCKETS]; };
struct lost { __u64 open; __u64 owners; __u64 disks; };

struct { __uint(type, BPF_MAP_TYPE_ARRAY); __type(key, __u32); __type(value, __u64); __uint(max_entries, 1); } blk_cfg SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_HASH); __type(key, __u64); __type(value, struct open); __uint(max_entries, 16384); } blk_open SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_PERCPU_HASH); __type(key, struct owner_key); __type(value, struct sum); __uint(max_entries, 4096); } blk_owners SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_PERCPU_HASH); __type(key, struct disk_key); __type(value, struct disk); __uint(max_entries, 512); } blk_disks SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY); __type(key, __u32); __type(value, struct lost); __uint(max_entries, 1); } blk_lost SEC(".maps");

static __always_inline struct lost *lost(void)
{
    __u32 zero = 0;
    return bpf_map_lookup_elem(&blk_lost, &zero);
}

static __always_inline int issue(struct request___blk *rq)
{
    __u64 k = (__u64)(unsigned long)rq, now = bpf_ktime_get_ns();
    struct gendisk___blk *disk;
    if (bpf_core_field_exists(rq->rq_disk))
        disk = BPF_CORE_READ(rq, rq_disk);
    else
        disk = BPF_CORE_READ(rq, q, disk);
    if (!disk)
        return 0; // a command to a controller, and to no disk
    __u32 op = BPF_CORE_READ(rq, cmd_flags) & 0xff;
    __u64 made = BPF_CORE_READ(rq, start_time_ns);
    struct open o = {
        .at = now,
        .queued = made && made < now ? now - made : 0,
        .dev = (__u32)BPF_CORE_READ(disk, major) << 20 | (__u32)BPF_CORE_READ(disk, first_minor),
        .op = op < OP_OTHER ? op : OP_OTHER,
    };
    // A kernel with no io controller says it of none (CONFIG_BLK_CGROUP).
    struct bio___blk *bio = BPF_CORE_READ(rq, bio);
    if (bpf_core_field_exists(bio->bi_blkg))
        o.cgroup = BPF_CORE_READ(bio, bi_blkg, blkcg, css.cgroup, kn, id);
    // One that the device had no room for is issued again: the time is from the first.
    long err = bpf_map_update_elem(&blk_open, &k, &o, BPF_NOEXIST);
    if (err && err != -17 /* EEXIST */) {
        struct lost *l = lost();
        if (l)
            l->open++;
    }
    return 0;
}

SEC("tp_btf/block_rq_issue")
int BPF_PROG(handle_node_block_issue, struct request___blk *rq) { return issue(rq); }

// Before 5.11 the queue comes first.
SEC("tp_btf/block_rq_issue")
int BPF_PROG(handle_node_block_issue_queue, struct request_queue___blk *q, struct request___blk *rq) { return issue(rq); }

static __always_inline void add(struct sum *s, struct open *o, __u64 bytes, __u64 ns, int done)
{
    s->bytes += bytes;
    if (!done)
        return;
    s->count++;
    s->queued_ns += o->queued;
    s->device_ns += ns;
}

SEC("tp_btf/block_rq_complete")
int BPF_PROG(handle_node_block_complete, struct request___blk *rq, int error, unsigned int bytes)
{
    __u32 zero = 0;
    __u64 k = (__u64)(unsigned long)rq;
    struct open *at = bpf_map_lookup_elem(&blk_open, &k);
    __u64 *slot = bpf_map_lookup_elem(&blk_cfg, &zero);
    if (!at || !slot)
        return 0; // it was issued before ptop was here, or found no room
    struct open o = *at;
    // A device can be done with a part of it: the rest is still there.
    int done = bytes >= BPF_CORE_READ(rq, __data_len);
    if (done)
        bpf_map_delete_elem(&blk_open, &k);
    __u64 ns = bpf_ktime_get_ns() - o.at;

    struct owner_key ok = {.cgroup = o.cgroup, .dev = o.dev, .op = o.op, .slot = *slot};
    struct sum *s = bpf_map_lookup_elem(&blk_owners, &ok);
    if (!s) {
        struct sum none = {};
        bpf_map_update_elem(&blk_owners, &ok, &none, BPF_NOEXIST);
        s = bpf_map_lookup_elem(&blk_owners, &ok);
    }
    struct lost *l = lost();
    if (s)
        add(s, &o, bytes, ns, done);
    else if (l)
        l->owners++;

    struct disk_key dk = {.dev = o.dev, .op = o.op, .slot = *slot};
    struct disk *d = bpf_map_lookup_elem(&blk_disks, &dk);
    if (!d) {
        struct disk none = {};
        bpf_map_update_elem(&blk_disks, &dk, &none, BPF_NOEXIST);
        d = bpf_map_lookup_elem(&blk_disks, &dk);
    }
    if (!d) {
        if (l)
            l->disks++;
        return 0;
    }
    add(&d->sum, &o, bytes, ns, done);
    if (done) {
        __u64 us = ns / 1000;
        __u32 b = 0;
        if (us >> 16) { us >>= 16; b += 16; }
        if (us >> 8) { us >>= 8; b += 8; }
        if (us >> 4) { us >>= 4; b += 4; }
        if (us >> 2) { us >>= 2; b += 2; }
        if (us >> 1) b += 1;
        if (b >= BUCKETS)
            b = BUCKETS - 1;
        d->hist[b]++;
    }
    return 0;
}
