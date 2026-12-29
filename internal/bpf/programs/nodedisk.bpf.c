// SPDX-License-Identifier: GPL-2.0
// nodedisk.bpf.c — who writes to the machine's disks, and where (#240): the pages
// of files made dirty, of every process, counted by cgroup and file over an
// interval, in maps that ptop reads.
//
// The kernel tells a page that turned dirty at one place, whatever made it so: a
// write, a mapping, io_uring, a splice. It does it in the task that wrote, once a
// page until the page is on the disk, so a program that writes the same page over
// and over is one page. tmpfs never says it, and O_DIRECT has no page to say it of.
//
// It is one event a page on most filesystems, and one a folio, of many, on those
// that have them. On a CPU that makes more than DISK_FULL in a tick, one in
// DISK_SAMPLE stands for the rest.
//
// The kernel calls it with interrupts off: nothing here is preempted.

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "nodecost.bpf.h"

char LICENSE[] SEC("license") = "GPL";

struct page___disk {
    unsigned int compound_nr; // of a folio's second page, 5.10 to 6.0
} __attribute__((preserve_access_index));
struct page { } __attribute__((preserve_access_index));
// Two names of one figure: 6.1 has the first, and 7.3 the second.
struct folio___old { unsigned int _folio_nr_pages; } __attribute__((preserve_access_index));
struct folio___new { unsigned int _nr_pages; } __attribute__((preserve_access_index));
enum pageflags___disk { PG_head___disk };

struct hlist_node___disk { struct hlist_node___disk *next; } __attribute__((preserve_access_index));
struct hlist_head___disk { struct hlist_node___disk *first; } __attribute__((preserve_access_index));
struct qstr___disk { const unsigned char *name; } __attribute__((preserve_access_index));
struct super_block___disk {
    __u32 s_dev;
    unsigned long s_magic;
} __attribute__((preserve_access_index));
struct dentry___disk {
    struct dentry___disk *d_parent;
    struct qstr___disk d_name;
    union { struct hlist_node___disk d_alias; } d_u;
} __attribute__((preserve_access_index));
struct dentry___flat { struct hlist_node___disk d_alias; } __attribute__((preserve_access_index)); // 7.3: d_u has no name
struct inode___disk {
    unsigned long i_ino;
    __u32 i_rdev;
    __u32 i_generation;
    struct super_block___disk *i_sb;
    struct hlist_head___disk i_dentry;
} __attribute__((preserve_access_index));
struct dentry___inode { struct inode___disk *d_inode; } __attribute__((preserve_access_index));
struct address_space___disk { struct inode___disk *host; } __attribute__((preserve_access_index));

#define BDEVFS_MAGIC 0x62646576
#define BTRFS_MAGIC  0x9123683E

// Mirrored in internal/bpf/nodedisk_spec.go.
#define DISK_FILE   0 // ino is a file's
#define DISK_BLOCKS 1 // the device's own blocks, of no file
#define DISK_REST   2 // of files there was no room for: ino is their place's
#define DISK_PLACE  3 // disk_names alone: ino is a directory's

#define DISK_NAME 512
#define PLACE_DEPTH 8   // the directories, from the filesystem's root, that a place has
#define MOST_DEPTH 48   // and those a file may be under
#define NAMED_PAGES 64  // a file with fewer in an interval has no name

struct disk_key {
    __u64 cgroup_id; // 0 in disk_names
    __u64 ino;
    __u32 dev;
    __u32 gen;
    __u32 slot; // CLOCK_BOOTTIME / agg_interval_ns
    __u32 kind;
};
struct disk_val {
    __u64 pages;
    __u64 sampled; // of pages: what a part of them stood for
    __u64 first;
    __u64 last;
    __u64 place;   // the inode of the directory that is the file's place; 0: not known
    __u32 place_gen;
    __u32 named;
};
struct disk_name {
    __u32 len;
    __u32 cut;
    char path[DISK_NAME]; // no NUL
};

// Plain hashes, not LRU: full, the first gives way to the second, which has a row a
// place, and what neither has room for is in disk_lost.
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16384);
    __type(key, struct disk_key);
    __type(value, struct disk_val);
} node_disk SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, struct disk_key);
    __type(value, struct disk_val);
} node_disk_rest SEC(".maps");

// LRU: a key is of its interval, and nobody asks for an old one again. A name that
// is gone when it is wanted is a place not known.
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 4096);
    __type(key, struct disk_key);
    __type(value, struct disk_name);
} disk_names SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} disk_lost SEC(".maps"); // pages

struct disk_scratch {
    __u64 tick; // of the clock, and the events of it on this CPU
    __u32 events;
    __u32 depth; // of up
    const struct inode___disk *inode; // climb's
    struct disk_key key;              // say's
    const struct dentry___disk *up[MOST_DEPTH + 1];
    struct disk_name name;
    char  over[256]; // past name.path: the last name copied may run into it
};
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct disk_scratch);
} disk_scratch SEC(".maps");

const volatile __u64 agg_interval_ns = 10000000000ULL;
const volatile __u32 disk_full = 1024; // events of a CPU in a tick: 61,000 a second
#define DISK_TICK 24                   // 2^24 ns, 16.8ms
#define DISK_SAMPLE 16

// climb puts the dentry of s->inode and those above it, up to the filesystem's root,
// in up. 0: it has none, or more than fit.
//
// This and say are functions of the kernel's sense, which the verifier goes through
// once and not at every call, and what a turn of their loops has found is in the map
// and not in registers: with either undone it gives up, at a million instructions.
// 5.10 lets such a function have numbers alone, so the rest is in the map as well.
__noinline int climb(void)
{
    __u32 zero = 0;
    struct disk_scratch *s = bpf_map_lookup_elem(&disk_scratch, &zero);
    if (!s)
        return 0;
    const struct inode___disk *inode = s->inode;
    struct hlist_node___disk *alias = BPF_CORE_READ(inode, i_dentry.first);
    if (!alias)
        return 0;
    __u32 at = bpf_core_field_exists(((struct dentry___flat *)0)->d_alias)
        ? bpf_core_field_offset(((struct dentry___flat *)0)->d_alias)
        : bpf_core_field_offset(((struct dentry___disk *)0)->d_u.d_alias);
    const struct dentry___disk *d = (void *)alias - at;
    for (__u32 i = 0; i <= MOST_DEPTH; i++) {
        s->up[i] = d;
        const struct dentry___disk *above = BPF_CORE_READ(d, d_parent);
        if (above == d) {
            s->depth = i;
            return 1;
        }
        d = above;
    }
    return 0;
}

// say gives s->key the path of up[to], from the filesystem's root.
__noinline int say(__u32 to)
{
    __u32 zero = 0;
    struct disk_scratch *s = bpf_map_lookup_elem(&disk_scratch, &zero);
    if (!s)
        return 0;
    s->name.cut = 0;
    s->name.len = 0;
    for (__u32 i = 1; i <= MOST_DEPTH; i++) {
        __u32 at = s->depth - i, n = s->name.len;
        if (at < to || at >= MOST_DEPTH)
            break;
        if (n > DISK_NAME - 2) {
            s->name.cut = 1;
            break;
        }
        barrier_var(at); // or clang drops the masks, which the verifier needs
        barrier_var(n);
        s->name.path[n & (DISK_NAME - 1)] = '/';
        n++;
        barrier_var(n);
        const struct dentry___disk *d = s->up[at & 63]; // not in the macro, which would relocate s too
        const unsigned char *name = BPF_CORE_READ(d, d_name.name);
        long got = bpf_probe_read_kernel_str(&s->name.path[n & (DISK_NAME - 1)], 256, name);
        if (got < 1) { // and not "if it is more, add it": 7.x goes through both ways at every turn
            s->name.cut = 1;
            break;
        }
        s->name.len = n + got - 1;
    }
    if (!s->name.len && !s->name.cut) { // the root itself
        s->name.path[0] = '/';
        s->name.len = 1;
    }
    if (s->name.len > DISK_NAME) {
        s->name.len = DISK_NAME;
        s->name.cut = 1;
    }
    bpf_map_update_elem(&disk_names, &s->key, &s->name, BPF_ANY);
    return 0;
}

// placed says which directory the file's place is, and gives it its name. up is the
// file's.
static __always_inline void placed(struct disk_scratch *s, const struct disk_key *file, struct disk_val *v)
{
    __u32 to = s->depth > PLACE_DEPTH + 1 ? s->depth - PLACE_DEPTH : 1;
    if (s->depth == 0) // the filesystem's root itself
        to = 0;
    if (to > MOST_DEPTH)
        return;
    const struct dentry___inode *dir = (void *)s->up[to];
    struct inode___disk *inode = BPF_CORE_READ(dir, d_inode);
    v->place = BPF_CORE_READ(inode, i_ino);
    v->place_gen = BPF_CORE_READ(inode, i_generation);
    struct disk_key k = {.ino = v->place, .dev = file->dev, .gen = v->place_gen, .slot = file->slot, .kind = DISK_PLACE};
    s->key = k;
    if (!bpf_map_lookup_elem(&disk_names, &k))
        say(to);
}

static __always_inline void add(struct disk_val *v, __u64 now, __u64 pages, int sampled)
{
    __sync_fetch_and_add(&v->pages, pages);
    if (sampled)
        __sync_fetch_and_add(&v->sampled, pages);
    if (now < v->first)
        v->first = now;
    if (now > v->last)
        v->last = now;
}

// row is k's, made if it is not there: at zero, and then added to, so two CPUs that
// make it at once lose nothing (#251).
static __always_inline struct disk_val *row(void *map, const struct disk_key *k, struct disk_val *zero)
{
    bpf_map_update_elem(map, k, zero, BPF_NOEXIST);
    return bpf_map_lookup_elem(map, k);
}

static __always_inline int dirtied(const struct address_space___disk *mapping, const void *folio, int large)
{
    __u32 first = 0;
    struct disk_scratch *s = bpf_map_lookup_elem(&disk_scratch, &first);
    if (!s || !mapping) // the event's own code allows for none, and so 7.3's verifier does
        return 0;
    __u64 now = bpf_ktime_get_boot_ns(), pages = 1;
    int sampled = 0;
    if (s->tick != now >> DISK_TICK) {
        s->tick = now >> DISK_TICK;
        s->events = 0;
    }
    if (s->events >= disk_full) {
        if (bpf_get_prandom_u32() % DISK_SAMPLE)
            return 0;
        sampled = 1;
    } else {
        s->events++;
    }
    if (large) {
        unsigned long flags = 0;
        bpf_probe_read_kernel(&flags, sizeof(flags), folio); // its first field, whose type moved
        if (flags & (1UL << bpf_core_enum_value(enum pageflags___disk, PG_head___disk))) {
            __u32 n = 0;
            if (bpf_core_field_exists(((struct folio___new *)0)->_nr_pages))
                n = BPF_CORE_READ((const struct folio___new *)folio, _nr_pages);
            else if (bpf_core_field_exists(((struct folio___old *)0)->_folio_nr_pages))
                n = BPF_CORE_READ((const struct folio___old *)folio, _folio_nr_pages);
            else if (bpf_core_field_exists(((struct page___disk *)0)->compound_nr))
                n = BPF_CORE_READ((const struct page___disk *)(folio + bpf_core_type_size(struct page)), compound_nr);
            if (n)
                pages = n;
        }
    }
    if (sampled)
        pages *= DISK_SAMPLE;

    const struct inode___disk *inode = mapping->host;
    if (!inode)
        return 0;
    s->inode = inode;
    const struct super_block___disk *sb = inode->i_sb;
    unsigned long magic = sb->s_magic;
    struct disk_key k = {
        .cgroup_id = bpf_get_current_cgroup_id(),
        .slot = now / agg_interval_ns,
    };
    if (magic == BDEVFS_MAGIC) {
        k.dev = inode->i_rdev;
        k.kind = DISK_BLOCKS;
    } else {
        k.dev = sb->s_dev;
        k.ino = inode->i_ino;
        k.gen = inode->i_generation;
        if (magic == BTRFS_MAGIC && k.ino == 1) { // its metadata's own inode
            k.ino = k.gen = 0;
            k.kind = DISK_BLOCKS;
        }
    }
    struct disk_val *v = bpf_map_lookup_elem(&node_disk, &k);
    if (!v) {
        struct disk_val zero = {.first = now, .last = now};
        if (k.kind == DISK_FILE && climb())
            placed(s, &k, &zero);
        v = row(&node_disk, &k, &zero);
        if (!v) {
            struct disk_key rest = {.cgroup_id = k.cgroup_id, .ino = zero.place, .dev = k.dev, .gen = zero.place_gen, .slot = k.slot, .kind = DISK_REST};
            if (k.kind == DISK_BLOCKS)
                rest.kind = DISK_BLOCKS;
            v = bpf_map_lookup_elem(&node_disk_rest, &rest);
            if (!v)
                v = row(&node_disk_rest, &rest, &zero);
            if (v) {
                add(v, now, pages, sampled);
                return 0;
            }
            __u64 *n = bpf_map_lookup_elem(&disk_lost, &first);
            if (n)
                __sync_fetch_and_add(n, pages);
            return 0;
        }
    }
    add(v, now, pages, sampled);
    if (k.kind == DISK_FILE && !v->named && v->pages >= NAMED_PAGES) {
        v->named = 1;
        k.cgroup_id = 0;
        s->key = k;
        if (climb())
            say(0);
    }
    return 0;
}

#define COST_DISK 0

SEC("tp_btf/writeback_dirty_folio")
int BPF_PROG(handle_node_dirty_folio, const void *folio, const struct address_space___disk *mapping)
{
    __u64 t0 = cost_begin(COST_DISK);
    dirtied(mapping, folio, 1);
    cost_end(COST_DISK, t0);
    return 0;
}

// Before 5.18, when a folio had one page.
SEC("tp_btf/writeback_dirty_page")
int BPF_PROG(handle_node_dirty_page, const void *page, const struct address_space___disk *mapping)
{
    __u64 t0 = cost_begin(COST_DISK);
    dirtied(mapping, page, 0);
    cost_end(COST_DISK, t0);
    return 0;
}
