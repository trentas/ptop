// SPDX-License-Identifier: GPL-2.0
//
// tlsmeta.bpf.h — the record of a TLS handshake's evidence, and its ring:
// tlsmeta.bpf.c's, and tlsverify.bpf.c's where it has no socket to name (#215).

#ifndef PTOP_TLSMETA_BPF_H
#define PTOP_TLSMETA_BPF_H

#include <linux/bpf.h>
#include <linux/types.h>
#include <bpf/bpf_helpers.h>

// What a record says.
#define TM_BYTES  0 // handshake bytes of one direction, in order
#define TM_END    1 // a read failed, or the peer closed, before it was over
#define TM_LOST   2 // the records could not be followed any further
#define TM_LATE   3 // the first thing seen was application data
#define TM_HTTP   4 // an HTTP request in the clear
#define TM_VERIFY 5 // what the library was told of a client's handshake: a struct tv_info
#define TM_RESULT 6 // the program asked for the verdict on one: the same

struct tm_head {
    __u64 ts_ns;
    __u64 sock; // the socket's inode number; 0: none is known (TM_VERIFY, TM_RESULT)
    __u32 tgid;
    __s32 ret;  // TM_END: the errno negated, or 0: the peer closed
    __u32 len;  // of the data after it
    __u16 family;
    __be16 rport;
    __u16 lport;
    __u8  kind;
    __u8  send;
    __u32 _pad;
    __u8  raddr[16];
};

_Static_assert(sizeof(struct tm_head) == 56, "tm_head: bpf.tlsMetaHeaderSize");
_Static_assert(__builtin_offsetof(struct tm_head, tgid) == 16, "tm_head.tgid");
_Static_assert(__builtin_offsetof(struct tm_head, ret) == 20, "tm_head.ret");
_Static_assert(__builtin_offsetof(struct tm_head, len) == 24, "tm_head.len");
_Static_assert(__builtin_offsetof(struct tm_head, family) == 28, "tm_head.family");
_Static_assert(__builtin_offsetof(struct tm_head, rport) == 30, "tm_head.rport");
_Static_assert(__builtin_offsetof(struct tm_head, lport) == 32, "tm_head.lport");
_Static_assert(__builtin_offsetof(struct tm_head, kind) == 34, "tm_head.kind");
_Static_assert(__builtin_offsetof(struct tm_head, send) == 35, "tm_head.send");
_Static_assert(__builtin_offsetof(struct tm_head, raddr) == 40, "tm_head.raddr");

struct tm_counts {
    __u64 ring_lost; // records the ring had no room for
    __u64 unread;    // connections whose records could not be followed
};

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, __u32);
    __type(value, struct tm_counts);
    __uint(max_entries, 1);
} tm_counters SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 21); // 2 MiB: ~600 full TLS 1.2 handshakes, more of 1.3
} tm_events SEC(".maps");

#endif /* PTOP_TLSMETA_BPF_H */
