/* SPDX-License-Identifier: GPL-2.0 */
/*
 * msgbuf.bpf.h — where a sendmsg's or a recvmsg's bytes are in the caller's memory:
 * nodedns (#237) and dbclient (#230). It finds the address. Reading there is the
 * program's to do, after its filter.
 */
#ifndef PTOP_MSGBUF_BPF_H
#define PTOP_MSGBUF_BPF_H

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>

struct iovec___ptop { __u64 iov_base; __u64 iov_len; };
// The iterator over a call's buffers: iter_type was type, a bit field, before
// 5.14, __iov was iov before 6.4, and one buffer is ITER_UBUF since 6.0.
struct iov_iter___ptop {
    __u8 iter_type;
    __u64 iov_offset;
    __u64 count;
    const struct iovec___ptop *__iov;
    void *ubuf;
} __attribute__((preserve_access_index));
struct iov_iter___old {
    unsigned int type;
    const struct iovec___ptop *iov;
} __attribute__((preserve_access_index));
enum iter_type___ptop { ITER_IOVEC___ptop, ITER_UBUF___ptop };
struct msghdr___ptop {
    void *msg_name;
    struct iov_iter___ptop msg_iter;
} __attribute__((preserve_access_index));

// buffer finds the user memory of a call's message: of a send before it moved
// anything (moved 0), of a receive once it has. It returns how many bytes of it
// lie at src, and 0 when that is not known or is not a process's.
static __always_inline __u64 buffer(const struct msghdr___ptop *m, __u64 moved, __u64 *src)
{
    const struct iovec___ptop *iov;
    __u32 type, vec = bpf_core_enum_value(enum iter_type___ptop, ITER_IOVEC___ptop);
    __u64 off = BPF_CORE_READ(m, msg_iter.iov_offset), base, len;
    const struct iov_iter___old *old = (void *)&m->msg_iter;

    if (bpf_core_field_exists(m->msg_iter.iter_type))
        type = BPF_CORE_READ(m, msg_iter.iter_type);
    else
        type = BPF_CORE_READ(old, type) & ~1u; // bit 0 is the direction
    if (bpf_core_enum_value_exists(enum iter_type___ptop, ITER_UBUF___ptop) &&
        type == bpf_core_enum_value(enum iter_type___ptop, ITER_UBUF___ptop)) {
        base = (__u64)BPF_CORE_READ(m, msg_iter.ubuf);
        if (!moved) {
            *src = base + off;
            return BPF_CORE_READ(m, msg_iter.count);
        }
        if (off < moved)
            return 0;
        *src = base + off - moved;
        return moved;
    }
    if (type != vec)
        return 0;
    if (bpf_core_field_exists(m->msg_iter.__iov))
        iov = BPF_CORE_READ(m, msg_iter.__iov);
    else
        iov = BPF_CORE_READ(old, iov);
    struct iovec___ptop v = {};
    if (moved && off == 0)
        iov--; // the message filled it, and the iterator went on
    if (bpf_probe_read_kernel(&v, sizeof(v), iov) != 0)
        return 0;
    base = v.iov_base;
    len = v.iov_len;
    if (!moved) {
        *src = base + off;
        return len > off ? len - off : 0;
    }
    if (off == 0)
        off = len;
    if (off < moved)
        return 0; // spread over several
    *src = base + off - moved;
    return moved;
}

#endif
