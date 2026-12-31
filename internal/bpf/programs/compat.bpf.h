/* SPDX-License-Identifier: GPL-2.0 */
/*
 * compat.bpf.h — whether the call the current task is in is numbered by another table: a
 * 32-bit program's, or a 64-bit one's that entered by int 0x80. For the probes that follow
 * programs nobody chose (#242, #243).
 */
#ifndef PTOP_COMPAT_BPF_H
#define PTOP_COMPAT_BPF_H

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>

#if defined(__TARGET_ARCH_arm64)
#define PTOP_COMPAT_BIT (1UL << 22) // TIF_32BIT
struct thread_info___compat { unsigned long flags; } __attribute__((preserve_access_index));
#define PTOP_COMPAT_WORD thread_info.flags
#else
#define PTOP_COMPAT_BIT 0x0002UL // TS_COMPAT
struct thread_info___compat { __u32 status; } __attribute__((preserve_access_index));
#define PTOP_COMPAT_WORD thread_info.status
#endif
struct task_struct___compat { struct thread_info___compat thread_info; } __attribute__((preserve_access_index));

static __always_inline int in_compat_call(void)
{
    struct task_struct___compat *task = (void *)bpf_get_current_task();
    return (BPF_CORE_READ(task, PTOP_COMPAT_WORD) & PTOP_COMPAT_BIT) != 0;
}

#endif /* PTOP_COMPAT_BPF_H */
