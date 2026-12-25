/* SPDX-License-Identifier: GPL-2.0 */
/*
 * waitclass.bpf.h — what the current task waits on as it goes to sleep: the
 * syscall it sleeps in, from its saved user registers, the class of the fd a
 * read or write acts on, and what the scheduler says about the sleep.
 *
 * Called at a sched_switch, where prev is current. Shared by the offcpu
 * classifier (#228) and the startup probe (#243), so that one table in Go
 * (pkg/collector/offcpu.go) turns both programs' classes into reasons.
 */
#ifndef PTOP_WAITCLASS_BPF_H
#define PTOP_WAITCLASS_BPF_H

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <asm/unistd.h>
#include "fdfile.bpf.h"

// ─── The class of a wait (#228) ─────────────────────────────────────────────
//
// The classifier records what the kernel says about the sleeping thread, and
// the collector turns it into a reason (lock, disk, net, poll, sleep, fault,
// other) by a table in Go, where it is tested and versioned:
//
//   bits  0-15  the syscall the thread sleeps in, or OFFCPU_NO_SYSCALL
//   bits 16-19  the fd class of its first argument (FD_CLASS_*), for the
//               read/write family only
//   bit  20     the task's in_iowait: the kernel accounts the sleep as I/O wait
//   bit  21     TASK_UNINTERRUPTIBLE at the switch-out
//   bit  22     stopped or traced (T, t) at the switch-out
//   bit  31     set on every class, so a class is never 0
#define OFFCPU_NR_MASK           0xffffu
#define OFFCPU_NO_SYSCALL        0xffffu
#define OFFCPU_FD_SHIFT          16
#define OFFCPU_FD_MASK           0xfu
#define OFFCPU_F_IOWAIT          (1u << 20)
#define OFFCPU_F_UNINTERRUPTIBLE (1u << 21)
#define OFFCPU_F_STOPPED         (1u << 22)
#define OFFCPU_CLASSIFIED        (1u << 31)

// prev_state as sched_switch reports it: 1 << (index - 1) of the state's
// letter in TASK_REPORT order (S, D, T, t, X, Z, P, I).
#define REPORT_UNINTERRUPTIBLE 0x2
#define REPORT_STOPPED         0x4
#define REPORT_TRACED          0x8

struct task_struct___offcpu {
    unsigned int in_iowait:1;
} __attribute__((preserve_access_index));

#if defined(__TARGET_ARCH_arm64)
// syscallno is NO_SYSCALL (-1) for every entry from user space but an SVC.
struct pt_regs___offcpu {
    __u64 orig_x0;
    int syscallno;
} __attribute__((preserve_access_index));
#elif defined(__TARGET_ARCH_x86)
// orig_ax holds the syscall number on a syscall, and the error code or -1 on
// an exception: a page fault's error code is a small number, and so is a
// syscall's. ax tells them apart: the syscall entry stores -ENOSYS there, and
// the call's return value replaces it only when the call returns.
struct pt_regs___offcpu {
    unsigned long di;
    unsigned long ax;
    unsigned long orig_ax;
} __attribute__((preserve_access_index));
#define PTOP_ENOSYS 38
#else
#error "waitclass.bpf.h reads the syscall from pt_regs: define __TARGET_ARCH_arm64 or __TARGET_ARCH_x86"
#endif

// syscall_of is the syscall the current task is in, and its first argument;
// -1 when it entered the kernel some other way.
static __always_inline long syscall_of(long *arg0)
{
    struct pt_regs___offcpu *regs = (void *)bpf_task_pt_regs(bpf_get_current_task_btf());
    if (!regs)
        return -1;
#if defined(__TARGET_ARCH_arm64)
    *arg0 = (long)BPF_CORE_READ(regs, orig_x0);
    return (long)BPF_CORE_READ(regs, syscallno);
#else
    *arg0 = (long)BPF_CORE_READ(regs, di);
    if ((long)BPF_CORE_READ(regs, ax) != -PTOP_ENOSYS)
        return -1;
    return (long)BPF_CORE_READ(regs, orig_ax);
#endif
}

// rw_family is the calls whose wait depends on what their fd is: a read on a
// socket waits for the network, one on a file for the disk.
static __always_inline int rw_family(long nr)
{
    switch (nr) {
    case __NR_read:
    case __NR_write:
    case __NR_readv:
    case __NR_writev:
    case __NR_pread64:
    case __NR_pwrite64:
    case __NR_preadv:
    case __NR_pwritev:
#ifdef __NR_preadv2
    case __NR_preadv2:
#endif
#ifdef __NR_pwritev2
    case __NR_pwritev2:
#endif
        return 1;
    default:
        return 0;
    }
}

// wait_class is the class of the sleep the current task begins, whose
// prev_state is state. *nr is the syscall it sleeps in, -1 for none, and *arg0
// that call's first argument.
static __always_inline __u32 wait_class(long state, long *nr, long *arg0)
{
    __u32 cls = OFFCPU_CLASSIFIED;
    if (state & (REPORT_STOPPED | REPORT_TRACED))
        cls |= OFFCPU_F_STOPPED;
    if (state & REPORT_UNINTERRUPTIBLE)
        cls |= OFFCPU_F_UNINTERRUPTIBLE;

    struct task_struct___offcpu *task = (void *)bpf_get_current_task();
    if (bpf_core_field_exists(task->in_iowait) && BPF_CORE_READ_BITFIELD_PROBED(task, in_iowait))
        cls |= OFFCPU_F_IOWAIT;

    *arg0 = 0;
    *nr = syscall_of(arg0);
    if (*nr < 0 || *nr >= OFFCPU_NO_SYSCALL) {
        *nr = -1;
        return cls | OFFCPU_NO_SYSCALL;
    }
    cls |= (__u32)*nr;
    if (rw_family(*nr))
        cls |= (fd_class(*arg0) & OFFCPU_FD_MASK) << OFFCPU_FD_SHIFT;
    return cls;
}

#endif /* PTOP_WAITCLASS_BPF_H */
