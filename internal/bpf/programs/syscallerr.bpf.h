/* SPDX-License-Identifier: GPL-2.0 */
/*
 * syscallerr.bpf.h — which calls act on an fd, and which results are failures
 * (#242). Shared by the syscalls axis, of a target, and by node mode's
 * nodesyscall.bpf.c, of every process, so that both classify a call alike.
 */
#ifndef PTOP_SYSCALLERR_BPF_H
#define PTOP_SYSCALLERR_BPF_H

#include <asm/unistd.h>

#define PTOP_MAX_ERRNO             4095
#define PTOP_ERESTART_RESTARTBLOCK 516
// O_NONBLOCK is asm-generic's on both architectures ptop builds for.
#define PTOP_O_NONBLOCK            04000

static __always_inline int rw_family(__u32 id)
{
    switch (id) {
#ifdef __NR_read
    case __NR_read:
#endif
#ifdef __NR_write
    case __NR_write:
#endif
#ifdef __NR_readv
    case __NR_readv:
#endif
#ifdef __NR_writev
    case __NR_writev:
#endif
#ifdef __NR_pread64
    case __NR_pread64:
#endif
#ifdef __NR_pwrite64
    case __NR_pwrite64:
#endif
        return 1;
    default:
        return 0;
    }
}

// fd_family is the set of calls whose first argument is the fd they act on.
static __always_inline int fd_family(__u32 id)
{
    if (rw_family(id))
        return 1;
    switch (id) {
#ifdef __NR_preadv
    case __NR_preadv:
#endif
#ifdef __NR_pwritev
    case __NR_pwritev:
#endif
#ifdef __NR_preadv2
    case __NR_preadv2:
#endif
#ifdef __NR_pwritev2
    case __NR_pwritev2:
#endif
#ifdef __NR_accept
    case __NR_accept:
#endif
#ifdef __NR_accept4
    case __NR_accept4:
#endif
#ifdef __NR_connect
    case __NR_connect:
#endif
#ifdef __NR_bind
    case __NR_bind:
#endif
#ifdef __NR_listen
    case __NR_listen:
#endif
#ifdef __NR_shutdown
    case __NR_shutdown:
#endif
#ifdef __NR_sendto
    case __NR_sendto:
#endif
#ifdef __NR_recvfrom
    case __NR_recvfrom:
#endif
#ifdef __NR_sendmsg
    case __NR_sendmsg:
#endif
#ifdef __NR_recvmsg
    case __NR_recvmsg:
#endif
#ifdef __NR_sendmmsg
    case __NR_sendmmsg:
#endif
#ifdef __NR_recvmmsg
    case __NR_recvmmsg:
#endif
#ifdef __NR_ioctl
    case __NR_ioctl:
#endif
#ifdef __NR_fcntl
    case __NR_fcntl:
#endif
#ifdef __NR_fsync
    case __NR_fsync:
#endif
#ifdef __NR_fdatasync
    case __NR_fdatasync:
#endif
#ifdef __NR_ftruncate
    case __NR_ftruncate:
#endif
#ifdef __NR_getdents64
    case __NR_getdents64:
#endif
#ifdef __NR_lseek
    case __NR_lseek:
#endif
#ifdef __NR_flock
    case __NR_flock:
#endif
        return 1;
    default:
        return 0;
    }
}

// failed says whether a final result is an errno the program sees. -516
// (ERESTART_RESTARTBLOCK) is in-kernel: a handler turns it into EINTR at
// delivery and none re-runs it through restart_syscall, and this probe sees
// neither, so it is not counted at all.
static __always_inline int failed(long ret)
{
    return ret < 0 && ret >= -PTOP_MAX_ERRNO && ret != -PTOP_ERESTART_RESTARTBLOCK;
}

// is_trampoline says whether a call is uretprobe(2) or uprobe(2), which the
// kernel makes the target enter for a probe on it (#336). They return the
// register the probed function left, not a result of their own: -512 there is no
// restart, and -2 no ENOENT. By number, since the build host's headers may
// predate them.
static __always_inline int is_trampoline(__u32 id)
{
#ifdef __TARGET_ARCH_x86
    return id == 335 || id == 336;
#else
    return 0;
#endif
}

#endif /* PTOP_SYSCALLERR_BPF_H */
