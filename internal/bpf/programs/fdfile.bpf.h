/* SPDX-License-Identifier: GPL-2.0 */
/*
 * fdfile.bpf.h — the file behind one of the current task's fds, read through
 * the task's fd table: task → files → fdt → fd[n].
 *
 * Shared by the syscalls axis, which classifies the fd a read or write hit by
 * its inode type (#176), the io axis, which identifies the file by its
 * inode number so the collector can name it as it was when the call ran
 * rather than when the event is processed (#162), and the offcpu classifier,
 * which tells a read that waits on a socket from one that waits on a file
 * (#228).
 *
 * The kernel structs are declared to the depth needed and relocated by CO-RE,
 * the same way network.bpf.c reads a socket: no vmlinux.h. CO-RE relocates
 * only the fields a program reads, so a field one program needs costs the
 * other nothing.
 */
#ifndef PTOP_FDFILE_BPF_H
#define PTOP_FDFILE_BPF_H

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>

struct inode___ptop {
    unsigned short i_mode;
    unsigned long i_ino;
} __attribute__((preserve_access_index));

struct file___ptop {
    struct inode___ptop *f_inode;
    unsigned int f_flags;
} __attribute__((preserve_access_index));

struct fdtable___ptop {
    unsigned int max_fds;
    struct file___ptop **fd;
} __attribute__((preserve_access_index));

struct files_struct___ptop {
    struct fdtable___ptop *fdt;
} __attribute__((preserve_access_index));

struct task_struct___ptop {
    struct files_struct___ptop *files;
} __attribute__((preserve_access_index));

/* fd_file returns the file the current task holds at fd, or 0 when the fd is
 * out of range, closed, or the table could not be read. */
static __always_inline struct file___ptop *fd_file(long fd)
{
    struct task_struct___ptop *task = (void *)bpf_get_current_task();
    struct files_struct___ptop *files = BPF_CORE_READ(task, files);
    if (!files)
        return 0;
    struct fdtable___ptop *fdt = BPF_CORE_READ(files, fdt);
    if (!fdt)
        return 0;
    unsigned int max = BPF_CORE_READ(fdt, max_fds);
    if (fd < 0 || fd >= max)
        return 0;
    struct file___ptop **fds = BPF_CORE_READ(fdt, fd);
    struct file___ptop *f = 0;
    if (bpf_probe_read_kernel(&f, sizeof(f), &fds[fd]) != 0)
        return 0;
    return f;
}

/* fd_ino is the inode number of the file at fd — what /proc/<pid>/fdinfo/<fd>
 * prints as `ino:` — or 0 when there is none to read. */
static __always_inline __u64 fd_ino(long fd)
{
    struct file___ptop *f = fd_file(fd);
    if (!f)
        return 0;
    return BPF_CORE_READ(f, f_inode, i_ino);
}

/* The class of the file behind an fd: its inode type. An anonymous inode
 * (eventfd, epoll, timerfd, signalfd) has no type bits at all. The values are
 * on the wire through the syscalls axis (SyscallStat.fd_classes) and the
 * offcpu class (#228): keep them in step with the Go side. */
#define FD_CLASS_NONE   0 // not in the read/write family: not classified
#define FD_CLASS_ANON   1 // anonymous inode: eventfd, epoll, timerfd, signalfd
#define FD_CLASS_SOCKET 2
#define FD_CLASS_PIPE   3
#define FD_CLASS_FILE   4 // regular file
#define FD_CLASS_CHAR   5 // character device (a tty, /dev/null)
#define FD_CLASS_OTHER  6 // a directory, a block device…
#define FD_CLASS_UNKNOWN 7 // the fd could not be read

#define PTOP_S_IFMT   0170000
#define PTOP_S_IFSOCK 0140000
#define PTOP_S_IFREG  0100000
#define PTOP_S_IFCHR  0020000
#define PTOP_S_IFIFO  0010000

static __always_inline __u32 file_class(struct file___ptop *f)
{
    if (!f)
        return FD_CLASS_UNKNOWN;
    unsigned short mode = BPF_CORE_READ(f, f_inode, i_mode);
    switch (mode & PTOP_S_IFMT) {
    case 0:
        return FD_CLASS_ANON;
    case PTOP_S_IFSOCK:
        return FD_CLASS_SOCKET;
    case PTOP_S_IFIFO:
        return FD_CLASS_PIPE;
    case PTOP_S_IFREG:
        return FD_CLASS_FILE;
    case PTOP_S_IFCHR:
        return FD_CLASS_CHAR;
    default:
        return FD_CLASS_OTHER;
    }
}

static __always_inline __u32 fd_class(long fd)
{
    return file_class(fd_file(fd));
}

#endif /* PTOP_FDFILE_BPF_H */
