// SPDX-License-Identifier: GPL-2.0
//
// syscalls.bpf.c — counts syscalls and measures latency per (enter, exit)
// raw_syscalls of the target PID.
//
// Maps:
//   target_pid     ARRAY[1]  struct target_filter (written by the Go loader)
//   syscall_count  HASH      syscall_id → {count, total_lat_ns, errors, unkeyed}
//   enter_ts       HASH      tgid_pid → {ts_ns, arg0, path, syscall_id, fd_class}
//                            correlates enter→exit to compute latency
//   restarting     LRU_HASH  tgid_pid → a call stopped by a signal that the
//                            kernel may re-run (restart.bpf.h, #160)
//   syscall_fdclass HASH     {syscall_id, fd class} → {count, total_lat_ns},
//                            for the read and write family only (#176)
//   syscall_errors HASH      {syscall_id, errno, class, flags} →
//                            {count, first_ns, last_ns}: failed calls (#242)
//   path_classes   LPM_TRIE  path prefix → PATH_CLASS_*, written by the Go
//                            side: system directories and the target's
//                            kubelet volumes (#242)
//   path_scratch   PERCPU_ARRAY[1] the failed call's path, as a trie key
//
// Compilation (run by `make gen` on Linux):
//   clang -O2 -g -target bpf -D__TARGET_ARCH_arm64 \
//     -I/usr/include/bpf \
//     -c programs/syscalls.bpf.c -o programs/syscalls.bpf.o
//
// The Go loader (internal/bpf/syscalls.go) embeds the .o via go:embed and
// uses cilium/ebpf to load it, attach the tracepoints and read the
// syscall_count map.

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <asm/unistd.h>
#include "target.bpf.h"
#include "restart.bpf.h"
#include "fdfile.bpf.h"

char LICENSE[] SEC("license") = "GPL";

// raw_syscalls tracepoint structures — stable in the kernel since ~2010.
// Defining them inline avoids a dependency on vmlinux.h, which is large
// and arch-specific. The first u64 is padding for the tracepoint header
// (common_type/flag/preempt/pid).
struct sys_enter_args {
    unsigned long long _pad;
    long id;
    unsigned long args[6];
};

struct sys_exit_args {
    unsigned long long _pad;
    long _id; // unread: the id comes from the entry
    long ret;
};

struct syscall_stat {
    __u64 count;
    __u64 total_lat_ns;
    __u64 errors;     // the calls among count that returned an errno (#242)
    __u64 unkeyed;    // the errors syscall_errors had no room to key
};

struct enter_data {
    __u64 ts_ns;
    __u64 arg0;       // a re-run enters with the same arguments
    __u64 path;       // the path a path call names, a user pointer; 0 otherwise
    __u32 syscall_id;
    __u32 fd_class;   // FD_CLASS_* for the read/write family, FD_CLASS_NONE otherwise
};

// A call stopped by a restart code, waiting to learn whether it is re-run.
struct restart_data {
    __u64 ts_ns;      // when it first entered
    __u64 end_ns;     // when it stopped: its end, if it returned EINTR
    __u64 arg0;
    __u64 path;
    __u32 syscall_id;
    __u32 fd_class;
};

// ─── The class of fd a read or write hit (#176) ─────────────────────────────
//
// `read` and `write` by name mix the application's I/O with the Go runtime's
// netpoller waking itself through an eventfd: measured on an I/O-free Go
// program, every read and write was on one anon_inode:[eventfd]. The class is
// the file's inode type, read once at entry: an anonymous inode (eventfd,
// epoll, timerfd, signalfd) has no type bits at all.
//
// The fd table is read through fdfile.bpf.h, shared with the io axis (#162),
// and so is the class (FD_CLASS_*, fd_class), shared with offcpu.bpf.c (#228).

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

// ─── Failed calls (#242) ────────────────────────────────────────────────────
//
// An application can swallow an error and log nothing; the kernel still
// returned it. A failure is counted at the call's final result: after the
// restart handling (restart.bpf.h), so a call the kernel re-runs is one call,
// and an in-kernel restart code is never counted.
//
// A failed call on an fd says what the fd was: its class, and whether it was
// non-blocking, since EAGAIN there is a readiness loop and on a blocking fd a
// timeout. Both are read only when the call failed, so a call that succeeds
// pays one comparison. So is a path call's path (below). The rest of the class
// (a process, memory) is a function of the syscall, and the collector assigns
// it.

#define PTOP_MAX_ERRNO             4095
#define PTOP_ERESTART_RESTARTBLOCK 516
// O_NONBLOCK is asm-generic's on both architectures ptop builds for.
#define PTOP_O_NONBLOCK            04000

#define ERR_NONBLOCK 1 // the fd was O_NONBLOCK when the call failed
#define ERR_PATH     2 // a path call: the key's class is a PATH_CLASS_*

// ─── The class of a failed call's path (#242) ───────────────────────────────
//
// An ENOENT under a system directory is how a search moves on (PATH, the
// library path); in a mounted volume it is a finding. The path is read where
// the call failed, never where it succeeded, and looked up in a trie the Go
// side writes: the system directories, and the target's kubelet volumes at
// their mount points, each prefix ending in '/'. The longest prefix wins, so a
// volume mounted under /etc is a volume. "/" itself is "other", and the Go
// side writes it only where it read the target's mounts: without them a path
// outside the system directories could be in a volume, and stays
// unclassified. A relative path matches no entry and stays unclassified too:
// its directory is the cwd's or a dirfd's, which this probe does not resolve.
// The path is read as the call passed it, not normalized, and its first
// PATH_CLASS_LEN - 1 bytes decide.

#define PATH_CLASS_UNCLASSIFIED 0 // relative, unreadable, or no entry covers it
#define PATH_CLASS_SYSTEM       1
#define PATH_CLASS_VOLUME       2
#define PATH_CLASS_OTHER        3
#define PATH_CLASS_LEN          256 // the largest key an LPM trie takes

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

// path_arg is the argument that holds the path a path call names, -1 outside
// the family. It is the first path the call names, except symlink's, whose
// first is the link's content: the path that can fail is the link. The set is
// the collector's pathCalls, which TestPathFamilyMatchesCollector checks.
static __always_inline int path_arg(__u32 id)
{
    switch (id) {
#ifdef __NR_open
    case __NR_open:
#endif
#ifdef __NR_creat
    case __NR_creat:
#endif
#ifdef __NR_stat
    case __NR_stat:
#endif
#ifdef __NR_lstat
    case __NR_lstat:
#endif
#ifdef __NR_statfs
    case __NR_statfs:
#endif
#ifdef __NR_access
    case __NR_access:
#endif
#ifdef __NR_execve
    case __NR_execve:
#endif
#ifdef __NR_unlink
    case __NR_unlink:
#endif
#ifdef __NR_rename
    case __NR_rename:
#endif
#ifdef __NR_mkdir
    case __NR_mkdir:
#endif
#ifdef __NR_rmdir
    case __NR_rmdir:
#endif
#ifdef __NR_readlink
    case __NR_readlink:
#endif
#ifdef __NR_chdir
    case __NR_chdir:
#endif
#ifdef __NR_chroot
    case __NR_chroot:
#endif
#ifdef __NR_chmod
    case __NR_chmod:
#endif
#ifdef __NR_chown
    case __NR_chown:
#endif
#ifdef __NR_lchown
    case __NR_lchown:
#endif
#ifdef __NR_link
    case __NR_link:
#endif
#ifdef __NR_truncate
    case __NR_truncate:
#endif
#ifdef __NR_mknod
    case __NR_mknod:
#endif
#ifdef __NR_utimes
    case __NR_utimes:
#endif
#ifdef __NR_getxattr
    case __NR_getxattr:
#endif
#ifdef __NR_lgetxattr
    case __NR_lgetxattr:
#endif
#ifdef __NR_setxattr
    case __NR_setxattr:
#endif
#ifdef __NR_lsetxattr
    case __NR_lsetxattr:
#endif
#ifdef __NR_listxattr
    case __NR_listxattr:
#endif
#ifdef __NR_llistxattr
    case __NR_llistxattr:
#endif
#ifdef __NR_removexattr
    case __NR_removexattr:
#endif
#ifdef __NR_lremovexattr
    case __NR_lremovexattr:
#endif
        return 0;
#ifdef __NR_openat
    case __NR_openat:
#endif
#ifdef __NR_openat2
    case __NR_openat2:
#endif
#ifdef __NR_newfstatat
    case __NR_newfstatat:
#endif
#ifdef __NR_statx
    case __NR_statx:
#endif
#ifdef __NR_faccessat
    case __NR_faccessat:
#endif
#ifdef __NR_faccessat2
    case __NR_faccessat2:
#endif
#ifdef __NR_execveat
    case __NR_execveat:
#endif
#ifdef __NR_unlinkat
    case __NR_unlinkat:
#endif
#ifdef __NR_renameat
    case __NR_renameat:
#endif
#ifdef __NR_renameat2
    case __NR_renameat2:
#endif
#ifdef __NR_mkdirat
    case __NR_mkdirat:
#endif
#ifdef __NR_readlinkat
    case __NR_readlinkat:
#endif
#ifdef __NR_fchmodat
    case __NR_fchmodat:
#endif
#ifdef __NR_fchmodat2
    case __NR_fchmodat2:
#endif
#ifdef __NR_fchownat
    case __NR_fchownat:
#endif
#ifdef __NR_linkat
    case __NR_linkat:
#endif
#ifdef __NR_mknodat
    case __NR_mknodat:
#endif
#ifdef __NR_utimensat
    case __NR_utimensat:
#endif
#ifdef __NR_futimesat
    case __NR_futimesat:
#endif
#ifdef __NR_symlink
    case __NR_symlink:
#endif
        return 1;
#ifdef __NR_symlinkat
    case __NR_symlinkat:
#endif
        return 2;
    default:
        return -1;
    }
}

// path_ptr is the user pointer to the path a path call names, 0 outside the
// family. Read at entry, since the exit has no arguments; the path itself is
// read only at the exit, and only when the call failed.
static __always_inline __u64 path_ptr(struct sys_enter_args *ctx, __u32 id)
{
    switch (path_arg(id)) {
    case 0:
        return ctx->args[0];
    case 1:
        return ctx->args[1];
    case 2:
        return ctx->args[2];
    }
    return 0;
}

// failed says whether a final result is an errno the program sees. -516
// (ERESTART_RESTARTBLOCK) is in-kernel: a handler turns it into EINTR at
// delivery and none re-runs it through restart_syscall, and this probe sees
// neither, so it is not counted at all.
static __always_inline int failed(long ret)
{
    return ret < 0 && ret >= -PTOP_MAX_ERRNO && ret != -PTOP_ERESTART_RESTARTBLOCK;
}

struct err_key {
    __u32 syscall_id;
    __u16 err;       // the errno, positive
    __u8  cls;       // FD_CLASS_* for the fd family, PATH_CLASS_* with ERR_PATH, 0 otherwise
    __u8  flags;     // ERR_*
};

struct path_key {
    __u32 prefixlen; // in bits
    __u8  data[PATH_CLASS_LEN];
};

struct err_stat {
    __u64 count;
    __u64 first_ns;  // the first failure since the attach
    __u64 last_ns;
};

struct fdclass_key {
    __u32 syscall_id;
    __u32 fd_class;
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, struct target_filter);
    __uint(max_entries, 1);
} target_pid SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, __u32);
    __type(value, struct syscall_stat);
    __uint(max_entries, 512);
} syscall_count SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, __u64);
    __type(value, struct enter_data);
    __uint(max_entries, 10240);
} enter_ts SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, struct fdclass_key);
    __type(value, struct syscall_stat);
    __uint(max_entries, 128);
} syscall_fdclass SEC(".maps");

// Plain hash, not LRU: an eviction would lose a key's count without a trace.
// Full, it refuses the new key, and the call is counted in its syscall's
// unkeyed instead.
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, struct err_key);
    __type(value, struct err_stat);
    __uint(max_entries, 1024);
} syscall_errors SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __type(key, struct path_key);
    __type(value, __u32);
    __uint(max_entries, 256);
    __uint(map_flags, BPF_F_NO_PREALLOC);
} path_classes SEC(".maps");

// The key is larger than a program's stack can spare.
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, __u32);
    __type(value, struct path_key);
    __uint(max_entries, 1);
} path_scratch SEC(".maps");

// LRU: a thread killed inside the call never settles it.
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, __u64);
    __type(value, struct restart_data);
    __uint(max_entries, 10240);
} restarting SEC(".maps");

// is_target returns 1 if the current task belongs to the target process,
// resolving pids inside the target's PID namespace (see target.bpf.h).
static __always_inline int is_target(void)
{
    return pid_is_target(&target_pid);
}

// A row is created at zero with BPF_NOEXIST and looked up again, never inserted
// holding the first call: two CPUs ending the same syscall's first calls
// together both miss the lookup, and with BPF_ANY the second insert replaced
// the first, losing a call (#251).
static __always_inline void account_class(__u32 sc_id, __u32 cls, __u64 lat_ns, int err)
{
    if (cls == FD_CLASS_NONE)
        return;
    struct fdclass_key k = {.syscall_id = sc_id, .fd_class = cls};
    struct syscall_stat *stat = bpf_map_lookup_elem(&syscall_fdclass, &k);
    if (!stat) {
        struct syscall_stat zero = {};
        bpf_map_update_elem(&syscall_fdclass, &k, &zero, BPF_NOEXIST);
        stat = bpf_map_lookup_elem(&syscall_fdclass, &k);
        if (!stat)
            return; // the map is full
    }
    __sync_fetch_and_add(&stat->count, 1);
    __sync_fetch_and_add(&stat->total_lat_ns, lat_ns);
    if (err)
        __sync_fetch_and_add(&stat->errors, 1);
}

static __always_inline void account(__u32 sc_id, __u64 lat_ns, int err)
{
    struct syscall_stat *stat = bpf_map_lookup_elem(&syscall_count, &sc_id);
    if (!stat) {
        struct syscall_stat zero = {};
        bpf_map_update_elem(&syscall_count, &sc_id, &zero, BPF_NOEXIST);
        stat = bpf_map_lookup_elem(&syscall_count, &sc_id);
        if (!stat)
            return; // the map is full
    }
    __sync_fetch_and_add(&stat->count, 1);
    __sync_fetch_and_add(&stat->total_lat_ns, lat_ns);
    if (err)
        __sync_fetch_and_add(&stat->errors, 1);
}

// path_class reads a failed call's path and looks its class up.
static __always_inline __u8 path_class(__u64 uptr)
{
    __u32 zero = 0;
    struct path_key *k = bpf_map_lookup_elem(&path_scratch, &zero);
    if (!k || !uptr)
        return PATH_CLASS_UNCLASSIFIED;
    long n = bpf_probe_read_user_str(k->data, sizeof(k->data), (const void *)uptr);
    if (n <= 1)
        return PATH_CLASS_UNCLASSIFIED; // unreadable, or empty (AT_EMPTY_PATH)
    k->prefixlen = (__u32)(n - 1) * 8;
    __u32 *cls = bpf_map_lookup_elem(&path_classes, k);
    return cls ? (__u8)*cls : PATH_CLASS_UNCLASSIFIED;
}

// account_error keys a failed call. cls is the class the entry found for the
// read/write family, and the fd is read again here for the rest of the fd
// family and for its flags. A path call's path is read here, and only here.
// Created at zero with BPF_NOEXIST and looked up again, as every row here is
// (#251).
static __always_inline void account_error(__u32 sc_id, long ret, __u32 cls, __u64 arg0, __u64 path, __u64 now)
{
    struct err_key k = {.syscall_id = sc_id, .err = (__u16)(-ret)};
    if (fd_family(sc_id)) {
        struct file___ptop *f = fd_file((long)arg0);
        k.cls = cls != FD_CLASS_NONE ? cls : file_class(f);
        if (f && (BPF_CORE_READ(f, f_flags) & PTOP_O_NONBLOCK))
            k.flags |= ERR_NONBLOCK;
    } else if (path_arg(sc_id) >= 0) {
        k.cls = path_class(path);
        k.flags |= ERR_PATH;
    }
    struct err_stat *st = bpf_map_lookup_elem(&syscall_errors, &k);
    if (!st) {
        struct err_stat init = {.first_ns = now};
        bpf_map_update_elem(&syscall_errors, &k, &init, BPF_NOEXIST);
        st = bpf_map_lookup_elem(&syscall_errors, &k);
        if (!st) {
            // account() has created the syscall's row already.
            struct syscall_stat *row = bpf_map_lookup_elem(&syscall_count, &sc_id);
            if (row)
                __sync_fetch_and_add(&row->unkeyed, 1);
            return;
        }
    }
    __sync_fetch_and_add(&st->count, 1);
    st->last_ns = now;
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

SEC("tracepoint/raw_syscalls/sys_enter")
int handle_sys_enter(struct sys_enter_args *ctx)
{
    if (!is_target())
        return 0;

    __u64 pid_tgid = bpf_get_current_pid_tgid();
    struct enter_data data = {
        .ts_ns      = bpf_ktime_get_ns(),
        .arg0       = ctx->args[0],
        .syscall_id = (__u32)ctx->id,
    };
    data.path = path_ptr(ctx, data.syscall_id);
    if (rw_family(data.syscall_id))
        data.fd_class = fd_class((long)ctx->args[0]);
    // The kernel re-running a call a signal stopped: one call, timed from
    // its first entry (#160).
    struct restart_data *r = bpf_map_lookup_elem(&restarting, &pid_tgid);
    if (r && r->syscall_id == data.syscall_id && r->arg0 == data.arg0) {
        data.ts_ns = r->ts_ns;
        bpf_map_delete_elem(&restarting, &pid_tgid);
    }
    bpf_map_update_elem(&enter_ts, &pid_tgid, &data, BPF_ANY);
    return 0;
}

SEC("tracepoint/raw_syscalls/sys_exit")
int handle_sys_exit(struct sys_exit_args *ctx)
{
    if (!is_target())
        return 0;

    __u64 pid_tgid = bpf_get_current_pid_tgid();
    struct enter_data *enter = bpf_map_lookup_elem(&enter_ts, &pid_tgid);
    if (!enter)
        return 0;

    __u64 now = bpf_ktime_get_ns();
    __u32 sc_id = enter->syscall_id;
    __u32 cls = enter->fd_class;
    __u64 start = enter->ts_ns;
    __u64 arg0 = enter->arg0;
    __u64 path = enter->path;
    long ret = is_trampoline(sc_id) ? 0 : ctx->ret;
    if (ret_restarts(ret)) {
        // Not over yet, or over with EINTR: restart.bpf.h.
        struct restart_data r = {
            .ts_ns      = start,
            .end_ns     = now,
            .arg0       = arg0,
            .path       = path,
            .syscall_id = sc_id,
            .fd_class   = cls,
        };
        bpf_map_update_elem(&restarting, &pid_tgid, &r, BPF_ANY);
        bpf_map_delete_elem(&enter_ts, &pid_tgid);
        return 0;
    }
    bpf_map_delete_elem(&enter_ts, &pid_tgid);

    // The id comes from the entry: rt_sigreturn exits with the id the frame
    // restored, -1 on x86 and arm64.
    if (sc_id == __NR_rt_sigreturn && ret == -PTOP_EINTR) {
        struct restart_data *r = bpf_map_lookup_elem(&restarting, &pid_tgid);
        if (r) {
            account(r->syscall_id, r->end_ns - r->ts_ns, 1);
            account_class(r->syscall_id, r->fd_class, r->end_ns - r->ts_ns, 1);
            account_error(r->syscall_id, -PTOP_EINTR, r->fd_class, r->arg0, r->path, r->end_ns);
            bpf_map_delete_elem(&restarting, &pid_tgid);
        }
    }
    // rt_sigreturn returns the register it restored, not a result of its own.
    int err = sc_id != __NR_rt_sigreturn && failed(ret);
    account(sc_id, now - start, err);
    account_class(sc_id, cls, now - start, err);
    if (err)
        account_error(sc_id, ret, cls, arg0, path, now);
    return 0;
}
