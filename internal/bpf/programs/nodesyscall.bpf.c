// SPDX-License-Identifier: GPL-2.0
// nodesyscall.bpf.c — the syscalls that failed, of every process on the machine
// (#242): counted by cgroup, call, errno and what the call was made on, over an
// interval, in a map that ptop reads.
//
// It is the one part of node mode on the path of every syscall, so it is a class
// of its own, off unless asked for, and is not loaded until then.
//
// Only the exit is hooked. A call that succeeded ends at one comparison. The
// arguments of one that failed are still in the thread's saved registers, which
// bpf_task_pt_regs gives from 5.15; before it no call has a class.
//
// The hook is the plain tracepoint. raw_tp and tp_btf cost ~10ns less a call, and
// from 7.2 run preemptible: a thread preempted inside the program has the kernel
// skip it for every other thread on that CPU. With 8 busy threads on 4 CPUs that
// was two million runs in ten seconds, and here none.

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include "restart.bpf.h"
#include "fdfile.bpf.h"
#include "syscallerr.bpf.h"
#include "nodecost.bpf.h"

char LICENSE[] SEC("license") = "GPL";

// Mirrored in internal/bpf/nodesyscall_spec.go.
#define SERR_NONBLOCK (1 << 0) // the fd was O_NONBLOCK when the call failed
#define SERR_FD       (1 << 1) // a call on an fd: cls is its FD_CLASS_*
#define SERR_COMPAT   (1 << 2) // a 32-bit call: nr is of another table

struct serr_key {
    __u64 slot; // CLOCK_BOOTTIME / agg_interval_ns
    __u64 cgroup_id;
    __u32 nr;
    __u16 err;
    __u8  cls;   // FD_CLASS_NONE: the arguments could not be read
    __u8  flags;
};
struct serr_val {
    __u64 count;
    __u64 first;
    __u64 last;
};

// Plain hash, not LRU: full, it refuses the new key, and the failure is counted
// in serr_lost.
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16384);
    __type(key, struct serr_key);
    __type(value, struct serr_val);
} node_serr SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} serr_lost SEC(".maps");

// A call stopped by a signal, until it is known whether the program gets EINTR
// (restart.bpf.h). LRU: a thread killed there never settles it.
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 4096);
    __type(key, __u32);
    __type(value, struct serr_key);
} serr_stopped SEC(".maps");

const volatile __u64 agg_interval_ns = 10000000000ULL;
const volatile __u32 has_task_pt_regs = 0;

#if defined(__TARGET_ARCH_arm64)
struct pt_regs___serr { __u64 orig_x0; } __attribute__((preserve_access_index));
#define FIRST_ARG(r) BPF_CORE_READ(r, orig_x0) // the result has replaced x0
#define COMPAT_BIT (1UL << 22)                 // TIF_32BIT
struct thread_info___serr { unsigned long flags; } __attribute__((preserve_access_index));
#define COMPAT_WORD thread_info.flags
#else
struct pt_regs___serr { unsigned long di; } __attribute__((preserve_access_index));
#define FIRST_ARG(r) BPF_CORE_READ(r, di)
#define COMPAT_BIT 0x0002UL                    // TS_COMPAT
struct thread_info___serr { __u32 status; } __attribute__((preserve_access_index));
#define COMPAT_WORD thread_info.status
#endif
struct task_struct___serr { struct thread_info___serr thread_info; } __attribute__((preserve_access_index));

// what fills in the call, but for its errno.
static __always_inline void what(struct serr_key *k, __u32 nr)
{
    struct task_struct___serr *task = (void *)bpf_get_current_task();
    k->nr = nr;
    // A 32-bit program numbers its calls by another table, and so does a 64-bit
    // one that enters by int 0x80.
    if (BPF_CORE_READ(task, COMPAT_WORD) & COMPAT_BIT) {
        k->flags = SERR_COMPAT;
        return;
    }
    if (!fd_family(nr))
        return;
    k->flags = SERR_FD;
    if (!has_task_pt_regs)
        return;
    struct pt_regs___serr *regs = (void *)bpf_task_pt_regs(bpf_get_current_task_btf());
    struct file___ptop *f = fd_file((int)FIRST_ARG(regs));
    k->cls = file_class(f);
    if (f && (BPF_CORE_READ(f, f_flags) & PTOP_O_NONBLOCK))
        k->flags |= SERR_NONBLOCK;
}

// add counts a failure. A row is created at zero and then added to, so two CPUs
// that make it at once lose nothing (#251).
static __always_inline void add(struct serr_key *k)
{
    __u64 now = bpf_ktime_get_boot_ns();
    k->slot = now / agg_interval_ns;
    k->cgroup_id = bpf_get_current_cgroup_id();
    struct serr_val *v = bpf_map_lookup_elem(&node_serr, k);
    if (!v) {
        struct serr_val zero = {.first = now, .last = now};
        bpf_map_update_elem(&node_serr, k, &zero, BPF_NOEXIST);
        v = bpf_map_lookup_elem(&node_serr, k);
        if (!v) {
            __u32 first = 0;
            __u64 *n = bpf_map_lookup_elem(&serr_lost, &first);
            if (n)
                __sync_fetch_and_add(n, 1);
            return;
        }
    }
    __sync_fetch_and_add(&v->count, 1);
    if (now < v->first)
        v->first = now;
    if (now > v->last)
        v->last = now;
}

static __always_inline int syscall_failed(long id, long ret)
{
    __u32 tid = (__u32)bpf_get_current_pid_tgid();
    // rt_sigreturn's own exit has no number any more. It returns the register it
    // restores: -EINTR there is what a handler left the stopped call to return.
    if (id < 0) {
        if (ret != -PTOP_EINTR)
            return 0;
        struct serr_key *s = bpf_map_lookup_elem(&serr_stopped, &tid);
        if (!s)
            return 0;
        struct serr_key k = *s;
        bpf_map_delete_elem(&serr_stopped, &tid);
        add(&k);
        return 0;
    }
    if (is_trampoline(id))
        return 0;
    struct serr_key k = {};
    if (ret_restarts(ret)) {
        what(&k, id);
        k.err = PTOP_EINTR;
        bpf_map_update_elem(&serr_stopped, &tid, &k, BPF_ANY);
        return 0;
    }
    // This one is over, or will return EINTR uncounted (ERESTART_RESTARTBLOCK),
    // and the handler's return is then its own: a call stopped before it was
    // re-run, unseen.
    if (ret == -PTOP_EINTR || ret == -PTOP_ERESTART_RESTARTBLOCK)
        bpf_map_delete_elem(&serr_stopped, &tid);
    if (!failed(ret))
        return 0;
    what(&k, id);
    k.err = (__u16)-ret;
    add(&k);
    return 0;
}

struct sys_exit_args {
    unsigned long long _pad;
    long id;
    long ret;
};

#define COST_SERR 0

SEC("tracepoint/raw_syscalls/sys_exit")
int handle_node_syscall(struct sys_exit_args *ctx)
{
    __u64 t0 = cost_begin(COST_SERR);
    long ret = ctx->ret;
    if (ret < 0 && ret >= -PTOP_MAX_ERRNO)
        syscall_failed(ctx->id, ret);
    cost_end(COST_SERR, t0);
    return 0;
}
