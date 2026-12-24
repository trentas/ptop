// SPDX-License-Identifier: GPL-2.0
//
// futex.bpf.c — traces target PID's futex operations on
// raw_syscalls:sys_enter / sys_exit, matched by number, plus
// signal:signal_deliver to settle a wait a signal stopped (#164).
//
// Purpose:
//   Every userspace synchronization primitive on Linux (pthread_mutex,
//   sem_t, std::mutex, Go's sync.Mutex, …) falls into futex(2) under
//   contention. Counting WAITs per uaddr reveals where the program is
//   serializing.
//
// Maps:
//   futex_target_pid    ARRAY[1]  struct target_filter (written by the Go loader)
//   futex_inflight      HASH      tgid_pid → {uaddr, op, ts_ns, stack_id}
//                                 correlates enter→exit to compute
//                                 per-call latency, and carries the stack
//                                 captured at enter to the exit that accounts it
//   futex_stats         HASH      {uaddr, stack_id} → {wait_count, wake_count,
//                                 lat_sum_ns, lat_count, last_wait_tid,
//                                 last_wake_tid}
//   futex_stacks        STACK_TRACE  user stacks captured at the WAIT call site
//   futex_restarting    LRU_HASH  tgid_pid → a call stopped by a signal that
//                                 the kernel may re-run (#164, restart.bpf.h)
//
// Why the key carries a stack id (#89):
//   uaddr alone identifies a lock only inside the live process — ASLR and
//   arena reuse give the same logical lock a different address on the next
//   run. The stack captured where a thread blocks is the address-independent
//   identity (module+offset survives ASLR), so waits are counted per
//   (uaddr, contention site) and userspace picks the dominant site as the
//   lock's name. Wake-class calls get stack_id = -1: they never name a lock,
//   and skipping the walk keeps the cheap path cheap.
//
// Why raw_syscalls and not syscalls:sys_{enter,exit}_futex (#261):
//   from kernel 7.2 a per-syscall event runs its BPF program preemptible
//   (trace_call_bpf_faultable), guarded by a recursion slot per program and
//   per CPU. A thread preempted inside the program holds that CPU's slot, and
//   every other thread's futex there meanwhile skips the program: the kernel
//   counts it in the program's recursion misses and nothing else. On a 7.3
//   host with eight waiters woken together on four CPUs, 3 to 20 runs in ~7k
//   were skipped, and the selftest's futexrace read 1589-1597 for 1600.
//   raw_syscalls still runs its programs with preemption off: 0 misses in
//   100k runs of the syscalls probe in the same rounds. It fires for every
//   syscall on the host, so the number is tested first, as io does (#159).
//
//   The numbers come from the kernel's <asm/unistd.h> for the architecture
//   the object is compiled on: the 64-bit table. A 32-bit task numbers its
//   calls from another one, so the loader refuses a 32-bit target in pid mode
//   (futex.go). The per-syscall events skipped compat tasks altogether.
//
// Op filtering:
//   FUTEX_CMD_MASK = 0x7F strips FUTEX_PRIVATE_FLAG (0x80) and
//   FUTEX_CLOCK_REALTIME (0x100). We classify each base op as
//   "wait" (thread sleeps) or "wake" (wakes others).

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <asm/unistd.h>
#include "target.bpf.h"
#include "restart.bpf.h"
#define STACKCOPY_TASK_REGS
#include "stackcopy.bpf.h"

char LICENSE[] SEC("license") = "GPL";

#define FUTEX_CMD_MASK 0x7F

// User-stack depth captured per contention site — enough to step over libc's
// pthread/futex wrappers and reach the application caller. Mirrors
// heap.bpf.c's HEAP_STACK_DEPTH; futexStackDepth in internal/bpf/futex.go.
#define FUTEX_STACK_DEPTH 32

// Wait-class ops (thread sleeps on the uaddr)
#define FUTEX_WAIT             0
#define FUTEX_LOCK_PI          6
#define FUTEX_WAIT_BITSET      9
#define FUTEX_WAIT_REQUEUE_PI 11

// Wake-class ops (thread wakes others)
#define FUTEX_WAKE         1
#define FUTEX_REQUEUE      3
#define FUTEX_CMP_REQUEUE  4
#define FUTEX_WAKE_OP      5
#define FUTEX_UNLOCK_PI    7
#define FUTEX_WAKE_BITSET 10

// raw_syscalls/sys_enter layout: common header (8B), the syscall number and
// its six arguments. futex(uaddr, op, val, utime, uaddr2, val3).
struct sys_enter_args {
    unsigned long long _pad;
    long id;
    unsigned long args[6];
};

// raw_syscalls/sys_exit layout: common header (8B), the syscall number, the
// return value.
struct sys_exit_args {
    unsigned long long _pad;
    long id;
    long ret;
};

struct futex_inflight {
    __u64 uaddr;
    __u64 ts_ns;
    __u32 op;
    __s32 stack_id; // wait-site user stack (<0 → unknown, or a wake op)
};

// A call stopped by a restart code, waiting to learn whether it is re-run.
struct futex_pending {
    struct futex_inflight inf;
    __u64 end_ns; // when it stopped: its end, if it returned EINTR
    __s64 ret;    // the restart code, which with the handler decides
};

// Layout of the signal:signal_deliver tracepoint: the handler and flags the
// kernel is about to apply to the signal it dequeued.
// /sys/kernel/tracing/events/signal/signal_deliver/format
struct signal_deliver_args {
    unsigned long long _pad;
    int _sig;
    int _errno;
    int _code;
    int _pad2;
    unsigned long sa_handler;
    unsigned long sa_flags;
};

// futex_stats key. A hash key is compared byte-wise, so _pad must be zeroed on
// every lookup/update — always build it as `struct futex_key k = {};`.
// Mirrored by FutexKey in internal/bpf/futex.go.
struct futex_key {
    __u64 uaddr;
    __s32 stack_id;
    __u32 _pad;
};

struct futex_stat {
    __u64 wait_count;
    __u64 wake_count;
    __u64 lat_sum_ns;
    __u64 lat_count;
    __u32 last_wait_tid;
    __u32 last_wake_tid;
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, struct target_filter);
    __uint(max_entries, 1);
} futex_target_pid SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, __u64);
    __type(value, struct futex_inflight);
    __uint(max_entries, 8192);
} futex_inflight SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, struct futex_key);
    __type(value, struct futex_stat);
    __uint(max_entries, 8192); // (lock × contention site) pairs, not locks
} futex_stats SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_STACK_TRACE);
    __uint(key_size, sizeof(__u32));
    __uint(value_size, FUTEX_STACK_DEPTH * sizeof(__u64));
    __uint(max_entries, 4096);
} futex_stacks SEC(".maps");

// LRU: a thread killed inside the call never settles it.
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, __u64);
    __type(value, struct futex_pending);
    __uint(max_entries, 8192);
} futex_restarting SEC(".maps");

static __always_inline int is_futex_target(void)
{
    return pid_is_target(&futex_target_pid);
}

static __always_inline int is_wait_op(__u32 op)
{
    return op == FUTEX_WAIT || op == FUTEX_WAIT_BITSET ||
           op == FUTEX_LOCK_PI || op == FUTEX_WAIT_REQUEUE_PI;
}

static __always_inline int is_wake_op(__u32 op)
{
    return op == FUTEX_WAKE || op == FUTEX_WAKE_BITSET ||
           op == FUTEX_REQUEUE || op == FUTEX_CMP_REQUEUE ||
           op == FUTEX_WAKE_OP || op == FUTEX_UNLOCK_PI;
}

// account_futex counts one finished call against its (uaddr, site) row.
//
// The row is created at zero with BPF_NOEXIST and looked up again, never
// inserted holding the first count. Two CPUs whose calls end together both
// miss the lookup; inserting with BPF_ANY, the second insert replaced the
// first and one call was lost. The selftest's futex case read 399 for 400 now
// and then that way (#251).
static __always_inline void account_futex(const struct futex_inflight *inf, __u32 tid, __u64 lat_ns)
{
    __u32 op = inf->op;
    struct futex_key key = {}; // zero-init: the padding is part of the hash key
    key.uaddr = inf->uaddr;
    key.stack_id = inf->stack_id;

    struct futex_stat *s = bpf_map_lookup_elem(&futex_stats, &key);
    if (!s) {
        struct futex_stat zero = {};
        bpf_map_update_elem(&futex_stats, &key, &zero, BPF_NOEXIST);
        s = bpf_map_lookup_elem(&futex_stats, &key);
        if (!s)
            return; // the map is full
    }
    if (is_wait_op(op)) {
        __sync_fetch_and_add(&s->wait_count, 1);
        s->last_wait_tid = tid;
    } else {
        __sync_fetch_and_add(&s->wake_count, 1);
        s->last_wake_tid = tid;
    }
    __sync_fetch_and_add(&s->lat_sum_ns, lat_ns);
    __sync_fetch_and_add(&s->lat_count, 1);
}

SEC("tracepoint/raw_syscalls/sys_enter")
int handle_enter_futex(struct sys_enter_args *ctx)
{
    if (ctx->id != __NR_futex)
        return 0;
    if (!is_futex_target())
        return 0;

    __u32 base_op = (__u32)(ctx->args[1] & FUTEX_CMD_MASK);
    if (!is_wait_op(base_op) && !is_wake_op(base_op))
        return 0;

    __u64 pid_tgid = bpf_get_current_pid_tgid();
    struct futex_inflight inf = {
        .uaddr = ctx->args[0],
        .ts_ns = bpf_ktime_get_ns(),
        .op    = base_op,
    };
    // The kernel re-running a wait a signal stopped: one wait, timed from its
    // first entry, from the same site (#164).
    struct futex_pending *r = bpf_map_lookup_elem(&futex_restarting, &pid_tgid);
    if (r && r->inf.uaddr == inf.uaddr && r->inf.op == base_op) {
        inf.ts_ns = r->inf.ts_ns;
        inf.stack_id = r->inf.stack_id;
        bpf_map_delete_elem(&futex_restarting, &pid_tgid);
    } else {
        // Only a WAIT names a lock (the caller is blocking ON it); a WAKE is
        // the release path and would only add noise plus a stack walk.
        inf.stack_id = -1;
        if (is_wait_op(base_op)) {
            inf.stack_id = (__s32)bpf_get_stackid(ctx, &futex_stacks, BPF_F_USER_STACK);
            // Beside it, for some, a copy that names the site past a frame
            // with no frame pointer (#221). It says who waits on this word
            // through this stack; the count stays with the row.
            struct stackcopy_state *sc = stackcopy_begin();
            if (sc) {
                __u32 p = stackcopy_draw(sc, 0);
                if (p)
                    stackcopy_take(sc, ctx, p, inf.uaddr, inf.stack_id);
            }
        }
    }
    bpf_map_update_elem(&futex_inflight, &pid_tgid, &inf, BPF_ANY);
    return 0;
}

SEC("tracepoint/raw_syscalls/sys_exit")
int handle_exit_futex(struct sys_exit_args *ctx)
{
    if (ctx->id != __NR_futex)
        return 0;
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    struct futex_inflight *inf = bpf_map_lookup_elem(&futex_inflight, &pid_tgid);
    if (!inf)
        return 0;

    __u64 now = bpf_ktime_get_ns();
    if (ret_restarts(ctx->ret)) {
        // Not over yet, or over with EINTR: settled at signal_deliver or at
        // the re-entry (restart.bpf.h).
        struct futex_pending r = {.inf = *inf, .end_ns = now, .ret = ctx->ret};
        bpf_map_update_elem(&futex_restarting, &pid_tgid, &r, BPF_ANY);
    } else {
        account_futex(inf, (__u32)pid_tgid, now - inf->ts_ns);
    }
    bpf_map_delete_elem(&futex_inflight, &pid_tgid);
    return 0;
}

// The verdict is taken where the kernel takes it: the handler and flags of the
// signal it is about to deliver to the thread. (The per-syscall events this
// probe used before #261 never saw rt_sigreturn's exit, which settles it for
// the io and syscalls probes.)
SEC("tracepoint/signal/signal_deliver")
int handle_signal_deliver(struct signal_deliver_args *ctx)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    struct futex_pending *r = bpf_map_lookup_elem(&futex_restarting, &pid_tgid);
    if (!r)
        return 0;
    if (!signal_returns_eintr(r->ret, ctx->sa_handler, ctx->sa_flags))
        return 0;
    account_futex(&r->inf, (__u32)pid_tgid, r->end_ns - r->inf.ts_ns);
    bpf_map_delete_elem(&futex_restarting, &pid_tgid);
    return 0;
}
