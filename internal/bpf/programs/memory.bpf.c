// SPDX-License-Identifier: GPL-2.0
//
// memory.bpf.c — memory counters for the target PID:
//
//   - kprobe handle_mm_fault          → page faults (cross-arch)
//   - raw_syscalls/sys_enter, by number:
//       mmap                          → mmap allocations
//       munmap                        → munmap deallocations
//       brk                           → heap growth (sbrk-style)
//
// Why raw_syscalls and not syscalls:sys_enter_{mmap,munmap,brk} (#264):
//   from kernel 7.2 a per-syscall event runs its program preemptible, with a
//   recursion slot per program and CPU, and a run preempted inside it makes
//   every other thread's call on that CPU skip the program (#261). Sixteen
//   threads released together on four CPUs lost 2 to 9 mmaps in 1600.
//   raw_syscalls runs its programs with preemption off. The number is tested
//   first; the numbers are the 64-bit table's, so the loader refuses a 32-bit
//   target in pid mode (memory.go).
//
// Why kprobe handle_mm_fault and not the exceptions:page_fault_user tracepoint?
//   exceptions:page_fault_user is x86-only (lives in arch/x86/). handle_mm_fault
//   is the canonical function in mm/memory.c, exists on every Linux arch, is
//   called in process context where the pid filter works.
//   Trade-off: the kprobe can fail if the kernel has the symbol inlined or
//   renamed (rare for handle_mm_fault). The Go loader treats it as a warning.
//
// Maps:
//   mem_target_pid    ARRAY[1]  struct target_filter (written by the Go loader)
//   mem_counters      ARRAY[1]  struct {page_faults, mmaps, munmaps, brks}
//
// RSS is NOT sampled here — /proc/<pid>/statm is cheap and stable; doing RSS
// via eBPF would require walking the mm_struct's VMAs, more expensive and
// arch-fragile.

#include <linux/bpf.h>
#include <linux/ptrace.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <asm/unistd.h>
#include "target.bpf.h"

char LICENSE[] SEC("license") = "GPL";

struct mem_counters {
    __u64 page_faults;
    __u64 mmap_count;
    __u64 munmap_count;
    __u64 brk_count;
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, struct target_filter);
    __uint(max_entries, 1);
} mem_target_pid SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, struct mem_counters);
    __uint(max_entries, 1);
} mem_counters SEC(".maps");

static __always_inline int is_mem_target(void)
{
    return pid_is_target(&mem_target_pid);
}

static __always_inline struct mem_counters *get_counters(void)
{
    __u32 zero = 0;
    return bpf_map_lookup_elem(&mem_counters, &zero);
}

SEC("kprobe/handle_mm_fault")
int BPF_KPROBE(kp_handle_mm_fault)
{
    if (!is_mem_target())
        return 0;
    struct mem_counters *c = get_counters();
    if (c)
        __sync_fetch_and_add(&c->page_faults, 1);
    return 0;
}

// raw_syscalls/sys_enter layout: common header (8B), the syscall number and
// its six arguments.
struct sys_enter_args {
    unsigned long long _pad;
    long id;
    unsigned long args[6];
};

SEC("tracepoint/raw_syscalls/sys_enter")
int handle_mem_sys_enter(struct sys_enter_args *ctx)
{
    long id = ctx->id;
    if (id != __NR_mmap && id != __NR_munmap && id != __NR_brk)
        return 0;
    if (!is_mem_target())
        return 0;
    struct mem_counters *c = get_counters();
    if (!c)
        return 0;
    if (id == __NR_mmap)
        __sync_fetch_and_add(&c->mmap_count, 1);
    else if (id == __NR_munmap)
        __sync_fetch_and_add(&c->munmap_count, 1);
    else
        __sync_fetch_and_add(&c->brk_count, 1);
    return 0;
}
