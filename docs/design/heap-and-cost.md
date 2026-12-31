# Heap lanes and the observer's cost

### The observer's cost is charged to the target

A uprobe runs on the thread that tripped it, so its cost lands in the TARGET's
own CPU accounting — and ptop's CPU axis samples the target on-CPU, so ptop
then reports it as the target's CPU. That is not a rounding error: measured at
1.1M allocations/s, one stack walk per allocation made the target take **+252%**
longer per unit of work, and the alloc-heavy arm of an A/B pair came out hotter
than the compute-heavy one — inverting the comparison the axis exists for.

Hence `goalloc.bpf.c` samples its stack walk by bytes allocated
(`--heap-sample-bytes`, default 512KB — the same rate Go's own heap profiler
uses). Totals stay exact (a sampled allocation is credited with everything
allocated since the previous one) while per-site attribution becomes an
estimate, and `HeapSnapshot.sample_bytes` says so on the wire. What remains is
the uprobe trap itself, which no amount of sampling removes; `--disable heap`
is the only way to stop paying it.

**`top_call_sites` says how complete it is.** The kernel keys its heap
aggregates by stack id, so stacks reaching the same application call site are
folded together (`foldCallSites`) BEFORE the top-N cut — otherwise the cap is
counted in stacks, and a function reached six ways holds six of the eight slots
while a busier single-stack site falls out (#109). The snapshot then reports
`total_call_sites` and `omitted_alloc_count` / `omitted_alloc_bytes` /
`omitted_live_bytes`. A consumer needs them to read ABSENCE: with a truncated
list there is no way to tell a site that stopped allocating from one that
stopped being reported, and those call for opposite responses
(sunnysystems/witness#69). Equal counts mean the list is a census; otherwise the
omitted totals bound what any one missing site can account for.

**The sampling threshold is random, and that is load-bearing.** Allocation
patterns are periodic — a handler allocates the same objects in the same order
every request — and a fixed threshold crossed by a periodic byte stream always
crosses at the same phase of the cycle, so one call site takes every sample and
the rest take none. On a workload alternating a 152-byte allocation with a
1048-byte one, a fixed threshold split the bytes 1.1:1 where the truth is
6.9:1; drawing the threshold uniformly from `[1, 2·rate]` put it at 8:1 (an 89%
share against a true 87%). Any future sampler in this codebase inherits the
same trap.

The rule for any new probe: measure what it costs the target
(`make bench`, `bench/README.md`), and if the cost scales with something the
target does often, sample it rather than shipping a probe that replaces the
program it observes.


### A stack taken at a function's first instruction is one frame short (#155)

The libc heap lane captured the call site's stack in the uprobe on `malloc`,
at its first instruction. The allocator has not pushed a frame there, so a
frame-pointer walk goes from `malloc` straight to the frame of the function
that called the allocating one. Every site was named one function up: `retain`
for `retain_malloc`, `retain_calloc` and `grow_realloc` alike, with the three
folded into one name. Measured on both CI runners (amd64 and arm64, kernel 7.0)
and on the aarch64 dev host.

The stack is now captured on the allocator's return (`exit_alloc`). By the
time a uretprobe's handler runs, the kernel has put the original return address
back in the instruction pointer, so the walk starts inside the caller. It costs
the same one `bpf_get_stackid` per allocation, now skipped on an OOM, and the
cost estimate stays unbiased because its timing samples are drawn from entries
and returns alike.

The Go lane keeps its stack at the start of `runtime.mallocgc`, and must:
there is no uretprobe on Go code. The probe is past the function's stack check,
which can begin it again (`goBodyOffset`; `dns-and-names.md`), and before it
pushes anything, so the stack is the entry's. The frame it loses is the runtime's own
(`newobject`, `makeslice`), which the lane skips by name anyway.

The selftest's `heap` case plants each site as its own function, called from a
loop in another, so a walk one frame short names the loop and fails.


### The capture says what it costs (#154)

A uprobe runs on the thread that trips it, so the heap probe's cost lands on
the target. That cost is a per-hit cost times the allocation rate, so no number
read before the capture holds during it. `CaptureCost` estimates it every
second:

```
(entries + returns) × program_ns + entries × trap_entry_ns + returns × trap_return_ns
```

- **Hits** are counted in the kernel (`probecost.bpf.h`).
- **Program time** is timed there on one hit in 64. Timing every hit would be a
  cost of its own.
- **The entry trap** is calibrated at startup. `calib.bpf.c`'s empty uprobe goes
  on a function of a process ptop runs for it, and calls are timed against bare
  calls, fastest of five rounds. The trap is most of a hit: ~485ns of ~530ns on
  the reference arm64 VM, ~2µs on CI amd64. Leaving it out reads 0.07× of the
  real cost.
- **The trap depends on the instruction probed**, so it is calibrated where the
  probe is. x86 kernels run a push themselves and have the CPU step over most
  others, which is a second trap. Moving the Go lane past `mallocgc`'s stack
  check, onto its `push %rbp`, took a hit on CI's amd64 from about 2.2µs to
  0.6µs. The calibration, still on an `inc`, then read 3.6 times the real cost.
  A probe past the check is calibrated on a push (`calibBodyOff`), any other on
  an `inc`. On arm64 both are stepped.
- **In a process of its own (#379).** The probe was on a function of ptop's until
  it killed ptop, once, on CI's emulated arm64 5.15. The stack said that the
  first call after the attach had run `ldr x30, [sp], #32` and a `ret` in the
  place of the probed `add`, or after it: the Go runtime was left with a stack it
  could not walk. The cause is not known. The same probe hit in 10,800 new
  processes on that kernel, emulated, and in 289,000 on real arm64 machines (6.8
  and 7.0) never did it again. So the probe is now on a program of some forty
  instructions with no Go and no libc in it, run from a memfd (`calibproc.go`).
  What kills it leaves the capture with no trap cost and the reason, as an attach
  that fails does. It reads the same: 337 to 417ns against 330 to 389ns in ptop's
  own function, in 15 runs of each over five kernels. A host that lets nobody run
  a memfd (`vm.memfd_noexec=2`) has no trap cost, and says so.
- **Never a uretprobe on Go code, ptop's included.** A uretprobe rewrites the
  return address on the goroutine's stack. A GC that scans the stack meanwhile
  meets a PC in no Go function and dies (SIGSEGV in
  `runtime.(*unwinder).next`). The first calibration had a uretprobe for the
  return trap. It crashed the selftest on both CI runners the first time it
  ran beside a busy allocator, and would have crashed ptop on a busy host. The
  return trap is not calibrated, so the libc lane's estimate is a floor by it.
  The Go allocation lane has always hooked `mallocgc` with a uprobe for this
  reason.
- **The selftest grades the estimate against the thing itself.** A thread's CPU
  time per allocation is measured with the probe detached and attached, and the
  estimate lands at 0.87–0.89× of the difference.

`CaptureCost` also carries the syscalls the target made only because a probe is
on it (`trampoline_syscalls`, #336: `syscalls.md`).

`CostCollector` is context: it has no `--disable` name, and `blind` lets it
through.

`--overhead-budget <pct>` puts the estimate to use.
- **The unit** is the estimate as a share of the target's CPU, probe time
  included (`target_share_pct`, capped at 100; unknown below 50ms of target CPU,
  since `/proc/<pid>/stat` counts 10ms ticks). The first version used the
  overhead over the target's own work, `est/(cpu−est)`. It had no value exactly
  when the probe was most of the target's CPU. A calibration a quarter high then
  put the estimate above `cpu`, and the budget never fired.
- **The calibration times its thread's CPU clock** (`CLOCK_THREAD_CPUTIME_ID`),
  not wall time. With the allocator competing for 2 CPUs, wall time read the trap
  at 713ns where it was ~500.
- **The trigger:** three windows above the budget call `Set.detach`. It stops
  the heap collector and records the transition in the probe set.
  `probeLog.transition` is the one way out of `active`; `set` keeps the first
  active status.
- **A probe can have its own budget, target and first step.** `db` (#213) has 10% with no flag,
  against the CPU of the processes that run the statements (`ownTarget`), and gives up what it can
  do without before it stops (`ShedWaits`: `partial`). See `db.md`.
- **Each probe is priced at its own trap.** With `heap` on libc and `db` on a push, one calibration
  for both would misprice one of them (`cheapTrap`).
- **The `ProbeChange` event:**
  - it reaches the wire as `Event.probe_change`, in the probe's own category, so
    it travels in order with the events it explains;
  - the hub replaces its copy of the probe set (`probesMu`), so later
    handshakes are current;
  - the TUI puts it on the timeline. Its status bar shows the estimate before
    that, from half of the budget (`tui.md`).
- **`HeapEBPFCollector.Stop` is safe mid-capture.** It runs once, interrupts the
  ring-buffer read, waits for both loops, and only then closes the tracers.
  Before, it was only reached on the way out. It cleared the tracer the reader
  loop was using, and a reader between two reads would take "not initialized"
  for a transient error and retry forever.

The selftest's `budget` case runs a heap-only `Set` at a 1% budget against a
flat-out allocator, and grades:
- the detach and its reason;
- the probe set;
- no heap snapshot after the detach;
- an idle ptop afterwards.

That last check is a guard on the outcome. The reader race has a narrow window,
and the old `Stop` passed it.
