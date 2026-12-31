# CPU time, CPU sites and stack unwinding

### A percentage of CPU is a time, so measure the time

The CPU axis used to be a perf_event at 100Hz per CPU whose BPF program
incremented a counter whenever the target happened to be on-CPU; the collector
divided that count by the nominal rate to get a percentage. It disagreed with
`/proc` in both directions, and #108 reported three runs of one binary
measuring 0%, 1% and 19% where `/proc` said 2.5% every time. Two independent
reasons, both structural:

- **The signal was a handful of samples.** A process using 2.5% of a core draws
  2.5 samples a second. A one-second bucket of that is shot noise, and a
  perfectly busy second can legitimately draw ZERO — which reads as an idle
  process, not as a gap. Taking a p95 over a short window then reports the
  maximum of the noise, so the cheap arm of an A/B pair can measure hotter than
  the expensive one and invert the comparison the axis exists for.
- **The nominal rate was not the achieved rate.** In `freq` mode the kernel
  re-derives the sampling period from the count it observes at scheduler ticks,
  and ticks do not run on an idle CPU; after an idle stretch the period inflates
  and the event fires well below the requested rate while the collector keeps
  dividing by the requested rate. Measured on a lightly loaded 10-CPU host:
  80–90Hz per CPU, drifting window to window — a standing undercount, worst on
  exactly the quiet machines where a 2.5% process lives.

`cpu.bpf.c` now brackets the target's slices at `sched_switch` and accumulates
nanoseconds, which is the same quantity `/proc` reports as `utime+stime`, at
nanosecond resolution and with no rate to assume. Where the truth moves the
axis moves with it.

It reads a little under `/proc` for a target that sleeps often. The kernel
starts a slice's clock before the switch, the axis at it: 14µs before when the
thread woke an idle CPU, 2µs otherwise (arm64 VM, 7.3, `ktime - se.exec_start`
at both ends of a slice). At 100 wakeups a second that is 0.14% of a core.

It reads a little over `/proc` where the kernel has
`CONFIG_IRQ_TIME_ACCOUNTING`. That kernel charges a task for no interrupt that
lands on it, and the axis, from switch to switch, counts them. On an i7-11800H
(bare metal, 7.3), 300 bursts of 2.5ms read 7.1 to 8.9ms over schedstat's 749:
6.6 to 8.0 of it interrupts, 0.6 to 0.9 the pick of the next task, which comes
after the kernel closed the slice. At 250µs it was 1.6 to 2.0ms over 82.5.

`cmd/ebpfselftest` is the gate: it runs the same pair the report was about —
one workload at a few percent of a core, one at ten times that. The target is a
C program of one thread, and the axis must read between what its bursts took by
its own clock and what `/proc` says, ±1%: 83.5ms between 76.7 and 89.3 at the
quiet point, 758.5 between 751.7 and 763 at the other. The interrupts in its
bursts, which the target measures (wall time, less its CPU clock, less its waits
for a CPU), and 2µs a slice for the pick go on top of `/proc`'s. The quiet point
is the one that matters, because a full CPU burn is the single case the old sampler
got right. It used to be graded against `/proc` alone, ±15%, on the selftest
itself. Most of that process's slices are the Go runtime's, and the wakeups put
a right axis 16% off.

The general rule: sampling estimates *where* time went (which stack, which call
site) and is the only affordable way to get that. It is the wrong instrument
for *how much*, whenever the kernel already accounts the quantity exactly.
Before adding a counter that has to be divided by an assumed rate, check
whether something already counts the thing itself.

### The CPU used in each enforcement period (#223)

"If the limit were X, how often would it throttle?" is not in an average, nor in `cpu.stat`'s
throttling, which is of the limit there is. A quota is enforced period by period, 100ms by default:
30% of a core on average can be a whole core in a third of the periods. `cpudemand` publishes the
distribution of the CPU used in one period, in cores, for the target's cgroup.

- **Read from `cpu.stat`, at the end of each of the kernel's own periods.** No program runs in the
  target, and it works with `--no-ebpf`.
  - **The phase is the kernel's.** At any other, a burst is cut in two and a period can show twice
    the quota: 0.3 of a core of error where the aligned reading has 0.0002.
  - It is found once. The bandwidth timer keeps its phase on `CLOCK_MONOTONIC` through idle time
    and a new quota, and `nr_periods` moves when it fires. So at the first activity under a quota
    `cpu.stat` is read every 0.5ms until it moves. Those two or three periods are `missed`.
  - A program on `sched_switch` was as exact (0.0005) and costs 74ns at every switch of the
    machine ([measured](../../bench/results/2026-12-31-x86_64-cpudemand.txt)).
  - Read 0.3ms after the period's end, by `clock_nanosleep`: a Go timer can be 1ms late. The
    kernel's own timer can be late too, so a period with CPU used and `nr_periods` unmoved is read
    again.
  - A reading more than 5% of a period off makes no period: `missed`.
- **A period a quota held back is censored.** It used the quota, and wanted more. It is counted
  apart and is in no bucket.
- **The level is the one with the tightest quota** of the target's cgroup and those above it, and
  the CPU is that level's, with every process in it. The levels' other quotas can hold it back too:
  a period in which one did is censored, in `censored_elsewhere`.
- **With no quota the period is `ASSUMED`,** the kernel's default, at a random phase, and the level
  is the target's own cgroup.
- **A change of level or limit begins an epoch**, and every count with it. The report has the last
  epoch, and how many periods came before it.
- **The runnable threads** are the fair scheduler's own count for the cgroup, summed over the CPUs
  by a cgroup iterator (6.1+) that runs when ptop reads it, at random moments 5 to 15ms apart. So
  their peak is a lower bound.
  - From 6.18 a throttled thread leaves the run queue, so a reading while the cgroup is held back
    is `held`, in no bucket.
  - `task_group.cfs_rq` is a per-CPU pointer on 7.3, and an array of pointers before: the loader
    asks the kernel's BTF. `h_nr_running` counted sleeping threads on 6.12 and 6.13.
  - A kernel built with no `CFS_BANDWIDTH`, as the matrix's are, has no `cpu.max` and no
    `throttle_count`. The threads are counted there, and the period is `ASSUMED`.
- **Unsupported, and said so:** cgroup v1 (hybrid too), the root cgroup, a command's tree with no
  cgroup of its own, a period under 10ms. With sched_ext the threads are not counted.

Not told:
- a quota above the root of ptop's cgroup namespace: `ancestors_hidden` says there can be one;
- a quota below the level measured, but for the target's own path: in cgroup mode, a pod whose
  containers have limits is held back by those, in no count here;
- node mode has none of this yet.

Costs the target nothing, and ptop 0.95% of a core with this probe alone.

The `cpudemand` case has a process burn in two nested cgroups, in bursts of a known size. It finds
the kernel's periods itself: under a quota, each stop ends where one begins. Half a core above it:
the kernel's own count of throttled periods, less those missed, and none in the histogram. 8 cores:
ten periods at 0.6 and nothing between, three threads a tenth of the time. A quota of its own that
holds it back under a tighter one above. No quota: 300ms burnt, 304 read. Passed on 7.3 (x86_64).
Each rule undone fails it: the phase not sought; a censored period in the histogram; its own level
alone; the other levels' throttling not read; the period not said to be assumed; one epoch for all;
the held readings counted; one CPU summed.

### …and *where* it went is a second axis, not a second field (#125)

The other half of that rule is that the CPU axis then had a magnitude and no
address: a hot loop read as "p99 CPU rose" and never named the function, while
every other axis carried one (heap has `func`/`file:line`, locks have a
symbolized acquire site, syscalls have a name).

So `cpuprof.bpf.c` samples the target's user stacks through a `perf_event` on
every online CPU and publishes `CPUProfile` — top-N functions with a sample
count and a share — **beside** `CpuSample`, never inside it. Both are
`CATEGORY_CPU`; a consumer separates them by payload type, and nothing in ptop
multiplies one by the other. A consumer that wants time-in-function multiplies
`share_pct` by the on-CPU nanoseconds itself, and inherits the sampling
uncertainty by doing so.

Four things are load-bearing:

- **The sample COUNT ships with the share.** A share alone cannot be refused. A
  process at 2.5% of a core draws ~150 samples a minute — enough for a rough
  top-N, not enough to assert a function went from 12% to 18%. Without the
  count a consumer reports sampling noise as a behavioural regression.
- **The rate is measured, never the requested one.** `cpuprof_rate` counts every
  sample the PMU delivers, so `sample_rate_hz` is what the kernel actually ran
  at and `requested_rate_hz` is what was asked for. Dividing by the requested
  rate was half of what made the pre-#108 axis wrong.
- **99Hz, not 100** (`--cpu-sample-hz`, `NormalizeCPUProfHz`) — insurance, and
  labelled as such. A sampler whose period divides a periodic workload's would
  land at the same point of every cycle, which is the time-domain shape of the
  fixed-threshold aliasing above. It could not be reproduced here: an 8ms/2ms
  duty cycle sampled at exactly 100Hz measured 80/77/79/85 against a true 80,
  because perf freq mode re-derives its period from the observed rate and the
  phase dithers. Kept because it costs nothing and a fixed-period sampler would
  lock — but the repo does not claim a measured defect it did not find.
- **Sites fold by FUNCTION, not by address.** This is where `foldCallSites`
  (#109) does *not* transfer: an allocation call site is one call instruction,
  but a CPU sample lands wherever the PC happened to be, so folding by address
  shatters one hot function into an entry per sampled instruction. An address
  that resolved to a module but no symbol folds by *module*; a sample with no
  usable leaf goes to `unresolved_samples` and never takes a list slot, so the
  shares sum to less than 100 and the shortfall is the blind fraction. That last
  bucket is **not** the frame-pointer case, which is the natural guess and is
  wrong: the leaf comes from the interrupted registers, so a target built
  without frame pointers is still named. Its callers are #221's, below.

**Kernel time has a count, not a name (#152).** The stacks are user stacks, so
a sample inside a syscall is credited to the user frame that entered the
kernel. A consumer classifying sites by origin otherwise finds "zero kernel" by
construction, which is Gregg's slide 39. So the profile declares `stack_scope:
USER` (an unset scope is read as unknown, never as USER). Each count also
carries the samples whose interrupted IP was kernel text, which is bit 63 on
x86_64 and arm64, with no kernel unwinding and no kallsyms. They fold per
function (`CPUSite.KernelSamples`) and per profile. The selftest's `cpukernel`
case:
- an arithmetic burn reads 0–0.4% kernel-mode;
- 1 MiB reads of `/dev/zero` read 99–100%, all of it on
  `internal/runtime/syscall/linux.Syscall6`;
- with the bit never counted, the second reads 0% and fails.

It is **pid-mode only** — not because the kernel filter cannot span a subtree,
but because folding by function resolves against one process's memory map, so
across a subtree the same address names a different function in every process.
That would be a confident wrong answer rather than a gap, which is why it is in
`cgroupUnsupported` rather than simply left unresolved.

### Stacks beyond frame pointers (#221)

The sampler took `bpf_get_stackid(BPF_F_USER_STACK)`, the kernel's
frame-pointer walk. Most optimised C, C++ and Rust keep no frame pointer, so
their stacks were the leaf: "who called this" had no answer. On arm64 a leaf
that keeps no frame skipped its caller outright. `docs/unwinding.md` records
the choice among the kernel's walk, unwind tables in the kernel (the
OpenTelemetry eBPF profiler's design) and this one, and why.

- **The stack is copied, and unwound in ptop.** Each target sample is a ring
  record: the user registers and 20 KiB of the stack from the page holding
  sp, read a page at a time (`cpuprof_samples`). perf's `--call-graph dwarf`
  has worked this way since 3.7.
  - In kernel mode the registers are the ones the task saved entering the
    kernel (`bpf_task_pt_regs`, 5.15+, a load-time constant). Before that,
    the record carries the kernel's frame-pointer walk and says so.
  - A record the ring has no room for is counted lost, its stack unknown.
  - The copy never leaves ptop. The wire carries the addresses.
- **The unwinder** (`pkg/symbol/unwind.go`) takes each frame's rule from its
  module's `.eh_frame` (`FrameRuleAt`, #244's parser, which now follows the
  frame pointer's column too).
  - A module with no `.eh_frame` (Go, JIT code, the vDSO) takes a
    frame-pointer step.
  - An address an FDE covers by a rule it does not compute (an expression:
    x86-64's PLT, a signal trampoline) ends the stack. A frame-pointer guess
    there could name a wrong caller.
  - On arm64 the leaf's caller can be in LR, and only the first frame's is.
    PAC bits are masked.
    - A frame-pointer step takes LR when it names another function than the
      pc's, and the frame record does not name the same caller. After a call,
      LR holds an address of the function's own.
  - Go on arm64 keeps its frame record in the word below sp and the one at it,
    so the frame pointer is `sp - 8`. The first version took any frame pointer
    under sp for lost: 196 of 197 stacks of a Go program were its leaf, in the
    CPU profile and in every copied lane. Its own fixtures were C and C++.
  - Every step must raise sp and land in code, or the stack ends `lost`.
  - Rules are cached by address, up to 65,536.
- **How a stack ended is on the wire** (`StackEnd`): `complete` (the thread's
  first frame), `depth` (128), `copy` (the copy ran out), `lost`,
  `frame_pointers`, `not_captured`.
  - Each site carries its stack (32 frames on the stream), its depth and its
    end. The profile counts the ends over every sample (`stack_ends`).
- **Each frame has a symbol state** (`StackFrame.state`): `symbolized`,
  `function_only`, `module_offset` (a stripped module, with its build-id),
  `unresolved`.
  - Every stack on the wire carries it: cpu, futex, security, offcpu, waits.
  - The profile counts its leaves' states (`leaf_states`). Each count sums to
    the samples, and `unresolved` is `unresolved_samples`. The report sums
    both over its window.
- **Stacks are interned in ptop** (`cpuStacks`, 16,384), and their ids served
  by `ResolveStack` as source 2 (`StackSourceCPUProf`). Past the cap, a new
  stack counts by its leaf, with no stack.
- **The reader is not woken per record.** The CPUs' sampling timers fire in
  phase, so a wakeup per record put ptop's reader on another CPU just as that
  CPU's sample fired, and the sample found the reader. A target at 395.7% of
  4 CPUs drew 83–84% of the samples its CPU time should have. A record wakes
  the reader at half a ring (`wake_bytes`), and the reader reads every 50ms
  otherwise. The ring holds a quarter second of every CPU's samples, 4 to
  64 MiB (`cpuprofRingBytes`).
- **The CFI parser misread every C++ cleanup's FDE.** A CIE with a
  personality routine ("zPLR") had its indirect personality pointer refused.
  The FDE encoding after it was lost, and every FDE under it was read as
  absolute. That was glibc's qsort_r, and every C++ function with a
  destructor to run. `waits` used the same parser. The pointer is now skipped
  by its format.
- **The cost** (`bench/results/2026-12-23-aarch64-cpuprof-stack-copy-cost.txt`):
  1.4–1.7µs a target sample in the program against 0.3–0.5µs, 0.01% of each
  CPU the target runs on at 99Hz. ptop pays +0.1 to +0.2 points of a core.
  Other tasks' samples return at the filter as before.
- **What it cannot do:**
  - The vDSO's `.eh_frame` is not read. On arm64 a sample past its first call
    takes a frame-pointer step, which loses the exact sp, and the next CFI rule
    ends the stack.
  - A stack that reads `complete` can miss one frame, its leaf's caller:
    - on x86-64, where a Go leaf keeps no frame. No register names its caller;
    - on arm64, in a PLT stub, which has neither an FDE nor a name.
  - A 32-bit process gets the leaf alone.
  - Interpreted and JIT frames are the runtime's until their issues land.

The selftest's `unwind` case builds C and C++ fixtures with `-O2
-fomit-frame-pointer` and plants each stack:
- a chain of four levels: whole, `complete`, the leaf symbolized with its line;
- a comparator qsort calls: through libc's frames;
- a recursion 200 deep: `depth` or `copy`, never `complete`;
- reads of `/dev/zero`: ≥80% kernel-mode, unwound from the saved registers;
- in C++, a chain whose every caller holds a `std::string`, under a thread
  `std::thread` started: through libstdc++'s frames;
- the census: each count sums to the samples, and the samples are the
  fixture's CPU time from `/proc` times the achieved rate, within 8%.

Its controls:
- the frame-pointer walk alone (`UnwindFramePointersOnlyForSelftest`) must lose
  the chain;
- with no task registers (`bpf.NoTaskRegsForSelftest`), the reads must read
  `frame_pointers`;
- stripped, the fixture's frames must be `module_offset` with its build-id,
  the stack still `complete`.

A Go program (this binary) plants two more chains, one whose leaf keeps a frame
and one whose leaf keeps none. Both must reach `runtime.main`, and 97% of its
stacks be `complete`.

On the arm64 dev host (7.3), 30 of 30. Each rule undone fails its own check:
- the reader woken per record: 1059 samples for 1170;
- a frame pointer under sp lost: every Go stack is its leaf;
- LR not looked at: the bare leaf's caller is skipped, on arm64;
- the personality pointer refused: the qsort chain ends `lost`, and the C++
  chain reads `cxx_level_b` straight into libc's thread start, a wrong stack;
- `cpukernel`'s arithmetic burn read 6.4% kernel-mode with the reader woken
  per record, and 0.4% without.

### The other lanes' stacks: exact counts, sampled evidence (#221)

futex, offcpu, the libc heap lane and security key their kernel counters by
`bpf_get_stackid`'s frame-pointer walk. Without frame pointers two callers share
one key: every C++ allocation read as `operator new`. Their events come
hundreds of thousands a second, so cpuprof's copy of every one is out.

- **The counters do not change, and stay exact.** A sample of the events also
  carries a stack copy (`stackcopy.bpf.h`, 12 KiB), which ptop unwinds.
  `stackShares` divides each kernel row by what its copies showed.
- **A budget per CPU and 100ms** (25 up to 4 CPUs, 100 across a larger host, 5
  at least). Under it every event is copied, and the division is exact. Past
  it an event is drawn at random with p = budget / the busier of the last window
  and this one, and weighs 1/p.
  - A burst out of nothing is paced by its own count, so its copies grow with
    the logarithm of its length. The hard limit is 12 budgets a window. At 4 it
    was reached ~500 events in, and the rest of the window had no evidence.
  - An allocation is drawn half by count and half by bytes. By count alone one
    large block among ten thousand small ones is never copied.
- **A row is divided as it grows** (`shareLedger`). A reading divides what the
  row gained since the last one, and what a stack was given stays given. The
  first version divided the whole row at each reading: every site then moved by
  the sample's noise over the row's history, and a report subtracts two
  readings.
- **What the copies do not cover stays on the frame-pointer stack,** when they
  cover under 75% of the growth. A rare long sleep nobody copied must not be
  charged to the busy caller that shares its row.
- **Read the rows, then the copied events' map, then the ring.** The evidence
  then holds every event the rows do. What is still owed after a reading is of
  events not counted yet, and waits for the next one.
- **Live bytes follow the blocks.** `heap_copies` keeps the copied allocations
  still live, so a leak goes to the caller whose blocks stay.
- **A C++ runtime's frames are stepped over on a full stack only**
  (`withoutCxxRuntime`). On a frame-pointer stack the frame after libstdc++'s is
  not its caller.
- **On the wire** `stack_end` and `stack_copies` on `LockEntry`,
  `HeapCallSite` and `OffCpuSite`, `stack_end` on `SecurityEvent`.
  `stack_copies` equal to the count is a census, below it an estimate, 0 the
  kernel's walk.
- **Pid mode only.** futex, offcpu and security need `bpf_task_pt_regs`
  (5.15+). The Go lane is unchanged.
- **The cost** (`bench/results/2026-12-24-aarch64-lane-stack-copy-cost.txt`): 5
  to 10µs for a copied event on a cold cache, at most 0.25% of a CPU per lane.
  Flat out, no lane separates from main. ptop pays ~1.3 points of a core at ~800
  copies a second. A uprobe program's kernel run time cannot measure it: it is
  preemptible, and on a busy host the figure is time preempted.

The selftest's `unwindlanes` case plants, in C++ without frame pointers, two
callers through one primitive in each lane, and grades each one's counts,
bytes, time and stack. Then 200,000 allocations flat out with one in ten
thousand kept. `docs/unwinding.md` lists the numbers each rule undone reads.
Last, offcpu again with its stack map, then its row table, cut to one entry
that another sleep holds: every sleep must keep its site, where without copies
all 48 are lost. Each rule undone loses them too: no copy of a refused stack,
no end recorded for a wait with no row, or its copies credited to a row that is
not there.
- **The fixture must not run at the budget's edge.** Waits of 4ms are ~25 a
  window, and one run in four copied 28 of 30.
- **`cmd.Start` can return before the exec is through** (#226). The child's
  `/proc/<pid>/maps` is then the selftest's own, where a symbolizer has
  `libc.so` mapped. `waitMapped` waits for `/proc/<pid>/exe` first.
- **`restart` times the wakes too.** The futex mean is over waits and wakes,
  and the case took a wake for microseconds. On a loaded host it is up to
  0.7ms, preempted by the thread it woke. Against a target in another process
  the kernel read 0.98 to 1.00 of the target's own clock, before this change
  and after.
