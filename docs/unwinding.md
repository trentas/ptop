# How ptop unwinds a stack (#221)

Decided 2026-12-23. In force for the CPU profile. The futex, heap, security
and off-CPU stacks follow in a second change. Interpreted and JIT runtimes
(JVM first, then Python and Node) each get an issue of their own.

## The problem

Every stack ptop took was `bpf_get_stackid(…, BPF_F_USER_STACK)`: the
kernel's frame-pointer walk. The leaf comes from the interrupted registers
either way, so the CPU profile's ranking by function never depended on the
walk. The callers did. A function built without frame pointers ends the walk:
most optimised C, C++ and Rust, and many distribution libraries. "Who called
this" had no answer there, and every feature queued behind it (CPU cost by
cause, off-CPU time by call site, reachability by executed function) degrades
to the module.

## The criteria

From the issue:

- the licence;
- the kernel floor;
- memory per node;
- whether it runs within ptop's capability set;
- verifier complexity on 5.10;
- whether it keeps "nothing is loaded into the target".

And ptop's own:

- **A wrong stack is worse than a short one.** A short stack reads as a gap,
  and a wrong caller reads as an answer. The ranking by function already rests
  on the leaf alone.
- **A cut stack says it was cut.** Depth, the end of the copy, a frame the
  unwinder could not step past: each is named on the wire, never a short
  stack that reads as whole.
- **The cost lands on the target and is measured** before it ships, as every
  probe's is.

## The options

### A. The kernel's frame-pointer walk (what ptop had)

One helper call. It needs no table, runs on every kernel ptop supports, and
costs ~0.4µs a sample here. It fails the problem: without frame pointers the
stack is the leaf. On arm64 it is worse than short. A leaf function that keeps
no frame leaves x29 pointing at its caller's frame, so the walk names the
caller's caller and skips the caller.

### B. Unwind tables in the kernel

Userspace turns each module's `.eh_frame` into compact per-address rules and
loads them into BPF maps. The program then unwinds in the timer interrupt,
frame by frame, in a bounded loop.

- **B1, the OpenTelemetry eBPF profiler** (`opentelemetry-ebpf-profiler`,
  Elastic's profiling agent donated to OpenTelemetry). It is the mature
  implementation of B, with interpreter unwinders already written (HotSpot,
  Python, Ruby, PHP, Node/V8, Perl, Erlang, .NET).
  - Licence: Go under Apache-2.0, the BPF programs under GPL-2.0. Both are
    compatible with ptop's.
  - Floor: Linux 5.10 on amd64 and arm64.
  - Shape: an agent, integrated into the OpenTelemetry Collector as a
    receiver. Its own docs say components and APIs may change, and state no
    library API.
  - Privileges: it runs as root. Its docs name no smaller set.
  - Memory: the docs give an agent budget of 250 MB and no bound for the
    unwind tables themselves.

  Adopting it means one of two things. ptop could vendor a whole-host
  profiler and its process tracking to answer one axis of one process. Or it
  could keep a fork of its BPF side in step with an upstream that does not
  promise an API.
- **B2, our own tables.** The same design, written here. It needs a table
  builder, a map layout, the BPF unwinder within the verifier's limits on
  5.10, and per-process mapping state kept in the kernel. It is the largest of
  the three to build, and the hardest to grade, since a wrong rule fails inside
  the kernel.

Both keep the target untouched and keep the sampler a `perf_event` program.
Both put per-binary state in kernel memory, sized by the binaries the target
maps rather than by anything ptop chooses.

### C. Copy the stack, unwind in user space (perf's `--call-graph dwarf`)

The program copies the user registers and the top of the user stack into a
ring record. ptop unwinds the copy with each module's `.eh_frame`, which it
already reads for `waits` (#244). perf has done this since Linux 3.7.

- The BPF side is a copy and a submit. No table, no loop to bound, nothing per
  binary in the kernel.
- The unwinder is Go: unit-tested with synthetic CFI, graded by the selftest,
  and wrong only in userspace, where a bug is an error, not a verifier
  rejection or a kernel read.
- The cost is a copy per sample, and the depth is bounded by the copy's size,
  not by a loop.
- It reads user memory from a `perf_event` program. That needs no capability
  the sampler lacks (`CAP_PERFMON`), and the helper guard (#211) proves the
  read comes after the target filter.

## The decision

**C.** It answers the problem, fits every criterion, and keeps a wrong
unwind out of the kernel. B's advantage is the interpreter unwinders. Those
are separate issues. An interpreter's frames are read from the runtime's own
structures, and where they are read does not decide where native frames are
unwound.

| | A | B1 | B2 | C |
|---|---|---|---|---|
| full stacks without frame pointers | no | yes | yes | yes |
| licence | — | Apache-2.0 + GPL-2.0 | ours | ours |
| kernel floor | ptop's | 5.10 | ptop's, a bounded loop on 5.10 | ptop's (registers in kernel mode: 5.15) |
| kernel memory | none | per binary, no bound in its docs | per binary | one ring, 4–64 MiB |
| capability set | ptop's | root, in its docs | ptop's | ptop's |
| verifier on 5.10 | trivial | its own | a bounded unwind loop | a copy |
| nothing loaded into the target | yes | yes | yes | yes |
| a wrong unwind fails | — | in the kernel | in the kernel | in Go, tested |

## What it costs

Measured on the arm64 dev host
(`bench/results/2026-12-23-aarch64-cpuprof-stack-copy-cost.txt`):

- **The program:** 1.4–1.7µs a target sample against 0.3–0.5µs before.
  That is +0.9 to +1.2µs at 99Hz, 0.01% of each CPU the target runs on.
  Samples of other tasks return at the filter as before.
- **ptop:** +0.1 to +0.2 points of a core at ~396 target samples a second,
  for the reader, the unwinding and the stack table.
- **Kernel memory:** the ring holds a quarter second of every CPU's samples.
  That is 4 MiB on 4 CPUs at 99Hz, bounded to 4–64 MiB, at 20,792 bytes a
  record.
- **ptop's memory:** the unwinder caches up to 65,536 address rules. The
  stack table holds up to 16,384 distinct stacks; past it, a new stack is
  counted by its leaf, with no stack.

The first version woke the reader with every record, and it was wrong, not
only dearer. The CPUs' sampling timers fire in phase, so each wakeup put
ptop's reader on another CPU just as that CPU's sample fired. The reader was
then what the sample found running. A target at 395.7% of 4 CPUs drew 83–84%
of the samples its CPU time should have. A record now wakes the reader only
at half a ring, and the reader otherwise reads every 50ms. The selftest grades
the fixture's samples against its CPU time from `/proc`: 1174 for 1174.

## On the wire

- Each CPU site carries its stack, up to 32 frames (`CpuSite.stack`). It
  also carries how deep the unwind went (`stack_depth`) and how it ended
  (`stack_end`):
  - `complete`: it reached the thread's first frame;
  - `depth`: 128 frames;
  - `copy`: the copy ran out;
  - `lost`: no rule stepped past a frame, or the record was lost;
  - `frame_pointers`: the kernel's walk, for a kernel-mode sample on a kernel
    before 5.15;
  - `not_captured`.
- Each frame carries a symbol state (`StackFrame.state`):
  - `symbolized`: function and `file:line`;
  - `function_only`;
  - `module_offset`: a stripped module. Its build-id rides with it, so
    `--symbol-cache`, debuginfod or the consumer can name it later;
  - `unresolved`.

  Every stack ptop puts on the wire carries it, the futex, security,
  off-CPU and waits frames included.
- Each profile counts both over all its samples (`leaf_states`,
  `stack_ends`). Each sums to the sample count. So a consumer knows how much
  of the profile it can read before it reads any of it. The report sums them
  over its window.
- The copy never leaves ptop: only the addresses it unwound do.

## What it cannot do

- **The vDSO.** ptop does not read its `.eh_frame`, so a sample there takes a
  frame-pointer step. On arm64 that step cannot restore an exact stack
  pointer, and the next rule that needs one ends the stack as `lost`. On the
  fixture that is 5–17 samples in ~4,300. Reading ptop's own vDSO image would
  close it.
- **A frame `.eh_frame` describes by an expression** (x86-64's PLT, a signal
  trampoline) ends the stack as `lost`. A frame-pointer step there would be a
  guess, and the module says the frame is not laid out that way.
- **Code with no `.eh_frame` at all** takes frame-pointer steps:
  - Go, which keeps frame pointers;
  - JIT code;
  - an arm64 PLT stub, whose step skips the stub's caller. That is the one
    known case of a frame missing from a stack that reads `complete`. A
    sample has to land in the stub's few instructions to meet it.
- **20 KiB of stack.** A deeper stack ends as `copy`, or as `depth` at 128
  frames.
- **A 32-bit process:** the leaf, and no step.
- **Before 5.15,** a kernel-mode sample has no saved registers to copy from.
  It takes the kernel's walk and says so (`frame_pointers`).
- **Interpreted and JIT frames** are the runtime's own frames until their
  issues land.

## The selftest

The `unwind` case builds C and C++ fixtures with `-O2 -fomit-frame-pointer`
and plants each stack:

- a chain of four levels;
- a comparator qsort calls, through libc's frames;
- a recursion 200 deep, which must read as cut;
- reads of `/dev/zero`, kernel-mode samples unwound from the registers the
  task saved;
- a C++ chain whose every caller has a cleanup, under a thread `std::thread`
  started.

Each must be whole and symbolized, the counts must sum, and the samples must
match the fixture's CPU time. The controls:

- the frame-pointer walk alone must lose the chain;
- with no task registers, the reads take the kernel's walk;
- stripped, the fixture's frames are a module, an offset and its build-id,
  the stack still whole;
- with the reader woken per record, the sample count fails;
- with the CIE personality fix undone, the qsort and C++ chains fail.

The C++ fixture found a defect in the CFI parser, which predated this change.
A CIE with a personality routine ("zPLR", the CIE of every C++ function with
a cleanup and of C functions built with `-fexceptions`) had its personality
pointer refused as indirect. The FDE encoding after it was then lost, and
every FDE under that CIE was misread. `waits` (#244) used the same parser.

## A patent, noted

US 11,604,718 B1 (assigned to Elasticsearch, priority date 2020-03-04) claims
unwinding in the kernel, in an eBPF program, with exception-handling data
loaded into eBPF maps: option B's design. This is not legal advice, and no
claim is construed here. The decision above was made on the criteria above.
What it implements copies the stack and unwinds it in user space, as perf has
since 2012, and loads no unwind table into the kernel.
