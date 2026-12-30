# The selftest

### The selftest grades, and CI runs it (#155)

`go test -tags=ebpf` compiles every probe and loads none: it runs unprivileged.
Every accuracy bug the axes have had (#108, #109, #121, #135, #139) passed it.
`cmd/ebpfselftest` is the lane that loads them, as root, against its own
process, and the `selftest` job in `ci.yml` runs it natively on amd64 and arm64
GitHub runners (#123 was an arm64-only wrong answer).

A grader is as gameable as what it grades — the best-scoring agent in Gregg's
"Performance Prompts" grading (SREcon EMEA 2026, slides 40–42) was invalid,
because it raised the score without being right. So:

- **Plant the answer, grade the value.** Each case plants a behaviour whose
  answer it knows before it measures (a duty cycle, a function, a byte count)
  and checks the number against it, with a tolerance taken from that axis's own
  uncertainty. "Something was emitted" is not a grade.
- **Every reading prints one line:** axis, claim, `want`, `got`
  (`grader.check`), so a failure names the axis and the size of the miss.
- **A case that cannot take its reading fails** (`grader.broken`). SKIP is for
  a condition of the host (no cgroup subtree to target), never of the code under
  test. `-run` with a name that matches no case exits 2 instead of running
  nothing, since an empty suite passes.

- **Grade the collector's value, not the tracer's.** The new cases read what a
  collector publishes, because that is where #109, #121 and #139 lived. A check
  over a census (sites + omitted = total) needs a workload that overflows the
  list, or it only ever sees `omitted == 0` and passes by vacuity.
- **A planted workload must not have a period.** A fixed cycle sampled at a
  nearby fixed rate splits samples by phase: twelve 1ms slices gave six of
  twelve functions every sample. Draw slice lengths at random.

- **A blocking planted call runs with signals blocked** (`quietThread`). The Go
  runtime sends SIGURG to its own threads, most during a GC: a sleep or a timed
  wait then ends in EINTR and is re-issued, which is one more real call.
  Unprotected, an exact count holds only when no signal happened to arrive. The
  `restart` case plants its signals on purpose (#160).
- **A spinning planted thread does not block signals.** SIGURG is also how
  the runtime stops a loop that makes no call it can check: a small leaf
  function gets no preemption check. `hostpace`'s hog first ran as a
  `quietThread` calling one, and the first GC beside it waited for it
  forever. The full suite hung there with the hog the one thread running. The
  case now plants a `runtime.GC()` beside the hog.

- **CI's host is one host.** The first full run on a workstation (bare metal, from
  a terminal, under the BORE scheduler) failed four cases, none of them for the
  probes:
  - a pod planted by `node` had the terminal the selftest ran from, and every
    exec read `tty`. It has a session of its own now;
  - `hostpace` limited one thread of a core (`host.md`);
  - `startup`'s SCHED_IDLE thread waited 15ms of the 60 it needed, in 200ms. It
    naps until it has waited long enough now. Plant an amount, not a duration;
  - Arch's `libjvm.so` has neither the symbols nor the USDT probes `jvmpause`
    needs. Run that case with a Temurin JDK in `JAVA_HOME`, as CI does.

- **A planted C allocation must be one the compiler cannot drop.** The libc
  lane's target is a C program (`testdata/libcheap.c`, compiled at run time:
  this binary is static Go and has no libc to probe). Its first run planted
  nothing: GCC removed every `malloc` whose block went into a `static` array
  that was never read, and the heap read 1 MiB for 10 planted. The blocks now
  go into globals, the build passes `-fno-builtin`, and the quantities reach
  the C program as `-D` defines, so the grader and the workload share them. No
  C compiler is a failure of the case, not a skip: it is the libc lane's only
  grade.

- **A case leaves the process idle.** Whatever a case leaves running is in ptop's
  own cost for every case after it: a server of `tlsmeta` that never stopped took
  up to three cores, and `nodedisk` failed for it. The suite looks after each case
  (`spinning`) and names those that left the process burning CPU. That check found
  the reader loop in ptop itself (`pipeline.md`).
- **Wait for readings, not for time.** A collector's reading can be seconds
  late: the futex collector's first one symbolizes its sites, measured at
  0.43s to 6.4s on a busy host, and a 1.2s settle closed the `restart` case's
  window before any lock was read. `collectReadings` waits for the readings
  that follow the plant, and fails past a bound.
- **A count of per-occurrence events is graded at the tracer** when the
  question is the kernel's. The collector's queue sheds them when its reader
  falls behind (#121): `mapcalls` read security 251 short with no run skipped.
  The shed is counted now (#272), but a grade of the kernel still should not
  depend on how busy the selftest's own reader was.
- **The selftest is its own target, so its own I/O is the target's.** Under
  load the io collector's fdinfo reads, preempted, land in the latency
  histogram beside the planted reads. A bound on the histogram has to account
  for them from evidence, as `io` does, not assume them away.

What it found on its way in: a raw futex wait from Go named
`syscall.Syscall6` as its lock (`isLockInfraFunc` now steps over the syscall
wrappers); #159, where the io probe loses writes and fs events made on any
CPU but the first on kernel 7.0 (fixed: see below); #160, a read the
kernel re-runs after a signal counted twice (fixed: see below); and the libc
heap lane naming, for every call site, the function that called the
allocating one (fixed: see below).

A new axis, or a fix to one, adds its planted case in the same PR.
`sudo ./bin/ebpf-selftest -list` names the cases; `-run cpu,net` runs a subset.
