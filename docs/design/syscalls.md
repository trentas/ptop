# Syscalls: names, restarts, failures, futex counting

### A table someone curated is a guess about the target (#139)

Syscall names used to come from a hand-picked list of the ~50 syscalls "that
will dominate the top-N", and the most frequent syscall of a real Go process —
`epoll_pwait` on amd64 — was not on it, so the one row that says "this process
is idle" came out `syscall_281`. The tables are now the kernel's own
`syscall.tbl` files, committed verbatim under `internal/syscalltbl` at a pinned
tag and turned into Go by `gen.go`; `TestSyscallNamesCoverKernelTables` reads
the `.tbl` files back, so an entry the kernel lists cannot go unnamed. Anything
that maps kernel numbers to names (errnos, signals, ioctls) should follow the
same shape: generate from the kernel's table, never from expectations.

The same report found `latency_ns` shipped as 0 on every row — measured by the
kernel, dropped by the collector — and a consumer dividing it by `count` and
publishing `avg_latency_ns: 0`. It is now exported, and it is `optional` on the
wire: absent says "not measured", which is the only way a scalar can refuse to
be read as zero. That is the general fix whenever a field might not be measured.
It is a sum over threads too, so it can exceed the capture's wall time.


### A return probe's syscall is not the target's (#336)

On x86-64 the kernel enters itself through `uretprobe(2)` (335, since 6.11) at
the return of a function with a uretprobe, and through `uprobe(2)` (336) at an
entry it could rewrite. The target's thread makes the call, `raw_syscalls` sees
it, and the target's code never asked for it. With the default probes on a small
Python program, the heap probe's returns from `malloc` were 2,400 of 3,294
syscalls: the busiest syscall of the target was ptop.

- **They leave the rows and go to `CaptureCost.trampoline_syscalls`**, a count
  and a time, cumulative. Not dropped: it is what the probes cost the target.
- **Split in Go, by the kernel's name for the number.** The kernel program
  counts them in the same map as any other call.
- **Their return value is not theirs.** They return the register the probed
  function left. A function that returns -512 would read as a call the kernel
  is about to re-run, and never be counted; one that returns -2, as a failure
  that takes room in the key table. The exit handler reads their result as 0.
- **Whose probe it is, the syscall does not say.** Another tracer's return probe
  on the same target counts there too.
- **`offcpu` and `waits` are as they were.** What they read for a thread that
  sleeps inside the call has not been measured.
- **0 is also a kernel that traps**: arm64, and x86-64 before 6.11.
- **Absent without the syscalls probe**, or once the filter check failed it.
- **Its time overlaps `ProbeCost.estimate_pct`**, which already holds the probe's
  program time. The two are never added.

The selftest's `retprobe` case runs a C program with 3,000 `malloc`s and 700
`getppid`s under the syscalls, heap and cost collectors, with a return probe of
the case's own, as another tracer's, on a function that returns -2 30 times and
-512 20 times. The heap probe must count 3,000 returns, the rows must hold the
program's 701 calls and nothing else, and the separate count must be 3,050 where
the kernel uses the syscall and 0 where it does not.

### read and write are split by the class of fd they hit (#176)

`read` and `write` by name mixed two things a consumer must tell apart: the
application's I/O, and the Go runtime's netpoller waking itself through an
eventfd (`netpollBreak` writes it, the poller reads it). On an I/O-free Go
program every read and write was on one `anon_inode:[eventfd]`, and between two
runs of the same binary the pair went from 79 to 682 calls (witness#144).

`syscalls.bpf.c` classifies the fd at `sys_enter` for the read/write family
(read, write, readv, writev, pread64, pwrite64): the file's inode type, read by
CO-RE through minimal `___ptop` structs (`task → files → fdt → fd[n] →
f_inode → i_mode`), no vmlinux.h. An anonymous inode has no type bits:
`anon` (eventfd, epoll, timerfd, signalfd), then `socket`, `pipe`, `file`,
`char`, `other`, `unknown`. The split rides `SyscallStat.fd_classes` and adds
up to the totals exactly; the restart path (#160) carries the class with it.
The selftest `fdclass` plants each class, and its `anon` reads one or two over
the planted count: the selftest's own runtime waking its netpoller.

### A call the kernel re-runs after a signal is one call (#160)

A signal that lands on a blocking `read` stops it with `-ERESTARTSYS`, and the
exit tracepoint fires with that code before the kernel decides what the
program gets. With no handler or an `SA_RESTART` one (every Go handler), the
kernel rewinds to the syscall instruction and the same call enters again: one
call. Without `SA_RESTART`, it returns EINTR at that exit, and a retry is a
second call. The io and syscalls axes counted every exit, so a re-run read was
two reads with its wait split in two. The first amd64 CI run of the selftest
counted 31 reads for 30.

`restart.bpf.h` holds the rule the io, syscalls and futex probes share. At a restart code they
stop the clock but neither count nor forget the call. Two later events settle
it:

- **The same call enters again with the same first argument:** it is the
  re-run, and it keeps the first entry's start time.
- **`rt_sigreturn` exits with `-EINTR`:** the handler is returning EINTR to the
  call, which ended at the exit already seen. `rt_sigreturn` returns the
  register it restores. That is `-EINTR` in this case and the re-run's first
  argument (arm64) or syscall number (x86) otherwise. Its exit carries id -1 on
  both, since restoring the frame forgets the syscall, so io matches `-1` as
  well as `__NR_rt_sigreturn`. The syscalls axis takes the id from its entry.

Everything between them, including a handler's own syscalls, leaves the pending
call alone. The maps that hold one are LRU, because a thread killed inside the
call never settles it.

The selftest's `restart` case reads a pipe while a writer signals it mid-wait,
alternating SIGURG (re-run) with SIGUSR1 stripped of `SA_RESTART` (EINTR, re-issued).
It grades the count against the calls the program made, and the latency against
the program's own clock. Without the rule both axes read 40 for 30. Without the
`rt_sigreturn` verdict they read 20, each EINTR merged into its retry.

The futex axis had the same defect: 10 waits counted for 5 untimed waits, each
hit by one SIGURG (#164). It hooked the per-syscall futex events then, and those
never fire for `rt_sigreturn`'s exit: they are dispatched by the syscall id, and
it is -1 by then (traced on arm64: `sys_enter_rt_sigreturn` fires, its exit does
not, and `raw_syscalls/sys_exit` shows `NR -1`). So `futex.bpf.c` takes the
verdict one step earlier, at `signal:signal_deliver`, from the handler and flags
the kernel is about to apply (`signal_returns_eintr`): a handler returns EINTR
to a call stopped with `-ERESTARTNOHAND`, or with `-ERESTARTSYS` and no
`SA_RESTART`. An ignored signal, or one taking its default action, leaves the
call to be re-run. The probe is on `raw_syscalls` now (#261) and keeps that
verdict, which the `restart` case grades. It plants the same alternation on
untimed `FUTEX_WAIT`s. Without the rule it read 40 for 30, without the verdict
20, and with `SA_RESTART` ignored 40.

### From 7.2, a per-syscall event can skip its program (#261)

The selftest's `futexrace` read a few waits short on a 7.3 host, every run or
nearly (1591–1599 for 1600), and exactly on CI's 7.0. The kernel's map held the
same shortfall as the collector, and the futex programs' own statistics said
why: the kernel had skipped them, 3 to 20 runs in ~7k, as *recursion misses*.

- **The mechanism.** From 7.2, `perf_syscall_enter`/`perf_syscall_exit` run a
  per-syscall event's program through `trace_call_bpf_faultable()`:
  preemptible, under `migrate_disable`, with a recursion slot per program and
  per CPU. A thread preempted inside the program holds that CPU's slot, and
  every other thread's call on that CPU meanwhile skips the program. Nothing
  records it but the program's `recursion_misses`. Eight waiters woken
  together on four CPUs is exactly that. `raw_syscalls` still runs its
  programs with preemption off: the syscalls probe, attached in the same
  rounds, missed none of ~100k runs.
- **A skipped run can be a wrong answer, not only a gap.** A missed exit leaves
  the call in `futex_inflight`. If the thread's next entry is missed too, its
  exit finds that stale entry: one wait timed from the earlier call, on the
  earlier call's word.
- **The fix is #159's.** `futex.bpf.c` hooks `raw_syscalls/sys_{enter,exit}`
  and tests the number (`__NR_futex`) before anything else. A 32-bit target is
  refused in pid mode, as io refuses one (`refuseCompatTarget`).
- **The cost** is what every other syscall now pays
  (`bench/results/2026-12-18-aarch64-futex-raw-syscalls-cost.txt`). Beside the
  syscalls probe, which hooks `raw_syscalls` already and is in the default
  set, it is within the noise. With futex alone it is +25 to +47ns per host
  syscall.
- **`memory` and `security` moved too (#264).** They were the last probes on
  per-syscall events: mmap, munmap and brk, and PROT_EXEC mmap and mprotect.
  The selftest's `mapcalls` case releases 16 threads together 100 times, each
  making one of every call. On `main`'s probes, memory read 1591–1598 mmaps
  for 1600 and security 1450–1490 exec mmaps, with 120–155 skipped runs.
  Security's program reserves a ring record and walks the stack, so a run is
  preempted more often. On raw_syscalls, 1600 of each, no skipped run. With
  syscalls, io and futex on, the two cost ~15ns a host syscall
  (`bench/results/2026-12-18-aarch64-memory-security-raw-syscalls-cost.txt`).
  Both refuse a 32-bit target in pid mode. No probe is left on a
  `syscalls:sys_*` event; a new one has to answer #261 first.

`futexrace` now also grades the kernel's own count: the futex programs'
`recursion_misses` over the case must be 0 (`recursionMisses`, read from the
programs loaded after the case started). A short total shows the skip only by
chance; the count shows it every time. With `main`'s probe on 7.3, 5 runs of 5
failed both checks (1598–1599 for 1600, 8 to 19 skipped runs). On the fix, 5
of 5 passed both. CI's 7.0 kernels predate the faultable path, so there the
check passes either way.


### A failed call is counted at its final result, by what it failed on (#242)

An application can swallow an error and log nothing; the kernel still
returned it. `syscalls.bpf.c` counts failures at `sys_exit`, after the
restart handling of #160:

- **The final result only.** A call the kernel re-runs is one call and, if
  the re-run succeeds, no failure. One a handler ends with EINTR is one EINTR,
  counted where `rt_sigreturn` settles it. `rt_sigreturn`'s own return is the
  register it restored, never a failure. -516 (`ERESTART_RESTARTBLOCK`) is
  not counted: a handler turns it into EINTR at delivery, and this probe sees
  neither that nor the restart.
- **Keyed by syscall, errno, class and `O_NONBLOCK`**, created at zero and
  counted into (#251). The class and flags are read at the exit, and only
  when the call failed, for the calls whose first argument is the fd they act
  on, so a call that succeeds pays one comparison. EAGAIN on a non-blocking fd
  is a readiness loop, and on a blocking one a timeout (`SO_RCVTIMEO`): same
  syscall, errno and class, opposite verdicts.
- **A path's class is its directory's**, read where the call failed, in the
  key's class byte with `ERR_PATH` (below).
- **The rest of the class is the collector's**, by the syscall's name:
  `process`, `memory`, and `unclassified` for everything else.
- **The failures ride their syscall's row** (`SyscallStat.failures`, every key
  uncut), not a payload of their own. The first version published them beside
  the row, and the report's window could open or close between the two:
  20 readings of one, 19 of the other, and the two totals 22,720 failures
  apart over 10s of a busy Go server.
- **Nothing is dropped silently.** The kernel keys 1,024 kinds of failure.
  Full, it refuses the new key and counts the call in its syscall's
  `unkeyed_errors`. A plain hash, not an LRU, for the same reason as `io_stats`.
- **The keys are read before the rows.** The kernel counts a failure in the
  row first, so a row read after its keys is never short of them.
- **A versioned table judges each key** (`judgeError`,
  `ExpectedErrorsVersion`): expected, unexpected, or undetermined when the
  answer needs a class the lane does not give (ENOENT on a lookup). A pair
  moves only by a commit that says why, and that commit raises the version.
- **Errnos are named from the kernel's own headers** (`errno_names_gen.go`,
  #139's rule). The fs events used a hand-picked list of thirteen, which
  called EBADFD `errno 77`.

The cost is ~23ns at `sys_exit` per failed call on an fd, and nothing a
success can measure (`bench/results/2026-12-18-aarch64-syscall-errors-cost.txt`).
On a Go HTTP server under load from another process, 10s held ~390k
failures, every one in the table: `read` EAGAIN on non-blocking sockets,
`futex` EAGAIN and ETIMEDOUT, an `epoll_pwait` EINTR.

The selftest's `errors` case runs a C program (`testdata/syserrors.c`) that
plants each failure a distinct number of times:
- openat ENOENT under `/usr/lib`, in a kubelet volume bound at `/dev/shm`,
  under `/` and by a relative path; openat EMFILE;
- connect ECONNREFUSED;
- write ENOSPC on a 64 KiB tmpfs;
- clone EAGAIN at `pids.max` 1, the child born in the cgroup;
- read EAGAIN, non-blocking and past `SO_RCVTIMEO`;
- reads interrupted with and without `SA_RESTART`.

It grades each key's count, family, class and verdict, that nothing else
failed, and each syscall's total. It then runs again with the key table shrunk
to 3 (`bpf.SyscallErrorKeysForSelftest`) and checks that the overflow is
counted unkeyed. Each rule undone fails its own check:
- counting the restart code reads `errno_512` ×11;
- no `rt_sigreturn` verdict loses the 5 EINTR;
- `rt_sigreturn` not excluded adds 5 failures of its own;
- no `O_NONBLOCK` merges the two EAGAIN keys;
- no unkeyed count loses 26 failures.

Target mode only. Node mode, the `failure` ring class and the trigger wait
for #214, #234 and #235.

### A failed path call is classed by where the path points (#242)

ENOENT on a lookup is how a search moves on under a system directory (PATH,
the library path), and a finding in a mounted volume. Table version 1 had no
way to tell them apart, so every one read `undetermined`.

- **The path is read where the call failed, and only there.** `sys_enter`
  keeps the pointer for the path family (`path_arg`: the first path the call
  names, symlink's link). `sys_exit` reads it with
  `bpf_probe_read_user_str` only when the call failed. A call that succeeds
  pays a switch on its number at entry.
- **Looked up in an LPM trie** (`path_classes`) the collector writes: each
  of `SystemDirs` (`/bin`, `/dev`, `/etc`, `/lib*`, `/proc`, `/sbin`, `/sys`,
  `/usr`), and each kubelet volume the target mounts, at its mount point.
  Every prefix ends in `/`, so `/etc/application.conf` is not under
  `/etc/app`. The longest prefix wins, so a ConfigMap mounted under `/etc` is
  a volume.
- **A volume is the kubelet's**, any plugin (ConfigMap, Secret, emptyDir,
  CSI…) and sub-path mounts, found as #245 finds them (`kubeletMount`,
  `volumePoints`). Outside Kubernetes nothing is a volume. The mount table is
  read again every 10s.
- **"/" is `other` only where the mounts were read.** Without them a path
  outside the system directories could be in a volume. So in cgroup mode, or
  with an unreadable table, it is `unclassified`.
- **A relative path is `unclassified`.** Its directory is the cwd's or a
  dirfd's, and the probe does not resolve it. Nor is a path normalized:
  `/usr/../home/x` reads `system`.
- **The verdicts are version 2's** (`ExpectedErrorsVersion`): ENOENT on a
  search call is `expected` under `system`, `unexpected` in a `volume`, and
  `undetermined` under `other` or unclassified. The system directories are
  part of the table and move only with its version.
- **The cost is a failed path call's** (`bench/results/2026-12-21-aarch64-syscall-path-class-cost.txt`,
  main and the branch attached to one target at once, on a busy host). A
  call that succeeds does not separate from main. A failed absolute path
  adds +45 to +55ns at `sys_exit`, ~0.5% of a core at 100k a second; a
  relative one, read and matching nothing, +4 to +23ns.
- **A third program reads user memory.** `helpers.allow` lists
  `bpf_probe_read_user_str` for `syscalls.bpf.o`, and `userReadPrograms` pins
  its `handle_sys_exit`. `handle_sys_exit` calls the target filter first, so
  the proof holds without a stash.

The `errors` case binds a scratch kubelet layout's emptyDir at `/dev/shm` in
the program's own mount namespace, a volume under a system directory. It
plants ENOENT under `/usr/lib` (`system`, expected), in the volume (`volume`,
unexpected), under `/` (`other`) and by a relative path (`unclassified`),
each a distinct count. EMFILE on `/dev/null` reads `system`. Each rule undone
fails its own check:
- no volumes: the volume's 11 read `system`, `expected`;
- no `/` entry: the 7 under `/` read `unclassified`;
- no system directories: the 10 under `/usr/lib` read `other`, and the EMFILE
  with them.

### A row is created once, then counted into (#251)

A counter a program creates the first time it sees a key is inserted at
zero with `BPF_NOEXIST`, looked up again, and added to atomically:
`cpuprof_slot` is the shape. `futex.bpf.c` and `syscalls.bpf.c` inserted
the first count with `BPF_ANY` instead. Two CPUs whose calls ended together
both missed the lookup, both inserted, and the second insert replaced the
first, so one count was lost each time a key was created that way. The
`futex` case read 399 for 400 every few runs. Its four threads start
together, so it hit the race only by chance.

The selftest plants it now, and grades the exact count:
- `futexrace`: 200 fresh words, each waited on by 8 threads that one
  `FUTEX_WAKE` releases together.
- `syscallrace`: 100 rounds, each with a fresh tracer and 16 threads
  released to call `getppid` once.

Before the fix, CI read:

| | futexrace | syscallrace |
|---|---|---|
| amd64 | 1551/1600 | 1573/1600 |
| arm64 | 1595/1600 | 1586/1600 |

`threads.bpf.c`'s `get_or_create_state` keeps `BPF_ANY`. It has no second
creator: a task's switch-out and its next switch-in never overlap, and
`sched_wakeup` only looks the row up.
