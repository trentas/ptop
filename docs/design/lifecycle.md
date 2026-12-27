# Process exits, signals and OOM kills

### Why a process died is what its parent's wait() reads (#241)

"Exit code 137" was the usual answer, and ptop had less: the exit record
carried a pid and a name, and the SIGKILL of an OOM kill named as its sender
whichever task's allocation had run out. The target-mode half of #241:

- **The exit status is read where wait() reads it.** At
  `sched_process_exit` the current task is the exiting one and `do_exit()` has
  set `exit_code`. The last thread's record carries the process's status: the
  group's code when it exited together (`SIGNAL_GROUP_EXIT`), the leader's own
  otherwise (`wait_task_zombie`). Only that record has `exit`; a thread's exit
  is counted. Which thread is last is the tracepoint's `group_dead` (6.16+),
  found by CO-RE. Before 6.16 it is `signal->live == 0`, which two threads
  exiting together can both read, so the collector keeps the first per
  process. `bpf.DeriveGroupDeadForSelftest` forces that path, so CI grades it
  on kernels that have the field.
- **The sender is decided by `si_code` first.** The probe runs in the task
  current at `signal_generate`. For a signal the kernel raised (`SI_KERNEL`, a
  timer, async I/O, a POLL band) that task did not send it, so the class is
  `kernel` and the event names nobody. A fault code is `self`, and so is a
  signal from the target's own process. Anything else is `process`, with the
  sender's cgroup id. Node mode, which knows every process's owner, says what
  the sender is to the receiver (#353, `node.md`). Target mode does not guess it
  from a path.
- **The grace window** is noted in the kernel. `proc.bpf.c` hooks
  `signal_generate` too: the first SIGTERM to a tracked process, and whether a
  SIGKILL followed. A SIGTERM sent to one thread is not noted.
- **What the target waited on in it** rides its exit (`ExitStatus.grace_waits`,
  `gracewaits.go`). The first SIGTERM is also a ring record. The lifecycle
  collector reads the offcpu probe (#228) when that record arrives, and again
  at the exit, where every thread is gone and every wait has been charged. The
  difference is the window's, by reason:
  - A wait open at the first reading counts from it, so time before the
    SIGTERM is in no reason. `mark_lag_ns` says how late the reading was.
  - A thread asleep since before the attach has never been seen to go to
    sleep, so the kernel charges none of its time. It is named apart, by
    reason (`unseen`), never folded into the reasons.
  - Only the target's own exit carries it, since offcpu follows the target
    process alone. Without offcpu, or behind a filter that matches nothing,
    it is absent, never zero.
- **The OOM victim** is `oom:mark_victim`, filtered by the victim's pid. From
  6.9 the event carries the victim's memory; before, `victim` is absent.
  Whose limit it was comes from the cgroup files: the kernel counts `oom` in
  `memory.events.local` on the cgroup whose own limit was reached, before it
  picks a victim. So the counter of the victim's chain that rose since the last
  reading names the limit (`oomJudge`). None rising is a global OOM, and a
  cgroup with no earlier reading leaves the scope unspecified. The chain is
  read at `Start`, and a new cgroup's chain at the fork or exec that first
  shows it. `memory.stat` of the limit's cgroup rides along, since tmpfs is
  shmem there and in no process's RSS.
- **The tracked set holds the whole subtree from the start.** It was seeded
  with the target's pid alone, so a fork from any other thread was missed, and
  a Go program forks from whichever thread runs the call. The loader now seeds
  every thread of the target and of its descendants, after the attach.
- **A leader's pid leaves the set when its process ends**, not at its own
  exit. The OOM killer sends its SIGKILL before it marks the victim, by the
  leader's pid. A leader that died at once was gone from the set when the mark
  was filtered, and the kill was lost 2 runs in 3.
- **Global is a verdict from absence, so it needs the evidence (#265).** It
  takes every counter of the victim's chain read before the kill, and the
  chain read first-hand. Two orders of a loaded host broke that, and each read
  `global` for a kill at a cgroup's own limit:
  - *The victim reaped before the collector read its OOM record.* Its /proc
    entry was gone, and the target's cgroup stood in. The cgroup each pid's
    fork or exec showed is remembered now, until its exit. That chain can
    show a rise, but cannot clear one, since the process may have moved
    since. With neither the live entry nor a remembered cgroup, the scope is
    unknown.
  - *A fork read after its process hit the limit.* A fresh cgroup's first
    process allocates at once, and the collector reads the counters when it
    processes the record. So a reading taken there vouches only when it is 0;
    otherwise no rise from it reads unknown. The readings at `Start` vouch:
    only an OOM in flight at the attach could be in them.

- **Kills come close together, and each needs its own evidence.** Two
  processes past one limit, or a whole cgroup under `memory.oom.group`, die
  before the collector reads the first record. The first judgement's reading
  then holds every rise, and the second kill, with nothing risen, read
  `global`.
  - A reading carries when it was taken. A count that is not 0 clears its
    cgroup only of a kill later than that.
  - A rise is worth as many kills as it rose by, and only kills before it was
    read. With `memory.oom.group` it is worth every one of them.
  - A leader's exit no longer forgets the process's cgroup; the process's end
    does. The OOM killer marks its victim after the SIGKILL, and the leader
    can be gone by then.

The selftest's `exits` case grades each death against what its own `wait()`
reads:
- `exit(3)` from a child with several threads, and `exit(4)` on the derived
  path;
- `abort` with or without a core, as wait() says;
- a SIGTERM ignored, then a SIGKILL 300ms later: the window against its own
  clock, and who sent each signal;
- an OOM kill at a 64 MiB limit on the child's own cgroup and on its parent's.
  The child is born in the cgroup (`CLONE_INTO_CGROUP`): moved after its
  birth, it leaves its first pages charged to the cgroup it left, and read
  72 MiB of anon under a 64 MiB limit;
- the two orders of #265, with the collector's records held
  (`collector.HoldLifecycleForSelftest`). The victim reaped before its record
  is read must name its own cgroup's limit. With the cgroup first read after
  the kill (the child waited for with `WNOWAIT`, so its /proc entry stays),
  the scope must be unknown. `main`'s judge read `global` for both, 3 runs of
  3, the first with the very line of the full run that found it;
- two kills at one limit with the records held, one after the other and by
  `memory.oom.group`, the dead not reaped. The judge before read `global` for
  the second of each.

Each fix undone fails its own check:
- the sender named from the current task names the allocating task;
- the old seed sees no child's exit;
- the leader leaving at its own exit loses the OOM kill;
- a late first reading that vouches reads `global` for the second order.

The `gracewaits` case runs a C program (`testdata/grace.c`) that ignores
SIGTERM. One thread is in each of four waits, begun after the attach: a socket
read (net), a nanosleep (sleep), a mutex (lock) and a pipe read (other). A
fifth thread has been in a socket read since before the attach. The threads
wait 300ms, then the selftest sends a SIGTERM, and a SIGKILL 400ms after it.
Each reason must hold the window and no more. The old socket read must be
named apart. With offcpu off, the exit carries no waits.

On the arm64 dev host (7.3), each of the four reasons read 400ms of a 400ms
window, one wait each, with the first reading taken under 1ms after the
SIGTERM. Each rule undone fails its own check:
- no reading at the SIGTERM to subtract: all four read 703ms;
- the threads asleep since before the attach not counted: `unseen` reads `[]`.
