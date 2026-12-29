# Threads, off-CPU time and hangs

### A total charged when an interval ends reads a long one as zero (#150)

`threads.bpf.c` adds a slice to a thread's on-CPU total when the thread is
switched out, and its off-CPU time when it is switched back in. A thread asleep
for a whole window had nothing to add in it and read 0% off-CPU; the whole sleep
then landed in the window it woke in, clamped to 100. A thread on a CPU for a
whole window had the same shape in `cpu_pct`. The CPU axis had the answer
already (`cpu_on_since`), the threads axis did not.

- **The open interval is counted at read time.** The later of two stamps says
  which interval is open and since when, and `ThreadsTracer.Totals` adds the
  open part up to the moment each entry is read. The collector divides each
  thread's growth by the span between its own two readings, so the three shares
  of a thread seen for the whole window add up to 100%.
- **A thread the tracer has never seen switched out is read from `/proc`.** No
  entry means no switch-out since the attach. If it is not running now, it has
  been asleep the whole time, because going back to sleep after running would
  have been a switch-out. Every runtime thread parked since before ptop attached
  read 0% off-CPU forever before this. A running one gets its on-CPU from the
  tick counters.
- **Off-CPU is split by `prev_state`.** Switched out runnable (preempted, or a
  yield) is a wait for a CPU, `runq_wait_pct`, which is saturation. Switched out
  asleep is `off_cpu_pct`. They point at opposite fixes, and the docs already
  promised the split the program did not make.
- **A sleep ends at the wakeup (#151).** `handle_sched_wakeup` closes the asleep
  interval when a target thread is woken and opens a runnable one, so the wait
  for a CPU after a wakeup is run-queue time too. Every runnable interval that
  ends at a switch-in also lands in `runq_hist`, a per-CPU log2(µs) histogram
  published cumulatively as `RunqLatency`. The event fires for every wakeup on
  the host, in the waker's context, so the only filter is a `root2ns` lookup by
  the woken pid. It costs 55-59 ns a wakeup, about 0.6% of a core per 100k
  host wakeups a second (`bench/results/2026-11-10-aarch64-sched-wakeup-cost.txt`).
- **A read can tear.** The totals sit before the stamps in `thread_state` and
  the program writes a stamp before the total it closes into, so a lookup copying
  in address order cannot see an interval twice. Nothing guarantees that order,
  so the collector keeps a high-water mark per thread: a torn read moves a slice
  into the next window and never counts it twice in sum.

The selftest's `threads` case plants:
- a thread asleep since before the attach;
- one asleep since mid-case, after running;
- two burners pinned to one CPU;
- beside them, a `SCHED_IDLE` thread that sleeps 1ms at a time. It does not
  preempt the burners when it wakes, so it reads about 0/40/60 on/off/runq;
  without `sched_wakeup` it reads 0/100/0.

Each fix, reverted on its own, fails its own check. The case raises
`GOMAXPROCS` while it runs. A locked thread whose goroutine waits for a Go P
sleeps in the kernel, so with every P held the planted threads park one another,
and the reading would be Go's scheduling, not the kernel's.

When a counter is charged at the end of an interval, ask what a window that sees
no end reads.


### Where the asleep time went (#228)

The threads axis said how long a thread was asleep (`off_cpu_pct`), not on
what. `offcpu` charges every asleep interval of the target's threads to a
reason and a call site, and publishes `OffCpu`. Reasons: lock, disk, net, poll,
sleep, fault, other.

- **It rides the threads program.** At the switch-out of a target thread going
  to sleep, `threads.bpf.c` tail-calls `offcpu_classify` (`offcpu.bpf.c`,
  through a `PROG_ARRAY`). The classifier writes the class and a stack id into
  the thread's `tid_state` entry. Its own object, because it reads the task
  through CO-RE and walks the user stack, and threads needs neither: threads
  stays BTF-free, and with offcpu off it pays one array lookup a switch.
- **A wait is charged where the asleep interval closes,** at the three points
  where `off_cpu_ns_total` closes it: the wakeup, the switch-in, and the
  switch-out that finds an interval it never saw end. So the reasons add up to
  the threads' asleep time, and run-queue time, preemption included, is never
  in them.
- **The class is the syscall, not the kernel frames.** The syscall comes from
  the sleeping thread's saved registers (`bpf_task_pt_regs`): `syscallno` and
  `orig_x0` on arm64, `orig_ax` when `ax` is still `-ENOSYS` on x86. Beside it:
  - the fd's class for the read/write family (`fdfile.bpf.h`), so a socket read
    is net and a pipe read is other;
  - the kernel's own `in_iowait`, which `io_schedule` sets for a file read, a
    sync and a fault on a file alike;
  - uninterruptible, and stopped.
  A table in Go (`offCPUReason`, `OffCPUReasonsVersion`) turns the class into
  a reason. The other candidate, the top kernel frames at the switch-out, was
  measured against it (`bench/results/2026-12-19-aarch64-offcpu-cost.txt`).
  It costs a kernel stack walk on every sleep (+77 to +97ns on top), and its
  names are not an ABI: the futex wait is `futex_do_wait` on 7.3, and was
  `futex_wait_queue_me`, then `futex_wait_queue`. Classifying by frames would
  bring back a curated table per kernel, which #139 retired.
- **The stack is the user stack at the switch-out, the only moment there is.**
  The woken side cannot be hooked: `finish_task_switch` is inlined (arm64,
  7.3). A user stack cannot be walked across tasks either (`EOPNOTSUPP`). So no
  duration threshold can bound the walk, since the wait's length is unknown
  when it is taken. Every classified sleep walks, except two:
  - a futex wait: the lock probe owns those sites, and LOCK is a total here.
    Adding the two would count each wait twice;
  - a stop.
- **A stack map has no chaining.** A stack whose bucket holds another is
  refused, and never given the other stack's id. The map is sized like heap's
  and cpuprof's (16384 entries) so the few dozen stacks a process waits in
  rarely collide.
  - A program that keeps no frame pointer can walk to another stack at every
    sleep. On x86-64 the `unwindlanes` fixture's 48 sleeps gave ~49. So a
    refusal is not rare there, and a long capture fills the map.
  - The stack's copy (#221) is taken all the same, and names the wait. The
    waits with no stack of the kernel's, and those `offcpu_sites` had no room
    for, are divided by their copies as a row is. Only what no copy accounts
    for is counted lost, and makes the reading `partial`.
- **Open waits count up to the reading,** as #150's open intervals do. A
  reading takes the ended waits first, then the open ones: a wait that ends in
  between is in neither and shows up in the next reading. Never in both, so a
  high-water mark downstream never keeps a count that was not there. A
  reading is stamped when the maps are read, not after the fold, which
  symbolizes.
- **A thread asleep since before the attach is read from `/proc`.** The kernel
  never saw it go to sleep. `task/<tid>/syscall` gives the syscall and its
  first argument, and the fd's link gives the class. Its time goes to its
  reason's `since_attach_ns`, with no histogram and no site.
- **Sites fold by the first frame past the machinery** (`pickOffCPUSite`).
  That skips libc and the loader by module, and the Go runtime, `syscall.`,
  `golang.org/x/sys/unix.` and `internal/poll.` by name. A Go netpoller parked
  in `epoll_pwait` is all runtime, so it has no call site, only a stack id.
- **What it cannot say:** an idle wait and a blocked request look the same. A
  worker parked in `epoll_wait` for work is a long poll wait. The time is raw,
  by reason and site, with the thread count beside it.
- **Pid mode only.** A 32-bit target is refused, as io and futex refuse one: the
  syscall is matched by the 64-bit table's numbers.
- **The cost** is per sleep of a target thread, charged to the target. A
  sleep with a stack costs ~110ns: ~90 at the switch-out, ~20 at the charge.
  A futex sleep costs ~20ns. That is ~1% of a core at 100k sleeps a second;
  a ctx-switch storm sleeping ~550k times a second lost 4-5% of its round
  trips. Off, threads costs what it did on main (109-118 against 113-114ns a
  switch). On by default; `--disable offcpu` drops it, and `--for` runs it
  unless `--probes` leaves it out.

The selftest's `offcpu` case plants each wait on a thread of its own, in a
function of its own, with random lengths:
- nanosleep (sleep), a socket read (net), an epoll_wait on an eventfd (poll)
  and a futex wait (lock), each woken by another thread;
- a cold `pread` (disk, through the fd's class), a cold `splice` (disk, through
  the I/O wait flag alone) and a touch of a cold mapping (fault), on a
  directory backed by a disk;
- two burners pinned to one CPU;
- a socket read blocked since before the attach.

It grades each site's count and reason. A wait that sleeps once by
construction is graded against the rounds, the rest against the thread's own
count of voluntary switches (`RUSAGE_THREAD`), which is exactly its switch-outs
asleep. Around `syscall.Syscall` that count also holds the runtime's own park
when sysmon took the P (13 for 12 socket reads), hence raw syscalls there. So
does a stack check between the two readings. A goroutine marked for preemption
(10ms on a CPU, or a stop-the-world) stops at the next one, and a locked
thread parks in a futex. Traced inside the fault's window on arm64, 1 to 5
times in 12 rounds. So the counted calls read the rusage raw, with no stack
check between the readings (`//go:nosplit`).
The time lies between the delays asked for and the thread's own clock. A
second tracer reads `classes ≤ closed asleep ≤ classes` twice, exactly. A
two-entry stack map, with no copies, must make a reading partial. Each rule undone fails its
own check:
- no charge at the wakeup: every planted site, and the sums (0 against 6s);
- preemption classified and charged: the burners read 696 faults, every site
  twice its count, and the sums;
- a stack for futex waits: a lock site appears;
- `in_iowait` ignored: the splice reads other;
- no `/proc` for the unseen sleeper: its net time reads 0;
- lost stacks not counted: no partial.

### What a hang is waiting on (#244)

OffCpu charges a wait when it ends, and a hang is a wait that does not end.
`waits` is the other half. Every second it lists the target's threads asleep at
least `WaitsThreshold` (5s by default): what each waits on, who holds the lock,
the deadlocks, and the roots of the convoys. A snapshot, not a total.

- **A task iterator, attached to nothing that fires.** `waits.bpf.c` runs only
  when the collector reads it. It writes each target thread's `__state`,
  `in_iowait`, the syscall from its saved registers (offcpu's rule), the first
  three arguments, and pc, sp, fp, plus lr on arm64. It reads no user memory.
- **Linked to the target's threads (6.1+).** cilium/ebpf links an iterator
  with a map only, so `linkTaskIter` calls `BPF_LINK_CREATE` itself with
  `bpf_iter_link_info.task.pid`. Unscoped, a task iterator walks every task on
  the host: 0.5ms a snapshot for an 11-thread target on a host of ~1,050
  tasks, against 20µs scoped. An older kernel refuses the field (E2BIG). The
  loader then falls back, the program's own filter keeps the target's threads,
  and the probe's caveat says so.
- **Stacks and futex words are read through `/proc/<pid>/mem`,** by ptop, not
  by the program. The stack is a frame-pointer walk from the registers.
  arm64's link register is the caller only in a function that has called
  nothing, so it is dropped when it names the pc's function. Reading the
  memory is a ptrace attach. Unreadable, the stack is the registers' frames,
  every owner is `memory_unreadable`, and the coverage and the caveat say so.
- **x86 has no link register,** so a function that keeps no frame hides its
  caller from the walk. glibc's `__lll_lock_wait` keeps none on x86-64, and
  without its caller, `pthread_mutex_lock`, the stack names no primitive.
  There the return address is read where the leaf's `.eh_frame` puts it
  (`Symbolizer.CFAAt`, `pkg/symbol/cfi.go`), when its CFA is relative to the
  stack pointer; relative to the frame pointer, the walk has it already. The
  first amd64 CI run, without it, read every glibc mutex and rwlock wait as
  `unsymbolized`: 7 of 19 checks failed, where arm64 passed them all.
- **How long comes from the threads probe** (`ThreadsTracer.AsleepSince`, its
  `tid_state`, shared). A sleep that began after the attach is exact. A thread
  with no `tid_state` entry has not been switched out since the attach, so it
  has been asleep the whole time. It reads the time since the attach, flagged
  `since_attach` as a lower bound. A hang is usually older than the capture,
  so that is the common case.
- **What a futex wait is comes from the stack** (`futexFlavor`): the first
  frame from the leaf that is a primitive.
  - glibc: `pthread_mutex_*` and `__lll_lock_wait` are a mutex,
    `__lll_lock_wait_private` an internal lock, `pthread_rwlock_*` an rwlock.
    `pthread_cond_*`, `sem_*`, `pthread_join` and `pthread_barrier_*` are a
    condition.
  - Go: `runtime.futexsleep` under `lock2` is a runtime lock, under
    `notesleep` a parked thread. `runtime.futex` counts as `futexsleep`, its
    only waiting caller: on x86 it saves no frame pointer and Go emits no
    `.eh_frame`, so `futexsleep` is not on the stack there.
  - A PI futex is known from its op.
  - A stack that names nothing is `unsymbolized`; one that names no primitive
    is `not_recognized`.
- **An owner is read, never guessed.** A wrong owner names an innocent thread.
  - A PI word holds its owner's tid.
  - Which libc a mutex is in is read from the stack: a frame's module
    (`libc.so.6`, `ld-musl-*`), or in a static binary a name only one libc
    has (`__lll_lock_wait`, `__timedwait_cp`). The two lay a mutex out
    differently. A mutex in a libc the stack does not name is
    `not_recognized`, and nothing past its word is read.
  - A glibc mutex's `__owner` sits 8 bytes past the word on every 64-bit
    layout since 2.17. It is read only when the word says locked.
  - A musl mutex's word is `_m_lock`, with `_m_type` the 4 bytes before it.
    An errorcheck, recursive or robust mutex keeps its owner's tid in the
    word's low 30 bits. A normal one, the default, stores `EBUSY` there and
    records no owner. A type musl never writes means the word is not in a
    musl mutex: `not_recognized`.
  - A thread that exits holding a musl mutex leaves bit 30 and no tid:
    `pthread_exit` walks every mutex it holds that records an owner, robust
    or not. That is `stale_tid` with no tid to test.
  - An owner that is not a live thread of the target is `stale_tid`: it
    exited holding the lock, or the lock is shared with another process.
  - An rwlock's readers, libc's internal locks and the Go runtime record none.
  - A thread that holds the lock it waits on is its own owner: a deadlock of
    one.
- **The graph has an edge only where the owner is known.** A cycle is a
  deadlock. A chain's root is the owner that waits on nothing with a known
  owner, and `behind` counts the threads queued on its chains. A convoy behind
  a holder stuck in a socket read is one root, a socket wait, with N behind.
- **Lock addresses never leave ptop.** A lock is an ordinal inside the
  snapshot.
- **What it cannot say:** an idle worker and a stuck one look the same. A pool
  parked on a condition variable is a long wait of kind condition. In a Go
  program a goroutine blocked on a `sync.Mutex` is on no thread's stack. Its
  thread is parked in the runtime, a condition with `runtime_lock`.
- **musl is read on the stack's evidence.** Its configure builds it with
  `-fomit-frame-pointer` unless `-g` is set, so whether a stack names a musl
  primitive depends on how the distribution built it. Alpine's aarch64 musl
  keeps frame records: its waits name their primitive and their function.
  Its x86_64 musl keeps none, and Arch's aarch64 one none either, so a lock
  wait there is `unsymbolized`, with no owner read. A PI mutex is known from
  its op on every build.
- **Pid mode only.** A 32-bit target is refused, as io refuses one. The
  trigger (#235) asks the same iterators in another way: `node.md`.
- **The cost is ptop's** (`bench/results/2026-12-19-aarch64-waits-cost.txt`).
  A snapshot takes ~0.5ms for 200 threads, 4-6ms for 2,000, and up to 37ms
  for the first, which symbolizes every stack. A stack is walked again only
  when its thread's registers change. The target pays nothing between
  snapshots. Each memory read holds its `mmap_lock` for reading, and a
  mapping-heavy target showed no slowdown above the host's noise.

The selftest's `waits` case plants each wait in a C program, before the
attach unless said:
- an AB/BA deadlock: each owner named, both stacks reaching the application's
  function;
- a convoy of 8 behind a mutex whose holder waits on a socket read: one root,
  a socket read, 8 behind;
- a pool on a condition variable, and a semaphore wait: conditions, owned by
  nothing;
- a PI mutex (owner from the word); an rwlock a reader holds and a stdio lock
  (no owner recorded); a mutex whose owner exited (`stale_tid`); a mutex taken
  twice by one thread (a cycle of one); a raw futex (`not_recognized`);
- a sleep begun after the attach, timed exactly. A wait older than the attach
  reads the time since it, flagged.

Then it runs the same program static and stripped (`unsymbolized`). Last, it
parks a Go thread behind a `sync.Mutex` in the selftest itself
(`runtime_lock`). Each rule undone fails its own check:
- `__owner` read at the wrong offset: the deadlock, the convoy, the stale
  owner and the cycle of one;
- no live-thread test: the exited owner is named;
- durations ignored: the late sleep and the main thread read 0 and drop off
  the list;
- only the leaf frame consulted: 9 checks, the Go thread's included. glibc
  2.43's leaf frames are unnamed;
- the waiter-as-owner read as stale: the cycle of one is gone.

The `waitsmusl` case runs `testdata/waitsmusl.c`, built with `musl-gcc`,
under a pinned Alpine release's loader: the libc most musl containers run.
`make ebpf-selftest` fetches it (`make alpine-musl`, version and sha256 in the
Makefile) into `bin/alpine-musl`, beside the selftest. Without it, or without
`musl-gcc`, the case fails. It plants an errorcheck, a recursive, a robust, a
normal and a PI mutex held by a known thread, an errorcheck mutex whose owner
exited, an rwlock a writer holds, a condition variable, a semaphore and a join.
- On both architectures: the PI mutex names its owner, and no wait names an
  owner other than the one planted.
- On aarch64, whose musl keeps frame records: each wait is named by its
  primitive and reaches its own function. The errorcheck, recursive and
  robust mutexes name their owners, the normal one `not_recorded`, the
  exited owner `stale_tid`.
- On x86_64, whose musl keeps none: every lock wait but PI's is
  `futex_unclassified`, `unsymbolized` or `not_recognized`, with no owner.

On the arm64 dev host (7.3), 12 of 12. Each rule undone fails its own check:
- glibc's layout read in a musl mutex (`__owner` 8 bytes on): the
  errorcheck, recursive and robust owners and the exited one read
  `not_recorded` (4 checks);
- the type ignored, every musl word read as a tid: the normal mutex's
  `EBUSY` reads as tid 16, `stale_tid`;
- the died bit ignored: the exited owner reads `not_recorded`.

The x86_64 half runs on CI only: no x86_64 host here.

### A stuck request is a connection, not a thread (#244)

A pool that parks a thread per request shows a hang as a thread blocked in a
socket read. Go, Node, Netty and asyncio park none: the goroutine is on no
thread's stack, and the thread sits in epoll. So `Waits` also lists the
target's TCP connections waiting on an answer (`pending`), and a thread
blocked on a TCP socket carries it (`BlockedThread.socket`).

- **A second iterator, `iter/task_file`, linked to the target (6.1+).**
  - `waits_sock` visits each fd of the target and keeps TCP over IPv4 or
    IPv6: the inode's mode, then `sk_family`, `sk_type` and `sk_protocol`.
  - It writes the kernel's own state: the 4-tuple, the sequence numbers, the
    data segment counts, the retransmission timeouts, and three stamps. They
    are the last data sent (`lsndtime`), the last data received
    (`icsk_ack.lrcvtime`) and the last ACK (`rcv_tstamp`).
  - It reads no user memory and adds nothing to the packet path.
  - Unscoped it would walk every fd on the host. So an older kernel gets no
    socket list (`sockets_read` false, `sockets_error` naming 6.1), and the
    thread view is unchanged.
- **The stamps are ticks, so the tick is measured.** `CONFIG_HZ` is in no
  file every kernel has.
  - Each record carries `bpf_jiffies64()`.
  - `jiffyClock` times the ticks against Go's monotonic clock, from a
    reading taken at `Start`, over 500ms at least.
  - It snaps to 100, 250, 300 or 1000Hz when within 5%.
  - Until then the ages are absent, never 0, and nothing is pending.
- **Who sent last (`targetSpokeLast`):**
  - The stamps decide when they differ.
  - A connection that carried data one way is ordered by that.
  - A send and a receive in one tick are ordered by the sequence space.
    `snd_wl1` is the sequence of the peer's segment that last moved the
    target's ack or window. At `rcv_nxt`, the peer has sent no data since it
    last acknowledged the target, so the target spoke last. Behind it, the
    peer's data came with or after that acknowledgement.
  - In a tie, a send the peer has not acknowledged is the last word: the
    peer's data cannot have answered it.
  - The first version read a tie as answered. A server that speaks first
    (SMTP, MySQL, FTP) gets its client's command within a tick of its
    greeting, and a tick is 4ms at 250Hz. Both of the selftest's greetings
    landed in one tick in every run read here.
- **The rules (`pendingOf`):**
  - Sent and not acknowledged past a retransmission timeout:
    `sent_without_reply`, not acknowledged, whichever side opened it. It
    waited since the peer's last ACK, which is how long the peer has been
    silent; a retransmission moves `lsndtime`, so the send is no clock.
    Before the first timeout it is a send in flight.
  - A connection the target opened, its last data the target's, all
    acknowledged: `sent_without_reply`, acknowledged, since the send. The
    peer's kernel has the request and its application has not answered.
  - A connection the target accepted, its last data the peer's:
    `received_without_reply`, since the receive. A request the target holds.
  - A client that received last and a server that sent last are answered.
- **Accepted or connected is #195's rule:** the local endpoint is one a
  listener of the target holds, in the same pass. A listener closed since
  the accept reads connected.
- **A socket is listed once**, at its lowest fd, by inode. A pending
  connection lists the blocked threads reading it.
- **The peer goes on the wire** as `NetConn.remote` does.
- **Only what is listed is formatted.** Ranking 10,000 sockets costs ~0.85ms
  and 0.9 MB. Formatting every pending connection before the cut cost 19ms
  and 10 MB.
- **What it cannot say:**
  - A long poll, a stream and a replication link have the shape of a stuck
    request.
  - A peer's window update after its own last data moves `snd_wl1` to
    `rcv_nxt`. In a tie that reads as the target speaking last. A peer sends
    one when its application frees much of its receive buffer at once.
  - UDP, unix sockets and QUIC keep no such state.
- **The cost is ptop's**
  (`bench/results/2026-12-21-aarch64-waits-sockets-cost.txt`). A read costs
  33µs for 100 sockets, 0.18ms for 1,000 and 3.4ms for 10,000. The iterator
  takes a reference on each file under RCU and reads the socket with no
  lock. A target read nonstop showed no slowdown above the host's noise.

The `waits` case runs a C program (`testdata/waitsock.c`) against peers in
the selftest, another process. Every age is graded against the selftest's
own clock, within 150ms.
- A client whose peer greets it, then reads its request and never answers.
  The blocked thread names the peer and how long ago it sent. The
  connection is `sent_without_reply`, acknowledged, with that thread.
- A client whose peer drops every segment (`SO_ATTACH_FILTER`): not
  acknowledged, 100 bytes unacked, retransmitted, silent since the
  handshake.
- A request the program accepted and never reads, and one that followed its
  greeting: `received_without_reply`, 100 bytes unread, since each arrived.
- Controls: a client that got its answer and a server that gave one. Each
  thread is named on its socket, and neither connection is pending.
- The iterator unscoped (`bpf.UnscopedWaitsForSelftest`): no socket list,
  naming 6.1, and the socket wait still listed.

Each rule undone fails its own check:
- a tie read as answered: the acknowledged request and the greeted one (3
  checks);
- the origin ignored: the held and greeted requests, and the server that
  answered reads pending (4);
- an unacknowledged send read as acknowledged: the dropped request (2);
- the tick fixed at 250Hz on a 1000Hz kernel: every age 4x (5).
