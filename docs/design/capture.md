# Reports, MCP, observed commands and startup

### A capture report is the stream, digested (#156)

`internal/report` turns one window of stream events into a `CaptureReport`
(`proto/report.proto`): what an agent reads instead of writing its own
bpftrace. It consumes `*streampb.Event`, the values a subscriber and the JSONL
export receive, and has the shape of a `serve.Sink`, so a report never says
something the stream did not. The rules are on `CaptureReport`; the ones that
are easy to get wrong:

- **The first reading is the baseline.** A total is the last reading less the
  first, never the last reading alone. A collector attached before the window
  opened has counted that time already, and the load of the other probes
  takes a second or two.
- **A per-window figure skips the first reading.** The CPU profile and the io
  histogram are per window. The first reading's window began before the
  report did, and leaving it out makes those figures cover the same span as
  the totals.
- **A counter keeps a high-water mark** (`mono`). A kernel entry evicted and
  recreated reads lower, and the difference must not go negative.
- **The libc heap lane lists the live set, the Go lane what was allocated.**
  The libc lane keeps live allocations per site, not cumulative ones, so its
  list is the last reading's. Both lanes' totals integrate the published rates
  over their intervals.
- **A sum over cut lists is a lower bound.** The CPU profile, the heap and the
  lock list are cut per reading (8 on the stream). `SetConfig.ListCap` raises
  that for a report. Each of those sections counts the readings that arrived
  already cut (`truncated_readings`); while it is 0, every per-site figure is
  exact. The lock list does not say what it cut, so a reading as long as the
  cap counts as cut.
- **Zero and absent are different answers.** An event section (signals,
  lifecycle, security, fs, network errors) is present whenever its probe ran
  on eBPF, so its zeros are measurements. It is absent when nothing could have
  counted. Print the report with `protojson`'s `EmitDefaultValues`, or the
  zeros vanish and `"signals": {}` reads as nothing.

`report_test.go` plants each rule with known numbers. Each rule broken on its
own fails its test.

`--for <dur>` is the mode that prints one (`serve.Capture`, `runCapture` in
`cmd/ptop`). The window opens once `StartFeed` has attached every probe, the
report builder rides the hub as one more sink, and the report goes to stdout
with `EmitDefaultValues`: **stdout carries the JSON and nothing else**, so a
collector that writes to stdout corrupts it (`internal/bpf/memory.go` did).
The defaults differ from the TUI's on purpose: heap is off unless `--probes`
names it, and named, it runs under a 5% `--overhead-budget` unless one was
given. `--tls` is refused, and `--tls-classify` is not (#216). The collectors run with `ListCap` 64
(`report.CollectorListCap`). The exit code says how the window went, so an agent
can branch without parsing: 0 ran, 3 the target exited first (`WatchPID`; a
zombie counts as gone on Linux), 4 nothing attached, 130 interrupted.

- **Plant after every graded axis has taken its first reading.** Each axis
  reads on its own clock (syscalls every second, io every 500ms), and that
  reading is its baseline. The selftest's `report` case first planted after
  the syscalls reading alone: the 50 planted writes landed in io's baseline,
  and the file had no row.
- **A rate collector takes its baseline in `Start`.** The `/proc` and libproc
  lanes of cpu, io, iowait, memory and threads published 0 on their first
  tick, having nothing to subtract yet. A report's distribution counts that
  reading, so a process at 100% of a core read a minimum of 0 and a mean of
  80. The eBPF CPU lane had already been fixed the same way.

The selftest's `report` case drives `serve.Capture` against its own process:
3,000 `getppid` before the window opens and 7,000 inside must read 7,000, 50
writes of 4 KiB must be credited to their file to the byte, a disabled probe
has no section, and a child that exits 3s into a 30s window ends it as
`TARGET_EXITED`.

### The capture, offered to an agent (#187)

`ptop --mcp` serves the `--for` capture to an agent over MCP, on stdio
(`internal/mcp`). It has two tools: `capture(pid | cgroup, seconds, probes?,
top?)`, which returns the same `CaptureReport`, and `caps`, which returns the
`--caps` inventory and the scope. Five decisions, each with its reason:

- **It runs privileged, on stdio.** The host launches ptop with the
  capabilities (`setcap`), so the process an agent drives can attach to any pid.
  The other shape, an unprivileged MCP client of a `--serve` on-demand server,
  keeps `--serve` as the boundary, but the server's probe config and list cap
  would then have to ride `SubscribeRequest`.
- **A scope is mandatory** (`mcp.Scope`). `--mcp` refuses to start without
  `--mcp-allow-uid`, `--mcp-allow-cgroup` or an explicit `--mcp-allow-any`, the
  `--serve-insecure` pattern. A uid rule needs every uid of the process (real,
  effective, saved, fs) on the list, because a setuid program started by an
  allowed user holds someone else's secrets. A cgroup rule compares path
  components (`/a/b` does not allow `/a/bc`). A uid rule never allows a
  `cgroup` target, since a subtree may hold anyone's processes. The scope is
  checked when the call arrives, not again during the window.
- **The defaults of `--for` are shared, not copied.** `serve.MinCaptureWindow`,
  `MaxCaptureWindow`, `CaptureHeapBudgetPct`, `CaptureDisable` and
  `ProbesActive` are what both use. The input schema carries the same bounds,
  so an agent learns them before it hits one, and the `probes` enum leaves out
  `tls` and whatever the operator disabled. The operator's `--disable`
  restricts every capture: a probe it names is refused, never run.
- **The report rides twice:** protojson with `EmitDefaultValues` as text, and
  the same object as `structuredContent`. There is no `outputSchema` yet. The
  one the SDK would infer from the protobuf Go struct names Go fields, not
  protojson's, so it would be a wrong schema. One generated from
  `report.proto` is the follow-up. A window with no active probe is `isError`
  and still carries the report, whose probe set says why.
- **One capture at a time.** A second call gets `busy` at once, naming what
  holds the slot. Two captures would load the eBPF set twice on the host.

The rest:

- **Cancellation returns nothing.** MCP says the receiver of
  `notifications/cancelled` does not answer, and the client ignores a late
  answer. So a cancelled capture releases its probes, and its report is lost.
  The issue asked for the `INTERRUPTED` report back, as SIGINT gives `--for`.
- **Progress** goes out every second when the call carried a token, because a
  client times a silent request out (60s by default in the TypeScript one).
- **The protocol owns fd 1** (`mcp.TakeStdout`, first thing in `main`). The real
  stdout moves to a descriptor only the transport holds, and fd 1 becomes a
  copy of stderr. Under `--for` a stray write cost one report. Here it would
  break the session, so a write through `fmt.Print`, `os.Stdout` or C lands in
  the log instead. `TestTakeStdout` checks both paths in a child process. A
  no-op guard fails it.
- **The SDK is the one new dependency** (`go-sdk` v1.8.0). The protocol has
  revised four times in about 18 months, and owning version negotiation,
  cancellation and progress is the kind of surface that drifts quietly. It adds
  1.8 MB to the release binary (17.8 to 19.6 MB, linux/arm64, `-s -w`).

`internal/mcp/server_test.go` drives `Run` over pipes, as stdio does, with a
fake feed, and once with a real `--no-ebpf` set on its own process.
`cmd/ptop`'s `TestMCPStdoutCarriesOnlyTheProtocol` re-execs the test binary as
`ptop --mcp` (`TestMain`, `PTOP_TEST_RUN_MAIN`). It fails on any stdout line
that is not JSON-RPC, from the first byte to exit. The selftest's `report` case
already grades the numbers, so the MCP path only has to return the same report.

### A command's tree, from its first instruction (#226)

`ptop [flags] --report <file> -- <command> [args…]` observes a command and
every process it starts, then exits as the command did. A build is the case
it was made for: thousands of processes that live milliseconds each, none of
which exists when a `--pid` or `--cgroup` could name it.

- **The order is the point** (`serve.RunCommand`):
  1. A cgroup of its own, `ptop-tree-<pid>`, below ptop's own. A cgroup v2
     leaf holds processes whatever its parent does, and ptop's own cgroup is
     one a user's slice delegates to them. Not writable, the kernel follows
     the tree instead (below).
  2. Every probe attaches in cgroup scope (#94's filter), and the window
     opens.
  3. The command waits for each axis's first reading, since the report
     subtracts it: 1.5s (`settleFloor`), past every collector's period. A
     command that ran inside that reading would read as nothing. A first
     reading later than that (futex's symbolizes its sites) is taken with
     the command running, and holds what the command did until then.
  4. The command is started born in the cgroup (`CLONE_INTO_CGROUP`), so its
     first instruction is under the filter, and so is every fork after it,
     atomically.
  5. At its exit, the window waits until every kind of reading has arrived
     twice since (`readingWatch.settle`, at most 5s). Once is not enough: a
     reading published after the exit can have begun before it.
  6. The cgroup is removed when empty. A process that outlived the command
     holds it: the report counts them (`CommandRun.outlived`) and stderr names
     the cgroup left behind.
- **The scope is `tree` on the wire** (`TARGET_MODE_TREE`, `TreeScope`), a
  population of its own, never diffed against a pid or a cgroup. The handshake
  names how the tree was followed (`TreeMembership`) and the command's path.
- **Where ptop may not make a cgroup, the kernel follows the tree**
  (`TREE_MEMBERSHIP_TRACKING`, `bpf.TreeMembers`): a container whose cgroup
  tree is read-only, or a session scope ptop's user does not own.
  `MembershipAuto` tries the cgroup first, and stderr says when it falls back.
  - The tree is a hash of global pids that `proc.bpf.c` keeps: a process's
    leader from its fork until its last thread exits, and each other thread
    for its own life. ptop creates it and hands it to every program as
    `target.bpf.h`'s `ptop_tree` (TREE mode, `newTargetCollection`). A task
    is the target when its tgid is a member, whatever pid namespace it enters.
  - The root is picked out by the thread that forks it. On a locked thread,
    ptop arms `proc_tree_arm` with that thread's tid in its own pid namespace.
    The fork program notes that thread's last fork
    (`bpf_get_ns_current_pid_tgid`), and that child's exec takes it in,
    before its first instruction. Another thread's fork is never the root. A
    fork that never execs, as Go's check of clone's pidfd support does, is a
    note the next one replaces.
  - The start returns before the exec is taken in. The vfork's parent wakes,
    and the close-on-exec pipe Go reads closes, when the new image replaces
    the old (`begin_new_exec`), and the tracepoint fires after. So `Disarm`
    waits for the root, up to 1s. A command not taken in is killed, and ptop
    exits 125.
  - A thread that execs takes its leader's pid, and its own is released with
    no exit. The exec removes it (`old_pid`), in pid mode too, where it used
    to stay in `proc_tracked`.
  - What outlived the command is counted by a task iterator (`tree_census`):
    each live process whose leader is a member. Its pids are global, which
    ptop's `/proc` does not number in a container. It is absent
    (`CommandRun.outlived` is optional) when the count fails.
  - It differs from a cgroup in four ways. A process that moves itself to
    another cgroup stays in the tree. The cpu axis misses each process's last
    slice, since its leader leaves the set at its exit's tracepoint, before
    its last switch; not measured. The filter check (#199) does not run: its
    evidence is `/proc`, and no namespace sits between the kernel and the
    pids it wrote. The limits and the CPUs in the handshake are ptop's own
    cgroup's, where the tree runs.
  - The helper guard (#211) counts the lookup in `ptop_tree` as the
    filter's call, as it counts the other modes' helpers, not its non-null
    branch: clang 18 on arm64 folds the three modes' answers into one value
    before it branches, and a walk that follows no values saw the miss
    reach the read. Its writes are the lifecycle program's, in
    `proc.bpf.o`.
- **Lifecycle runs in a tree,** where cgroup scope has none.
  - `proc.bpf.c` matches a fork by its parent's cgroup, and an exec or an
    exit by the task's (`in_tree`, a load-time constant in pid mode, so the
    verifier drops it there). The root joins the tracked set at its exec.
  - Execs are named by path, never argv, as before.
  - The collector's queue holds 4,096 values there, against a pid target's
    64. The selftest's script alone makes ~150 records in ~100ms, and CI's
    amd64 runner lost 3 graded events of them with nothing lost in the
    kernel: a queue that sheds is counted (#272), not avoided.
  - The ring is 4 MB there and the tracked set 16,384 tasks. A record the ring
    had no room for and a task the set could not hold are counted
    (`proc_lost`), published every second (`LifecycleLost`) and carried by the
    report since the attach (`ring_lost`, `untracked`). Absent where no
    reading came, never 0.
  - It is not behind #199's filter check, which reads the cpu witness.
- **The exit is the command's** (`exitLike`). A code is `os.Exit`'s. A signal
  is ptop dying of the same one: `SIG_DFL` by a raw `rt_sigaction`, the
  signal unblocked, then `tgkill` of its own thread. `RLIMIT_CORE` goes to 1
  first: a piped `core_pattern` (systemd-coredump) ignores 0, and 1 aborts
  the dump, so a SIGSEGV'd command does not leave a core of ptop's.
  `TestExitLikePassesTheStatusThrough` compares a shell's wait status direct
  and through it, codes and signals, core or not.
- **A command that never ran** has `env`'s codes: 127 not found, 126 not
  executable, 125 ptop's own failure, flags included. A signal during the
  attach is 130, and nothing ran.
- **Signals.** SIGTERM and SIGHUP to ptop go to the command. SIGINT and
  SIGQUIT do not: a terminal sends them to the whole process group, the
  command included, so passing them on would deliver each twice. `time(1)`
  and a shell wait the same way.
- **stdio and environment are the command's.** It inherits ptop's
  descriptors and environment as they are. ptop's own lines go to stderr,
  between the command's. The report goes to `--report`'s file; `--export`
  writes the raw events beside it. The command runs as ptop's uid: under
  `sudo`, root.
- **Left for later:** egress by name (#217), credential reads (#225), file
  writes by directory class, the daemons a tree delegated to, the miss rate of
  per-binary probes, and the overhead on a reference build. The fork, exec and
  exit of every task on the host that is not tracked pay one
  `bpf_current_task_under_cgroup` in a cgroup, and a fork one array lookup
  when the kernel follows the tree; not measured.

The selftest's `tree` case runs `serve.RunCommand` on a shell script that
calls itself four levels deep, once in a cgroup and once with the kernel
following the tree. Each level runs a copy of true(1) five times
and a leaf (the selftest re-executed) that makes 500 `sysinfo` calls, which
nothing else in the tree makes. Then it prints a line to each stream and exits
with its own code. The top level leaves a sleep behind. Meanwhile, outside the tree,
the selftest runs the same plant and leaf and makes `sysinfo` calls of its
own. It grades:
- the scope, the membership and the command on the wire;
- the command's exit in ptop's wait() and in the report;
- stdout and stderr, byte for byte;
- 20 execs of the plant, 4 of the script and 4 of the leaf, by path;
- each level's exit code once, and the plants';
- 2,000 `sysinfo` calls;
- nothing lost by the lifecycle probe;
- the sleep, counted as outliving the command, with its cgroup left;
- a SIGTERM passed on and a SIGINT not, by a script's traps;
- a command SIGKILL ended, as killed in both.

`checkTreeLaunch` grades the kernel's launch on its own. Armed, one thread
forks a process that never execs, then a copy of this binary that execs.
Meanwhile another thread forks and execs. The root must be the second fork of
the armed thread. The root then execs from a thread other than its leader and
exits, and the tree must be empty.

On the arm64 dev host (7.3), 26 of 26, four runs in a row. Each rule undone
fails its own check:
- no cgroup rule in `proc.bpf.c`: no exec, no exit (4 checks);
- the command started before the baselines: `sysinfo` reads 0 of 2,000;
- no wait for the readings after the exit: the root's exit is missing, and
  `sysinfo` reads 0;
- SIGINT passed on: the script exits by its INT trap, 43 for 42;
- the tree's filter matching nothing: `sysinfo` reads 0 with the kernel
  following the tree;
- the launch noted from any thread, or the first fork kept: the root is not
  the command;
- no `old_pid` removal: one member left after the tree is gone;
- the start not waited for: the kernel takes no command in, 3 runs of 3.

### A command's start, from its exec to its first connection (#243)

`ptop -- <command>` also reports `Startup`: how long the start took, and where
every thread's time went between its milestones. One document, when the window
ends: a listener of the tree took a connection, the command exited, or
`--startup-window` passed. Node mode has the same document of each new container
(`node.md`).

- **Thread by thread, from the fork** (`su_threads`, global tids). The root is
  the first exec the target filter matches. A thread is taken in at the fork
  that made it, and leaves at its last switch-out. So the scheduler's programs
  look a pid up and stop there for every other task on the host.
- **Every instant is in one category.** An interval closes at the instant the
  next opens, at `sched_switch` and `sched_wakeup`, so the categories add up to
  the threads' lives to the nanosecond. The ones still open at the end are added
  in Go, with the program's own rule (`StartupReading.addOpen`).
- **Divided at the milestones in the kernel** (`spread`). A total read at each
  milestone would be as late as ptop's wakeup. An interval that spans one is
  split at it. The boundary is good to the few microseconds the milestone took
  to write: an interval that ends on another CPU meanwhile is the phase
  before's. The sum is exact either way.
- **Once it has ended, the programs leave the maps as they are.** The reader
  comes up to 100ms later, detaches them and reads. Nothing after the end is in
  a figure.
- **The categories begin from offcpu's reasons** (`waitclass.bpf.h`,
  `classReason`), and part where a start needs it (`chargeStartupWait`,
  `StartupCategoriesVersion`). A unix socket is not the network, a listener with
  nobody calling is no dependency, a shell waits for a child, and a poll of ONE
  socket waits for its peer. glibc's resolver waits that way, so without it a
  slow DNS server read as an event loop's idling.
- **`first_accept` is a handshake completed on a listener of the tree,** not
  `accept()`. It is what a client sees, and runs in softirq, so whose it is comes
  from the endpoint (#135). ptop does not say "ready".
  - A connection of the tree to itself does not end the window: its client's end
    was established first, on the same machine, and noted (`su_self`). It is
    noted when the address has no room in `su_peers` too. The first version did
    not, and with the table full a health check of its own ended the window.
- **An attempt's result is `sk_err` at its CLOSE** (#236). `connect_ns` is the
  attempts' own time, so an event loop stuck on a dependency shows it although
  no thread slept on it.
- **An exec from a thread that is not the leader** takes the leader's pid. The
  leader's last switch-out can come before the exec's tracepoint, and remove
  the entry under either number, so the exec looks both up.
- **After the lifecycle probe in `startCgroup`.** Where the kernel follows the
  tree, that program takes the root in at the same tracepoint, and programs run
  in the order they attached.
- **Its event is no reading** (`readingWatch.Emit`): one that came once would
  hold every command's window open for the 5s of `treeSettleMax`.
- **Files by the class of their path** (`startup_sys_exit`), the classes of failed
  calls (`syscalls.md`): opens, bytes read, and the opens that failed by errno. No
  path leaves the kernel.
  - An open is classed at its exit, by the path its entry was given. The
    `struct file` it made is kept with the class (`su_open`), so a read through a
    copied or inherited fd is the same file's. The inode is compared too: the
    address is used again after the close.
  - Bytes are of regular files alone. Opens are of anything.
  - The volumes are ptop's own mounts for a command, which has them. A container's
    are read from its first process as its window opens (`node.md`).
  - "/" is written last, and only if every volume had room. Without a volume in
    the trie, its files would read as `other`, which is wrong; `unclassified` is
    not.
  - Not in it: what a mapping brought in (most of a library), `sendfile` and
    copies in the kernel, and io_uring's opens and reads.
  - An open a signal stopped is entered again or fails with EINTR, and the kernel
    says which only later. Neither is counted as a failure.
- **What finds no room is counted** (`StartupLost`): threads, addresses,
  milestones, listeners, files.
- **The cost** (`bench/results/2026-12-25-aarch64-startup-cost.txt`): ~88ns a
  switch in the tree and ~47 outside it, while the window is open. Then nothing.
  A file opened, read once and closed: ~430ns
  (`2026-12-31-x86_64-startup-files-cost.txt`).
- **What it cannot say:**
  - Which thread mattered. Ten parked workers are ten seconds of lock a second.
  - Which dependency an epoll waited for.
  - Before 5.15 it is `unsupported` (`bpf_task_pt_regs`).

The selftest's `startup` case runs `sh -c 'exec …'` of a C program that stamps
each step on the probe's clock, by both ways of following a tree. What it turns
to is outside the tree. It plants:
- a query answered 120ms later, two refused connects with a back-off, an answer
  of 180ms, a child, a listener it checks itself, and the client's connection.
  Beside them a parked thread and a burner that exits;
- a dependency that never answers, with an event loop that gives up and a thread
  that does not, under a window of 2s;
- a worker with no listener, and a listener nobody calls after an exec from a
  second thread;
- a SCHED_IDLE thread that wakes to a busy CPU;
- the first again, with room for one address and two threads.

On the arm64 dev host (7.3), 63 of 63. Each rule undone fails its own check:
- an interval not split: the shell's phase holds 0 of its time;
- the open intervals not added: the last phase holds 0.6ms of 405;
- no freeze at the end: 4187ms for 3992;
- no `sched_wakeup`: 201ms asleep, for 69 naps of 1ms;
- a poll of one socket read as a poll: the resolver has no wait;
- its own connection ending the window, or not noted with the table full;
- attached before the lifecycle probe: the root's first exec is missing where
  the kernel follows the tree;
- the listener's wildcard address, `sk_err`, the retries, a pending attempt's
  time, the listener's and the child's categories: each its own.

**`startfiles`** plants the files: exact opens, bytes and errnos in a kubelet volume,
outside one, and by relative paths, with a fd that is copied and inherited, `pread` and
`readv`, and a FIFO whose open a signal stops. The system's class has the loader's files
too, so there it is an errno no loader meets that is exact. It runs as a command, by both
ways of following a tree, and in `nodestartup` as a container in the second window. 40 of 40
with that case on 5.15, 6.1, 6.12 and 7.3 (x86_64). Nine rules undone, each fails it: the
restart, the file's class at a read, regular files alone, the slot in the trie's key, "/",
the volumes, the errno, the container's mounts, and the read's entry.

Two loads of the context in one expression became a computed address, which the
verifiers of 5.15 to 6.12 refuse and 7.3's takes. Run the case there after a change.

The phases the case grades to the nanosecond must hold no thread on its way
out: a child reaped still has a last switch-out to make, 0.3ms into the next
phase. The program naps 20ms before that phase.
