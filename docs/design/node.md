# Node mode

### Node mode: a recorder with no target (#214)

`ptop --node --serve <addr>` records what every process on the machine does in
a ring in memory, and sends a window of it when a client asks. Nothing else
leaves ptop. It is not a collector: it has no pid, no `Set`, no bus, and a
gRPC service of its own (`NodeRecorderService`). A client that expects
`EventStream` gets Unimplemented, not an empty stream.

- **Four hooks that fire rarely** (`node.bpf.c`): `sched_process_exec`,
  `inet_sock_set_state`, a kprobe on `commit_creds` and `cgroup_mkdir`. None is
  on the path of a syscall, a packet or a context switch. There is no target
  filter to lean on, so a hook that runs often has no place here.
- **Facts, not verdicts.** An interactive shell in a container is an exec with
  a `tty` and a `pid_in_namespace` other than 1. A dropped binary is
  `file_changed_after_start`: its file's ctime against the start of its pid
  namespace's init. ptop says neither "shell" nor "malware".
  - Since 6.13 the ctime's nanoseconds carry a flag of the kernel's in bit 31.
    Left in, it moved an image's own program 2.1s on, past the start of a young
    container: 3 runs of 3 read it as dropped.
  - The arguments are never read. They hold passwords.
- **Whose it is comes from the cgroup** (`owners`), as an id in the kernel and
  a path in ptop.
  - A cgroup made after the attach is learned from its `cgroup_mkdir` record,
    which the ring delivers before anything that ran in it. That is what names
    a container that is gone before anybody looks.
  - One older than the recorder is found by a walk, through `/proc/1/root`: in
    a container with the host's pid namespace, ptop's own mounts are the
    container's. A hierarchy whose root is not inode 1 is a cgroup namespace's,
    whose paths name other cgroups, and is refused.
  - A pod's name is the kubelet's log directory's, `<namespace>_<name>_<uid>`.
    No API server and no CRI socket.
  - **An id with no path is `UNRESOLVED`, never the host's.** On a cgroup v1
    host the unified id says nothing of the container, so a path that names no
    container is unresolved there too.
- **An accept has no process.** The handshake completes in softirq, where
  current is anybody (#135). The socket's cgroup, inherited from the listener,
  is what is known, and it is all the event says.
- **A dump says what it covers** (`DumpHeader`). An absence is only readable
  beside:
  - `covered_from`: everything recorded since is held;
  - `complete`: no part of the window is outside that, or lost;
  - `losses`: what the kernel's ring had no room for, by kind, placed between
    two readings of the counters a second apart;
  - `unresolved`: events of the window that may be the pod's asked for.

  A cgroup's creation lost leaves its events there and unresolved, so it does
  not make a window incomplete.
- **A dump reads the kernel's ring to its end first** (`Flush`). A client asks
  because of what has just happened.
- **No wakeup per record.** The reader polls every 100ms, and a record wakes it
  only past a quarter of the 4 MiB ring, once a millisecond at most (#216's
  rule). Woken per record, it cost the caller +10µs an exec and +12µs a
  connection, against under 3 and ~0.6.
- **The ring is packed bytes**, in segments with no pointers in them. An
  allocation per event, and the GC's headroom over it, made 64 MiB of events
  200 MiB of memory. With segments and GOGC at 20 it is 110.
- **The recorder keeps its own time** (`clock.go`, #239): the wall clock as it
  read at the start, moved on by the boot clock. A step of the wall clock of more
  than the ring's age aged everything held, and evicted it: the evidence of the
  incident it was. Set back, the last events were after "now" and left out.
  - Rings, windows, losses, sheds and triggers compare own times. A time is
    turned into the wall clock's, as it read at that instant, where a message is
    sent (`outward`), and a request's window into own times (`spans`).
    `outward` walks the message, so a new field cannot be forgotten. A file's
    ctime and a capture's report are the wall clock's already.
  - The kernel says when the clock was set, by cancelling a timer
    (`TFD_TIMER_CANCEL_ON_SET`), so nothing polls for it. The readings made each
    second and at each request are the fallback.
  - Both clocks are slewed together. Only a step moves one against the other, so
    what is past the measurement's error is one.
  - A clock set back reads the same times twice, and a window by them is both. The
    first pass may be from before the ring, and then the window is incomplete:
    which of the two was meant is not known.
  - What it cannot say: the clock's steps from before the recorder started, and
    an event in the instant between a step and its notice.
- **A hook that does not attach is a gap**, and the probe `partial`. Every
  kprobe is one (#210), so node mode is always `partial` for `commit_creds`.
- **The cost:** `bench/nodeload/run.sh`,
  `bench/results/2026-12-24-aarch64-node-mode-cost.txt`.
- **What it cannot say:**
  - whether a connect was answered, and its local port, which the kernel picks
    after the event;
  - a capability exercised rather than gained, and an executable mapping: both
    hook a path that runs often;
  - the names behind connections (#217) and credential files read (#225).

The selftest's `node` case makes two pods out of cgroups named as the kubelet
names them. One is older than the recorder. The other is made after it and is
gone before the dump, with its cgroup. It plants execs (an old program, one
written after the pod began, with a terminal, as nobody), a setuid, connects
and accepts, and runs the same program outside. It grades the pod's window
exactly, kind by kind. A tracer on a one-page ring then grades the losses:
connects read plus connects lost cover the 300 planted.

On the arm64 dev host (7.3), 17 of 17. Each rule undone fails its own check:
- no `cgroup_mkdir`: the pod that is gone has no name;
- no walk: every event of the older pod is unresolved (10 checks);
- the ctime flag left in: the image's programs read as dropped (4);
- an accept given to the current task: a client on the host is the pod's (3);
- losses not counted: 25 read and 0 lost, of 300;
- every `commit_creds` recorded: 12 changes that changed nothing.

No flush passes there by luck, and fails `internal/node`'s tests every run.

The `nodeclock` case sets the machine's clock back 100ms and forwards again. A
program that ran just before is in the dump, the ones before, between and after
have the times the clock read, and a window by those times holds its own. The
kernel matrix sets its VMs' clocks on by an hour between the plants and the dump:
past the ring's age, which no selftest does to the machine it runs on.

### Node mode stays within a budget, and says what that cost (#220)

An always-on recorder has two ways to fail: it takes the CPU of a node that is
already short of it, or it protects itself by dropping, and the gap is later
read as "nothing happened". So node mode has a budget (`--node-max-cpu`, 5% of
one core; `--node-max-memory`, 160 MiB), and what it does to stay within it is
an interval on the wire (`NodeShed`).

- **What it costs is measured every second** (`govern`).
  - The programs: each counts its runs and times one in 64, the gap drawn at
    random (`node_cost`). Their cost is the runs at the mean of the timed ones,
    per program, never pooled: an exec costs ten times a TCP transition. It
    reads about a fifth under the kernel's own statistics, which also time the
    accounting. `BPF_ENABLE_STATS` is not used: it slows every program on the
    host.
  - ptop: `getrusage`, and resident memory with the maps' memlock figure.
- **One account decides** (`governor`): the debt is what was spent past the
  budget and not yet earned back.
  - Ten seconds' worth of the budget is let through as a burst. Past it, one
    unit is shed, and the next only after as much again.
  - A unit comes back once the debt is paid, the cooldown (30s) is over and
    what is left on takes under half the budget. Paying first is what holds the
    average since the start to the budget, whatever the load does. A moving
    average did not: a two-second burst a minute, half the budget on average,
    had the connections off half the time.
  - Shed again soon after, the cooldown doubles, up to 16 minutes.
- **The order** (`shedOrder`): failed syscalls, where they are on (#242), disk writes and
  refused writes (#240), packet drops (#232), DNS (#237),
  replaced volumes (#245), the refused descriptors (#231), the rest of the failure class
  (#234), connections, credential changes, execs. A cgroup's creation is never
  shed: it fires once a container and names the rest. Nor are the machine's own
  events (#239).
- **The hard stop:** three readings in a row over twice the budget take
  everything but the execs at once. If the execs are the cost, three more take
  them too. A unit that goes meanwhile does not begin the three again: over six
  times the budget the burst is gone in two readings, and units went one by one,
  the connections last, for as long as a storm took (#231).
- **It takes only what any program can have run without end, when that is the cost** (#240):
  the failed syscalls, the disk writes, the refused writes, the packet drops and the refused
  descriptors, as far down the order as it takes for the rest to be under twice the budget. What each of
  them costs is known apart (`NodeCost.Own`). Four writers at the page cache's speed
  took 13.3% of a core in one program, and had the connections and the changes of
  credentials off with it, which any pod could do. The others' cost is mostly ptop's own,
  which is of no hook, so for them it is all but the execs.
- **What was recorded before a shed sheds nothing more (#339).** The hooks are
  off, but the ring still holds up to 4 MiB of the flood, and the reading after
  a shed spans the detach (~0.4s for the DNS lane). Charged to what was left on,
  it took the execs on a slow CI host, with the programs at 0.0% of a core. So
  until ptop has read what the kernel held at the detach, a reading adds to the
  debt and moves nothing. Ten readings or 5s at most: a reader still behind
  then has a load that is still on.
- **A shed is a detach,** so what is off costs the machine nothing. Its interval
  opens before the detach and closes after the attach.
- **A dump whose window overlaps one** lists it with its reason and is
  `partial`. It is incomplete only for the kinds shed: the execs asked for
  alone are still a whole window.
- **A dump's own CPU is the client's.** ptop cannot tell it from the
  recording's, and a client that asks without a pause costs it a whole core.
  So while dumps run, ptop's cost is the records it read at the price a
  reading with no dump in it gave (`price`). Counted as ptop's, the dumps kept
  the connections off for ever. Not counted at all, they would have hidden a
  flood.
- **Memory over the budget shrinks the ring,** by a quarter at most a second.
  The ring then covers less time, and `covered_from` says so. A ring that could
  not fit its budget once full is refused at startup (`CheckMemory`).
- **`--node --dry-run` prints** the budget, the method and the order. Every
  dump carries them too (`NodeBudget`), with the last reading.

The selftest's `nodebudget` case floods the host with connections from another
process. It first reads what that costs with no limit, and grades the programs'
runs (±2%) and time (±35%) against the kernel's statistics. The kernel's runs
are read before and after each of ptop's counts, and ptop's must fall between:
read once, a delay between the two reads made one interval 5% longer than the
other (#339). The budget is then
that cost over 3.5, which is past the hard stop (2) and short of what spends the
burst before its third reading (6). CI's hosts did not always hold it there: in
three of 48 jobs the load fell to about twice the budget, DNS went alone and
the rest later, which is the rule. So the case is told each reading the governor took
(`Budget.Reading`), and when the last three up to the first shed were not all
past the hard stop it is taken again, three times at most, each with a new cost.
It asked for the readings from outside before, which on a busy host can miss one
or get one of after the shed: arm64 failed with the load at 3.5 times. All along a
client asks for dumps without a pause. It grades what is off and why, what the
overlapping dump says, 20 execs planted meanwhile (all there), both hooks back
after the flood, and 50 connects read whole after that. Each rule undone fails
its own check:
- dumps counted as ptop's cost: nothing comes back in 30s;
- dumps hiding a flood: nothing is shed;
- no hard stop: the credential changes stay on;
- the sheds not put on the header: the overlap says nothing;
- half the runs counted, or their time doubled: the kernel's statistics;
- the execs first: 0 of the 20.

`budget_test.go` drives the governor through an hour of each hostile load (a
flood that never ends, one that swings about the limit, one that comes back as
soon as it is watched for): the average stays under the budget, and it moves at
most 40 times. `bench/nodeload/budget.sh` measures it from outside
(`bench/results/2026-12-24-aarch64-node-budget.txt`).

### What failed on a node, and counts that can be believed (#234)

By the time somebody looks, the process has restarted and the connection is
closed. `--events failure` (on by default) also records what
failed, in a ring of its own (16 MiB, `--node-failure-ring-bytes`), and
`Summarize` answers "what failed in this pod between these two times" with
counts.

- **A record each, or a count.**
  - A record: an exit with a code other than 0 or by a signal, the end of a
    container's first process whatever its code, a signal, an OOM kill.
  - What can repeat fast is counted in the kernel, by 10s interval
    (`node_agg`): the exits with code 0, the signals a process raises on
    itself, and the connections that failed. A crash loop's faults or a client
    retrying a dead peer cannot fill the ring.
  - An interval's rows are read once it is over, and filed in the ring by their
    last failure. A window that reaches into the open one reads it as it is.
- **The signals are a closed set:** the ones that end, stop or fault a process.
  SIGURG, SIGPROF and SIGCHLD come by the thousand and are no failure.
  - A SIGKILL the kernel sends to a process that is ending already is left out.
    The end of a pid namespace's init sends one to each of its own threads.
  - *What the sender is to the receiver* (`sender.go`, #353): `runtime`, `same_pod`,
    `other_workload` or `host`, by the two owners. A runtime is so by its command
    name and by running in no container, since a pod's process can be called
    `runc`. The names are a table with a version, which the answers carry. A sender
    whose cgroup was never read has no class. Nor does a class say who asked the
    runtime to: a failed probe, an eviction and a deletion look the same.
- **A connection's failure is `sk_err` at its CLOSE** (#236), in the hook node
  mode has on `inet_sock_set_state`. A socket whose owner has closed it is left
  out: nobody was left to see that error.
- **An OOM victim's cgroup is read at its SIGKILL,** in the kernel. The mark
  comes after, by a pid that may be gone when ptop looks. `internal/oom` judges
  whose limit it was, with a baseline of every cgroup from the start, and a
  cgroup made since at 0.
- **A count is a number only when the whole window of its kind was recorded**
  (`window.status`). So a 0 is a measurement. Otherwise there is no number, and
  one reason:
  - `NOT_COVERED`: the ring is younger than the window;
  - `SHED`, `DISABLED`, `UNSUPPORTED_KERNEL`, `NOT_IMPLEMENTED`: not watched;
  - `LOST`: records had no room, or the kernel skipped a program's run (#236),
    which node mode's losses did not count before;
  - `INTERVAL_CUT`: failures counted together lie across an edge of the window.
    Only the first and the last have a time, so the count is between `at_least`
    and `at_most`;
  - `UNRESOLVED`: an event of the kind has no owner, and may be this one's;
  - `UNKNOWN_WORKLOAD`: no such pod or cgroup was ever seen.

  `at_least` is what was recorded.
- **A workload that is named is in the answer** with or without events. A pod
  counts all its containers, and a cgroup id all the cgroups below it. With none
  named, every workload with an event is, up to 1,000.
- **The summary holds no path, argument or address,** so it is what a consumer
  can send off the machine. A failure's rows are closed fields and the
  container's id. `Dump` has the rest, and sends the failure kinds only when
  they are named: a client written before them reads the same dump.
- **A volume the kubelet replaced** (`config_replaced`, #245) is a rename. Its
  atomic writer puts a new payload beside the old one and renames a link,
  `..data_tmp`, over `..data`, only when the content changed. So the event is
  evidence of a change, at its instant, and `internal/node/volume.go` says whose.
  - The hook is a kprobe on `d_move`, where every filesystem tells a rename that
    is done, with both names still what they were. `vfs_rename` would tell the
    ones that fail too, through a struct that has changed. It is out of line in
    every DepSurf kernel (5.8 to 6.8).
  - A volume's first payload has no `..data` to replace, and is no event.
  - The kernel sends the names of the directories above. A ConfigMap's say the
    pod, the plugin and the volume. A Secret and a projected volume are each a
    tmpfs whose root has no name, so the device is looked up in the kubelet's own
    mount table. If that table cannot be read, the event has no owner and names no
    volume.
  - A process of a pod is never the kubelet. A container can have the same
    directories in it, and would otherwise name another pod's volume.
  - Volumes of the downward API and of CSI drivers use the same writer or a copy,
    and are not told: they are not the three kinds of the target's `ConfigReads`.
  - Whether the pod read it again is target mode's to say (`io.md`).
- **Kinds nobody records yet are listed** (failed syscalls, accept overflows),
  so their absence is not read as nothing.
- **It goes first** when the budget is spent (the refused writes, the packet drops, DNS, the replaced volumes, the
  refused descriptors, then the rest of it), before the security core. Each unit
  shed has let a burst through, so a flood's first minute can read a point or two
  over the budget: 6.8% in 60s and 4.4% in 200s
  (`bench/results/2026-12-24-aarch64-node-failures.txt`).
- **What it cannot say:**
  - An exit of 0 is counted, not named, unless it ended a container.
  - A process killed before its cgroup's creation was read, on a machine that
    lost that record, is unresolved.
  - Two intervals are not told apart inside: 50 refused connects in one second
    of ten read as 50 between a first and a last.

The selftest's `nodefail` case has a pod plant each failure a distinct number
of times: exits of code 7, by SIGTERM and of code 0, connects refused, given
up and reset, resets of connections it had closed already, a second container
OOM-killed at its own limit, and at last a SIGKILL of its entrypoint. The
summary must give those numbers, by fields, and 0 for a pod that did nothing.
Then a window older than the ring, one that begins between the refused connects,
the class off, and how a process's end is told before 6.16.

On the arm64 dev host (7.3), 24 of 24. Each rule undone fails its own check:
- the kernel's SIGKILL to a process already ending, kept: 5 signals for 4, and
  the entrypoint's SIGKILL reads as the kernel's;
- a socket its owner had closed, counted: 14 resets for 5;
- the errno ignored: the refused connects read as resets;
- the counts of a window older than the ring, or of the class off: a number
  where there is none;
- an interval cut by the window's edge not bounded: 56 for "around 31";
- no baseline of `memory.events.local`: the OOM kill's scope is unspecified;
- every workload answered, asked for or not: one too many;
- before 6.16, two last threads not told apart: 313 to 315 exits for 312, in 3
  runs of 4. It is a race, so the case has 312 processes of 64 threads exit.

The `nodeconfig` case writes a ConfigMap, a Secret and a projected volume as the
kubelet does, and replaces them. Each replacement must be told once, by pod,
volume and kind, at the time of its rename. Beside them it plants a first payload,
an emptyDir with the same names, a rename the kernel refuses, and a container with
the kubelet's layout. It passed on 5.10, 5.15, 6.12, 7.3 and 7.4 (x86_64). Each
rule undone fails it:
- first payloads told: 7 events for 4;
- no mount table: the Secret and the projected volume are missing;
- every plugin's volume told: the emptyDir is an event;
- a pod's own renames taken: the container's is.

It costs ~80ns a rename, whoever makes it
(`bench/results/2026-12-28-x86_64-node-config-replaced-cost.txt`).

### What the machine itself did wrong (#239)

A disk that returns errors reaches every pod as something else: a write that
fails, a timeout. `node_event` is the cause, by a closed set of classes
(`host.go`).

- **Four hooks, none on the way of what works** (`node.bpf.c`):

  | Class | Hook | Where |
  |---|---|---|
  | `block_io_error` | `block_rq_error` | from 5.18 |
  | `fs_error` | `ext4_error` | ext4 alone |
  | `hung_task` | `sched_process_hang` | the detector on |
  | `machine_check` | `mce_record` | x86 |

  `block_rq_complete`, which has the error before 5.18, runs on every I/O of the
  machine, and node mode hooks no hot path.
- **It is no workload's.** A disk's error is told in softirq, in whatever was
  running, so its owner is `NODE_ATTRIBUTION_NODE`. A summary has them in
  `host_events`, whichever pods it was asked for, and in no workload: a pod with
  a 0 would read as "no disk failed under it". A hung task does have an owner, the
  blocked one's, and its row carries it.
- **Coverage is by class,** since a kernel can tell one and not another. An event
  the kernel does not have is `UNSUPPORTED_KERNEL` in its class and no gap in the
  probe: arm64 has no machine checks to miss.
- **A detector can be off** (`kernel.hung_task_timeout_secs` 0, `nmi_watchdog` 0 on
  many machines, or a kernel built without it). That is `DISABLED_IN_KERNEL`, over any window it was
  off in. It is read once a second and at each request.
- **ext4 can be a module that its first mount loads.** The hook is tried each
  second until it attaches. The class is `NOT_COVERED` for a window that began
  before.
- **Disks and filesystems are counted by interval** (`node_agg`), by device,
  operation and errno: a dying disk fails thousands of requests a second. Their
  names are read each interval, so that a disk that is gone still has its own.
- **They are never shed.** Only a failure makes them, and a machine in trouble is
  when they are wanted.
- **The layouts moved.** `rwbs` is not where it was before `ioprio` came, and
  `mce_record` grew. Both are read through the kernel's BTF. A record it does not
  have fails the load of the whole object, so the program is taken out first
  (`checkNodeRecord`).
- **The rest is in the kernel's log** (`kernellog.go`, `logtable.go`):
  `fs_readonly`, soft and hard lockups, RCU stalls, `storage_timeout`, the errors
  of XFS and btrfs, disks' errors before 5.18, and `unclassified`.
  - *`/dev/kmsg`, not the `printk:console` tracepoint.* It has each line's level,
    without which nothing is `unclassified`; its facility, which a program cannot
    claim to be the kernel's, so a pod that writes "I/O error, dev sda" counts
    nowhere; and a sequence number, so that a line overwritten unread is a loss
    with a size.
  - *It takes CAP_SYSLOG,* and in a container the device. Without them the probe
    is `partial` and none of these classes has a number.
  - *No text leaves it:* a class, and what a pattern captures of a device, a CPU,
    a thread. The texts are no interface. Each pattern names the source file it
    was read in, and `logKernels` the versions.
  - *One event, one count.* With its hook attached, a hook's class ignores the
    log's line of the same (`logPattern.hook`). Without it, the lines are `at_least`:
    the kernel rate-limits them.
  - *A storm costs so much and no more:* 2,000 lines a second are read. What the
    kernel overwrites meanwhile, and what is still to be read when somebody asks,
    is `LOST` for the classes of the log and for no other.
  - *A line's time* is on the log's clock, which stops in a suspend and which NTP
    does not touch, so it is compared with `CLOCK_MONOTONIC_RAW`. A line was
    written after the log was last found empty and before it was read: each one
    narrows the distance, and none is timed early. The boot clock, which NTP
    bends, moved 200µs a second from the raw one on one host.
  - *The reader sleeps on the log* and wakes for its first line, then lets them
    gather for 0.1s. Read on a 0.1s tick, a first line was timed up to that much
    late: a window that ended "now" said 0, and whole, of an error 1ms old (8 of
    8). What is left is the time it takes to wake.
  - *Since it wakes for the log, the notice of a clock that was set is late at
    times* on the CI's machines: over 20ms in 7 selftests of 26, by a `poll(2)`
    of its own and by Go's poller alike, and in none of 38 before. Why was not
    found, and a VM did not show it. A step is therefore dated by the kernel's
    record of the call, not by the notice.
  - *What a storm costs* (`bench/results/2026-12-27-x86_64-node-kmsg-cost.txt`):
    0.7% of a CPU when idle, 2.4% at 1,000 lines a second, 2.7% at 10,000 and
    6.4% at 1.1 million. A line costs its writer no more than without ptop.
  - The log is read before the time of asking is: a line this reading finds would
    be outside the window that asked.
- **`clock_step` is the recorder's own finding** (`clock.go`): it compares the wall
  clock with the machine's anyway, and the kernel cancels a timer at each step.
  So a clock that moves with no call, a virtual machine's after a pause, is told
  too. Two kprobes say who: `do_settimeofday64`, and `do_adjtimex` with
  `ADJ_SETOFFSET`; the calls that read the clock or change its pace end there.
  Their record also says when: the notice of a step comes after it, over 20ms at
  times on the CI's machines, and what ran between had the time of before.
  They run before the clock moves and may be refused, so they are no event: the
  process is named if it alone was about to set the clock between two looks at it.
- **Links come from a routing socket** (`links.go`) in the network namespace of pid
  1, which ptop enters on a thread that ends there.
  - The kernel tells of a carrier once a second at most. Its counters say how
    often it went and came between two messages.
  - `veth` is left out: a pod's comes and goes with the pod. A bridge's messages
    of its ports have the same type and do not say the kind, so family 0 alone is
    read.
  - A full socket is a loss for the two classes, and every link is asked for
    again.
  - A message has no time: a change is timed by the reader, which wakes for it.
- **`fs_readonly` has two sources.** ext4 and btrfs say it in the log. From 6.12 to
  6.14 ext4 stops writes and the mount table goes on saying `rw`. Of the others,
  and of a remount by hand, the mount table of pid 1 is compared every 10s, by
  filesystem and not by mount. A filesystem both tell within 30s is counted once.
- **What it cannot say:**
  - XFS that shuts itself down is an `fs_error`: it does not become read-only;
  - the CPUs of an RCU stall, which are on lines of their own;
  - lockups and storage timeouts are tested on lines from the kernels' source: none
    was planted;
  - a hung task is told again at every check: the count is of reports;
  - a request the kernel marks quiet, and an error of a device with no requests
    (device mapper, md), are not told: the disk under it is;
  - a clock slewed, however far; and two steps between two looks that undo each
    other;
  - no machine check has been planted. The hook is attached and its layout
    checked; what it counts is tested on a record made by hand.

The selftest's `nodehost` case writes to a loop device whose file has no room and
compares the errnos its writer was given. It has an ext4 find errors in itself
(`trigger_fs_error`), then freezes it under a container's process, with the
detector set to a second for five, and compares with the kernel's own count
(`hung_task_detect_count`). It plants nothing where `hung_task_panic` is set. At
last the ext4 remounts itself read-only, the kernel refuses to mount a disk with
no ext4, and a program writes the same words to `/dev/kmsg`, which must count
nowhere and appear in no answer. A dummy interface is taken down and up under an
armed trigger, with a `veth` beside it. The `nodeclock` case grades both steps.

The `nodesender` case ends a pod's processes from each side, with a copy of the
shell called `runc` inside the pod and outside. Then Docker's and Podman's real
runtimes end a container each, where the machine has them: that is what says the
table's names are the runtimes'.

### A trigger keeps the evidence of what comes and goes (#235)

A client arms a condition on one pod or cgroup (`Arm`), and when it happens
ptop keeps the window around it and may capture the process. It adds no hook:
conditions are evaluated on the events node mode reads anyway.

- **A closed set, and a refusal has a name.** All fourteen kinds of the issue's table are
  evaluated: `node_event`, `throttled`, `blocked_wait`, `latency_above` and `limit_near`
  (all below), `exit`, `signal_received`, `oom_kill`, `connect_failure`, `reset_received`,
  `dns_failure`, `syscall_error`, `accept_overflow`, `packet_drop`. One that a later
  ptop's enum has is refused, `UNSUPPORTED`; `ListTriggers` lists both.
  - A refusal is a gRPC status with an `ErrorInfo` whose reason is one of
    `ArmResponse`'s.
  - A field this ptop does not know is refused (`UNKNOWN_FIELD`), read from the
    message's unknown fields: a newer client's parameter would otherwise be
    dropped in silence.
  - So is a pod or a cgroup that is not on the node: a mistyped one would wait
    for ever.
- **A failure counted in the kernel fires on its open interval.** Refused
  connects are counted for 10s (#234), so the reading made every second looks
  at the counts that have not ended.
  - The same row is read again and again. What has fired already is told by its
    last occurrence on the kernel's clock. On the wall clock it moved by
    microseconds a reading, and one failure fired twice.
- **`node_event` is the machine's** (#239), and the only kind whose scope is `node`.
  It takes one class, no capture, since there is no process to capture, and keeps
  the window of every workload: what they suffered is the evidence. A class whose
  detector is off is refused.
- **The window is kept by copying, not by pinning.** At the fire, the ring's
  events of the window are taken. From then to its end each event that is filed
  goes to the open windows too, and what is still being counted is read as it
  closes. So nothing is in it twice, whatever the ring evicts meanwhile.
  - Its events are the trigger's workload's, and the unresolved ones.
  - 2 MiB a window and 8 MiB in all, reports included. What had no room is
    counted, and a window dropped for newer ones says so.
  - `covered_from` is the ring's at the fire. A window that begins before it is
    incomplete.
- **A capture is `ptop --for` in a process of its own** (`capture.go`). Inside
  the recorder its symbol tables would have stayed in the heap, over the memory
  budget, and its CPU could not be told from the recorder's.
  - The default probes run on no syscall, allocation or packet: 0.83s of CPU
    and 75 MiB over 30s.
  - Its programs' run time is the kernel's own (`BPF_ENABLE_STATS`), on only
    while a capture runs, and read from the child's fdinfo.
  - Its memory is read from its `/proc` while it runs. `rusage`'s peak starts at
    the parent's: a `/bin/true` started by a 200 MiB process reads 202 MiB.
  - It is of the event's process, checked against its start time, in the host's
    pid namespace. A counted failure names none, and the capture is of its
    cgroup. After an exit or an OOM kill it is skipped.
- **The capture pays before the recording does.** It is admitted only if what
  the last one took fits in what the governor has left, and the memory in what
  is not used. With the rings full it does not fit the default budget. Where the
  budget would shed a kind of event, a running capture is ended first
  (`governor.spare`), and its report covers what it saw.
- **`throttled` is measured, not recorded** (`throttle.go`). The kernel counts the
  periods in which a cgroup ran and those in which its quota ran out. `cpu.stat` is
  read once a second, of the cgroups of an armed trigger alone (64 at most).
  - The share is over the last 10s, with 20 periods at least: the kernel counts
    none while a cgroup is idle, and two bad periods of three are no trouble.
  - What came before it was armed, and before its last fire, is not counted.
  - It fires on the cgroup with the quota, a pod's or its container's. A capture
    is of that cgroup.
  - A scope with no quota is refused, and so is a host whose containers are in
    cgroup v1. A quota set above the scope is not seen.
  - Its event is in no ring, dump or summary: between fires nobody measured.
- **`blocked_wait` is looked for, once a second** (`blocked.go`,
  `pkg/collector/waits_long.go`). A hang is what does not happen, so no event tells
  it, and a hook on the scheduler is not node mode's to add. The iterators of
  `waits` (#244) read the processes of the cgroups an armed trigger is on, and no
  other.
  - **How long.** The kernel keeps no time of a sleep's start. A thread asleep in
    two looks with the same count of switches slept from one to the other. So a
    wait is timed from the first look that saw it: a lower bound, and one older
    than the trigger counts from when it was armed.
  - A request with no reply is timed by the kernel's stamp, and can be older. One
    not acknowledged yet is timed by the looks: the peer's last word may be from
    long before it.
  - **What is a hang.** `any` must not fire on an idle pod. So `lock` is a mutex,
    an rwlock or a PI futex; `socket` is a blocked connect or write, a read of a TCP
    connection the workload opened, or a request with no reply; `disk` is the
    kernel's I/O wait. A condition, a poll, a sleep, an accept and a server's read
    of its client's next request are none. The container's listeners are taken
    together, since a worker's parent may hold the listener.
  - **What cannot be told fires nothing and is counted** (`undetermined`): a futex
    no libc function names (a parked Go thread, a static binary), a read of a
    socket that is not TCP, `io_uring_enter`, which the kernel accounts as I/O wait
    even when idle.
  - **One wait fires once.** What a fire told is not new at the next look. A thread
    reading the reply of a request that fired is that same wait. The looks go on
    in the cool-down, since they time the next one.
  - A stack is walked through libc's frames alone. The symbols of a large Go binary
    would not fit the memory budget.
  - A look that takes `d` is followed by the next 100 × `d` later at the soonest:
    1% of a core at most. 256 processes a trigger; more is refused when it is
    armed, and later counted as `unread_processes`. The status has the last look.
  - It needs 6.1 (an iterator scoped to a process), cgroup v2 and the host's pid
    namespace, and is refused without them.
- **`latency_above` is looked for, once a second** (`latency.go`): what a workload talks to
  is slow.
  - `peer_rtt` is the kernel's smoothed round trip of each connection (`tcp_info`), from
    inet_diag in the workload's network namespaces, so it has no hook. A connection counts
    only where bytes were acknowledged since the look before: on one that is quiet the figure
    is as old as its last word. By peer, or by the listener's port and the client's address.
    A peer that holds its ACKs back has that in it, 40ms and more.
  - `db_client` is the probe of #230 on the workload's cgroup, for as long as the trigger is
    armed. Its programs run at every TCP send and read of the machine, so it is refused
    without `enable_collectors`, `COLLECTOR_OFF`. It is the mean of ten seconds of answers,
    five at least, or one request that has waited for as long. The login's exchanges are in
    the mean.
  - **One peer fires once,** and again only after a look found it below. A quiet one stays as
    it was told.
  - One dump of each namespace serves every `peer_rtt` trigger, and one walk of `/proc` finds
    the namespaces: 10ms of ptop's CPU a look with 100 connections, 30ms with 10,000.
  - An exchange over loopback, two sends and two reads, costs 80ns more with a `db_client`
    armed on another workload, and 230 to 280ns more within its own
    ([raw data](../../bench/results/2026-12-31-x86_64-node-latency-cost.txt)).
  - What the database's programs cost is timed by the kernel in one second of ten, and paid as
    a capture's: over the budget they go before any kind of event does. The trigger then says
    `SHED`, and they are tried again after the cooldown, twice as long each time. Their maps
    have to fit the memory budget.
  - A look that takes `d` is followed by the next 100 × `d` later, as `blocked_wait`'s.
- **`reset_received` tells the silence before it** (`after_idle`), by what the socket still has
  as it is closed. `packets_out` is 0 by then, and the sequence numbers are not.
  - A send that was not acknowledged: from the last ACK until `first_tx_mstamp`, when that
    flight began. `lsndtime` moves with each repeat, and a peer that was gone for a while
    would read as a silence.
  - Nothing in flight: since the last byte either way.
  - A send that was acknowledged, and a reset soon after: how long the silence before it was
    is known only up to the last byte received, and other sends may have been in between. With
    a second or more there it is not known, and fires nothing.
  - An ACK of a keepalive ends the silence before a send, as far as the socket tells.
  - The figures are in ticks, so the loader measures one, as `dbclient`'s does.
- **A class that is off is lent.** With `enable_collectors` the failure class is
  turned on for the trigger and off again once no trigger is left. Without it
  the trigger is refused, `COLLECTOR_OFF`. The failed syscalls' class (#242) is lent
  to its own triggers alone, since every syscall pays for it.
- **What it cannot say:**
  - An event whose cgroup is unresolved fires nothing.
  - What a capture's programs cost in its last second is not counted.
  - `blocked_wait`: a subscriber, a long poll or an HTTP/2 client that spoke last
    has the shape of a stuck request, and fires. Java's `synchronized` waits on a
    condition and Go's mutexes park in the runtime: neither is `lock`. A libc whose stacks
    name nothing (Alpine's x86_64 musl) has its lock waits undetermined. A wait that
    ends and begins again between two looks is two.

The selftest's `nodetrigger` case arms nine triggers and has a pod plant each
condition. Each plant must fire what waits for it and no other. A flood then
turns the ring over, and the window must still hold what came before and after.
The pods' uids are the run's own: two runs at once read each other's events
otherwise.

Then a pod that burns a CPU at a limit of 0.2 fires `throttled`, one that sleeps
under the same limit does not, and one with no limit is refused.

The `noderesets` case has eight connections of a pod end in a reset, each in its own way. A
peer forgets one with `TCP_REPAIR`, which tells the other end nothing, and is made deaf by a
socket filter. The `nodelatency` case holds the packets to one address back by 40ms, and has
databases that take as long as they are told. A second pod has the same triggers and only near
peers.
Undone one at a time, each of these fails a case: the ACK that ends a silence, the first
transmission and not the last, the sequence numbers as the sign of a send in flight, the
silence that is not known, the measured tick; one fire a peer, the look below that makes it
news again, the listener's port, whose connection it is, the request that waits, the
pod's own cgroup, the programs' charge to the budget, and their going first. That a
connection must have had something acknowledged, that the database's figures begin as the
trigger is armed, and the five exchanges, fail the unit tests alone.

The `nodewaits` case arms `blocked_wait` for `any` on six pods. Threads behind a
mutex, a thread reading the rest of a reply, one reading a reply that does not come,
the same request with every thread in epoll, and a write to a disk that does not
answer (a loop device over a file of a frozen ext4) each fire once, for their own
kind. An idle pod with one of each innocent shape never does. Passed on 6.1, 6.12,
7.3 and 7.4 (x86_64). Each rule undone fails it:
- the switches not compared: a new wait is taken for the old one, and one is missed;
- accepted connections not told: the idle server fires `socket`;
- `accept` not told: the idle listener does;
- an unnamed futex taken for a lock: the idle pod fires `lock`;
- the thread and its request counted as two: one hang fires twice;
- nothing remembered as told: it fires until its maximum.

On the arm64 dev host (7.3), 22 of 22 (before `throttled`). Each rule undone fails its own check:
- the workload ignored: the other pod's trigger fires on this one's exits;
- the signal ignored: a death by SIGUSR1 fires the SIGTERM's;
- no maximum: a third fire of a trigger that has two;
- the open interval not read: the refused connects fire nothing in 4s;
- the ring's events not taken, or those after the fire: 0 or 1 of 3 exits;
- the coverage read at the window's end: it begins after the fire;
- the other workloads' events kept: 5 in the window;
- no memory check: the capture is run where it does not fit;
- the class not given back, or no TTL: still on past the TTL.

Sixteen armed triggers cost ptop 0.6µs a failed exit and 0.14µs a refused
connect, and the target nothing
(`bench/results/2026-12-24-aarch64-node-triggers-cost.txt`). `blocked_wait` costs
0.1ms of ptop's CPU a look at a small process and 13ms at 256 of them, and the
target no hook (`bench/results/2026-12-28-x86_64-node-blocked-wait-cost.txt`).

### DNS on a node (#237)

Node mode records the DNS queries that failed (`dns_failure`), of every process,
in the failure class. The rules that say what became of a query are target
mode's (`dnsAgg`), over other hooks.

- **`fentry`/`fexit` on the four UDP functions** (`nodedns.bpf.c`), measured
  against the rest (`bench/dnshook`, on the thread that makes the call):

  | hook | another UDP datagram | TCP | any other syscall |
  |---|---|---|---|
  | cgroup_skb | +45ns | +60ns, ~1.5% of bulk | 0 |
  | raw_syscalls | +105ns | +95ns | +75ns |
  | kprobe, kretprobe | +395ns | 0 | 0 |
  | fentry, fexit | +100ns | 0 | 0 |

  A cgroup program is the cheapest for UDP. It runs for every packet, needs
  `CAP_NET_ADMIN`, could drop one, and has no process on receive. Here current is
  who asked, so a node-local cache's leg to its upstream is its own cgroup's.
- **The port is the filter.** There is no target. A datagram whose port is not 53
  is let go before anything of the process's is read, and the helper guard holds
  every read of user memory to a hit in `node_dns_ports`.
- **It is a lane of its own** (`nodeDNS`): a collection, a ring and a reader. A
  kernel that refuses it loses DNS alone. arm64 has no BPF trampolines before 6.4,
  so there the probe says `DNS not attached`, and the kind is
  `UNSUPPORTED_KERNEL`.
- **A name that did not exist is a failure once it is told from a step of a
  walk:** 2s after its answer, 10s at most (`DNSHeldMost`). A count with one of
  those in its window has no number (`UNDECIDED`, `at_most`), and a dump is
  incomplete (`DumpHeader.undecided`).
- **Past 1,000 queries a second** (`NodeDNSLimit`) a part is followed. It is
  drawn by the cgroup, the name's first label and the second, so a walk is
  followed whole or not at all. Each carries how many it stands for. The count is
  then absent (`SAMPLED`), beside `at_least` and `estimated`.
- **A message lost makes the queries under way unknown.** An answer that was not
  seen would read as a timeout. So a loss lets go of all of them
  (`dnsLane.forget`), and spoils the counts from 10s before it to 5s after. A
  run the kernel skipped is such a loss (#236). On a preemptible kernel, a machine
  with much UDP can have one often.
- **Its shed goes last.** A trampoline takes ~0.1s to come off, and there are
  four. The sheds of one reading open at one instant, and DNS is detached after
  the rest.
- **An argument is read at a fixed offset** (`arg`). clang loaded two of them
  through one moved pointer, and the verifier refused that up to 6.6. The kernel
  matrix found it: 7.3 loads either.
- **What it cannot say:**
  - DNS over TCP, TLS or HTTPS is not read. A truncated answer ends its query.
  - A send that fails reads as a timeout.
  - A walk that crosses a second's edge while sampled can read as a failure. So
    can a cache's own walk whose last step it had in its cache.
  - A query sent before the attach is not known.
- **The cost** (`bench/results/2026-12-24-aarch64-node-dns-cost.txt`): ~3.8µs a
  query and its answer at 500 a second, ~125ns another datagram, nothing on
  TCP. ptop: 1.1 to 1.6% of a core at 500 queries a second.

The selftest's `nodedns` case has a pod ask planted resolvers by each shape of
call (connected and not, IPv4, IPv6 and mapped, `readv`), a cache in a pod of its
own, and a pod whose names all exist. It grades every failure by outcome and type
in a summary, each leg to its own pod, zeros, no name in the summary and no
answered address anywhere, the count before it is decided, the trigger, a ring of
one page with its reader held, and 3,000 failures past a limit of 200 a second.
The recorder sees the whole machine, so a round in which the kernel skipped a run
is taken again (`grader.again`), three times at most.

On the arm64 dev host (7.3), 12 of 12. Each rule undone fails its own check:
- a mapped address counted at both functions: 38 failures for 33;
- a buffer the iterator has left behind, or a socket's resolver not kept: the
  pod's outcomes;
- an unreadable answer, or a failed read, not said: timeouts;
- a walk's steps taken as failures: 59 for 33;
- the draw by more than the first label: 74 steps read as failures;
- the factor, or what was left out, not said: 546 or 540 for 3,000;
- a loss not counted: a count where there is none; not forgotten: 10 timeouts;
- a sample taken for a loss: none of the names that did not exist;
- undecided not said: 26 for 31.

### The syscalls that failed, of every pod (#242)

`errors` (`docs/design/syscalls.md`) says which calls of one process fail, and
which failures are expected. Node mode asks the same of every cgroup, with the same
table (`pkg/collector/syscall_node.go`). It knows less of a call, and says so.

- **A class of its own, off by default:** `--events security-core,failure,syscall-errors`,
  or a `syscall_error` trigger with `enable_collectors`, for as long as one is
  armed. It is the one hook of node mode on the path of every syscall. Its ring is
  its own too (8 MiB): its rows, with the failures', would shorten what those
  cover.
- **The exit alone is hooked** (`nodesyscall.bpf.c`). A call that worked ends at one
  comparison. One that failed has its fd in the thread's saved registers
  (`bpf_task_pt_regs`, from 5.15). Nothing is kept from the entry, which would cost
  each call a map write.
  - **A plain tracepoint, though it is the dearest.** `raw_tp` and `tp_btf` took 94
    and 95ns a call against 104 (80 with none). From 7.2 their programs run preemptible, and a
    thread preempted inside has the kernel skip the program for every other thread
    on that CPU: with 8 busy threads on 4 CPUs, 2.0 and 2.5 million skipped runs on
    7.3 in ten seconds. The tracepoint had none.
  - A call the kernel re-runs after a signal is no failure, and one that returns
    `EINTR` after its handler is one, by the rules of `restart.bpf.h`. The handler's
    return (`rt_sigreturn`) is where the kernel says which.
- **What it does not know, it does not judge.**
  - A path's class is always `unclassified`. Which directories are a volume is each
    container's own mount table, and the path would be a read of the target's
    memory. So an `ENOENT` on a search is `undetermined`, never expected.
  - Before 5.15 an fd's class is not known, nor whether it is non-blocking: an
    `EAGAIN` there is `undetermined`.
  - A 32-bit call's number is of another table: `compat_<number>`, `undetermined`.
    A 64-bit x86 program makes one with `int 0x80`, so it is told by call and not by
    process (`TS_COMPAT`, `TIF_32BIT` on arm64).
  - `syscall_errors` in an answer has the table's version and which families are
    classed.
- **16 kinds of a cgroup's interval are kept** (`cutSyscalls`), the unexpected
  first, then the undetermined, then by count. The rest are one row a verdict, with
  their calls and how many kinds they were: the total is exact. Without it one
  program that fails in a hundred ways a second would turn the ring over.
  - A trigger is matched against each kind, those that are cut too.
- **An expected failure ranks no workload.** A summary with none named lists the ones
  with the most events first, and a server that polls fails all day as it should.
- **A refused connect is here and in `connect_failure`:** `network_kind` marks what
  is the network's too (#236), so that no one adds the two.
- **`syscall_error` fires on anything but an expected failure** of its errno and
  family. `undetermined` fires: the client named the errno.
- **The kernel's table is read in one batch, and the open interval only when someone
  asks.** Full (16,384 kinds), the failure is counted as lost, and the counts it
  could be in have no number.
- **It is the first to be shed.** What it costs is its runs at their timed mean plus
  8ns each. The kernel's part around the program is a good share of a call this
  short, and the program cannot time it.

A call that works costs 25ns more with the class on, and one that fails 65: at 100,000
calls a second, 0.25% of a core. Off, nothing
(`bench/results/2026-12-28-x86_64-node-syscall-errors-cost.txt`).

The `nodesyscalls` case runs the `errors` case's program in a pod: 80 failed calls
of 8 kinds, the 6 reads that the kernel re-ran among them as none. A second pod
fails in 21 ways, a third by `int 0x80`, and a fourth not at all. Passed on 5.10,
6.12, 7.3 and 7.4 (x86_64). arm64's 32-bit calls are not graded: the case has no
32-bit program there. Each rule undone fails its own check:
- a stopped call counted as it stops: the re-run reads are failures;
- the handler's return not read: the interrupted ones are missing;
- a 32-bit call not told: `close` reads as `lstat`;
- the fd's flags not read: a poll's `EAGAIN` is a timeout;
- a full table not counted: 0 of the kinds lost;
- cut by count alone: the expected `EAGAIN` takes the place of a finding;
- the kinds cut not matched: the trigger on one fires nothing;
- the verdict ignored: a trigger fires on a poll;
- the class kept for any trigger: still on for an exit's.

### Who writes to the disks, and where (#240)

A node goes into DiskPressure, and the question is whose bytes those are. `ReadDisks`
answers for a window: by filesystem, the workloads that wrote the most, in what kind of
place, and in which files. The class is `disk-writes`, on by default, in a ring of its own
(4 MiB, which the security core's default gave up: 60).

- **Counted as pages turn dirty** (`nodedisk.bpf.c`), and not at `write(2)`. The kernel
  says it at one place, `writeback_dirty_folio` (`writeback_dirty_page` before 5.18), in
  the task that wrote and with interrupts off. The exit of every syscall, which is what
  #242 pays, would miss a mapping, a splice and io_uring. This runs only when a file is
  written.
  - What it is not: the bytes a program asked for. A page is 4 KiB however little of it
    is new, and one written a thousand times before it reaches the disk is one. With large
    folios a whole folio is marked again.
  - `O_DIRECT` has no page and is not seen. It is what a database may write with, so an
    answer cannot say that a workload wrote nothing to a disk. tmpfs never says it.
  - A filesystem on a loop device is there twice, as itself and as its file's pages.
- **A row a file, and then a row a place.** The kernel's table has 16,384 files an
  interval of 10s. Past that a file's pages go to its place's row, in a table of 4,096.
  Past both they are counted as lost, and the answer says so. The names are in a third
  table: a file has one from 64 pages in an interval, a place always.
  - *A place is the directory eight below the filesystem's root* at most. That tells
    `/var/lib/kubelet/pods/<uid>/volumes/<plugin>/<name>`, and a build with a million
    files does not take a row for each.
  - The path is climbed through the dentries by a function the verifier takes apart
    (`__noinline`), whose loop keeps its state in a map. Inlined, or with it in
    registers, the verifier gave up at a million instructions, on 7.x also for one
    branch more a turn.
- **Sampled past 61,000 pages a second on a CPU** (1,024 in 16.8ms): one in 16 then
  stands for the rest, by chance and never by turn. `estimated_bytes` is that part.
- **The place is told by the path on the machine** (`disks.go`), once an interval, while
  the pod's directories are likely still there. A device mounted in several places is read
  where a pod has its volume, or else by the mount that has the most of it: the kubelet
  mounts a claim at its plugin's directory first.
  - `/var/log/pods/...` is the output of the container it names, whoever writes it. The
    owner is that pod, and `writer` is the runtime. A pod that writes there by itself has
    a `HOSTPATH`.
  - A runtime's store is a `CONTAINER_LAYER` when a container writes in it, and
    `IMAGE_LAYERS` when the machine does. Overlayfs needs nothing: the pages are of the
    file in the upper directory.
  - A cgroup that is not known may be a container's, so anywhere else its place is not
    known either.
- **`DEVICE` is what a filesystem writes of its own.** ext4 marks its metadata as its
  journal commits, in a thread of the kernel's, so it is the machine's and not the pod's.
- **An interval keeps 128 rows,** the most written first, and one a filesystem for the
  rest, with how many they were. The total is exact.
- **`Summarize` leaves the class out,** and refuses it by name: its counts are bytes.
  `Dump` has the rows (`DISK_WRITE`).
- **It is shed second,** after the failed syscalls. When it is what takes the budget past
  the hard stop, it goes alone (above).

**Cost:** 51ns a page for a writer at the page cache's full speed, 4% of its time, and
590ns for each small file made and removed, 8.5%. At 40,000 pages a second (156 MiB/s)
the program takes 0.5% of a core. One writer at full speed, 3 GB/s, is 3.5%, and two are
past the budget: the class is then off until the excess is paid for, and the window says
so ([raw data](../../bench/results/2026-12-29-x86_64-node-disk-writes-cost.txt)).

The `nodedisk` case has a filesystem with the kubelet's and containerd's directories on
it, and another for a claim. Two pods and a service write files of a known size to each
kind of place, and the answer has to be that size, to the byte. The sums have to equal
the `write_bytes` the kernel counts for each process. An emptyDir in memory and an
`O_DIRECT` write have to be missing. Passed on 5.10, 5.15, 6.1, 6.12 and 7.4, which have
no ext4 here and get a vfat (no overlay, no `O_DIRECT`), and on 7.3 with ext4. Each rule
undone fails its own check:
- a folio counted as a page: 13 MiB of 60;
- a sampled page at the weight of one: 6 MiB of 96;
- a full table's files not put with their place: 64 files of 2,000;
- a full table not counted: nothing said to be lost;
- a file never named; a filesystem's root with no path: the claim's volume is unknown;
- the device's blocks not told from a file: a place that is not known;
- the pod's output taken for the runtime's own; its writer not said;
- a container's layer taken for a path of the machine's;
- the first mount taken for the volume's: the claim's volume is a `HOSTPATH`;
- the hard stop for all of them: a pod that writes has seven units off, and not one.

**How full the disks are** (`levels.go`). `ReadDisks` has the level of each filesystem at
the end of the window and as it began, so that what it grew by is beside who wrote.

- **Taken every interval with `statfs`,** in ptop and by no hook, and kept as long as the
  events are. A shed of the disk writes leaves it be. It is taken once more as it is asked,
  and that one is dropped at the next: a client that asks all the time does not fill the
  history.
- **By the mount table of the machine's first process,** and through its root, since ptop's
  own is a container's. A filesystem with another mounted over it is tried by its other
  mounts, and else is a gap: `statfs` there would answer for the one on top.
- **Only filesystems on a disk of the machine's.** One over the network can hold `statfs`
  for ever, and is not told. An image (squashfs, erofs) is always full, and is not either.
- **A scratch volume in memory is apart,** in `memory_volumes`: what is in it counts
  against the pod's memory. The kubelet's other tmpfs (secrets, tokens) are left out.
- **No time to full is told.** The two levels have their times.

**What deleted files still take** (`unlinked.bpf.c`) is looked for as it is asked, whatever
the window: `unlinked_at` has when. An iterator walks the descriptors and leaves the regular
files with no link, and each is then asked its size by `/proc/<tid>/fd`.

- **An overlay's inode has no blocks,** and its device is on no disk. The descriptor's
  `stat` has the blocks of the file underneath, and the overlay's `upperdir` says on which
  filesystem they are.
- **One that several processes hold is one,** and the first one's.
- **Not told:** a file that is only mapped, with its descriptor closed. And one of the
  image that a container deleted is told as held, though closing it frees nothing.

**Cost:** a reading of the levels takes 0.02ms of CPU, and 1.8ms with 300 volumes in memory,
every 10 seconds. The deleted files cost nothing until asked: 9ms with 100,000 descriptors,
and 15ms with 1,000 of them deleted files
([raw data](../../bench/results/2026-12-29-x86_64-node-disk-levels-cost.txt)).

The `nodedisk` case writes 24 MiB and deletes 40, and the level has to go down by the
difference. It holds deleted files open in a scratch volume, in a container's layer and in
memory, and then closes them. Passed on the same six kernels. Each rule undone fails it:
- the level not held against the one before the window: no growth;
- a volume in memory not told from a tmpfs: none;
- the overlay taken for the device: the layer's file is on no disk;
- files in memory let through: the one of the memory volume is there.

### What a full disk or a quota refused (#240)

`write_refused` is of the failure class, on by default and counted by interval: a call that
returned `ENOSPC` or `EDQUOT`, with the pod, the process's name, the errno, and the
filesystem it was on. There is no one place in the kernel that a refusal goes through and
nothing else does, since each filesystem finds out in code of its own. So these run for every
call and look at what it returned:

| Call | Hook (fexit) |
|---|---|
| `WRITE` | `vfs_write`, `vfs_writev`, and `iter_file_splice_write` for `sendfile()`, `splice()` and `copy_file_range()`, which is how `cp` writes |
| `SYNC` | `file_write_and_wait_range`, where `fsync()` ends: a disk can refuse what the filesystem had taken |
| `ALLOCATE` | `vfs_fallocate` |
| `OPEN` | `path_openat`: no inode or block for a new file |

- **All six are attached or none is.** With a part of them, a count would be too low and
  not say so.
- **An answer of `ENOSPC` is not always a disk's.** `/dev/full` gives it, and so do cgroupfs
  (a process moved to a cpuset with no CPUs), sysfs and proc. Only a file or a directory
  counts, and none of those filesystems.
- **An overlay hands the call down** to the filesystem its layer is on, as whoever mounted
  it: the task's `cred` is not its `real_cred` then. By that the second pass of a
  `fallocate()` is told from the first, which would make it two, and a `sendfile()` or an
  `fsync()`, which are only seen below, are told as of the container's layer.
- **A container's own layer** is told as the disk it is on, by the overlay's `upperdir`,
  with `container_layer`. That disk is what is full.
- **The mount tables of the last three intervals are kept.** A row is read when its interval
  is over, and a container that a full disk ended has no overlay by then.
- **The inode of a refused open is the directory's.** `terminate_walk` lets go of the path,
  and leaves `nd->inode`.
- **A compiler can put `vfs_fallocate` inside the syscall,** as on one 7.3 kernel, and the
  hook attaches all the same and never runs. So once attached, ptop makes a `fallocate()` of
  length 0 on a memfd of its own, and says in the probe's detail if it was not seen. DWARF
  would say it, and no host has it. `vfs_fsync_range` was often inlined too, and is not used.
- **Not told:**
  - a write by io_uring, or a fault on a mapping of a file with holes;
  - `mkdir()`, `rename()`, `link()` and the like;
  - a write that got part of its bytes in: the next one is told;
  - an `fsync()` on btrfs, which waits for its pages in code of its own;
  - where the filesystem is not in the machine's own mount table, how it is mounted;
  - arm64 before BPF trampolines (6.4) has none of it, and says so.
- **A write to a file opened with `O_SYNC` that is refused by the sync in it is two:** a
  `WRITE` and a `SYNC`.

**Cost:** 14ns a write (83 to 97ns for a byte to `/dev/null`) and 21ns an open and close
(458 to 479ns): at 100,000 a second of each, 0.35% of a core. Making and removing a small file
costs 2% more ([raw data](../../bench/results/2026-12-29-x86_64-node-refused-writes-cost.txt)).
A program that does nothing but write a byte has them take 15% of a core. That is past the
hard stop of the default budget, and only the disk writes and this go for it (above).

The `nodefull` case fills a volume in memory, a claim's volume, a container's layer, a user's
quota and a thin pool under a filesystem, and counts the errno each call got. `/dev/full` and
an empty cpuset may not count. The overlay is gone before its row is read. Then a pod writes
without a pause, and the connections have to stay on. On 7.3 (x86_64) `fallocate()` is
skipped, for the reason above. The other kernels have no ext4 there, and so no quota. Up to
6.1 a loop device answers `EIO` for a full image, and the sync is skipped. The cpuset needs
cgroup v1's, which 6.12 and later were built without. Each rule undone fails it:
- one program of the six attached: 5 of 20;
- any kind of file let through: `/dev/full`'s 9 are there;
- cgroupfs let through: 7 of 3;
- `ENOSPC` alone taken: the quota's 8 are not;
- the call handed down counted again: 41 of 36;
- the call handed down not told as the layer's, or the overlay not followed to its disk;
- the hook's cost not told apart: the connections and the credential changes go too.

That a container already gone is still placed is a unit test's (`refused_test.go`).

### The packets the kernel dropped, and why (#232)

A policy that denies, a full receive buffer, a port nobody has open: the kernel throws the
packet away, and the program that sent it sees a timeout or nothing. `skb:kfree_skb` says each
one, with a reason since 5.17 (and in some 5.15), on by default, counted by interval in a
collection of its own (`nodedrop.bpf.c`).

- **Two kinds, since the event is two things.** It fires for a packet that is thrown away, and
  for one that is only let go of. 500 connections on loopback that all worked made 500 of them
  on each kernel looked at.
  - `packet_drop` is one with a reason. `packet_freed` is one with none: `QUEUE_PURGE`, or
    `NOT_SPECIFIED`, which is all the older kernels say of a queue emptied.
  - What it costs: an older kernel gives no reason for some losses, and they are in
    `packet_freed`. A full UDP receive buffer is one on 5.15, and has its reason on 6.1.
- **The reasons are the running kernel's,** by its BTF, in small letters. Their numbers moved
  between releases, so there is no table here. Those of mac80211 and openvswitch are in the
  modules' BTF. A number with no name is told as the number.
- **The place is a function,** which the kernel names itself: a program that ptop runs has
  `bpf_snprintf("%ps")` look the address up. `/proc/kallsyms` takes 190ms of a CPU to read (450,000
  symbols), and ptop read it at each function not seen before: its own cost took the disk
  writes and the refused writes off on CI.
  It tells an nftables rule (`nft_do_chain`) from what else drops with the same reason.
- **`current` proves nothing:** most of them are in softirq. Whose a packet was is, in order:
  1. its socket's cgroup: the receiving one, which the event has since 6.11, or the packet's.
     One in TIME_WAIT or of a handshake has a namespace and no cgroup;
  2. the pod whose network namespace it was in, as for a refused connect (#236): the pod, and
     not which of its containers;
  3. in the machine's namespace, where a pod's traffic goes through, the pod with the sender's
     address, or else with the receiver's. A network policy enforced on the node drops there.
     A pod's addresses are read in its namespace, at most 1% of the time but for an answer. One
     counts from the start of the pod's oldest process to when the pod was last seen with it, so
     a reused address is not the gone pod's;
  4. nobody known: `UNRESOLVED`, and a pod's count then says it may be short.
- **`packet_freed` has no addresses,** so in the machine's namespace it has no owner. A machine
  that is well makes thousands a second, and their rows would fill the map.
- **A flood from outside can make as many as it likes.** Past 256 of a kind on a CPU in 16.8ms
  (15,000 a second), one in 16 is counted, at random. The count is `SAMPLED`, with what it
  stands for.
- **No room is said.** Past 2,048 rows an interval a packet is counted without its addresses
  (`ends_omitted`), in 1,024 more. Past those the count is `LOST`.
- **A `packet_drop` trigger** fires on `packet_drop`, of any reason or of one, and never on
  `packet_freed`. A reason the running kernel does not have is refused: a mistyped one would
  wait for ever. One dropped in the machine's namespace is told whose it is once the addresses
  are read again, so it can fire some seconds late, within its interval or as it ends.
- **Not told:**
  - a kernel whose event has no reason has neither kind, and says so: 5.10, and most 5.15;
  - a frame a driver or XDP dropped before the kernel had a packet of it: `ethtool -S` and
    `ip -s link` count those;
  - what a dataplane in eBPF drops as it returns `TC_ACT_SHOT` has the reason `tc_ingress` or
    `tc_egress`, and not the policy's name;
  - the process: only its container, where there is a socket;
  - the addresses are the packet's as it was dropped, before or after NAT.

**Cost:** 211ns a packet counted whole, 0.2% of a core at 10,000 a second. In a flood, where one
in 16 is, 12ns a packet (796 to 808ns for a datagram to a closed port), and at 550,000 a second
3.4% of a core by the kernel's own count, its timing included. A connection that opens and
closes costs under 1% more
([raw data](../../bench/results/2026-12-30-x86_64-node-drops-cost.txt)). What the hook costs is
known apart, so a flood that is the cost takes it off, and with it only what goes before it.

For one process: `network.md`, "The packets of the target's that the kernel threw away".

The `nodedrops` case has two pods with network namespaces of their own. It counts datagrams to a
closed port, a reader with a full buffer (against what the socket says it missed), a rule in the
pod, one of the machine's between the pods, one from an address of nobody's here to a pod and to
the machine, and a pod whose 200 connections all work, which has none. Then 5,000 ports, a
flood, and no room at all. Only the 7.3 kernel has nftables and veth there; the others skip the
rules. On 5.10 it is graded for saying that it cannot tell. Each rule undone fails it:
- the receiving socket not read: the pod, without its container;
- the packet's own not read: 13 of nobody known;
- one kind for both: 200 drops in the pod that had none;
- a sampled one that stands for itself: 2,592 of 40,000. What was left out not told: `COUNTED`;
- no second map: 5,000 ports are `LOST`. What had no room not counted: 0, and not `LOST`;
- the way in not told, or the namespace not asked, or the pod's address;
- the receiver before the sender: the other pod's 17;
- the machine's own address not known: `UNRESOLVED`;
- a trigger's reason ignored: the one on a rule fires with no rule (6.1). `packet_freed` taken
  too: the pod that lost nothing fires. A reason not looked up: the mistyped one is armed.

That an address passes from a pod to the next is a unit test's (`drops_test.go`).

### What a listener never got to accept (#236)

A pod whose server is stuck, or slow to accept, refuses nobody: its clients time
out, and no process of the pod sees a thing. Two kinds of the failure class say it,
by listening port, and an `accept_overflow` trigger keeps the evidence.

- **`accept_overflow`: the queue was full, and the kernel dropped a packet.** It does
  so in two places. A SYN is dropped, and the client retries it: slow connects, then
  timeouts. Or the last ACK is, and the client takes itself for connected
  (`client_answered`): it sends its request, and hears nothing.
  - The kernel only adds to `ListenOverflows`, of a whole network namespace. A drop
    reason of its own came in 6.15. So its test (`sk_acceptq_is_full`) is made again
    at the entry of the functions that make it: `tcp_conn_request`, for IPv4 and
    IPv6, and `tcp_v4_syn_recv_sock` and `tcp_v6_syn_recv_sock`. An `accept()` between
    the two tests can make one wrong.
  - An IPv4 client of an IPv6 listener goes through both of the last, and is counted
    in the first.
  - It counts packets and not clients: each retry is one more.
- **`handshake_late`: a second went by and the client had not completed.** The
  tracepoint is `tcp:tcp_retransmit_synack`. An attempt is counted at the first
  repeat, whose request has none counted, so once however long it lasts.
  - It is late, not lost: one that completes after its second SYN-ACK counts too.
    The kernel tells nobody when it gives an attempt up.
  - `client_answered`, here: the ACK had come. The queue was full, or the listener
    waits for the first bytes (`TCP_DEFER_ACCEPT`).
- **The workload is the listener's cgroup.** All of it runs in softirq, where current
  is anybody.
- **No client's address is kept.** A SYN flood has one each, and would fill the
  table that every counted failure shares.
- **What it cannot say:**
  - a SYN dropped for another reason: the queue of attempts full with syncookies
    off, a firewall, no memory;
  - an attempt behind a syncookie, which leaves nothing at the listener.

**Cost:** the kernel counts 73ns a connection in the two programs that see one, its SYN
and its last ACK, without the kprobes' own entry. A connection made, accepted and closed
takes 4.8µs, and 5.5µs under node mode with or without these hooks: the difference is
below what the load resolves
([raw data](../../bench/results/2026-12-28-x86_64-node-inbound-cost.txt)). They are shed
with the rest of the failure class.

The `nodeinbound` case has a pod with listeners that accept nothing. Clients outside it
fill two queues and then send 10 SYNs, IPv4 and IPv6. Ten more had connected before,
with a filter on their sockets that drops the SYN-ACK. The filter off, they answer the
next one, into a full queue. The total is graded against the kernel's
`ListenOverflows`. Passed on 5.10, 5.15, 6.12, 7.3 and 7.4 (x86_64). Each rule undone fails it:
- an IPv4 client counted in both functions: 36 of the kernel's 30;
- the queue taken for full one connection early: 34;
- every repeat counted: 24 late handshakes of 14;
- `client_answered` not read: the deferred ones read as clients that are gone;
- the cgroup of the current task: 0;
- the trigger's port ignored: the one on the listener with room fires.

### A connect to a port nobody listens on (#236)

A probe or a client that comes before the server listens, or after it died, or to the
wrong port, is answered with a reset by the kernel, and no process knows. The kind is
`no_listener`, of the failure class, by port and by where the client is.

- **The hook is a kprobe on `tcp_v4_send_reset` and `tcp_v6_send_reset`, called with no
  socket.** The tracepoint in them, `tcp:tcp_send_reset`, tells of a reset without a
  socket only from 6.10. The functions were not inlined in any kernel of DepSurf's.
- **Only a SYN is a connect.** What is left of a connection that is gone is answered
  the same way.
- **There is no socket, and so no cgroup.** The kernel says the network namespace, and
  ptop finds the workload whose processes are in it (`netns.go`). That is the pod: its
  containers share one, so no container is named. A count asked of one of the pod's
  containers reads `UNRESOLVED` and never 0.
  - A namespace's number is given to the next one at once. A process says whose it is
    only from its own start to the last time it was seen there, and a connect outside
    of that is `UNRESOLVED`. So is one to a pod that ended within a second of it, and to
    a namespace that two workloads share.
  - A pod's process outranks a host's: one that entered the namespace
    (`ip netns exec`) does not take it.
  - A pod on the host's network is the machine, here.
  - The processes are read when a namespace has no known owner: 5ms for 450 of them.
- **Where the client is** (`client`): the workload `ITSELF`; the `NODE`, by the
  machine's own addresses, which is where the kubelet's probes come from; or `OTHER`.
  - A connection the machine masquerades reads `NODE`, wherever it began.
  - Another pod of the same machine is `OTHER`: it is not told from a remote one.
  - The machine's addresses are read every 5s. One just added reads `OTHER` until then.
- **A port scan does not cost the other counts.** The ports have a table of their own,
  of 4,096 an interval for the whole machine. Past that a connect is counted with port
  0, by pod and client, and the total stays exact.
- **Not told:** a connect that a firewall rejects or drops, which never gets there; and
  UDP.

**Cost:** nothing where connections work: the functions run for a reset alone. The
kernel counts 132ns for each connect refused, without the kprobe's own entry
([raw data](../../bench/results/2026-12-28-x86_64-node-no-listener-cost.txt)). They are
shed with the rest of the failure class.

The `nodenolistener` case has two pods with network namespaces of their own, and veth
pairs from the machine to the first and from the first to the second. Connects are
planted from each side, IPv4 and IPv6, with stray ACKs among them. Then come 5,000 ports
of the second pod. Passed on 5.10, 5.15, 6.12, 7.3 and 7.4 (x86_64). The pinned kernels have no
veth, and there the two origins that need one are skipped. Each rule undone fails it:
- any segment counted: 31 of 17;
- the machine's addresses not looked up: its connects read `OTHER`;
- the machine's namespace not known: its own connects read `ITSELF`;
- no row with port 0: the scan reads `LOST`;
- the owner always the machine: the pod's read 0;
- the pod's count not held against its container: the container reads 0.

### The kernel's ceilings, and the level against each (#231)

At a ceiling the kernel refuses or drops, and the errno a program sees often names
something else. `ReadLimits` gives the level and the ceiling of each, read when asked:
no hook, no history, no prediction. The files are `limits*.go`. What
each ceiling is held to was read in the kernel's source, 5.10 to 7.4:

| Resource | Scope | What is easy to get wrong |
|---|---|---|
| connections tracked | network namespace | One `nf_conntrack_max`, and each namespace's count is compared with it alone. Their sum means nothing. 0 is no ceiling before 7.0. `/proc/net/stat/nf_conntrack` is a build option (`CONFIG_NF_CONNTRACK_PROCFS`): without it the drops come from ctnetlink. |
| neighbours | the machine, to 7.3; each namespace from 7.4 | `gc_thresh3` is compared with the entries that can be thrown away: not permanent, learned by a control plane or validated by one. `ip neigh` lists more. |
| ports | (source, destination, its port) in a namespace | `ip_local_port_range` without the reserved ones. One destination can be out of ports while the rest have them all. |
| accept queue | listener | It is full past the backlog, so it holds one more. |
| descriptors | process | The soft limit. |
| open files | the machine | The kernel's count is approximate, and `CAP_SYS_ADMIN` goes past the ceiling. |
| tasks | cgroup, and those above it | `pids.events` `max` is of the cgroup that forked before 6.11 or so, and of the one at its limit since. |
| threads | the machine | The lesser of `threads-max` and `pid_max`. |
| inotify instances, watches | user of a user namespace | Every workload that runs as root in the machine's user namespace shares one count. The errnos name something else: `EMFILE`, `ENOSPC`. |
| memory | cgroup | `reclaimable_bytes` is the page cache the kernel can drop. Shared memory is on the cache's books and is not in it. |

- **A namespace is entered to be read**, on a thread that ends there (`enterNetns`).
  `/proc/sys/net` follows the calling thread, and `/proc/net` the process's first one:
  hence `/proc/thread-self/net`. The namespace's inode is compared after entering.
- **Which kernel has a table of neighbours a namespace is measured:** a new namespace
  is made, and it has a `net/stat/arp_cache` or not.
- **Sockets come from `sock_diag`**, which has the cgroup of each. The kernel walks the
  whole machine's table for each dump, whoever asks. So both families are asked for at
  once (`TCPDIAG_GETSOCK`), and a namespace whose `sockstat` has no TCP socket is not
  asked. Before that, 50,000 connections and 101 namespaces took 1.8s.
- **A port in TIME_WAIT is held, and has no cgroup.** It is in the level and in
  `time_wait`, and no consumer has it. `tcp_tw_reuse` may let the kernel use it again.
- **Asked for a pod**, the answer has its rows, the cgroups above that bind it, and its
  namespaces. The machine's ceilings stay: they bind it too.
- **Unread is not 0.** A row whose level or ceiling could not be read says why
  (`unread`), and what was not reached is in `gaps`. A kernel with no `tcp_diag` has a gap.
- **What it cannot say:** ports a socket narrowed for itself (`IP_LOCAL_PORT_RANGE`), those of
  UDP and those taken by `bind()` with no connection; and what was reached and left
  between two readings, except by `counters` and by the events below.

**Cost:** none until asked. With nothing on the machine 4ms, with 1,100 processes and
101 namespaces 44ms, and with 50,000 connections too 78ms
([raw data](../../bench/results/2026-12-28-x86_64-node-limits-cost.txt)). One reading
runs at a time.

The `nodelimits` case has two pods with a network namespace each. One goes on until the
kernel says `EADDRNOTAVAIL`, `EMFILE` and `EAGAIN`, and the other stops short. The
levels are graded against that. The connections tracked are filled to a maximum set low
for the moment, when the machine has few. On 7.3 (x86_64) nothing is skipped. 5.10,
5.15, 6.1, 6.12 and 7.4 pass in part: the pinned kernels have no `tcp_diag` and no
conntrack rule, and the two oldest had no pids and memory controllers there. Each rule
undone fails it:
- the backlog without the one more: 5 of 4;
- the reserved ports counted: 10 of 12, when there are none left;
- the range not looked at: a listener's own port reads as one held;
- the namespace not entered: the pods have no socket, neighbour or connection;
- the entries that are exempt counted: 8 of 5;
- TIME_WAIT taken for a connection: `time_wait` reads 0, and a second consumer has the 2;
- shared memory told as reclaimable: 8 MiB of it;
- the filter by pod let everything through: 2 rows of others;
- the hard limit for the soft one: 60 of 4,096;
- one table assumed on 7.4: no row, and a gap.

**Who has the connections the machine tracks** (`limits_track.go`). A pod's own table is
the pod's. The machine's has everybody's: with most cluster networks each pod's traffic
goes through it. The table has no cgroup, so `consumers` comes from the addresses:

- **The side that opened it is looked at first**, by its address before any translation.
  A masqueraded pod still has its own there. Then the side that answers, as the
  translation left it: a client from off the machine, by a node port, to a pod. `opened`
  tells the two apart.
- **An address is a workload's if its network namespace has it**, by a dump of each
  namespace's. Loopback and link-local ones are left out: every namespace has them. One
  that two namespaces have is `UNRESOLVED`, and one the machine has too is the
  machine's. So a connection between two pods is the one's that opened it.
- **At an address of the machine's the socket says which**, for TCP: that is how a pod in
  the machine's network namespace and a service are told. UDP sockets mostly have no
  remote end to match, and a socket in TIME_WAIT has no cgroup: both read as the
  machine's.
- **`remote` is what was asked for**, a service's address and not the pod behind it, and
  the busiest one alone. Past 65,536 destinations there is none.
- **Not told:** a connection only passing through (`UNRESOLVED`), and one of a pod that
  has ended, which stays in the table until it times out. A table that cannot be walked
  leaves the level and a gap.
- **The consumers can add up to less than the level.** The kernel's count, which is what is
  held to the maximum, has the connections that have run out too, until it gets round to
  them, up to a minute later. A walk leaves those out, and throws them away. The case
  compared the two within 20, and failed on CI by 21. It takes the count after the walk now.
- **An eBPF hook on the insert was not taken.** It would be paid by each new connection,
  and would know nothing of those already there.

It walks the table: 1.1us a connection, 126ms with 100,000
([raw data](../../bench/results/2026-12-29-x86_64-node-conntrack-owner-cost.txt)). So a
`limit_near` trigger's looks read the count alone, and its fire walks once.

The `nodetracked` case has two pods behind the machine's namespace, one in it, and a
namespace with no process for a host elsewhere, each with another number of connections,
and a rule that translates a service's address. It needs nft, and skips on the pinned
kernels, which have none. A client from elsewhere reaching a pod through the machine is
in the unit test alone: it needs forwarding, which the case does not turn on. Each rule
undone fails it:
- the address that answered for the one asked for: `198.18.231.1:5353`;
- the sockets not looked at: the third pod is not told, and the machine has its 65;
- the side that answers looked at first: neither pod is told;
- all of them taken as opened: 65 of 65, for 25;
- the namespaces' addresses not read: neither pod is told.

**inotify** (`limits_users.go`, `inotify.bpf.c`). The kernel shows its count by user
nowhere, so an iterator reads it: it walks every task's descriptors when asked, and
attaches to nothing that fires.

- **The level is the kernel's count, and the consumers are what was found held.** Whose
  an instance is comes from the cgroup of the process that has it. One that a fork left
  in two processes is one instance, and the lowest thread id's.
- **The user is who made the instance**, not who holds it now.
- **A user namespace has ceilings of its own**, and the user that made it is charged in
  the namespace above too. Each is a row. A new namespace begins with none, and is
  counted in `unlimited`. Past 4 namespaces, one in the other, there is a gap.
- **The counters changed size**, from an int in 5.10 to a long in 5.15, and the program
  asks which. Read as a long on 5.10, the ceiling is 0 and the watches 3,523,708,038.
- **The watches of each workload come from `fdinfo`**, a line for each: 1.8us a watch,
  179ms with 100,000. The instances take under 1ms with 100,000 descriptors
  ([raw data](../../bench/results/2026-12-29-x86_64-node-inotify-cost.txt)). A
  `limit_near` trigger on watches pays it at each look, so with that many it looks
  every 18 seconds or so.
- **Not told:** a user with no instance open has no row, and the refusal itself is no
  event of its own. `syscall-errors` has the errnos while it is on.

The `nodeinotify` case has two pods that share a user, one of which goes on until
`EMFILE`, and a third in a user namespace with ceilings of its own, which stops at
`EMFILE` and at `ENOSPC`. A child of each has the same descriptors. It passes on 5.10,
5.15, 6.1, 6.12, 7.3 and 7.4 (x86_64). Each rule undone fails it:
- one instance in two processes counted twice: 250 of 128;
- the namespaces above not looked at: the machine's root has no row;
- the filter by pod let everything through: 3 rows for 1;
- the users not told apart: no row for theirs;
- the counters read as a long on 5.10.

**The `limit_near` trigger** (`near.go`) fires when a ceiling is `limit_percent` full.

- **Every ceiling that binds the workload counts**, the same set `ReadLimits` gives for
  it: its own, those of the cgroups above, its namespaces' and the machine's. A pod is
  refused a fork at any of them. The event is the workload's, so a capture is of it,
  and `limit.owner` says whose the ceiling is.
- **It looks, once a second at most.** A level that was up and down between two looks
  fires nothing: `accept_overflow` is the one that catches a burst. The looks of all
  such triggers take 1% of a core at most, as `blocked_wait`'s do, and the status has
  the time between them.
- **One time at a ceiling is one fire.** What was near as it fired is told, and is news
  again only after a look found it below. `others` is how many were near with it.
  One that is near as the trigger is armed fires at once: unlike a throttled period, it
  is still so.
- **Memory is without the page cache the kernel can drop.** A cgroup that reads files is
  always near `memory.max` with it.
- **Refused:** with no ceiling of the kind (`INVALID_PARAMETER`), or one that cannot be
  read (`UNSUPPORTED_KERNEL`). A listener, a connection and a process may come later,
  so having none of those is no refusal.
- A client's `ReadLimits` under way puts a look off. It never holds the recorder up.

**Under a connection storm** (`bench/nodeload/storm.sh`: 180,000 connections a second
from the workload, all of them tracked) with one such trigger on each of the 11 ceilings,
ptop and its programs take 6.2% of a core in the first minute, the burst and the hard stop
in it, and 3.5% over three. The budget is 5%. With none armed the first minute is 5.3%.
Before, it was 10 to 12%: the hard stop did not come (above), and each connection
was held against triggers that no event fires, which was 4 to 5% of a core with nothing shed. The kind is
asked for first now, and the 11 take about 2%
([raw data](../../bench/results/2026-12-29-x86_64-node-connection-storm.txt)).

A look takes 1ms of ptop's CPU for a cgroup's ceilings or its descriptors, 4 to 8ms for
the machine's files or threads, and 11 to 36ms for the ceilings of a network namespace,
on a machine with 1,100 processes, 102
namespaces and up to 50,000 connections
([raw data](../../bench/results/2026-12-28-x86_64-node-limit-near-cost.txt)).

`nodelimits` arms it at 100% on the pod at its ceilings, where each fires once in three
looks, and at 90% on the other, whose descriptors then go up, down and up again: two
fires. Each rule undone fails it, the last two in the unit tests:
- nothing remembered as told: a fire each look;
- what was told never news again: the second time is missed;
- the percentage not looked at: 25 of 100 fires;
- the workload not looked at: the other pod's 60 of 60 fires;
- the page cache left in: 950 of 1,000 fires with 800 of it cache;
- the ceiling's owner put on the event: a capture would be of every pod.

### What the kernel refused at a ceiling (#231)

A level says how near a ceiling is. These events say it was reached, and what it cost,
with nobody having asked before. All are of the failure class, on by default, and
counted by interval. A full accept queue is `accept_overflow`, above.

| Kind | Hook | Whose, and what it says |
|---|---|---|
| `ports_exhausted` | `sock:inet_sock_set_state`, already there | the socket's cgroup; the destination |
| `conntrack_full` | kprobe on `early_drop`, in `nf_conntrack` | the pod whose network namespace it is |
| `fork_refused` | fexit on `pids_can_fork` | the child's cgroup, the process's name, and the cgroup whose `pids.max` it was |
| `fd_refused` | fexit on `alloc_fd` | the cgroup and the process's name |

- **A connect with no port left goes from `SYN_SENT` to `CLOSE` with no local port.** The
  kernel moves the socket first and looks for a port after. It leaves no errno in the
  socket, and until this the failure was counted as a connection its owner had
  `abandoned`. One bound to a port beforehand has it, and still reads `abandoned`.
- **`early_drop` runs only past `nf_conntrack_max`.** It throws out a connection that had
  no reply, or else the packet is dropped. The event says the table was full, and
  `ReadLimits` has the kernel's counter of each.
  - `nf_conntrack` can be loaded after ptop starts, by the first rule that needs it. The
    hook goes on within a second of that. Until then the kind is
    `UNSUPPORTED_KERNEL: nf_conntrack is not loaded`, and a window that began before
    the hook is `NOT_COVERED`.
- **The refused fork is read from the controller's own return.** Two other ways are wrong
  or say less:
  - `cgroup_file_notify` on `pids.events` runs only for a refusal, and looks free. A timer
    of the kernel's repeats it when two come within 10ms, over whatever process is
    running then: on 6.12 a fifth refusal of four was read so.
  - `pids.events` is the forking cgroup's before 6.11 and the limiting one's since.
- **Whose limit it was** is the lowest cgroup at its `pids.max`, from the child's up, read
  as the refusal returns. Where a task ended in between there may be none, and none is
  told. It looks 16 levels up.
- **The child's cgroup, not the caller's:** a container's runtime starts a process in the
  pod's cgroup with `clone3()`, and the refusal is the pod's.
- **The name is the process's**, and not the thread's that asked.
- **The descriptors have a unit of their own in the budget.** `alloc_fd` has no path of its
  own for a refusal, so the hook runs for every descriptor given on the machine. It is
  shed before the other failures.
- **Not told:** a fork refused by `RLIMIT_NPROC`, `threads-max` or `pid_max`; a file
  refused by `fs.file-max`, for which the kernel has no cheap point and which systemd
  sets out of reach; a full neighbour table; a `dup2()` past the limit, which is `EBADF`.
  An arm64 kernel with no trampolines (before 6.4 or so) and one built without the pids
  controller say that they miss the last two rows.

**Cost:** 12ns for each descriptor given on the machine, 190 to 202ns for a `dup()` and its
`close()`: at 100,000 a second, 0.1% of a core. A program started costs no more than the
runs differ by. The other two run only as a ceiling is reached
([raw data](../../bench/results/2026-12-28-x86_64-node-limit-reached-cost.txt)).

The `nodereached` case has two pods that are refused a planted number of times, by the
errno each got: connects to an IPv4 and an IPv6 destination, descriptors by four calls,
forks at the container's limit and at the pod's, and starts in a full pod from outside.
`memory.max` is reached too, and connects are given up on: neither may be counted.
`nodelimits` fills a conntrack table, and the events have to equal the kernel's counters.
On 7.3 (x86_64) nothing is skipped. 6.1, 6.12 and 7.4 pass with no conntrack rule to
use, and 5.10 and 5.15 had no pids controller either. Each rule undone fails it:
- a connect with no port left not told apart: 0 of 10, and 10 connections `abandoned`;
- the port not looked at: 5 connects given up on read as out of ports;
- the caller's cgroup for the child's: 4 of 7;
- only the child's own limit looked at: the pod's is not told;
- the thread's name for the process's: `a thread`;
- any errno of `alloc_fd` taken: 119 of 11;
- the namespace's owner not looked up: `UNRESOLVED`;
- the module not waited for: `UNSUPPORTED_KERNEL`.

A kernel that attaches a fexit program once (`kernel-compat.md`) could not have these back
after a shed. `nodebudget` on 5.10 is what tells: with no copy loaded, the refused
descriptors and all that comes back after them stay off.

### The start of each new container (#243)

A rollout is slow, and by the time somebody looks the pods are up. `--events startups`
follows every container from its first exec, and `ReadStartups` has the last ones: the
`Startup` document a command's report has (`capture.md`), with whose it is and when. It is
off by default, and no class of events: it has no ring, and no part in a dump.

- **One probe for both** (`startup.bpf.c`). It has 32 windows, and a command is window 0.
  A window's id is its slot in the low five bits, and ptop frees a slot by adding 32 to
  its id. What a program on another CPU still writes for the last start then has an id no
  window has, and is in nobody's document.
- **A container is a new cgroup named like one:** 64 hex digits, with `.scope` after them
  or not (`names_container`). ptop reads the whole path once the window ends, for the owner.
  Its first exec opens the window: runc's, crun's and `docker --init`'s own programs run
  before they are in the cgroup, or are the container's first process.
- **Only a cgroup's making and an exec are watched all the time.** What follows a tree runs
  at every switch of the machine, so it is attached when a container's cgroup is made, and
  detached once none has started for 30 seconds. A cgroup that has had no exec for a minute
  holds it no longer.
- **The volumes are read as the window opens** (`mounts`): the exec wakes ptop, which reads
  the first process's mounts and gives the slot its prefixes. What was opened before that by
  a path outside the system's directories is `unclassified`. The slot is part of the key,
  since two containers mount different things at one path.
- **A start that is not followed is counted,** with why: no window was free, or nothing was
  attached yet. The second is a container that runs within a few hundred microseconds of
  its cgroup. A runtime takes tens of milliseconds between the two. With `following` not
  asked, such a start had a document that was short of its first children.
- **A pod's `pause` is no start,** and is counted apart. It is told by the command's name.
- **It is the first thing the budget lets go** (`startups.spare`), with the database
  triggers and before any event. Its programs are timed one second in ten (`charge`). It
  comes back after the cooldown, twice as long each time, and `sheds` has when it was off.
- **Bounded:** 8 starts a pod, 256 in all, the oldest out first and counted (`forgotten`).
- **The cost** ([raw data](../../bench/results/2026-12-31-x86_64-node-startup-cost.txt)):
  125 to 175ns for each switch of any process while a container starts, with the wakeup and
  the two calls that came with it, and nothing told from noise when none does. Fifty
  starting at once cost 10ms of CPU in all, and took 1.6% longer. With the files counted
  ([raw data](../../bench/results/2026-12-31-x86_64-startup-files-cost.txt)) they cost 13 to
  14ms, the others pay the same, and the maps are 8.1 MiB.
- **What it cannot say:**
  - That a pod is ready. The first connection to one is the kubelet's probe as a rule.
  - The starts before ptop's, or while the budget had it off.
  - A container made inside one that is still starting: it is part of that start.
  - A container more than 12 cgroups deep, or a runtime whose processes are not the
    machine's (gVisor, Kata).
  - A container that first runs 10 minutes after it was made: it is in no count.
  - Before 5.15 it is off, and the probe's detail says so (`bpf_task_pt_regs`).

**The user-read guard** (`helperguard.go`) knows a second filter for it: a hit in `su_new`,
the containers with no exec yet, which only `startup_container` writes. The rest follow from
`su_threads`, as for a command.

The verifier of 5.15 to 6.12 refused the program that reads the cgroup's name, and 7.3's did
not: clang had turned an index into a negative offset. So the kernel matrix's `node` row has
a container's start among what it must see.

The selftest's `nodestartup` runs `startup`'s server in a container, under that case's own
checks, while others start beside it. It plants:
- a container that runs, and forks four times, as soon as its cgroup is made;
- a worker in a cgroup below its container's, that exits with 3; one nobody connects to, up
  to its deadline; a pod's pause; a service with a name as long as a container's; an exec in
  a container that has started;
- 40 at once, of which 32 are followed and 8 counted, and then one more in a used window,
  with the names the cgroupfs driver gives.

28 of 28 on 5.15, 6.1, 6.12 and 7.3 (x86_64). Of 15 rules undone, 14 fail it. The check of
the first container is of a race, and fails in two runs of three. What no check of it sees
is a program of another CPU that writes after its window was freed (`window_of`'s id).

### Who a workload waits for a CPU for (#238)

A workload gets slower with no change of its own, and the question is whether a neighbour has
its CPU. `--events interference` counts how long the threads of each cgroup wait, and
`ReadInterference` has it for a window: the waits with a histogram, and the long ones by who
ran meanwhile. It is off by default, and no class of events. What else holds a workload up is
in the two sections after this.

- **The wait is the kernel's own** (`noderunq.bpf.c`): `sched_info.last_queued`, when the task
  was put on this CPU's queue, against that queue's clock. It is still there as `sched_switch`
  fires, so no wakeup is hooked and nothing is kept of a task. Against a stamp taken at
  `sched_wakeup` it differs by 0.4% or less for waits over 20µs. Under that it is some 3µs
  shorter: the clock is read as the switch begins.
- **A wait is of one CPU.** A task that is moved is queued anew, so whose CPU to charge, where it
  was queued or where it ran, is no question. The time before the move is another wait's, and
  is in none: `sched_switch` never sees that one end.
- **Who ran:** each CPU keeps its last 256 switches, 16 bytes each. A wait of 1ms or more is
  charged back over them, to 128. What is further back is `unattributed`.
- **From 6.12 a sleep can pass for a wait.** A task that goes to sleep may stay on the queue
  (delayed dequeue). If it is moved to another CPU then, the kernel marks it as queued, asleep,
  and the mark stays until it next runs. A thread that slept 2s had waited 2s, and a neighbour
  was charged with it. `sched_migrate_task` tells those moves, by `se.sched_delayed`, and such
  a wait is left out and counted (`asleep_waits`). Of 1,034 false marks in six runs on 6.12 and
  7.3, one was missed, from before the attach. So a CPU's first waits, marked before ptop, are
  left out too. The kernel's own `run_delay` adds the same mark up.
- **A cgroup's own quota is no neighbour.** `unthrottle_cfs_rq` says when the quota had held a
  queue, and that part of a wait is `quota_ns`: the pod's own, or that of a cgroup up to seven
  above. It matches `throttled_usec` of `cpu.stat`. Where a wait began before the quota ran
  out, that beginning is `unattributed`.
- **Kept** in rows of a cgroup and 10s, 20,000 in all, with 8 occupants each and the rest as
  one figure. ptop writes the interval's number, so that the programs need no clock for it.
- **The budget** takes who ran first, then the softirqs' time, the disks, and the waits (`spare`). A
  shed says which. What cannot be seen on a kernel is no step. The reclaims stay: they are
  rare, and it is under load that they matter.
- **The cost** ([raw data](../../bench/results/2026-12-31-x86_64-node-runq-cost.txt)): 140ns a
  switch, 1.4% of a core at 100,000 a second. Who ran is 5 of them, but on a machine where
  every wait is long a run is 0.6µs. The maps are 7.2 MiB on 16 CPUs, more on more.
- **What it cannot say:**
  - That a workload is slow for it, or which of its threads mattered.
  - Which thread of the machine's or of the kernel ran: they are all in the root cgroup.
  - Containers on cgroup v1, which are all the root of the v2 hierarchy.
  - A quota, where the kernel has no `unthrottle_cfs_rq` to attach to. `quota_not_told` says so.

The selftest's `noderunq` has pods whose threads know how long they waited: the clock's time
less their own CPU time, less the naps they asked for. It plants:
- a victim and a hog on one CPU, and a pod that naps beside them;
- three threads of one pod on a CPU;
- the hog beside a container whose pod has a quota of a fifth of a CPU;
- a wait with tens of thousands of switches in it, of two pods with a byte going round in one;
- four threads a CPU that nap for 150ms on a machine with no CPU to spare;
- a budget that lets go of each part.

12 of 12 on 7.3 (x86_64). On 5.10, 5.15, 6.1 and 6.12 the check of the quota is skipped: the
kernels of the matrix are built without quotas. Ten rules undone, one at a time, and each fails
it. That the sleeps are left out fails only from 6.12 on, where there are any.

### What else holds a workload up: memory and softirqs (#238)

The same call and the same row (`NodeHeld`), from `nodestall.bpf.c`:

- **Reclaims.** A thread that asks for memory when there is none frees some first, itself. So
  `current` is the one held up, at `mm_vmscan_{direct,memcg}_reclaim_{begin,end}`. `global` is
  the machine's want of memory, `memcg` a limit of the cgroup or of one above it. The kernel
  has the two apart already. A stall is counted as it ends; the threads in one at the time of
  the call are `open`.
- **Softirqs**, by vector, on whatever thread was on the CPU. That thread lost the time. Whose
  packet it was is not told, and a thread that sends over the loopback receives there too: it
  can be its own. On an idle CPU, and in `ksoftirqd`, they hold up nobody, and are the
  machine's figures.
- **The machine's own:** steal by CPU, from `/proc/stat` as each interval ends, and the times
  `kswapd` woke. Steal is 0 also where the hypervisor does not say.
- **PSI is read as it is asked for**, of the cgroups in the answer and of the machine: the
  kernel's totals, to difference. No timer reads it. It is a cross-check, and not the same
  figure: its total is up to 2s old, is an average over the CPUs that the cgroup ran on, and
  has the waits for pages thrown out too soon. A reader that moved between CPUs had 8.7ms of
  reclaim here and 3.6 in PSI. Pinned to one, it had 9.13 and 9.26.
- **The order of the rows** is by long waits, reclaims, softirqs and reads of a disk together. A long wait can
  have a softirq in it that ran on the thread before: the sum is for the order alone, and is
  not on the wire.
- **The cost** ([raw data](../../bench/results/2026-12-31-x86_64-node-stall-cost.txt)): 80 to
  130ns a softirq, so about 1% of a core at 100,000 a second. The reclaims' is nothing beside
  a reclaim. 3.8 MiB of maps on 16 CPUs.
- **What it cannot say:** whose doing a `global` stall is; hard interrupts; `NAPI` in a thread
  of its own, which is a thread like any other; reclaim by zone (`vm.zone_reclaim_mode`); the
  waits to compact memory, or for the disk to give a page back.

The selftest's `nodestall` grades it by the kernel's own counts:
- a pod at its own limit: `max` of `memory.events`, and `memory.pressure`;
- a pod that sends nothing, on the CPU that receives another's flood (RPS, on a network of
  its own): `irq.pressure`;
- a machine that a neighbour filled: `allocstall` of `/proc/vmstat`. It is run on a machine of
  4 GiB or less, and is skipped on a bigger one: it would hold up all that runs there. So CI
  skips it.

Passes on 5.10, 5.15, 6.1 and 6.12 with 2 GiB (x86_64), where PSI is not built in, and on 7.3
but for the full machine. The stalls were as many as the kernel's in every run up to 6.1. On 6.12
`allocstall` counts a reclaim again when it starts over. Seven rules undone, and each fails
one of the two cases. No check sees a reclaim that is open.

### How long a disk takes, and whose requests keep it (#238)

`ReadInterference` has a row a disk too (`NodeDiskTime`), from `nodeblock.bpf.c`: its requests,
their time with a histogram, and the cgroups by the time the disk had their requests. A
workload's own are in its row as well.

- **Two times.** `block_rq_issue` to `block_rq_complete` is the disk's. What comes before, from
  the request's making (`start_time_ns`), is the queue's. The two together are what
  `/sys/block/<disk>/stat` counts. All the disk's time by the time watched is how many requests
  it had at once, on average, so no depth is sampled.
- **Whose it is, by the kernel's own charge** (`bio->bi_blkg`), which is what `io.stat` counts by.
  `current` is not used: the thread at the issue can be another one that runs the device's
  queue. And a page is written long after it was dirtied, by a thread of the kernel's or by
  whoever syncs. ext4, btrfs and xfs remember whose page it was.
- **`unattributed`** is what is charged to the root: the journal, the flushes, and pages of a
  filesystem that does not remember (vfat). Where the kernel has no io controller it is all of
  them, and `disk_owners_not_told` says so. A cgroup without the controller is charged to the
  nearest one above it that has.
- **A disk is what takes requests.** LVM and dm-crypt pass them on, so the disk below is told, and
  the time they add is not. A loop device is there, and the disk under it again.
- **A request the device sent back** is timed from its first issue. One done in parts ends with
  the last.
- **The names are taken as each interval ends:** a disk that was unplugged keeps its name.
- **The cost** ([raw data](../../bench/results/2026-12-31-x86_64-node-block-cost.txt)): 350ns a
  request, 0.4% of a core at 10,000 a second. 5 MiB of maps.
- **What it cannot say:** which thread waited for which request; which file it was of; a network
  filesystem's requests, which are no disk's.

The selftest's `nodeblock` has two loop devices of its own, and the kernel's counts have to match
to the request and to the byte: `/sys/block/<disk>/stat`, and `io.stat` of each pod. One pod
reads a disk with `O_DIRECT`. Another then reads the same disk, 1 MiB at a time: the disk takes
longer over a request, and that pod has to come first. It also writes 32 MiB into pages, and the
selftest syncs: they have to be the pod's, and the journal's nobody's.

Passes on 7.3, and on 5.10, 5.15, 6.1 and 6.12. The last four get a vfat, so there the later
writes have to be `unattributed`; the first two have no io controller either. Seven rules undone,
and each fails. No check sees a request that is open, or a queue in front of the disk.

`block_rq_issue` had the queue as its first argument before 5.11. There are two programs, and
`attachPoint.Or` says that a kernel takes one of them.

### Who fetched a cloud identity's credentials (#225)

A cloud's audit log says which role made a call, and not which process had got the role's
credentials. With `--events credaccess`, `ReadCredentialAccess` says that: a row for each
program of a workload, place and purpose, with how often and when. It is off by default, and no
class of events: it is counted by interval, as `interference`.

**No field has a credential.** The rules that keep it so:

- **There is no hook on the receive side.** The answer to such a request is the credential.
  `TestCredentialAnswersAreNotRead` holds the object to its two programs.
- **The request is read a byte at a time, and only to the end of its path** (`tcp_sendmsg`): the
  first `?`, space or end of line. A header can carry a session's token, and starts after that.
  A larger copy that is cut afterwards would have read it.
- **The address is the filter:** a hit in `cred_addrs`, which Go fills and no program writes. The
  helper guard proves it (`security.md`).
- **ptop turns the path into a class and drops it** (`credpath.go`). `identity_name` is told only
  where a role's or a service account's name goes, and with that name's syntax. An ECS path has
  an id that is enough to fetch the credentials: it is never told.
- **A file is told by the end of its path in the list,** not by the path it has.

How it tells:

- **The list is `nodecred_set.go`,** each entry with the provider's document beside it.
- **A file is matched by the kernel's own names,** from the file up through its mounts, on
  `path_openat`'s return. So a relative path, a link, or a file mounted alone is the same file. A
  name that starts with `..` is skipped: kubelet's volumes have the token in `..<date>/token`.
  The first name fails for nearly every open, after one lookup.
- **`do_filp_open` is not the hook:** it is `do_file_open` on 7.x. `path_openat` is in both. It
  runs up to three times for an open, and ends well once.
- **An open that failed, or that is only to write, is no access.** SDKs try every place they
  know, and kubelet writes the tokens.
- **`token`** is whether the cgroup asked for a session's token in the 6 hours before, which is
  the longest one lasts. The header that has it is not read, not even its name: to find it, the
  program would have to go over the values too. So IMDSv1 is never stated. `UNKNOWN` is v1, or a
  token got before ptop or somewhere else.
- **`host_network`** compares network namespaces, the socket's or the thread's, with that of the
  machine's first process.
- **The budget** lets it go whole, after `interference` and before any event.

**The cost** ([raw data](../../bench/results/2026-12-31-x86_64-node-cred-cost.txt)): 85ns an open
of any file, 13ns a send over TCP, 2µs a request to one of the addresses, 0.3µs an open of one of
the files. 1.8 MiB of maps.

**What it cannot say:**

- That a fetch worked: the answer is not read.
- A credential file in another place, named by an environment variable: ptop does not read
  `environ`. Nor one with another name that `~/.aws/credentials` is a link to, nor a token that
  is read in kubelet's own directory on the machine.
- A file that was opened before ptop, or that a process was given open.
- A request over MPTCP, with TCP Fast Open, or through a proxy, and one to an address that a BPF
  program rewrote at the connect.
- A request whose line is not in one buffer: `UNREAD`, with no class.
- A name of 64 characters or less where a role's goes is told as one, whatever it is.
- Past 4,096 different rows in an interval, the rest is counted as lost. Who asks for that many
  random paths can hide another's.
- arm64 before 6.4 has no BPF trampolines: neither is seen, and the probe says so.

The selftest's `nodecred` has a pod with a network of its own, where the metadata addresses are
its own. It asks in each shape: one buffer, several, headers and a body sent apart, a path cut in
two, IPv6, IPv4 on an IPv6 socket, another port, another address. Its volume is laid out as
kubelet's. Every count has to be exact, and a secret that is in a header, a query, a body and a
path may be nowhere in the answer, nor any header or query in the maps. 8 of 8 on 5.10, 5.15, 6.1,
6.12 and 7.3 (x86_64). Eleven rules undone, and each fails.
