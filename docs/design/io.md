# I/O: files, in-kernel counts, kubelet volumes

### A probe that only runs on some CPUs drops what the target did on the others (#159)

On kernel 7.0 the per-syscall events for `write`, `openat`, `unlinkat` and
`renameat*` copy the user buffer or path into the event, and the BPF program
attached to them never ran for calls made on any CPU but the first. Measured on
a 2-CPU host, pinned: 20 of 20 writes and unlinks seen on CPU 0, 0 of 20 on
CPU 1, every run, while `read` (whose event copies nothing) was seen on both.
Unpinned, it looks like a random fraction of writes going missing, and the
kernel's own counters showed it too: `handle_enter_write` ran 474k times a
second against `handle_exit_write`'s 1.09M. The mechanism in the kernel was not
pinned down. `trace_syscalls.c` alone does not explain a CPU-dependent skip.

`io.bpf.c` now attaches one `raw_syscalls/sys_enter`/`sys_exit` pair, whose
event carries only the number and the raw arguments, and matches the number
against the kernel's own `<asm/unistd.h>` for the architecture it is compiled
on. Two consequences, both deliberate:

- **It runs for every syscall on the host**, so the number is tested before the
  target filter. Measured with `bench/probecost` while a non-target process
  made ~3.3M `getppid` a second beside a `dd` target: the io programs went from
  ~10% to ~23% of a core. The syscalls axis, which already hooks
  `raw_syscalls` with the target test first, costs ~28% in the same run. That is
  about 40ns per host syscall: 0.4% of a core at 100k syscalls a second.
- **A 32-bit target is refused in pid mode** (`refuseCompatTarget`). A compat
  task numbers its syscalls from another table, so on x86_64 its `exit(1)` would
  read as `write`. The per-syscall events skipped compat tasks, so the axis was
  blind to them. Matching by number would make it wrong, and failed-with-a-reason
  is the honest of the two. A 32-bit process inside a cgroup target is not caught.

The selftest's io case plants writes and unlinks on every CPU the process may
run on, pinned, and grades each CPU separately. Any probe on a
`syscalls:sys_enter_*` event whose format has a `__data_loc` field needs the
same treatment before it is trusted. From 7.2 every per-syscall event does,
for another reason (#261, below).

### A file is named when the call ran, not when the event is read (#162)

The io collector named a file by reading `/proc/<pid>/fd/<n>` when it
PROCESSED the event, and cached the answer by fd number for two seconds. A file
closed by then had no link left, so its writes went to a row named `fd=N`
(logs, temp files, most config writes). `open` hands out the lowest free number,
so a new file written within two seconds of an old one on the same number was
credited to the old one. The selftest met it: a file whose number a zero-length
write had cached read 0 writes for 20 planted. Its io case held every file open
to step around it.

- **Each call is keyed by the file's inode number**, read at `sys_enter`
  through the task's fd table (`fdfile.bpf.h`, shared with the syscalls axis's
  fd class, #176). The io probe now needs BTF, like syscalls and network.
- **Each successful open is a record on the io ring**: `openat`, `open` and
  `openat2`, with the new fd, its inode, the dirfd and the path as passed. A
  ring is consumed in reservation order, and an open's exit comes before any
  call on the fd it returned, so the name is known before the record of the
  file's first call (#181).
- **Names are keyed by (fd, inode)** (`fileNames`). An open names its file. It
  uses the fd's link when it still holds that inode, since that is the canonical
  path, and otherwise the path as passed, made absolute. A file the probe saw no
  open for (opened before the capture, a socket, a pipe, a dup) is named by its
  link only while `/proc/<pid>/fdinfo/<n>` still reports the event's inode. A
  number reused since reads `fd=N`, which is a gap. Crediting the new file would
  be a wrong answer.
- **Cgroup mode still names nothing.** The key would need the process too.
- **The cost is the walk.** It adds 16–33ns per traced read or write in
  `sys_enter`, out of ~700ns the io probe then spent per event (#181 cut that
  to ~200). An open record is lost in the open's own cost
  (`bench/results/2026-11-14-aarch64-io-fd-identity-cost.txt`).

The selftest's io case:
- opens, writes and closes each file at once;
- writes two files in turn on one fd number (`reuse-a`, `reuse-b`, 7 and 13
  writes). It retries until a round gets the same number, because the selftest's
  own collector opens `/proc/self/fdinfo` and can take the number in between.
  It fails if no round does.
- checks that no write is credited to a bare `fd=N`.

A build with the old naming fails it on every run, crediting a closed file's
writes to `fd=N` or to the next file. So does one that ignores the opens. The
unit tests in `io_names_linux_test.go` pin each half of the namer
deterministically, since a planted workload cannot control how soon the
collector reads an event.

Loading a CO-RE program leaves garbage in ptop's process, and in the selftest
that process is also the target. The io case therefore runs a GC and waits
200ms before it plants anything. Without that wait, the first planted read
waited up to 30ms for the writer, where it should take 10ms, and missed its
latency bucket. A real target is another process and never waits on ptop's GC.

### The io probe counts in the kernel (#181)

The io probe sent one ring record per read and write, and the collector summed
them; nothing downstream used a single call. On a syscall-bound target that
cost 4-5x its throughput: `sys_exit` took ~800ns a call, nearly all of it the
record and the wakeup of its reader.

- **The counts stay in the kernel.** `sys_exit` adds the call to `io_stats`, a
  hash keyed by (tgid, fd, inode), and to a per-CPU histogram in `io_totals`
  with the five buckets the wire carries. The collector reads both every window
  and adds what each key gained to its file's row (`ioAgg`).
- **The ring carries what has to be learned when it happens:**
  - the open that names a file (#162);
  - a key's first call, named then, while its fd is most likely still open. A
    socket or a pipe has no open the probe sees;
  - a key's final counts when the target closes its fd (`close` is traced at
    `sys_enter`, while the fd still holds the file). The kernel deletes the key
    there, so the map holds the files open with I/O, not every file the target
    ever touched.
- **A key lives several lives.** A file closed and reopened on the same fd
  number gets the same (fd, inode) back. The entry's `gen`, when the kernel
  created it, tells the lives apart, so one is never diffed against another.
  Within a life each counter only grows, and a high-water mark per counter
  absorbs a read that caught one a call ahead of another.
- **A key closed some other way** (`dup2` over its fd, `close_range`, an exit
  in cgroup mode) stays until the collector retires it, 30s idle, adding what
  it held first.
- **Nothing is dropped silently.** `io_stats` is a plain hash, not an LRU: an
  eviction would lose a key's counts without a trace. Full, it refuses the new
  key, and the call still counts in the histogram and in a row named
  `collector.IOLostPath`.
- **Neither is a ring record (#270).** A reader starved of CPU lets a ring
  fill, and the 1MB one holds about 3,500 opens. A failed reserve counts in
  `io_totals` by kind (`ring_lost_*`), which runs only on a failure. The
  counts ride the snapshot (`IoSnapshot.ring_lost`) and the report. No call's
  count rides a record: a lost close leaves its key in `io_stats`, which the
  collector reads. A lost open or first call can lose a file's name, which
  reads `fd=N`, so `opens + first_calls` bound those files. A lost fs event is
  lost, and `fs_events` says how many.
- **The map is read before the ring is drained**, so the drain delivers the
  open naming any key in the read. The drain has a 50ms budget. Until one
  catches up, a key the ring has not announced waits for the next read: named
  early, from its fd's link, it read `fd=N` for a file already closed.

Measured on daark (`bench/results/2026-11-14-aarch64-io-in-kernel-counts.txt`):
`sys_exit` went from 802–835ns a run to 83. A read/write loop keeps ~1.05M of
its 2.5M operations a second, against ~0.4M before. What is left is ~200ns a
traced call: the in-flight entry, the fd-table walk, the map update. Tracing
`close` costs ~150ns a close, and an open-heavy target does not move.

The selftest's io case churns 20,480 files, more than `io_stats`' 16,384 keys
(`bpf.IOStatsMax`, checked against the object at load), each written once and
closed at once, and grades that every write reached its file and that no call
went to the lost row. A close that keeps the key fails it (the map fills, 4,448
writes lost). So does one that deletes the key without the record (every closed
file's writes lost). The orderings a planted workload cannot force (a close
record after a map read of the same life, a second life of a key, a torn read,
a key read before its records) are pinned by `io_agg_linux_test.go`.

The `ioring` case shrinks both rings to one page
(`bpf.ShrinkIORingsForSelftest`). It writes 4,000 files from two threads per
CPU, then grades that:
- every write is counted, named or `fd=N`;
- no named file holds a write that is not its own;
- the `fd=N` writes are no more than the names the ring lost.

It then unlinks 500 files with the fs ring unread, and each must be a record
on the fs ring or a counted drop. With a reader running, CI's runners kept up
with one page and nothing was graded. That part is graded at the tracer,
because past the ring the collector's queue can shed fs events too. #272
counts those, and the `shed` case grades them.
With the counter removed, both checks fail: 2,469 `fd=N` writes against 0
counted, and 7 unlinks of 500 with 0 dropped.

### What a process read of its kubelet volumes (#245)

A ConfigMap or Secret updated in the cluster reaches a running pod's
volume, and nothing tells whether the process read it again. `ConfigReads`
says so, in pid mode, every second, from the io probe.

- **The volumes come from the target's mount table.** A mount whose path
  on the host is `…/pods/<uid>/volumes/kubernetes.io~{configmap,secret,
  projected}/<vol>` is one, and a `volume-subpaths` path, or a root below
  the volume's directory, is a sub-path mount. The host path comes from
  pid 1's table and ptop's: a ConfigMap's bind has the directory as its
  root, but a Secret is a tmpfs whose root is `/`, and only the host's
  table says where the kubelet mounted it. A mount whose own mount point
  is in the kubelet's tree is the kubelet's, not a consumer's: a target
  in the host's namespace would otherwise own every pod's Secrets. The
  table is read again every 10s for a volume mounted since.
- **The opens are io's open records, matched by path in userspace.** No
  new kernel code but a timestamp: an open record carries when the open
  returned, in the slot a gen has elsewhere. It is put on the wall clock
  against the two clocks read back to back. Against the record's own
  read time, the namer's readlink and fdinfo read fell in between, and an
  open after a rename was stamped up to 8ms before it. The other candidate, the
  file's mount id read in the kernel, would add a read to every open of
  every file for a question about a handful. The match costs 12-16ns
  per open outside every volume, with no allocation, and ~150-290ns for
  one inside (`BenchmarkConfigWatchOpened`, four volumes, arm64). A key
  is the path below the volume, the writer's `..data` or `..<timestamp>`
  dropped, so an open through the link and one through `..data` count as
  one key.
- **A replacement is seen by polling `..data`** (`configPoll`, 1s, at
  the end of an io window). A new target is a swap between two polls,
  so it has an interval, never an instant. Window ends are 500ms apart
  give or take the drain, so the poll runs when 750ms have passed.
  Against the full second, a window ending a little short of it waited
  for the next, and CI read an interval 1.5s wide.
- **Which payload an open got is told by its inode.** The atomic writer
  writes every key anew, so a key's inode changes with each payload. An
  open whose inode is the key's now read the current payload. Without an
  inode, the time decides, and an open inside the interval is
  `unspecified`. A key removed by an update has no current inode, so its
  fact goes by time.
- **The facts:** `reread_after_replacement`, `not_reread`,
  `not_opened_since` (the watch began at the attach; before it is
  unknown), `no_replacement_observed`. `never_opened` needs the exec and
  waits for #226. A sub-path mount is bound to one file and no update
  reaches it, so it is always `no_replacement_observed`, flagged.
- **Nothing reads a file's content.** The watch reads links, directory
  listings and inode numbers, through `/proc/<pid>/root`.
- **Bounded.** A volume's files are cut at the list cap, opened ones
  first, with `total_files` and `omitted_opens`. In pid mode a reading
  goes out with no volume too, which is a measurement. The report keeps
  the last reading (`config_reads`), retracted with io's eBPF lane.
- Node mode sees the swap itself, at its instant (`config_replaced`,
  `node.md`).

The selftest's `configread` case needs no Kubernetes. Under a scratch
kubelet root it writes a ConfigMap on the disk and a Secret on a tmpfs
in the atomic writer's layout. `testdata/configread.c` binds them into a
mount namespace of its own, with one key as a sub-path mount, and
detaches the Secret's tmpfs there. It plants opens through a key's link,
through `..data`, through the sub-path mount and outside every volume,
then an update: a new payload with a key added and one removed.
`other.conf` is opened just before the rename and `app.conf` just after,
both inside the poll's interval, where only the inode can tell them
apart. It grades the volumes found, every key's count, the interval
around the rename, at most 1.3s wide, the two opens beside it stamped
on either side of it, and each fact. The update is planted a quarter
second after a poll: planted as soon as a reading arrived, the other
watch's poll sometimes fell between the first open and the rename. A
second watch with its list cut at 2
must list the two latest opens, and those listed plus `omitted_opens`
must be the planted count. Then the Secret is renewed and not read
again. Its tmpfs is mounted `strictatime`, so a read of a key moves its
atime: the key nobody opens must keep its atime, old payload and new.
Last, a plain process in the host's mount namespace, which sees the
Secret's tmpfs at the kubelet's path, must read no volume.

On the arm64 dev host (7.3), 28 of 28 ten runs in a row, the interval
1.00s wide. Each rule undone fails its own check:
- the timestamped directory kept in the key: `other.conf` reads 0 opens;
- no host table: the Secret is not found;
- the time alone: both opens beside the rename read `unspecified`;
- no `..data` poll: no replacement, every fact `no_replacement_observed`;
- a removed key's inode kept: `gone.conf` reads `reread_after_replacement`;
- the kubelet's own mounts taken: the host process owns the Secret;
- the cut files' opens not counted: 3 + 0 for 6 planted;
- the watch reading a key's content: its atime moves, 2.6s and 3.0s;
- the record's read time as the clock pair: the open after the rename
  stamped before it, 3 runs in 10.
