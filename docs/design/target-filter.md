# Target filter: pid, cgroup, tree

## Target filter (PID namespaces and cgroups)

One probe does not take its target from this alone: `db` on a PostgreSQL postmaster is about its
children (`child_of_target`, `db.md`).

Every eBPF program filters through one shared helper, `pid_is_target()` in
`programs/target.bpf.h`, reading a `struct target_filter` the Go loader wrote
(`bpf/target.go`). It supports three ways of naming a target — `bpf.Target`,
built with `TargetPID()`, `TargetCgroup()` or `TargetTree()`
(`bpf/target_spec.go`):

**PID mode** resolves pids inside the target's PID namespace via
`bpf_get_ns_current_pid_tgid()` (dev+inode of `/proc/<pid>/ns/pid`). This is
required because `bpf_get_current_pid_tgid()` returns root-namespace pids —
wrong when ptop runs inside a nested namespace (WSL2, Docker, LXC). Never
filter with the bare `bpf_get_current_pid_tgid()` again.

**The helper is not a projection (#197).** It answers only when the current
task's own pid namespace is the one named by dev+inode, with the task's pid
*there*, and fails for every other task. So the filter compares with the
target's pid inside its own namespace — the last entry of `NSpid` in
`/proc/<pid>/status` (`NSpidChain`, `internal/bpf/nspid.go`) — not with `--pid`.
The two coincide when ptop shares the namespace, which is every layout this was
written and tested on. From an ancestor namespace they do not: a profiler that
runs ptop in a container with `pid: host` against containerized services saw
`/proc` show a target as 1452007 while its own namespace calls
it 1. The filter compared with 1452007, matched nothing, and every eBPF probe
reported `active` and read zero — CPU 0 in every bucket, no syscalls, network
rows only from the /proc seed at 0 bytes. It surfaced the day the host granted
ptrace read on the targets: before, `/proc/<pid>/ns/pid` was refused and the
probes said `failed`, which was honest; the grant turned that into a silent
zero. A status without NSpid now fails the resolution instead of loading a
filter that matches nothing.

The tids the programs key things by are therefore the target's, and only the
threads collector joins them with `/proc/<pid>/task`, which numbers them in
ptop's namespace: it translates each tid through its own `NSpid` (once per
thread, cached) when the target is nested, and not at all otherwise.

**Cgroup mode** (#94) targets a whole subtree with
`bpf_current_task_under_cgroup()`: the kernel answers whether the current task
is inside the target cgroup's subtree, forks included, so no pid needs to be
known in advance. The target cgroup sits in `ptop_target_cgroup`, a one-slot
`CGROUP_ARRAY` that `target.bpf.h` declares in every program. The Go side
resolves a path or container id to the cgroup's directory, opens it, and checks
the inode is still the one it resolved before the fd goes in the map
(`writeTargetCgroup`). It refuses the root of the hierarchy it sees, since on a
host that would trace every process. Cgroup v2 only: the helper checks the
default hierarchy.

**Tree mode** (#226) targets a command's tree where ptop may not make it a
cgroup: `target.bpf.h`'s `ptop_tree`, a hash of global pids the lifecycle
program keeps, which the loader puts in place of each object's own
(`newTargetCollection`). See "A command's tree" above. Its pids are root
namespace ones, as in cgroup mode.

**No depth may cross a cgroup namespace (#193).** The filter used to be
`bpf_get_current_ancestor_cgroup_id(level) == id`, with the level counted below
the cgroup2 mount. Inside a cgroup namespace, a container, the mount's root is
the namespace's root, and the helper counts from the host's. The level came out
short, the helper named an ancestor, and every axis read zero with every probe
`active`. OrbStack nests even `--cgroupns=host`, so `--cgroup` read 0 there
against millions by `--pid`. Nothing visible from inside the namespace gives
its root's depth (`/proc/self/cgroup` and mountinfo are both relative to it).
The cgroup array hands the kernel the cgroup itself, so there is no depth to
get wrong. The level survives only to refuse the root.

Two caveats worth knowing before extending this:

- **The uprobe collectors are pid-bound.** `heap` (#53), `tls` (#55) and
  `resolver` (#217) and `tlsverify` (#215) attach to a libc/libssl mapped into one process (`resolveLibc`, `resolveLibSSL`,
  `link.UprobeOptions{PID: pid}`), so they take a pid, not a `Target`, and have
  no cgroup-wide equivalent.
- **Cgroup-mode pids are root-namespace pids.** A subtree can span pid
  namespaces, so there is no single namespace to project into; `pid_target_ns()`
  fills `out` from `bpf_get_current_pid_tgid()` in that mode.

Verify both modes with `make ebpf-selftest` → `sudo ./bin/ebpf-selftest -run
filter,cgroupns,pidns`. `filter` runs one workload and checks the pid filter and the
cgroup filter against it. Its cgroup half reports SKIP where there is no
subtree to target — a cgroup v1 host, or a cgroup namespace that shows `/` as
its own root. `cgroupns` builds the nesting CI's runners lack: a child born in
a fresh cgroup (`CLONE_INTO_CGROUP`) with a cgroup and a mount namespace of its
own, which mounts cgroup2, moves one cgroup down, and must count its own 2,000
`getppid` calls through `--cgroup /inner`. The old filter read 0 there. `pidns`
builds the other nesting: a child that is pid 1 of a fresh pid namespace
(`CLONE_NEWPID`), named by its outer pid, plants 2,000 `getppid` calls, a 300ms
burn timed by its own thread clock and 5ms naps in a loop; the syscall count,
the on-CPU counter and the threads collector's switches must each find them.
Before #197 all three read 0; with the filter fixed and the tids untranslated,
the threads still did. The rest of the suite is described under "The selftest
grades, CI runs it" below.

### A filter that matches nothing says so (#199)

#193 and #197 were one failure twice: the filter loaded, matched nothing, and
every probe behind it reported `active` beside an axis of zeros. A zero is a
measurement, and the probe states are what a consumer checks, so the capture
said a busy process did nothing. Fixing each layout does not stop the next one,
so the filter is graded while the capture runs (`FilterCheckCollector`,
`pkg/collector/filtercheck.go`):

- **The witness is the filter itself.** `cpu.bpf.c` writes `cpu_target_tids`
  only when `pid_is_target()` says yes for the task being switched out, and
  `threads.bpf.c` writes `root2ns` the same way. Neither is pruned, so an
  empty map means the filter has not matched once since the attach
  (`FilterMatched`). The cpu probe is the witness, threads when cpu is not on
  eBPF. With neither there is no check.
- **The evidence is outside it:** the target's context switches,
  `voluntary_ctxt_switches + nonvoluntary_ctxt_switches` per thread, from
  `/proc/<pid>/task/*/status`, or from the threads the subtree's
  `cgroup.threads` files list. Every switch counted is a `sched_switch` with
  that thread as prev, which is where the witness runs.
- **The rule:** a match settles it; 20 switches since the attach with an empty
  witness fails it; anything else concludes nothing. One verdict, then the check
  stops.
- **Switches, not CPU time.** The issue proposed comparing CPU time, and that
  fails a working capture: the CPU axis cannot count a thread before it has seen
  it switch out once, so a poller pinned to an isolated core is CPU `/proc`
  counts and the probe never can. On switches it is no evidence either way,
  and so is an idle target. It never fails.
- **Withheld, not stopped.** Most collectors' `Stop` races their own loop and
  is not idempotent. So `failFilter` marks the Set, and the bus drops whatever
  a probe behind the filter publishes (`heldBack`, a `withholder`).
  `Set.Collectors()` returns those wrapped, so nothing may type-assert a
  concrete collector out of that list. The
  exception is heap, whose uprobe traps cost the target whatever the filter
  says. It is stopped the way `--overhead-budget` stops it, after `CostCollector`
  forgets it. io stays `active` on `/proc` when iowait or throughput runs, with
  the reason as its caveat.
- **Everyone is told, with both numbers.** Each probe behind the filter
  transitions to `failed` (`probeLog.transition`), a `ProbeChange` per probe
  reaches the stream, the hub's handshake and stderr (the repeated reason is
  printed once), and the TUI, whose panels then say why. The detail starts
  with `collector.FilterBlindPrefix`, so the TUI says `failed:`, not `failed to
  attach:`.
- **The report retracts.** A probe that FAILED mid-window, or left its eBPF
  lane, takes its section with it (`Builder.retract`): what it read before the
  change was the filter's silence. A probe detached by its budget keeps its
  section. A value sent before the flag was set can arrive after the change, so
  the builder drops those as well.

The selftest's `unmatched` case misdirects the filter on purpose
(`bpf.MisdirectFiltersForSelftest`), so it plants the bug and not a fake of it.
The pid filter compares with a pid past pid_max's ceiling, so it cannot land
on another process. The cgroup filter names an empty decoy.
- A child napping 2ms at a time must have every eBPF probe behind the filter
  fail within 3s, with the numbers in the detail and io on `/proc`. Signals and
  lifecycle stay active, nothing withheld reaches the bus after the change, and
  a `--for` report has no cpu, syscalls or threads section.
- `sleep 600` under the same misdirected filter must fail nothing.
- The napper under its real filter, pid and cgroup, must fail nothing.

Measured on OrbStack 7.2 (arm64): the napper made 973 switches by the first
reading, 1s in, and the idle target made 0 in the window. Three controls each
fail their own checks: no check (3), a witness ignored (2, the real-filter
controls), nothing withheld (1).
