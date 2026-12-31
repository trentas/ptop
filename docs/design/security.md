# Security, helpers and capabilities

## Security notes

- eBPF requires `CAP_BPF + CAP_PERFMON` (or root) to load *anything*, and two
  more capabilities to load *everything* — three where the kernel refuses the
  uprobe multi link without `CAP_SYS_ADMIN` (#218) — see "Five capabilities, not two"
  below. `bpf.GetCapStatus()` / `Diagnose()` produce a structured error before
  the TUI starts — never silently fall through to a non-functional state.
- In `--no-ebpf` mode, all collectors fall back to `/proc` — useful when
  granting caps isn't acceptable.
- Never `panic` in production paths — collectors log to stderr and continue.
- The binary is built with `CGO_ENABLED=0` — no dynamic linking, no surprise
  shared-library footprint.
- `--serve` is the privilege boundary: ptop holds `CAP_BPF`/`CAP_PERFMON` and
  publishes events; subscribers connect with none. The unix socket is created
  `0600` (owner-only) and removed on exit. For TCP, binding all interfaces
  (`0.0.0.0`/`::`) is refused — the stream exposes process internals, so bind
  loopback or a specific interface IP.
- Transport security of the stream (#95) lives in `internal/serve/tls.go`:
  `serverCredentials(addr, TLSOptions)` is the single policy gate, resolved
  **before** the listener is created so a bad certificate path fails before
  anything binds. A `tcp://` endpoint must carry TLS (`--serve-tls-cert` +
  `--serve-tls-key`, plus `--serve-tls-client-ca` for
  `RequireAndVerifyClientCert`) or an explicit `--serve-insecure`; a bare
  `tcp://` is refused at startup. Unix sockets take no TLS at all (the flags are
  refused there — file permissions are the boundary), and contradictory
  combinations fail fast rather than silently picking a winner. The material is
  loaded through `tlsReloader`, hooked in as `tls.Config.GetConfigForClient`, so
  a rotated certificate or client CA bundle is adopted on the next handshake
  (fingerprint = size + mtime; a failed reload keeps the last good config and
  warns). Note the trap it documents: a config returned by `GetConfigForClient`
  replaces the outer one wholesale, so it must carry `NextProtos: ["h2"]` or
  every gRPC client fails ALPN. Mind the naming:
  `--tls`/`--tls-bytes` capture the **target's** plaintext, `--serve-tls-*`
  encrypt **ptop's own** stream.
- TLS payload capture (`--tls`/`--tls-bytes`, #55) observes plaintext and is
  **off by default**. It attaches no uprobes unless `--tls` is passed, and emits
  payload bytes only with the additional `--tls-bytes N` (capped 4096/call) —
  never on by default, with a stderr warning when active. The captured plaintext
  rides the same `--serve`/`--export` surface, so the socket/file restrictions
  above are what keep it private. Resolve by symbol (version-drift safe); a Go or
  static target has no libssl, so capture is simply unavailable there.
- `--tls-classify` (#216) reads the same plaintext and ships only counts. The
  text is zeroed once classified, and three tests hold the wire and the Go
  type to carrying none of it. The ring's pages are not erased: a record
  stays there, in the kernel and mapped into ptop, until a later one
  overwrites it.

- `--enable db` (#213) reads the text of every statement a database server runs, and is **off by
  default**. ptop makes a template with no literal of it and clears the copy it read; the ring's
  pages keep it until a later record is over it, as above. `db.md` has how a literal is told where
  the quoting depends on the session. An agent cannot turn it on: the operator's flag does.

### What the programs may call is checked in the bytecode (#211)

A tracing program loaded with `CAP_SYS_ADMIN` can be a container escape
("Cross Container Attacks", USENIX Security '23): it can write another
process's memory, override a kernel function's return, signal whatever task
runs, or read any process's memory. The guard answers what ptop's programs do
from the compiled objects, not from the C, because a comment or a macro would
hide a call from a grep:

- **`internal/bpf/helpers.allow`** names every helper each object may call.
  `TestCompiledObjectsCallOnlyAllowedHelpers` reads the embedded objects and
  fails on a call the file does not list for that object, and on any kfunc.
  `bpf_probe_write_user`, `bpf_override_return` and `bpf_send_signal[_thread]`
  fail whatever the file says. `testdata/forbidden.bpf.o`, committed, calls
  the first, so the guard is seen to fail.
- **A read of user memory must come after the filter.** `UserReads` builds
  each program's control flow and proves that every path to
  `bpf_probe_read_user[_str]` calls `pid_is_target`'s helper, or takes the
  non-null branch of a lookup in a stash. A stash is a hash map whose every
  write is itself guarded that way: the io exits and the TLS return probe read
  through what their entries wrote. Stashes come out of a fixed point over the
  bytecode, never out of a declaration.
- **The compiler shares calls between paths.** `io`'s two in-flight maps are
  written by ONE `bpf_map_update_elem` that two paths reach with different
  maps in R1, so the map a call uses is followed back through every
  predecessor (`mapArgs`), and the call counts for each map it can be.
- **Node mode has no target, so its filter is the port** (`portFilterName`,
  #237): a hit in `node_dns_ports`, which the Go loader fills with 53. It counts
  as a stash only while no program writes it.
- **The programs that read are pinned** (`userReadPrograms`): the four lanes
  that copy a sampled stack (futex, heap, offcpu, security, #221), tlsverify's
  two (a library's setting, and the stack, #215), dns's two
  (a message's header and question, #237), nodedns's four (the same),
  resolver's two (the name and the list, #217), startup's two (a poll's one fd, the
  address a send names, #243), tlsmeta's exit (a handshake's records, #215), io's
  `handle_sys_exit`, syscalls' `handle_sys_exit` (a failed path call's path,
  #242), tls's four return probes (#216, #297), and cpuprof's
  `handle_cpu_sample` (the stack copy, #221).

Removing `is_tls_target()` from `uprobe_ssl_write`, or `is_io_target()` from
`fs_enter` (each a writer of the stash the exit reads through), fails
`TestUserReadsAreFiltered`. The proof says the filter runs before the read,
not that its answer is obeyed; the selftest's filter cases grade that. A map
the Go side writes is invisible to it, and a reading program with a
bpf-to-bpf call is refused rather than followed.

`make check-helpers` runs it over the host architecture's objects. The test
job covers amd64, and the arm64 selftest job runs the target. The release
publishes the file as `helpers-<version>.allow`, in `SHA256SUMS`.

### Five capabilities, not two

`setcap cap_bpf,cap_perfmon+ep` — what this repo taught for two years — loads
the eBPF lane and then runs about three quarters of the probe set. The missing
quarter is not a rounding error and it does not announce itself: the capture is
well-formed, the dropped axes publish as zeros, and zero is a measurement — it
says the process did not allocate (#117). `internal/bpf/capgates.go` is the
whole story; the short version is that three different mechanisms decide it,
and only the first looks like a capability question:

- **A uprobe** on the perf path is created through the dynamic `perf_uprobe`
  PMU in `perf_event_open(2)`, whose gate is `CAP_SYS_ADMIN`. **`CAP_PERFMON`
  does not satisfy it.** On a kernel that takes the uprobe multi link (#218,
  below), the uprobe probes do not take that path and need no
  `CAP_SYS_ADMIN`; elsewhere both heap lanes, TLS, gopause, jvmpause, resolver and tlsverify
  need it — and `heap` is the only axis carrying `func` and `file:line`.
- **A kprobe-type program** is loaded with the running kernel's version stamped
  into it, and cilium/ebpf reads that version out of the vDSO through
  `/proc/self/mem` (`internal/vdso.go` upstream). The collectors affected fail
  to **load**, before any attach is attempted — and that is `network` for
  its `SEC("kprobe/…")` (`memory` had one until #210), *plus* `heap` and `tls`, because
  `SEC("uprobe/…")` also loads as `BPF_PROG_TYPE_KPROBE`. Hence granting
  `CAP_SYS_ADMIN` alone recovers nothing: heap dies at load, never reaching the
  PMU it was missing.
- **A tracepoint** resolves its numeric event id from
  `<tracefs>/events/<group>/<name>/id`, so an unreadable tracefs takes out every
  tracepoint collector at once.
- **A BTF tracepoint** (`tp_btf`, network's error events, #210) loads as
  `BPF_PROG_TYPE_TRACING` against `btf_trace_<event>` in the kernel's BTF and
  attaches by `BPF_LINK_CREATE`: no event id from tracefs, no version read.
- **A perf_event program** (`cpuprof`, #125) does neither of those two reads. It
  loads as `BPF_PROG_TYPE_PERF_EVENT`, and cilium/ebpf stamps the kernel version
  only into a `Kprobe`-type program (`prog.go`), so `/proc/self/mem` is never
  opened; and `perf_event_open(PERF_TYPE_SOFTWARE)` resolves no event id, so
  tracefs is never read. Its gate is `CAP_PERFMON` for a CPU-wide event, which
  is fatal-tier and therefore always held. **Consequence worth knowing: on a
  host provisioned with the old `cap_bpf,cap_perfmon`, `cpuprof` is the only
  axis that still resolves code addresses** — `heap`, the other one carrying
  `func` and `file:line`, needs three more capabilities before it attaches at
  all. `TestOutlookPerfEventSamplerSurvivesTheOldSetcap` pins that, including
  the reason: adding a tracepoint or kprobe to `cpuprof.bpf.c` would move it
  under `CAP_DAC_READ_SEARCH` and take the property away. Its stack copy
  (#221) reads user memory with `bpf_probe_read_user`, which `CAP_PERFMON`
  covers, so it keeps the property.
- **A task iterator** (`waits`, #244; network's socket windows, #229) loads as `BPF_PROG_TYPE_TRACING`, which
  needs the kernel's BTF and neither read above. The collector also runs the
  threads tracer's tracepoints, which need tracefs. It reads the target's
  memory too: a ptrace attach, which Yama's `ptrace_scope=1` refuses for a
  process that is not ptop's descendant, its own user's included.
- **Any pid-mode collector** stats `/proc/<pid>/ns/pid` to resolve the target's
  namespace (`resolvePIDTarget`, `target.go`), which is a ptrace-mode read. For
  a target owned by another user that needs `CAP_SYS_PTRACE`, and it takes out
  *everything*, not just the two lanes that read the target's maps.

And the part that catches people: **the `setcap` is itself what breaks the
`/proc/self/mem` read and the tracefs read** (named rather than counted, since
a fourth mechanism has since been added above). The kernel sets `secureexec` — and with `fs.suid_dumpable=2`, marks the
process non-dumpable — whenever an `exec` gains credentials the parent did not
have. `task_dump_owner()` then hands that process's own `/proc/self/*` to root,
so ptop as uid 1000 can no longer read its own `/proc/self/mem` (mode 0600).
Add tracefs being `0700 root:root` and the mechanism recommended for *not*
needing root is the one that needs `CAP_DAC_READ_SEARCH` to undo itself.

Note the "whenever an exec gains credentials" precisely, because it is what
makes this reproduce or not: exec'd from an ordinary shell, ptop goes
non-dumpable and loses the read; exec'd from a parent that already holds the
same capabilities (`setpriv` without `--clear-caps`, a privileged launcher), it
gains nothing, stays dumpable, and the identical binary with the identical file
capabilities reads its own memory fine. `CapStatus.NonDumpable` reads
`PR_GET_DUMPABLE` rather than inferring from `FileCaps` for exactly that
reason, and `--caps` reports which of the two you are in.

Three rules follow, for anything added here:

- **Measure the read, don't infer it from cap bits.** `GetCapStatus` opens
  `/proc/self/mem` and stats tracefs rather than reasoning from `CapEff`,
  because AppArmor, mount options and file modes all get a vote and only the
  open consults all three. (Both were ruled out by measurement in the report:
  AppArmor logged no denial, and `perf_event_paranoid=2` gave the same error.)
- **An attach error must name the probable capability**, not just the target
  path. `uprobeAttachError` (`uprobe_caps.go`) is that for the uprobe lanes; a
  bare "operation not permitted" against a libc path reads as a problem with the
  *target*, which is the wrong place to look. The hint rides `ProbeStatus.Detail`
  onto the wire, so a downstream consumer gets it too.
- **A new attach mechanism needs a row in `ebpfCollectors`.** It is what decides
  which capability gates a collector, and `TestEBPFCollectorsMatchPrograms` reads
  the `.bpf.c` sources back to check the table — adding a `SEC("kprobe/…")` to an
  existing program silently moves that collector under `CAP_DAC_READ_SEARCH`,
  and nothing else would notice.

`ptop --caps` prints the resulting inventory: capabilities held, the reads as
measured now, and the per-collector verdict — with no pid and nothing attached,
so it answers on a host being provisioned. A run that starts with a partial set
also says so on stderr (`StartupAdvisory`), skipping whatever `--disable` or a
missing `--tls` already switched off, because a warning about something nobody
asked for is a warning nobody reads by the time it matters.

All four mechanisms were verified against a live 7.0.0 kernel (privileged
container, `setcap` at each of the three grants, running as uid 1000):
`cap_bpf,cap_perfmon` alone gives `memory`, `network`, `heap` and `tls`
(`memory` no longer, since #210 removed its kprobe)
`detecting kernel version: opening mem: open /proc/self/mem: permission denied`
and every tracepoint collector
`reading trace event ID …: permission denied`; adding `cap_sys_admin` on top of
that changes **nothing**; `cap_bpf,cap_perfmon,cap_sys_admin,cap_dac_read_search`
runs all twelve; and against a
root-owned target with everything but `cap_sys_ptrace`, nine of twelve fail
(`stat pid namespace of <pid>` for eight, `open /proc/<pid>/exe` for `heap`;
only `signals` and `lifecycle` survive, filtering on a global pid of their own)
while the same grant against a uid-matched target attaches all twelve. Two traps when reproducing this. A `setcap`
binary on a `nosuid` mount (systemd mounts `/tmp` that way, and so a Docker
bind of it) has its file capabilities **silently ignored** — `getcap` still
shows them. And exec'ing it from a still-privileged parent leaves it dumpable,
which hides the `/proc/self/mem` half entirely; put a plain binary in between
(`setpriv … timeout 5 ./ptop`) to get the real thing.

`CAP_SYS_ADMIN` is close to root, and in a container with `pid: host` it is
root. That is a real trade and the docs state it as one — the point is that
someone reading only this repo could not previously reach the working
configuration, or know it was needed.

### A uprobe without CAP_SYS_ADMIN: the multi link (#218)

The perf path's gate is kernel policy: `perf_uprobe_event_init()` went back to
`capable(CAP_SYS_ADMIN)` in 6.16. A `BPF_TRACE_UPROBE_MULTI` link (6.6+)
attaches through `bpf(BPF_LINK_CREATE)`, which checks no capability of its
own. `docs/uprobe-multi-caps.md` measured every kind of uprobe ptop attaches
that way on 7.0 and 7.3 without `CAP_SYS_ADMIN`, at the perf path's cost.

- **Every uprobe tries the multi link first** (`uprobeLinker`,
  `uprobe_attach.go`): heap's two lanes, tls, gopause, jvmpause, resolver,
  tlsverify and the trap calibration, which is on a process ptop runs from a
  memfd for it (#379). A site the link refuses is tried on the perf path, and
  once the perf path takes one, later sites skip the link. A site neither takes
  returns the perf error with the link's beside it.
- **A second copy of the programs.** The kernel refuses a program loaded for
  the multi link on a perf link, and the reverse. So the link runs a copy of the
  tracer's uprobe programs, loaded with `AttachTraceUprobeMulti` into a
  collection whose every map is the tracer's (`MapReplacements`). The loader's
  setup is done once and serves both.
- **Never from the version.** Upstream may gate the link too, for the reason it
  gated the PMU. ptop attaches only at function entries, kernel-managed returns
  and USDT sites, which is the safe side of that argument.
- **The probe set says which path** (`ProbeStatus.Attach`, `ProbeInfo.attach`):
  `uprobe_multi`, `perf_uprobe`, or both. It is not `source`, which is part of
  the comparison key. Both paths end in the same trap.
- **`--caps` measures it** (`probeUprobeMulti`): an empty program on a ptop
  function, attached from a thread with `CAP_SYS_ADMIN` cleared from its
  effective set. A root `--caps` then answers for a setcap'd ptop, not for
  root. The thread is never handed back: its goroutine exits locked. Where it
  attached, `CAP_SYS_ADMIN` gates nothing and the grant printed is four
  capabilities (`RecommendedSetcapUprobeMulti`).

The selftest's `uprobemulti` case attaches gopause to its own runtime four
ways, each from a thread of its own, and plants 10 forced GC cycles (20
pauses):
- with every capability: the multi link, 20;
- with `CAP_SYS_ADMIN` cleared: the multi link, 20;
- with the link off (`bpf.DisableUprobeMultiForSelftest`): the perf path, 20;
- with both: refused, `permission denied`, naming the link. This control
  shows the cleared capability is what the perf path needs.

The `heap`, `goalloc` and `jvmpause` cases check their probe took the link
(`checkAttachPath`), so a lane that fell back would not pass as root and fail
without the capability. End to end on 7.3, as uid 1000, setcap'd with the four:
heap (libc and Go) and gopause run on the link, where `main` failed all three
with `permission denied`.

See [`SECURITY.md`](../../SECURITY.md) for vulnerability reporting.
