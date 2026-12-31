# Kernels, toolchain, attach points and layouts

## Stack

| Layer  | Technology | Reason |
|--------|-----------|--------|
| TUI    | [Bubbletea](https://github.com/charmbracelet/bubbletea) + [Lipgloss](https://github.com/charmbracelet/lipgloss) | Mature, composable, mouse support |
| eBPF   | [cilium/ebpf](https://github.com/cilium/ebpf) | Pure-Go, no libbpf.so needed at runtime |
| Build  | Go (the version in `go.mod`), clang, libbpf-dev (build only) | Single static binary on Linux (`CGO_ENABLED=0`) |
| eBPF C | clang `-target bpf` → `.bpf.o` → `go:embed` | See `Makefile` |
| macOS  | libproc + Mach via cgo (darwin-only build tag) | The only public path for per-process info on macOS |
| MCP    | [modelcontextprotocol/go-sdk](https://github.com/modelcontextprotocol/go-sdk) | The official SDK; the protocol revises too often to own (#187) |

> Don't introduce a CLI framework — `flag` is sufficient.
> Don't add a logging library — `fmt.Fprintln(os.Stderr, ...)` is enough.
> CGo is gated to `//go:build darwin` for libproc/Mach. The Linux binary
> stays `CGO_ENABLED=0` and statically linked; do not pull cgo into any
> file that compiles on linux.
> Keep cilium/ebpf at v0.14.0 or later. Before it, the ring reader read a
> record's header with a plain load, and on arm64 a later load can complete
> before an earlier plain one: the reader could return a record next to data
> the program had not finished writing (cilium/ebpf#1375). Every ring ptop
> reads was exposed. The io case's churn of 20,480 opens (#181) found it: an
> open's path cut to `/tmp/pto` plus an older record's timestamp, or empty.
>
> Keep it at v0.22.0 or later, too. Kernel 7.1 extended the BTF header from
> 24 to 32 bytes with a layout section, and earlier versions refuse any
> non-zero header byte past 24 ("header padding: encountered non-zero byte").
> On those kernels the kernel's BTF failed to load, so every CO-RE program
> (syscalls, io, network) failed with it (#208). `TestBTFHeaderParses`
> guards it.
>
> Since 7.4 it has to be newer than v0.22.0: `go.mod` pins a commit of its
> main branch (f09cbc10) until a release carries it. 7.4 puts the BTF of
> inlined call sites in `/sys/kernel/btf/vmlinux.extra`, v0.22.0 takes that
> for a module and refuses its name, and every CO-RE program fails to load:
> syscalls, io, network, offcpu, waits, lifecycle and tls. Move to the release
> when there is one.
>
> Compile the programs with `-mcpu=v2`, which the Makefile pins, and add with
> `ATOMIC_ADD` when the value can be a negation or a constant. Before 5.12 an
> atomic that returns the old value fails its whole object, and clang emits
> one by default from LLVM 20, and at any level for a subtraction or an OR it
> made out of an addition. `TestObjectsUseNoFetchingAtomics` reads the
> bytecode for it.

---


### A hash row is not read as it is deleted before 5.14

`BPF_MAP_LOOKUP_AND_DELETE_ELEM` is of queues and stacks alone until 5.14, and answers
"not supported" for a hash map. Node mode ignored it: on 5.10 a row it had read stayed, and
was filed again by each reading. One refused connection was 4 after 4 seconds, and the disk
writes, the failed syscalls and the dropped packets are read the same way. `takeElem` reads
and then deletes there. The kernel matrix has node mode count one refused connection over
several readings.

### A probe that attached can still miss calls (#210)

`active` said a probe attached, and a kprobe attaches in cases where it sees
only part of what it counts. DepSurf (EuroSys '25) measured kernel builds:
11% of functions are inlined at some call sites and not at others, 12% have
compiler clones (`.isra.N`, `.constprop.N`, `.part.N`), and 6% changed their
signature between versions. An inlined call site and a clone's callers never
reach a kprobe on the plain symbol, and a changed signature makes it read the
wrong register. Each read `active`, and the missed calls read as calls the
target did not make.

- **The hooks went first.**
  - `memory`'s kprobe on `handle_mm_fault` was removed. Nothing had read it
    since #205, and its type alone made the probe read `/proc/self/mem` to load.
  - The network error events moved from kprobes on `tcp_reset` and
    `tcp_retransmit_skb` to the kernel's own events, `tcp:tcp_receive_reset`
    and `tcp:tcp_retransmit_skb`, as BTF tracepoints (`tp_btf`). A tracepoint
    is in the code wherever the compiler put it. #236 then moved refusals and
    resets to the CLOSE transition, which the probe always hooks.
  - The byte lane before 6.4 (`tcp_sendmsg`, `tcp_cleanup_rbuf`) is the only
    kprobe left.
- **Each point is checked against the running kernel before it attaches**
  (`attachcheck.go`, the `attachPoints` table):
  - signature: the function's `FUNC` in the kernel's BTF, or the event's
    `btf_trace_<event>` prototype, against the arguments its program reads. A
    mismatch refuses the point;
  - clones, from `/proc/kallsyms` (its names are readable unprivileged): named,
    and a gap;
  - in BTF and not in kallsyms: inlined at every call site, so refused, saying
    that;
  - inlined at some call sites: no host without the kernel's DWARF can rule it
    out, so every kprobe that attaches is a gap.
- **A gap makes the probe `partial`** (`ProbePartial`, `PROBE_STATE_PARTIAL`
  = 5), with the gaps in its detail ahead of any caveat. A collector reports
  them through `CoverageGaps()`. `partial` is running: `Running()` is active or
  partial, and every question of whether a probe runs (the report's sections,
  the filter check, `ProbesActive`, the TUI) asks that. A consumer that treats
  only `active` as full coverage is right to.
- **A refused point is never `partial`.** One the probe needs (a byte-lane
  kprobe) fails the probe. One it can do without (an error event) is left out
  of the load and is a gap. A `tp_btf` program whose event is missing would
  fail the whole collection, so it is deleted from the spec first.
- **The `err` argument.** 7.3's `tcp_retransmit_skb` event carries the
  retransmit's result and fires for a failed one too. `retransmit_has_err`, a
  load-time constant set from the prototype, counts only a success, which is
  what the event fired for before it had the argument. On a kernel without it
  the verifier never sees the read of `ctx[2]`.
- **`--caps` says it before a target exists** (`MeasureAttachPoints`,
  `GetCapStatusWithAttachPoints`):
  - the text has an "attach points on this kernel" section;
  - `--caps=json` (`capjson.go`) carries it for a preflight script:
    `collectors[].partial` and `gaps`, and `attach_points[].verdict` (`whole`,
    `partial`, `refused`). The JSON is a contract, and its fields only grow;
  - the MCP `caps` tool returns the same text.
- **A new kprobe or `tp_btf` program needs a row in `attachPoints`.**
  `TestAttachPointsMatchPrograms` reads the `.bpf.c` sources back, as
  `TestEBPFCollectorsMatchPrograms` does for the capability table.
- **A kernel before 5.13 or so attaches a fentry or fexit program once.** Taken off by
  node mode's budget, it answers `ENOENT` from then on. That was read on 5.10, where
  the DNS lane never came back, nor would have what is watched after it. Such a program
  is loaded again, on the same maps (`attachTracing` in `tracing.go`).

What it cannot say: a kprobe that attaches is `partial` whether or not
anything was inlined, since only DWARF can rule that out. A tracepoint's
record is checked too, below.

`attachcheck_test.go` builds a kernel's BTF by hand for each shape: a
matching prototype, an argument moved or gone, two prototypes under one name,
no prototype, no event, the optional `err`. It also feeds kallsyms listings
with clones, `.cold` parts and module symbols. The selftest's `neterrors` case
plants:
- connects to a port nobody listens on;
- connections a peer in another process resets with `SO_LINGER` 0;
- connects to a peer whose accept queue is full, which drops each SYN.

It grades the counts at the tracer against what the target's own sockets saw:
`ECONNREFUSED`, `ECONNRESET`, and `tcpi_total_retrans` from each socket. Its
controls are another process's refused connects to the same port and the
peer's own SYN retransmits, neither of which may be counted. It also checks
that `--caps` predicted what the tracer attached, and that the probe is
`active` where every point is a tracepoint that attached.

On the arm64 dev host (7.3) it read:
- 6 refusals for 6, with the other process's 6 left out;
- 5 resets for 5, one per 4-tuple;
- 8 SYN retransmits against a `tcpi_total_retrans` of 8, each socket's own
  count matching, and nothing else counted;
- the probe `active`.

With the kprobe byte lane forced
(`-X github.com/trentas/ptop/internal/bpf.forceNetKprobeLane=1`), it read the
same counts and the probe `partial`, naming the lane. Neither old function
has a clone on that kernel, nor is either missing from kallsyms. So this host
cannot show what the kprobes lost, and the counts do not tell the tracepoints
from them. What only the change passes is the state and `--caps`.

### A tracepoint's record can move too (#210)

A tracepoint program reads the event's record at offsets fixed when it was
compiled. The checks above compare prototypes, and a record has none: its
layout is the event's definition. DepSurf found 16% of tracepoints changed
between LTS versions, and one of ptop's had.

- **`sched:sched_process_fork` moved in 6.16.**
  - Until 6.15 its comms were `char[16]` and `child_pid` sat at offset 44.
    6.16 made the comms `__data_loc`, and `child_pid` moved to 20.
  - `proc.bpf.c` read it at 20, under a comment calling the layout stable.
    On every kernel before 6.16 (Ubuntu 22.04 and 24.04, Debian 12, RHEL 9),
    a fork's child pid was bytes 12–15 of the parent's comm, usually 0.
  - So no forked child was tracked: its exec, its exit and its OOM kill went
    unseen, with the probe `active`.
  - It reads `child_pid` through CO-RE now
    (`trace_event_raw_sched_process_fork___ptop`).
  - Found by reading `include/trace/events/` at each tag from 5.4 to 7.0.
    Within 5.8+ no other field ptop reads moved. `sched_wakeup`'s
    `target_cpu` sat at 36 before 5.14, and no program reads it.
    `inet_sock_set_state`'s `protocol` was a `__u8` before 5.8.
- **Every tracepoint program is checked before it loads** (`tplayout.go`).
  - Its context struct is in the object's BTF, member by member.
  - Each named member is compared with the field of that name in
    `<tracefs>/events/<group>/<event>/format`: same offset, same size.
  - A member the program does not read is named as padding, so a kernel that
    moved only that field refuses nothing. offcpu reads only `sched_switch`'s
    `prev_state`, so `prev_pid` moving refuses cpu and threads, not offcpu.
  - A leading `_` marks padding (the common header). A trailing `_` is the
    kernel's name where C reserves it (`errno_`).
  - A CO-RE context (`name___flavor`) is relocated by the loader instead, and
    a member the kernel lacks fails the load.
- **Every loader parses its object through `loadCollectionSpec`**
  (`TestObjectsAreLoadedThroughTheLayoutCheck`). A refusal fails the probe,
  naming the field and both offsets. Three places run without the event:
  - lifecycle's five events. Each one missing is a gap, so the probe is
    `partial`; before, it was a caveat on `active`;
  - security's SELinux event;
  - network's byte tracepoints, whose kprobes take over.
- **Named means read, checked in the bytecode** (`ctxReads`, test-only).
  - The walk follows the context pointer from R1 along every path: moves,
    constant and computed adds, stack spills and fills. A load from it is a
    read, and so is a pointer past its start handed to a helper.
  - Where two paths meet, a register the context reaches on only one of them
    is unknown, and a read through it fails the test.
  - `TestTracepointReadsAreChecked` holds every read to a named member or a
    CO-RE relocation. Without it, a read through a cast, a raw offset or a
    member named as padding would go unchecked.
  - `TestEveryNamedMemberIsRead` holds every named member to a read. Without
    it, a member nothing reads refuses a program where only it moved.
  - The first walk was linear, and missed `network`'s IPv6 address reads.
    clang reused R1 on the IPv4 path laid out first, and the IPv6 path is
    reached by a jump with R1 still the context.
- **The format file sits beside the event's id**, which the attach reads, so
  the check can read it wherever a tracepoint can attach. An unprivileged
  `--caps` cannot, and says the layouts were not checked. The tracepoint
  collectors are blocked there anyway.
- **`--caps` lists the tracepoints.** The text prints the ones that match as
  one line, and each refused, relocated or absent one on its own line. The
  JSON has `kind: tracepoint`, `relocated`, `absent` and
  `tracepoint_layouts_error`.

What it cannot say: a field that keeps its name, offset and size and changes
meaning passes. The check compares layouts, not semantics.

The selftest's `tplayout` case:
- grades every program's layout against this kernel;
- grades the format reader against the kernel's BTF, field by field, for
  each event the BTF records under its own name;
- forks five children and checks that the fork program named each by its pid;
- plants a field elsewhere (`bpf.MislayTracepointForSelftest`):
  - `sched_switch`'s `prev_pid` must fail the cpu probe, naming both offsets;
  - `sock_send_length`'s `ret` must move network's bytes to its kprobes,
    `partial`;
  - `mark_victim`'s `pid` must leave lifecycle `partial`.

  `--caps` must predict each, and each control must pass.

### Against kernels no host here runs (#210)

Every check above judges the kernel it runs on, and CI runs two. DepSurf
(EuroSys '25) published what its study read from 25 kernel builds: each
tracepoint's record and prototype, each function's BTF prototype, and from
DWARF whether a function was inlined at any call site.

- **An excerpt is committed** (`internal/bpf/testdata/depsurf`): the records
  of every event and kprobe target ptop's programs hook, for the amd64
  builds of 5.8 to 6.8 (Ubuntu), at a pinned commit. `make depsurf`
  re-fetches it, and is needed after a new `SEC("tracepoint/…")`,
  `SEC("tp_btf/…")` or `SEC("kprobe/…")`; the test names what is missing.
- **`TestAttachPointsAcrossDepSurfKernels` rebuilds each kernel** as the
  checks see one: a BTF from the records, a kallsyms from the symbols, a
  format per event. Then it runs `--caps`'s own judgement over it
  (`kernelView.outlook`). The dataset names a typedef without its
  definition, so typedefs resolve through the host's BTF: the C ABI's, the
  same on every 64-bit kernel.
- **The verdicts are pinned** in `verdicts.txt`, so a change to a program,
  to the checks or to the pin shows in review as a verdict that changed on a
  named kernel. `-update` rewrites it.
- **It replays the old programs on the kernels they would have met:**
  - the fork program before #210 is refused on all 8, child_pid at 44;
  - a `sched_wakeup` record naming `target_cpu` is refused on 5.8, 5.11 and
    5.13, where it sat at 36. `success` left in 5.14.
- **What it found:** on all 8, every tracepoint program is whole and
  network's two kprobes are inlined at no call site, with no clone. The
  runtime cannot know that, so it still calls every kprobe a gap.
- **What it cannot say:** the dataset ends at 6.8 and has no arm64 build
  past 5.4, and its records are Ubuntu's configuration.

### Every collector, on kernels that are booted (#219)

DepSurf's records say what a kernel looked like. They cannot say that a program
loads on it. `cmd/kernelmatrix` boots each pinned kernel (5.10 to 7.4, amd64
and arm64), attaches each collector alone, and waits for one event its target
plants. The result is committed: `docs/kernel-matrix.json`, and the page it
renders to.

- **A row is what a consumer would get:** the state, source, attach path and
  detail of the probe set, then whether the planted event was read. `active`
  with no event is its own verdict. A load that failed and an attach that
  failed are both `failed`, and the detail says which.
- **The gate is a byte comparison** (`-merge … -check`). A cell that changed is
  a diff in a pull request, for better or worse. When the change is meant,
  commit the `kernel-matrix` artifact the failed job uploaded. Nobody can
  generate it alone: it needs both architectures.
- **A kernel that did not boot fails the merge.** It never leaves the table.
- **The kernels are cilium/ebpf's own CI images** (`ghcr.io/cilium/ci-kernels`),
  pinned by digest in `kernels.json`. Moving a pin moves the matrix in the same
  commit. `mainline` is a tag that moves: it runs as a canary, never blocks, and
  is not in the committed file.
- **Plain QEMU, with the host's root over 9p,** and the tool as pid 1. vimto and
  vmtest want KVM or an image of their own, and GitHub's arm64 runners have no
  `/dev/kvm`. There the kernels run emulated, on arm64, in about 90s a pair.
  The host's root is what gives the C, TLS and JVM targets their libraries.
- **The cell runs in a process pid 1 starts after the mounts.** cilium/ebpf's
  rlimit package reads `/proc` in its `init()`, and keeps the error.
- **A new collector needs a row** (`probeCases`), or a reason not to have one:
  `TestEveryCollectorHasARow`.
- **A row that missed its event is measured twice** (`secondLook`), on a new
  target and with a new attach.
  - On the emulated arm64 machines about one attach in a hundred leaves
    `raw_syscalls` silent for the whole machine: a new process is not seen
    either, while the same filter matches at `sched_switch`. It lasts until
    every probe on the tracepoint detaches.
  - It failed the gate on one row, on 5.10 and on 6.18, in two runs that
    changed nothing there. A probe that is blind on a kernel misses twice.
- **The VM's init is told it is one** (`KERNELMATRIX_INIT` on the kernel's
  command line), and refuses where `/proc` is a mount already. Being pid 1 was
  the first test. The node row starts its container as pid 1 of a pid
  namespace, and on a host that process mounted a proc over the host's.
- **What it cannot say:** these are upstream builds, not a distribution's.
  `sudo bin/kernelmatrix -cell out.json -only <row>` measures the kernel it
  runs on, and no GKE, EKS, Bottlerocket or Ubuntu node has been recorded yet.
  One event is not accuracy: that is the selftest's, on the runners' kernels.

What it found the day it first ran, each on a kernel no host here ran:
- 7.4 loaded no CO-RE program, and 5.10 neither heap (libc) nor io (see the
  notes on cilium/ebpf and `-mcpu` at the top);
- offcpu and waits said `failed` before 5.15, where they are `unsupported`;
- before 5.14, arm64's frame-pointer walk refuses Go's frames, which are 8-byte
  aligned. futex and the Go heap lane name no call site there.


## Build tags

- `//go:build linux && ebpf` — real eBPF code (loader + program objects)
- `//go:build !linux || !ebpf` — stubs that fail `Start` cleanly

This split lets the project `go vet` and `go test` on any host without the
eBPF toolchain. The `bpf.Available` const reflects which lane was compiled.

### The compiled objects are per target architecture (#123)

BPF **bytecode** is portable. The `pt_regs` offsets `bpf_tracing.h` bakes into
it through `PT_REGS_PARM*` / `PT_REGS_RC` are not. An object compiled with
`-D__TARGET_ARCH_x86` and loaded on arm64 reads every uprobe argument and
return value from the wrong register — and does it **silently**: the program
loads, verifies, attaches, and reports `active`. Every published arm64 binary
carried x86-built objects until the release was split, because the release
compiled them once on an x86 runner and embedded that one set in both binaries.

So:

- `make gen` takes **`GOARCH`** (defaulting to the host) and writes to
  `internal/bpf/programs/obj/$(GOARCH)/`. Build on a host of that architecture:
  the `asm/` headers have to match the macro, and a mismatch is a *compile*
  error — which is the only thing standing between this and another silent
  wrong answer.
- `internal/bpf/objects_{amd64,arm64}.go` embed their own architecture's
  objects behind an arch build tag, so both sets coexist in the tree and
  `go build` picks by `GOARCH`. That is what lets goreleaser build both
  architectures from one checkout without swapping files between them.
  `objects_other.go` declares the same vars as nil for any other architecture:
  a missing object fails at `Start`, where a wrong-architecture one would not
  fail at all.
- `objects_test.go` holds the three places in sync — the `.bpf.c` sources and
  the two embed files — because updating one and not the others yields a binary
  that compiles for the author's architecture and silently carries fewer probes
  on the other.

The general rule this is an instance of: **a build input derived from the build
host is a bug whenever the artifact runs somewhere else.** `uname -m` was that
input here.
