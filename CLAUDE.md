# ptop — implementation guide

Interactive TUI for deep inspection of processes. Linux is the rich target
(eBPF + /proc); macOS is a Tier 1 port via libproc + Mach with fewer features
(`*_darwin.go` under `pkg/collector/`, issue #22).

If something here drifts from reality, the code wins. Update this file.

**Keep this file short.** It is loaded into every agent session. It holds rules
and an index. Why a rule exists, what was measured, what a selftest case plants
and what a collector cannot say go in `docs/design/`. A new axis adds at most a
line or two here.

## Design docs: read the one for the area before changing it

They record traps already hit, with the measurements. Many obvious
simplifications were tried and gave silently wrong numbers.

| Area | `docs/design/` |
|---|---|
| Every file in the tree, one line each | `structure.md` |
| Emitted types, collector contract, source priority, queues and shedding | `pipeline.md` |
| CPU axis, CPU per enforcement period, CPU sites, stack copies and unwinding | `cpu-and-stacks.md` |
| Heap lanes, uprobe cost, `--overhead-budget` | `heap-and-cost.md` |
| Syscall names, restarts, failures; futex counting; row creation races | `syscalls.md` |
| Threads, off-CPU, `waits` (hangs, deadlocks, pending sockets) | `threads-and-waits.md` |
| io probe, file naming, `configread` | `io.md` |
| Socket ownership, origin, failures, peers, databases, zero windows, dropped packets | `network.md` |
| The statements a database server runs (`--enable db`) | `db.md` |
| `dns`, `resolver`, the names of connections | `dns-and-names.md` |
| `--tls-classify`, `tlsmeta`, `tlsverify` | `tls.md` |
| Exits, signals, grace window, OOM | `lifecycle.md` |
| Go and JVM pauses | `runtime-pauses.md` |
| Host pace | `host.md` |
| Loaded modules, symbolization, debuginfod, image cache | `symbols-and-modules.md` |
| `--for` reports, `--mcp`, `-- <command>`, startup | `capture.md` |
| `--node`: ring, budget, failures, triggers, DNS | `node.md` |
| Pid, cgroup and tree targeting; a filter that matches nothing | `target-filter.md` |
| Kernel and toolchain constraints, attach checks, kernel matrix, per-arch objects | `kernel-compat.md` |
| Flags, `--serve`, stack ids on the wire | `cli-and-serve.md` |
| Capabilities, helper allowlist, uprobe multi link, stream security | `security.md` |
| How the selftest grades, and its traps | `selftest.md` |
| TUI conventions and the mockup | `tui.md` |

Also: `docs/unwinding.md`, `docs/uprobe-multi-caps.md`, `docs/caps-json.md`,
and `docs/kernel-matrix.md` (generated, never edited).

## Stack

Go (version in `go.mod`), Bubbletea + Lipgloss, cilium/ebpf, clang
`-target bpf` → `.bpf.o` → `go:embed`, the official MCP go-sdk.

- No CLI framework (`flag` is enough) and no logging library
  (`fmt.Fprintln(os.Stderr, …)`).
- The Linux binary is static, `CGO_ENABLED=0`. cgo only behind
  `//go:build darwin`.
- cilium/ebpf is pinned to a commit after v0.22.0, which kernel 7.4 needs. Move
  to a release only when one carries it; never go back.
- BPF programs compile with `-mcpu=v2`. Use `ATOMIC_ADD` when the value can be
  a negation or a constant.

## Layout

- `cmd/ptop` entrypoint; `cmd/ebpfselftest` the root-only graded suite;
  `cmd/kernelmatrix` every collector on every pinned kernel.
- `internal/bpf` loaders and `programs/*.bpf.c`; `internal/tui` flat
  `view_*.go`; `internal/serve` gRPC, hub, sinks, capture, command;
  `internal/report`, `internal/mcp`, `internal/node`.
- `pkg/collector` (types in `types.go`), `pkg/symbol` and `pkg/streampb` are
  **public API**: keep emitted types deliberate. The TUI only consumes
  `collector`, never the reverse.
- `proto/` is the wire schema. Regenerate with `make proto`; never edit
  `*.pb.go` or `*_gen.go`.

## Commands

```
make gen              compile the BPF objects for the host arch
make ebpf-selftest    then: sudo ./bin/ebpf-selftest [-list | -run cpu,net]
make check-helpers    the helper allowlist against the compiled objects
make bench            what a probe costs the target (bench/README.md)
go vet ./... && go test ./...        works without the eBPF toolchain
go test -tags=ebpf ./...             needs `make gen`; compiles probes, loads none
```

## Build tags

- `linux && ebpf` is the real code; `!linux || !ebpf` are stubs that fail
  `Start` cleanly. Pure logic goes in build-tag-free files so any host tests it.
- Compiled objects are per target architecture (`programs/obj/<goarch>/`,
  embedded by `objects_{amd64,arm64}.go`). An object built for the wrong arch
  loads and reads the wrong registers, silently. Build on a host of that arch.
- A new `.bpf.c` needs both embed files.

## Rules

### Honest data

- **Never lie about the source.** A panel or section with no source says why.
  Simulated data exists only in the demo (no target attached).
- **Zero is a measurement; absent means not measured.** Use `optional` on the
  wire. Never publish 0 for something nobody measured.
- **Loss is counted and published:** a full ring, a full map, a shed value, a
  run the kernel skipped. Use plain hashes, not LRU, for counters.
- Say what is exact, estimated, a lower bound or cut, with what was omitted. No
  guess where there is no evidence: `unknown` beats a wrong name.
- Facts, not verdicts.
- Never emit payloads, secrets, argv or query text, except plaintext the user
  opted into with `--tls-bytes`.

### Collectors

- Contract: `Start(pid) error`, `Stop()` (idempotent, safe after a failed
  `Start`), `Subscribe()` (may be nil). Never panic; log to stderr and go on.
- Sources in order: eBPF, `/proc`, none.
- Every send goes through `publish` (`shed.go`), never a bare `select`. A type
  emitted once per occurrence goes in `isPerOccurrenceValue` and
  `isPerOccurrence`; everything else is a snapshot by default.
- Totals are cumulative and consumers difference them. Count an interval still
  open at read time. A rate collector takes its baseline in `Start`.
- Measure time where the kernel accounts it; sample only for *where* it went.
  A sampler's threshold must be random, never periodic.

### BPF programs

- Filter with `pid_is_target()` (`target.bpf.h`), never with a bare
  `bpf_get_current_pid_tgid()`. In softirq, `current` proves no owner.
- Hook `raw_syscalls/sys_{enter,exit}` and test the number, never a
  per-syscall `syscalls:sys_*` event: from 7.0 those skip calls. Refuse a
  32-bit target there.
- A call the kernel re-runs after a signal is one call: `restart.bpf.h`.
- Create a counter row at zero with `BPF_NOEXIST`, look it up again, then add
  atomically.
- No uretprobe on Go code, ptop's included: it crashes the GC's stack walk. A
  uprobe that counts goes past the function's stack check (`goBodyAt`): the
  runtime can begin a Go function twice in one call.
- Prefer tracepoints and `tp_btf` to kprobes. Name context members only for
  what is read; use CO-RE where a layout moved.
- A user-memory read must come after the filter on every path.
- A uprobe's cost lands on the target. Measure it, and sample or bound anything
  that scales with what the target does often. Do not wake the reader per
  record.
- Names for kernel numbers are generated from the kernel's or IANA's tables,
  never curated by hand.

### A new collector or probe also needs

- its name in `named()` in `Set`, and a row in `ebpfCollectors`
  (`capgates.go`);
- a row in `attachPoints` for each kprobe or `tp_btf`, `make depsurf` after a
  new hook, and its helpers in `helpers.allow`;
- a row in `probeCases`, or a reason not to have one. The kernel matrix JSON
  comes from the CI artifact, never by hand;
- a source constant in `internal/serve/stackid.go` if it captures stacks;
- **a planted selftest case in the same PR.** Plant the answer and grade the
  value the collector publishes. Undo the rule once and see the check fail. A
  case that cannot take its reading fails; SKIP is only for a host condition;
- its cost under `bench/results/`, and its section in `docs/design/`.

### TUI

- `assets/mockup.jsx` is the visual spec; views reproduce its layout.
- Views are pure functions of `(Model, width, height)`. Collector values arrive
  only through `waitBus`; never read a collector's channel directly.
- Header and status bar never exceed the terminal width: drop segments by
  priority, as `header.go` does. Boxes come from `panel.go`, colors from
  `styles.go`.

### stdout and privilege

- `--for` and `--mcp` own stdout: anything else written there corrupts them.
- `--serve` is the privilege boundary: unix socket `0600`; TCP needs TLS or an
  explicit `--serve-insecure`.
- An attach error names the capability that is probably missing. Measure access,
  do not infer it from capability bits.

See [`SECURITY.md`](SECURITY.md) for vulnerability reporting.
