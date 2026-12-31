# Command-line flags and --serve

## Command-line flags (`cmd/ptop/main.go`)

```
ptop --pid <PID>            inspect a specific process
ptop --pid <PID> --fps 10   render rate (default: 5)
ptop --pid <PID> --export   save JSON snapshot on exit (also bound to 'e')
ptop --pid <PID> --no-ebpf  degraded mode: /proc only, no eBPF
ptop --pid <PID> --serve unix:///run/ptop.sock   headless: stream events over gRPC, no TUI
ptop --pid <PID> --serve unix:///run/ptop.sock --tui   TUI *and* stream, one set of collectors (#71)
ptop --serve unix:///run/ptop.sock          no --pid: each subscriber names its target (#72)
ptop --serve unix:///run/ptop.sock --serve-max-targets 16   raise the concurrent-target cap (default 8)
ptop --pid <PID> --serve unix:///run/ptop.sock --list-cap 64   up to 64 entries in each list of a reading (default 8, #393)
ptop --cgroup <path|container-id> --serve <addr>  target a cgroup subtree instead of a PID (#94)
ptop --pid <PID> --serve tcp://127.0.0.1:50051 --serve-insecure   headless over TCP, cleartext (opt-in)
ptop --pid <PID> --serve tcp://<ip>:50051 --serve-tls-cert <crt> --serve-tls-key <key>   over TLS
ptop --pid <PID> ... --serve-tls-client-ca <ca>   also require a client certificate (mTLS)
ptop --pid <PID> --tls       TLS payload metadata (libssl uprobes) — OFF by default (#55)
ptop --pid <PID> --tls-bytes 256   also capture ≤256 plaintext bytes/call (implies --tls)
ptop --pid <PID> --tls-classify  count personal data and secrets in the TLS plaintext, by class and destination, never the text (#216)
ptop --pid <PID> --db-peer 10.0.0.5:6432=postgres   what a server is, where its first bytes or its port do not say; repeat it (#230)
ptop --pid <PID> --symbol-cache /srv/symbols   symbols for a STRIPPED module from a local bundle (#119)
ptop --pid <PID> --debuginfod            also query $DEBUGINFOD_URLS — network lookup is opt-in
ptop --pid <PID> --debuginfod-urls https://debuginfod.example   name the servers outright
ptop --pid <PID> --heap-sample-bytes 0   record EVERY Go allocation (exact per site, very expensive)
ptop --pid <PID> --cpu-sample-hz 250   CPU attribution: stack samples/s/CPU (default 99, #125)
ptop --pid <PID> --disable heap   drop the one probe that costs the target real time
ptop --pid <PID> --overhead-budget 5   detach heap when its estimate stays > 5% of the target's CPU for 3 windows (#154)
ptop --pid <PID> --pprof localhost:6060   dev: serve net/http/pprof to profile ptop itself
ptop --pid <PID> --for 10s  one fixed window, then a JSON CaptureReport on stdout and exit (#156)
ptop --pid <PID> --for 30s --probes cpu,syscalls,io --top 20   only those probes; up to 20 rows per list
ptop --report out.json -- make test   run a command under observation, everything it starts included; exit as it did (#226)
ptop --report out.json --startup-window 60s -- ./server   follow its start for 60s at most (default 2m, #243)
ptop --node --serve unix:///run/ptop.sock   record every process on the machine in memory; send a window when a client asks (#214)
ptop --node ... --events security-core,failure,disk-writes --node-ring-bytes N --node-ring-age 15m   its event classes and its bounds; syscall-errors is the one off by default (#242)
ptop --node ... --node-max-cpu 5 --node-max-memory 160   its budget: % of one core, and MiB (#220)
ptop --node ... --node-max-triggers 16   how many triggers clients may arm at once; 0: none (#235)
ptop --node --dry-run       print the budget, how it is measured and what is shed first, and exit
ptop --mcp --mcp-allow-uid 1000      the --for capture as an MCP tool over stdio, for processes of uid 1000 (#187)
ptop --mcp --mcp-allow-cgroup <path>  … for a cgroup subtree; --mcp-allow-any for every process (opt-in)
ptop --caps                 which capabilities this binary holds, which collectors they run, which only in part here (#210)
ptop --caps=json            the same, as JSON for a preflight script
ptop --version              print version + commit + build date
```

`--pprof <addr>` is a dev-only profiling endpoint: it starts `net/http/pprof`
on `addr` (works in both TUI and `--serve` modes) so you can profile ptop's own
CPU/heap/goroutines — e.g. dogfood with `ptop --pid $(pgrep ptop) --pprof
localhost:6060`, then `go tool pprof http://localhost:6060/debug/pprof/profile`.
It exposes process internals, so bind a loopback addr. Off when the flag is
empty (no server, zero cost).

`--tls` opts into pre-encryption/post-decryption payload capture via uprobes on
the target's libssl (`SSL_write`/`SSL_read`, resolved by symbol — Go targets have
no libssl). It is **stream/export-only** (no live TUI panel): events flow to
`--serve`/`--export`. `--tls` alone captures only metadata (direction, fd, byte
count); the actual **plaintext** is captured only with `--tls-bytes N` (default
0, capped at 4096/call) — it can include credentials/PII, so it's a deliberate
second opt-in with a stderr warning. The `--serve` privilege boundary (unix
0600 / TCP loopback-only) guards the resulting plaintext.

`--cgroup <path|container-id>` targets a cgroup subtree instead of one process
(#94) — see the target-filter section above for the kernel side. It is
`--serve`-only (the TUI is pid-shaped: header, thread table, fd list) and
requires eBPF; `checkTargetFlags` in `cmd/ptop/main.go` rejects the rest.
`bpf.ResolveCgroupSpec` resolves the spec once at startup, so a bad path or an
ambiguous container id fails before any tracer loads and the log says which
cgroup an id matched. `Set.startCgroup` starts only the collectors that can
observe a subtree (syscalls, io, network, dns, tlsmeta, futex, cpu, security) — the
`CgroupTargeter` interface in `types.go` is what marks them, and the ones left
out are listed there with the reason. Every subscriber gets a `TargetInfo`
handshake as the first `StreamMeta`, before any event: **the first item on a
stream is now a meta, not an event** — consumers must handle that. It names the
ptop that produced the stream too (`TargetInfo.ptop`, #145), and in pid mode
what the target is built from (`TargetInfo.target_build`, #157). The target's
build is read from `/proc/<pid>/exe`, opened as is: resolving the link to a path
first would name a file in the target's mount namespace, not ptop's. Only the
`vcs.*` build settings go out, because `-ldflags` (and so `-X
main.apiKey=...`) lands among the others. It is absent in cgroup mode: a subtree
has no one binary. Both modes carry the machine (`host`, read once) and the
target cgroup's limits (`limits`, read per subscriber), #153. The limits and
host steal change at runtime, so `HostCollector` publishes them every second as
a `HostSample`. The sample also carries the cgroup's saturation (#151):
`cpu.stat` throttling and PSI. These are cumulative counters, so a dropped
sample loses no time, and each part is absent when unreadable. That collector,
like `ProcContext`, is context and has no `--disable` name. The selftest's
`blind` case lets both through. Its `saturation` case caps a burner process at
20% in a cgroup of its own, then lifts the cap mid-capture.

`--serve <addr>` runs headless (no TUI): it builds the same collector `Set` and
streams `streampb.Event`s over the `EventStreamService` gRPC service to any number of
subscribers (fan-out), with bounded per-subscriber buffers that drop-with-counter
under backpressure (surfaced as `StreamMeta`). `addr` is `unix:///path` or
`tcp://host:port`. SIGINT/SIGTERM shuts down and releases collectors. The
collector→`streampb` mapping + server live in `internal/serve`.

**`--list-cap N`** (8 to 64, default 8) is how many entries each list of a reading
carries: `SetConfig.ListCap` (#393). A function that never makes a reading's top 8 is
never named, however long a subscriber listens and sums.

- `TargetInfo.list_cap` says the cap in effect, so a consumer need not know the flag.
  Each list also says what it cut, but for `Waits.roots`.
- 64 is what `--for`, `--report` and `--mcp` run at (`report.CollectorListCap`), so they
  refuse the flag. Below 8 is refused, since a list would say less than it did.
- `DbClients` lists 32 servers at least: the cap raises its list, and never lowers it.
- The lock list's totals (`total_locks`, `omitted_waits`, `omitted_wait_delta`) reach the
  hub as a value of their own, `LockTotals`, right before the `[]LockEntry`, as `FDLimit`
  does (#203). `[]LockEntry` is public API and stays as it is. A snapshot whose totals were
  lost on the way has none.
- `futex_stats` holds 8192 pairs of a lock and a call site. A lock past them is in no
  list and in no total.
- **Cost** (`bench/results/2026-12-31-x86_64-list-cap-cost.txt`): ptop's CPU and memory are
  the same at 8 and at 64. A reading is eight times as long: a profile goes from 3 to 23 KB.

The selftest's `listcap` case serves one target twice, at 8 and at 64, and reads both as a
subscriber does. The target has 20 locks, the i-th waited on i times, 12 functions that burn
the same, and 12 blocked threads. What is listed and what is omitted must add up to those.

`--serve --tui` (#71) adds the TUI as a second consumer of the same collectors:
one `collector.Feed` (a `Set` plus the `Bus` fanning it out), the hub attached
as an inline bus handler and the model as a bus subscription. The TUI runs in
the foreground and quitting it stops the server; `serve.Options.Ready` closes
once the endpoint is bound, so a bad address or certificate is reported before
the alt-screen instead of behind a TUI with nothing behind it. `--export` keeps
its `--serve` meaning there (the event-level JSONL), not the TUI's
state-snapshot one.

**`--serve` with no `--pid`/`--cgroup` serves targets on demand** (#72):
`SubscribeRequest.pid` names the process, a target's collectors start with its
first subscriber and are released when its last one disconnects, so nothing
keeps eBPF loaded for a process nobody watches. `internal/serve/registry.go`
holds both shapes behind one interface — `fixedRegistry` (the command-line
target; it starts and releases nothing) and `onDemandRegistry` (refcounted
`collector.Feed` + `Hub` per pid, capped by `--serve-max-targets`, default 8).
One mutex covers the whole map and is held across collector startup, which
serializes an eBPF load for pid B behind one for pid A; that is deliberate —
it makes a teardown-vs-subscribe race for the same pid impossible.

Three consequences worth knowing:

- **`ResolveStack` takes a pid too.** Kernel stack maps are per-target, so the
  same id means different stacks in different processes. It uses `lookup`, not
  `acquire`: an id for a process nobody is streaming reports `found=false`
  rather than starting collectors to answer, because that stack died with the
  tracer.
- **A fixed-target server validates the pid** instead of ignoring it: `0` (the
  pre-#72 request shape) or its own pid are served, anything else is
  `InvalidArgument` — never the wrong process silently.
- **`--export` and `--tui` need a fixed target.** A JSONL export names one
  target in its header, and the TUI shows one process; both are refused at
  startup in on-demand mode.

The gRPC subscriber and the JSONL writer are interchangeable `Sink`s
(`internal/serve/sink.go`) fed by the hub. `--serve --export` adds the JSONL
sink: `ptop-events-<ts>.jsonl` holds one protojson **`SubscribeResponse` per
line** — the same message a gRPC subscriber receives, in the same order, so one
parser reads either surface. The first line is a meta carrying `TargetInfo`
(without it an export is unattributable: cgroup-mode events have `pid` 0 and
several payloads carry no pid), a meta with `dropped` records a gap where it
happened, and everything else is an `event`
(event-level — distinct from the TUI's state-snapshot `ptop-export-<ts>.jsonl`).

Stack symbolization (#54) rides this surface: heap events carry a
`StackRef{stack_id, build_id}` on the envelope (high-rate events stay small —
they reference a stack, not its frames), and the `ResolveStack(stack_id)` RPC
resolves it to leaf-first `StackFrame`s on demand. The heap collector owns the
stack tracer + `symbol.Symbolizer`, so it backs both — `serve.Run` takes it as
the optional `StackResolver`; a nil resolver simply omits stack refs and reports
`found=false`. `build_id` is the target executable's GNU build-id, a stable
per-process cache key (the same `stack_id` denotes a different stack once the
binary changes).

`LockEntry` rides it too (#89): `uaddr` names a lock only inside the live
process — ASLR and arena reuse move it every run — so each entry also carries
the symbolized `call_site` (`StackFrame`) plus a `stack_id`. That makes
cross-run/deploy lock comparison possible: key on `module+offset` or
`func/file:line`, never on `uaddr`. The kernel counts waits per
`(uaddr, stack_id)` and the collector names the lock by the **dominant** site
of the window, so a mutex taken from many places reports the one actually
serializing it.

Which frame of that stack names the lock is the whole question, and getting it
wrong is worse than not symbolizing at all (#107). The leaf of a futex wait is
the primitive's syscall wrapper — libc's `__lll_lock_wait`, or in a Go binary
`runtime.futex` at one fixed line of `sys_linux_$GOARCH.s`. Every lock in the
process passes through it, so naming locks by that frame gives them all the
same name and folds them into ONE entry, where the bare address at least told
them apart. `pickLockSite` (`futex_agg.go`) therefore walks past the machinery
— loader/libc modules by module, `runtime.`/`internal/runtime/`/`sync.` by name,
since the Go runtime and the application are one module — and stops at the
first application frame. **Finding none, it reports the address and leaves the
symbol fields empty**, so `call_site` is absent on the wire and a consumer
falls back to `uaddr`. That is the normal outcome for a Go target: `sync.Mutex`
parks a goroutine, only the scheduler ever reaches a futex, and `mcall` has
already switched to the g0 stack by then — so there is no application frame to
find.

Source paths get the same treatment (`pkg/symbol/gopath.go`). `.gopclntab`
records the path a file had on the BUILD machine, so `file:line` carried
someone's `$GOROOT` and never matched between two hosts. `Module.Resolve`
rewrites it to the file's import path (`runtime/sys_linux_arm64.s`,
`github.com/x/y/pool.go`), anchored on the directory corroborating the symbol's
package so an inlined frame is not filed under a package it never belonged to.

**Wire stack ids are namespaced by source** (`internal/serve/stackid.go`): each
tracer captures into its own `STACK_TRACE` map, and their ids are independent
counters, so the wire id is `source<<32 | kernel_id` — heap is source 0 (ids
unchanged from before #89), futex is 1, and `0` means "no stack". Pass the id
back verbatim; `CombineStackResolvers` routes it to the tracer that captured
it. Two consequences worth knowing: a new stack-capturing collector must claim
a source constant, and both symbolization paths are **pid-mode only** — in
cgroup mode there is no single memory map to resolve against, so sites stay
unresolved.
