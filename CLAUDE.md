# ptop — implementation guide

Interactive TUI for deep inspection of processes.
Linux is the rich target (eBPF + /proc); macOS is a Tier 1 port via
libproc + Mach with a reduced feature set (see the `*_darwin.go` files
under `pkg/collector/` and issue #22).

This file documents the implementation: tech stack, project layout, type
contracts, and the conventions every collector and view follows.

If something here drifts from reality, the code wins. Update this file.

---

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

## Visual reference

`assets/mockup.jsx` contains the React prototype with all tabs implemented and
simulated data. **Each Go view must faithfully reproduce the layout of the
corresponding mockup.** Use it as the authoritative visual spec — if there's
any doubt about layout, the mockup wins.

`assets/screenshot-overview.txt` is a captured F1 dump, kept as a reference for
what the view looks like. Two things about it that have caught people:

- **Nothing compares against it.** `TestDumpFrames` in `internal/tui/dump_test.go`
  only WRITES dumps, and only when `TUI_DUMP=1`; it is a generator, not an
  assertion. Regenerate with
  `TUI_DUMP=1 TUI_W=140 TUI_H=39 go test ./internal/tui -run TestDumpFrames`,
  on Linux — a capture taken on the macOS port carries the libproc footer and a
  `(?)` process name.
- **It is a `--no-ebpf` capture**, so the panels that exist only with eBPF are
  absent from it by construction: the Memory panel's heap detail (#53) and the
  CPU panel's hot-function list (#125). `assets/mockup.jsx` is where those are
  specified.

Color palette (defined in `internal/tui/styles.go`):

```
bg:      #0e1014    bgPanel: #13161c    border:  #2a2d35
dim:     #3a3d45    muted:   #5a5f72    text:    #c8ccd8
bright:  #e8ecf5    green:   #4ade80    cyan:    #22d3ee
amber:   #fbbf24    red:     #f87171    blue:    #60a5fa
purple:  #a78bfa    pink:    #f472b6    orange:  #fb923c
teal:    #2dd4bf
```

---

## Project structure

```
ptop/
├── CLAUDE.md, README.md, CONTRIBUTING.md, SECURITY.md, LICENSE
├── go.mod, go.sum
├── Makefile, .goreleaser.yaml
├── buf.yaml, buf.gen.yaml         protobuf codegen config (`make proto`)
├── proto/                         event stream schema (pkg ptop.v1)
│   ├── event.proto                unified Event + payloads
│   ├── service.proto              EventStream gRPC service
│   ├── report.proto               CaptureReport: one window, digested (#156)
│   └── node.proto                 NodeRecorderService: node mode's dumps (#214)
├── cmd/ptop/main.go               entrypoint: parse flags, start model
├── cmd/ptop/exitlike_linux.go     `-- <command>`: ptop exits as the command did, by its code or its signal (#226)
├── cmd/ptop/node.go               --node: its flags, checked, and its run (#214)
├── cmd/ebpfselftest/              root-only planted-behaviour suite: each axis graded against a known workload, in CI (#155)
├── cmd/kernelmatrix/              every collector on every pinned kernel, booted in QEMU, in CI (#219)
├── docs/kernel-matrix.{json,md}   what it measured, committed: generated, never edited
├── internal/
│   ├── kernelmatrix/              the pins (kernels.json), the table, the diff the gate fails on (#219)
│   ├── bpf/                       eBPF programs + loader (build tag `ebpf`)
│   │   ├── objects_amd64.go       per-arch embeds of the compiled objects (#123)
│   │   ├── objects_arm64.go       same set, arm64-built — see "Build tags"
│   │   ├── objects_other.go       nil vars for any other GOARCH
│   │   ├── programs/obj/<goarch>/ compiled .bpf.o, per target arch (gitignored)
│   │   ├── programs/              .bpf.c sources, compiled by `make gen`
│   │   │   ├── target.bpf.h       shared target filter: pid namespace, cgroup subtree, or a command's tree the kernel follows (#94, #193, #226)
│   │   │   ├── restart.bpf.h      a call the kernel re-runs after a signal is one call (#160)
│   │   │   ├── probecost.bpf.h    heap probes count their hits and time their own body (#154)
│   │   │   ├── stackcopy.bpf.h    a sampled copy of an event's user stack, beside the kernel's walk: futex, offcpu, heap, security (#221)
│   │   │   ├── fdfile.bpf.h       the file behind an fd, through the task's fd table, and its class (#162, #176, #228)
│   │   │   ├── calib.bpf.c        empty uprobe: the trap cost, calibrated at startup (#154); never a uretprobe on Go
│   │   │   ├── syscalls.bpf.c     raw_syscalls/sys_{enter,exit}; failed calls by errno and class (#242)
│   │   │   ├── cpu.bpf.c          sched_switch → target on-CPU nanoseconds
│   │   │   ├── cpuprof.bpf.c      perf_event sampler → per target sample, the registers and a copy of the user stack, on a ring (#125, #221)
│   │   │   ├── io.bpf.c           read/write + fs semantics, on raw_syscalls (#159); file inode + opens (#162); counts kept in the kernel (#181); a full ring's drops counted (#270)
│   │   │   ├── network.bpf.c      sock tracepoints; errors at tp_btf tracepoints, kprobes only for bytes before 6.4 (#210); socket ownership by evidence (#135); who opened it (#195); why it failed, read at CLOSE, and the silence a reset answered (#236); each peer's connections, accepts by port (#229); which side stopped reading: the rwnd chronograph at each sample, a task_file iterator on the windows (#229)
│   │   │   ├── threads.bpf.h      tid_state and the offcpu classifier's hand-off, shared with offcpu.bpf.c (#228)
│   │   │   ├── threads.bpf.c      sched_switch → on-CPU / asleep / run-queue per thread (#150); charges each sleep to its class (#228)
│   │   │   ├── offcpu.bpf.c       tail-called at a sleep: the syscall, the fd's class, iowait, the user stack (#228)
│   │   │   ├── waits.bpf.c        task iterator: each target thread's state, syscall and stack-walk registers; task_file iterator: its TCP sockets (#244)
│   │   │   ├── memory.bpf.c       mmap/munmap/brk on raw_syscalls (#264); no kprobe left (#210)
│   │   │   ├── heap.bpf.c         libc malloc/free uprobes → lifetime + leak
│   │   │   ├── goalloc.bpf.c      runtime.mallocgc uprobe → Go alloc sites, byte-sampled (#108)
│   │   │   ├── gopause.bpf.c      entry uprobes on the Go runtime's stop/restart the world → exact STW pauses (#175)
│   │   │   ├── jvmpause.bpf.c     HotSpot safepoint uprobes + gc__begin/gc__end USDT → JVM pauses, two lanes (#189)
│   │   │   ├── futex.bpf.c        futex wait/wake on raw_syscalls (#261) → lock graph + acquire site; signal_deliver settles a re-run (#164)
│   │   │   ├── signal.bpf.c       signal_generate → signals with origin (#58); the sender's cgroup (#241)
│   │   │   ├── tlsmeta.bpf.c      TLS handshakes, on raw_syscalls: handshake, alert and change_cipher_spec records of the target's TCP sockets, never application data (#215)
│   │   │   ├── waitclass.bpf.h    what a sleeping thread waits on: the syscall, the fd's class, the kernel's flags; offcpu's and startup's (#228, #243)
│   │   │   ├── tlsverify.bpf.c    whether a TLS client verifies the certificate: libssl's SSL_do_handshake, Go's clientHandshake (#215)
│   │   │   ├── tlsverify.bpf.h    a thread's handshake under way, shared with tlsmeta.bpf.c, which finds its socket
│   │   │   ├── tlsmeta.bpf.h      tlsmeta's record and ring
│   │   │   ├── startup.bpf.c      a command's start: thread time by milestone, connects, the first accept (#243)
│   │   │   ├── dns.bpf.c           DNS messages on port 53, on raw_syscalls: header and question (#237); the answers to A and AAAA, for the names of connections (#217)
│   │   │   ├── dnsmsg.bpf.h       a DNS message's record, and its question copied a label at a time: dns and nodedns (#237)
│   │   │   ├── resolver.bpf.c     getaddrinfo uprobe + uretprobe, and the entry of Go's dialer → the names no answer on port 53 gave (#217)
│   │   │   ├── tls.bpf.c          libssl SSL_write/read (and _ex) uprobes → plaintext (#55); the socket's endpoints read through CO-RE, a reader woken at a quarter of the ring (#216); the socket of an SSL whose fd was never seen set, from the syscalls inside its calls (#297)
│   │   │   ├── proc.bpf.c         sched fork/exec/exit → exec lineage subtree (#60); exit status, grace window, OOM victim (#241); the fork's child pid through CO-RE (#210); a command's tree by its cgroup or kept here, its root picked out at its exec, what it could not record counted, what outlived it (#226)
│   │   │   ├── node.bpf.c         node mode: exec, TCP connect/accept, commit_creds, cgroup_mkdir, of every process; no target filter (#214); exits, signals, OOM kills, and failed connections counted by interval (#234)
│   │   │   ├── nodedns.bpf.c      node mode's DNS: fentry/fexit on the four UDP functions; the port is the filter; sampled past 1,000 queries a second (#237)
│   │   │   ├── nodecost.bpf.h     node mode's programs count their runs and time one in 64 (#220)
│   │   │   └── security.bpf.c     PROT_EXEC mmap/mprotect on raw_syscalls (#264) + SELinux AVC (#59)
│   │   ├── available.go           runtime feature flag (build-tag based)
│   │   ├── target.go              target resolver: pid-namespace + cgroup (shared)
│   │   ├── target_spec.go         bpf.Target + cgroup path/level/id helpers (#94)
│   │   ├── tree.go                a command's tree the kernel follows: the members every program filters on, the launch (#226)
│   │   ├── cpulist.go             /sys CPU-list parser (build-tag-free, #108)
│   │   ├── goalloc.go             runtime.mallocgc uprobe loader + sampling rate
│   │   ├── goalloc_spec.go        GoAllocDefaultSampleBytes (build-tag-free)
│   │   ├── gopause.go             runtime stop/start-the-world uprobe loader (#175)
│   │   ├── jvmpause.go            libjvm.so: safepoint symbols + every gc__begin/gc__end site; a lane attaches whole (#189)
│   │   ├── pause_spec.go          PauseTotals + ErrNotJVM (build-tag-free)
│   │   ├── caps.go                capability + measured-read detection (#117)
│   │   ├── capgates.go            which cap gates which collector; --caps report
│   │   ├── capjson.go             --caps=json: the same inventory, for a preflight script (#210)
│   │   ├── attachcheck.go         every kprobe and tp_btf point against the running kernel: BTF prototype, clones, inlining (#210)
│   │   ├── tplayout.go            each tracepoint program's record against the event's format; every loader parses through it (#210)
│   │   ├── testdata/depsurf/      the DepSurf dataset's records of what ptop hooks, 8 kernels; the checks' verdicts on each (#210)
│   │   ├── helperguard.go         which helpers each compiled program calls; user reads behind the filter (#211)
│   │   ├── helpers.allow          the helpers each program may call: CI's list, published per release
│   │   ├── kernelold.go           offcpu and waits are unsupported, not failed, without bpf_task_pt_regs (5.15)
│   │   ├── uprobe_caps.go         uprobe attach errors that name the capability
│   │   ├── uprobe_attach.go       every uprobe: the multi link first, the perf path behind it (#218)
│   │   ├── uprobe_mode.go         the path a tracer's uprobes took, as ProbeStatus.Attach (build-tag-free)
│   │   ├── uprobe_multi_probe.go  --caps: a multi link attached to ptop itself, CAP_SYS_ADMIN cleared (#218)
│   │   ├── caps_stub.go           non-Linux stub
│   │   ├── caps_test.go, capgates_test.go
│   │   ├── cpu.go                 on-CPU time tracer (sched_switch)
│   │   ├── cpuprof.go             perf_event sampler loader; the ring sized by CPUs and rate, read every 50ms (#125, #221)
│   │   ├── cpuprof_spec.go        sampling-rate policy (build-tag-free, #125)
│   │   ├── syscalls.go            raw_syscalls tracepoint loader
│   │   ├── network.go             loader: byte lane (tracepoint vs kprobe) + connection seeding + the socket iterator, linked to the target (6.1+, #229)
│   │   ├── io.go                  VFS syscall tracker loader
│   │   ├── memory.go              memory counter loader
│   │   ├── heap.go                libc allocator uprobe loader (#53)
│   │   ├── stackcopy.go           the copies' ring: budget, drain, what was lost (#221)
│   │   ├── stackcopy_spec.go      the record's parser, each CPU's budget, the ring's size (build-tag-free)
│   │   ├── tls.go                 libssl uprobe loader → TLS plaintext (#55); records read in place (#216)
│   │   ├── tls_spec.go            the record's header and its parser, TLSClassifyBytes (build-tag-free, #216)
│   │   ├── startup.go             a start's window: attached before the exec, read once it has ended (#243)
│   │   ├── startup_spec.go        its records, and the intervals open at the end (build-tag-free)
│   │   ├── dns.go                 port-53 messages: the loader, the ring read raw (#237)
│   │   ├── dns_spec.go            the record and its parser (build-tag-free)
│   │   ├── resolver.go            libc and Go lanes; one that did not attach is a gap (#217)
│   │   ├── resolver_spec.go       the record, and where each Go version keeps the dialer's network (build-tag-free)
│   │   ├── libc.go                is a mapped file the libc, by its name (build-tag-free)
│   │   ├── tlsmeta.go             TLS handshake records: the loader, the ring read raw (#215)
│   │   ├── tlsmeta_spec.go        the record and its parser (build-tag-free)
│   │   ├── tlsverify.go           the libssl and Go lanes, on tlsmeta's maps and ring (#215)
│   │   ├── openssl.go             where a libssl keeps its verify mode, read from its own accessors' code; Go's Conn by version (build-tag-free)
│   │   ├── threads.go             sched_switch loader; Totals() adds the open interval
│   │   ├── offcpu.go              the classifier, loaded into the threads tracer's tail-call slot (#228)
│   │   ├── offcpu_spec.go         the class layout and the readings (build-tag-free)
│   │   ├── waits.go               the iterators, linked to the target (6.1+); before, the threads' walks the host's and there is no socket list (#244)
│   │   ├── waits_spec.go          the record and the task states (build-tag-free)
│   │   ├── futex.go               futex wait/wake loader + contention stacks
│   │   ├── signal.go              signal_generate loader (#58)
│   │   ├── proc.go                sched fork/exec/exit loader → exec lineage (#60)
│   │   ├── security.go            PROT_EXEC + SELinux AVC loader + stack (#59)
│   │   ├── node.go                node mode's loader: a hook that does not attach is a gap (#214)
│   │   ├── node_spec.go           its record, parsed (build-tag-free)
│   │   ├── nodedns.go             its DNS lane: a collection, a ring and a reader of its own (#237)
│   │   ├── nodedns_spec.go        its record, the limit, the counts' key (build-tag-free)
│   │   ├── runtime.go             what another process's programs have run for: a capture's cost (#235)
│   │   └── *_stub.go              stubs for non-Linux / no-ebpf builds
│   ├── oom/                       whose limit an OOM kill enforced, from memory.events.local; global only on evidence: the lifecycle collector's and node mode's (#241, #265, #234)
│   ├── node/                      node mode (#214)
│   │   ├── class.go               the event classes, and every kind: its class, its hook, or that no ptop records it yet (#234)
│   │   ├── owner.go               a cgroup id → host, container or pod: the kernel's mkdir records, and a walk for the older ones
│   │   ├── ring.go                the events held, by bytes and by age, and since when all of them are; one ring a class
│   │   ├── recorder.go            the read loop, the counted failures filed, the losses placed in time, a window's dump
│   │   ├── dns.go                 the DNS queries that failed, counted by interval as the kernel counts connections (#237)
│   │   ├── window.go              a window, taken at one instant, and per kind whether all of it was recorded (#234)
│   │   ├── summary.go             its counts by workload: a number, or why there is none (#234)
│   │   ├── budget.go              the budget, the order kinds are shed in, the governor that decides: no clock, no I/O (#220)
│   │   ├── govern.go              what node mode costs, read every second; hooks detached and put back; the sheds on a dump (#220)
│   │   ├── trigger.go             a trigger: what is refused and why, whose events it waits for, what fires it (#235)
│   │   ├── fire.go                a fire: its window kept from eviction, who watches told (#235)
│   │   ├── capture.go             a fire's capture: ptop --for in a process of its own, within the budget (#235)
│   │   └── event.go               a kernel record → streampb.NodeEvent
│   ├── report/                    stream events → bounded CaptureReport (#156)
│   ├── mcp/                       ptop --mcp: the capture as an MCP tool over stdio (#187)
│   │   ├── server.go              capture + caps tools; --for's defaults; one at a time
│   │   ├── scope.go               which targets an agent may name: --mcp-allow-*
│   │   ├── uids_{linux,darwin}.go a process's uids, for the scope
│   │   └── stdout_unix.go         TakeStdout: the protocol owns fd 1, strays go to stderr
│   ├── serve/                     headless gRPC server (ptop --serve)
│   │   ├── serve.go               addr parse + privilege boundary + Run
│   │   ├── capture.go             --for: one window through the hub into a report; WatchPID (#156); the readings a window waits for (#226)
│   │   ├── command.go             `-- <command>`: options, the run, the errors that become exit codes (#226)
│   │   ├── command_linux.go       RunCommand: a cgroup of its own or the kernel's tree, the probes, the baselines, the command started in it, its exit
│   │   ├── node.go                NodeRecorderService over the same endpoint rules (#214)
│   │   ├── tls.go                 transport security: TLS/mTLS policy + hot reload (#95)
│   │   ├── hub.go                 fan-in collectors → fan-out to sinks; probe set in the handshake (#112)
│   │   ├── targetbuild.go         the target's Go build in the handshake, vcs.* settings only (#157)
│   │   ├── host.go                the machine and the target cgroup's limits in the handshake (#153)
│   │   ├── sink.go                Sink iface: gRPC subscriber + JSONL writer (and the report builder)
│   │   ├── shed.go                which event a full sink queue gives up (#108)
│   │   ├── collectorshed.go       what the collectors shed, on the stream and in the report (#272)
│   │   ├── registry.go            fixed target vs targets on demand, refcounted (#72)
│   │   ├── stackid.go             wire stack-id namespace + combined resolver (#89)
│   │   ├── service.go             EventStream gRPC service impl
│   │   └── mapper.go              collector value → streampb.Event
│   ├── tlsparams/                 IANA's TLS registries, as published (#215)
│   │   ├── *.csv                  cipher suites, supported groups, signature schemes, alerts
│   │   └── gen.go                 → tls_names_gen.go (`make tlsparams`)
│   ├── syscalltbl/                the kernel's syscall tables and errno headers, pinned (#139, #242)
│   │   ├── amd64.tbl, arm64.tbl   verbatim from the tag named in gen.go
│   │   ├── errno-base.h, errno.h  asm-generic's, verbatim: both architectures number errnos with them
│   │   └── gen.go                 → syscall_names_gen.go and errno_names_gen.go (`make syscalls`)
│   └── tui/                       Bubbletea + Lipgloss
│       ├── model.go               root model: state + msg routing
│       ├── keys.go                keybindings F1-F7, q, p, /, s, e
│       ├── styles.go              palette + Lipgloss styles
│       ├── sparkline.go           braille sparkline component
│       ├── format.go              human-readable formatters (bytes, ns, ...)
│       ├── panel.go               titled box layout helper
│       ├── panels.go              reusable inner panel renderers
│       ├── header.go              top bar (badges + uptime + clock)
│       ├── tabbar.go              F1-F7 tab bar
│       ├── statusbar.go           footer with keybindings
│       ├── help.go                ? overlay (collector source visibility)
│       ├── nosource.go            a panel with no source says why; simulation is demo-only (#149)
│       ├── snapshot.go            JSON / JSONL export
│       ├── view_overview.go       F1
│       ├── view_syscalls.go       F2
│       ├── view_network.go        F3
│       ├── view_threads.go        F4
│       ├── view_io.go             F5
│       ├── view_fd.go             F6
│       ├── view_timeline.go       F7
│       └── *_test.go              dump test, model test, snapshot test
├── pkg/                           public API surface (importable externally)
│   ├── streampb/                  generated gRPC/proto bindings (pkg ptop.v1)
│   │   ├── event.pb.go            Event schema (generated)
│   │   ├── service.pb.go          Subscribe messages (generated)
│   │   ├── service_grpc.pb.go     EventStream service (generated)
│   │   ├── report.pb.go           CaptureReport (generated)
│   │   ├── node.pb.go, node_grpc.pb.go  node mode's messages and service (generated)
│   │   └── doc.go                 package doc
│   ├── collector/                 /proc + eBPF collectors + shared types
│       ├── types.go               public type contracts (see below)
│       ├── set.go                 source-priority selection + lifecycle (Set)
│       ├── probes.go              per-subsystem outcome: active/partial/disabled/failed (#112, #210)
│       ├── bus.go                 single fan-out: Set → N consumers (Feed, #71)
│       ├── shed.go                snapshot vs per-occurrence rate class (#108); what publish sheds, counted (#272)
│       ├── source_{linux,darwin}.go  platform source labels (Source*)
│       ├── cpu_proc.go            /proc/<pid>/stat utime+stime
│       ├── cpu_ebpf.go            eBPF on-CPU time → CPU%
│       ├── cpu_rate.go            on-CPU ns → single-core % (build-tag-free)
│       ├── threads_proc.go        /proc/<pid>/task/*/stat + wchan
│       ├── threads_ebpf.go        sched_switch → on/off/run-queue % per thread
│       ├── threads_window.go      per-thread windows; threads the tracer has not seen (#150)
│       ├── offcpu.go              reasons by a versioned table, site picking, the fold (build-tag-free, #228)
│       ├── offcpu_ebpf.go         OffCPU every second; threads asleep since before the attach, from /proc (#228)
│       ├── waits.go               blocked threads: kind, owner, cycles, roots, the frame-pointer walk (build-tag-free, #244)
│       ├── waits_ebpf.go          Waits every second; stacks and futex words through /proc/<pid>/mem (#244)
│       ├── waits_sockets.go       the target's TCP sockets: who sent last, the tick measured, the pending list (build-tag-free, #244)
│       ├── mem_proc.go            statm + RssAnon + faults, each named for what it is (#205)
│       ├── mem_ebpf.go            mmap/munmap/brk counts from raw_syscalls
│       ├── heap_ebpf.go           libc malloc/free pairing, or the Go lane (#53)
│       ├── stackshare.go          the kernel's rows divided among the full stacks their copies showed (build-tag-free, #221)
│       ├── stackshare_ebpf.go     a lane's stacks: the kernel's, and the copies unwound (#221)
│       ├── heap_copies.go         the copied allocations: lifetimes, live bytes by caller, suspects (#221)
│       ├── heap_agg.go            call-site ranking + app-frame picking (build-tag-free)
│       ├── futex_agg.go           lock folding + contention-site picking (#89/#107)
│       ├── tls_ebpf.go            libssl uprobe → TLS payload (#55, opt-in --tls)
│       ├── tlsclassify.go         the data classes and their scanner, versioned (build-tag-free, #216)
│       ├── tlsclassify_agg.go     records → counts by destination, zeroed after; the target's listeners (build-tag-free)
│       ├── tlsclassify_ebpf.go    --tls-classify: the reader, a reading every second
│       ├── dns.go                 queries matched with their answers, re-asks, a search list's misses (build-tag-free, #237)
│       ├── dns_ebpf.go            DNS every second
│       ├── resolver.go            the resolver's calls counted; a host told from an address; the search domains (build-tag-free, #217)
│       ├── resolver_ebpf.go       Resolver every second
│       ├── connnames.go           which name a connection's peer was resolved from, and what is known of it; an answer's records parsed (build-tag-free, #217)
│       ├── dnszones.go            what the target asks of each registered domain: new names, their length and entropy (build-tag-free, #217)
│       ├── dns_node.go            the same rules over every process, for node mode: failures alone, told once (build-tag-free, #237)
│       ├── startup.go             a start as a document: categories, phases, dependencies (build-tag-free, #243)
│       ├── startup_ebpf.go        one Startup, when the window ends
│       ├── tlsmeta.go             the handshake's records and messages parsed, and what became of it (build-tag-free, #215)
│       ├── tlsmeta_ebpf.go        TLSHandshakes every second
│       ├── tlsverify.go           handshakes joined with what their library was told (build-tag-free, #215)
│       ├── tlsverify_ebpf.go      TLSVerification every second
│       ├── gopause_ebpf.go        GoPauses every second (#175)
│       ├── jvmpause_ebpf.go       JVMPauses every second; a lane that did not attach is nil (#189)
│       ├── iowait_proc.go         field 42 of every thread's stat; fails when the kernel accounts nothing (#204)
│       ├── io_proc.go             /proc/<pid>/io throughput
│       ├── io_ebpf.go             io probe loop: ring records, then the maps, every window (#181)
│       ├── io_agg_linux.go        the kernel's per-file counts → rows; a key's lives told apart by gen (#181)
│       ├── io_snapshot.go         IOEBPFSnapshot + the lost row's name (build-tag-free)
│       ├── io_names_linux.go      a file named as it was when the call ran: (fd, inode) + its open (#162)
│       ├── configread.go          kubelet volumes from mountinfo, each key's opens, ..data's swaps, the facts (#245, build-tag-free)
│       ├── configread_linux.go    the target's mount table read against pid 1's and ptop's, every 10s (#245)
│       ├── network_ebpf.go        connections + RTT + bytes
│       ├── syscalls_ebpf.go       per-syscall counts + latency
│       ├── futex_ebpf.go          lock graph from futex tracking (#89 call site)
│       ├── modules.go             the inventory of mapped files across readings: when each came and went (build-tag-free, #290)
│       ├── modules_linux.go       LoadedModules: read on the security probe's exec-map calls and every 10s
│       ├── pkgdb.go               dpkg, distroless and apk databases: the owner of a path, or none (build-tag-free, #290)
│       ├── pkgdb_linux.go         the target's databases, opened inside its root (openat2 RESOLVE_IN_ROOT)
│       ├── proccontext_linux.go   /proc ns + cgroup + uid/gid context (#60)
│       ├── proccontext.go         container-id / cgroup / ns-inode parsers (build-tag-free)
│       ├── host.go                host context types + cpuinfo/steal parsers (#153, build-tag-free)
│       ├── host_linux.go          ReadHostInfo, cgroup limits, HostCollector (steal, limits, throttling, PSI, pace each second)
│       ├── hostpace.go            the host's pace: method, per-sample summary, rotation past 8 CPUs (#273, build-tag-free)
│       ├── hostpace_linux.go      the process's one pacer: a pinned thread timing each CPU, readings shared (#273)
│       ├── cost.go                CostCollector: the heap probe's estimated cost + ptop's CPU, every second (#154)
│       ├── filtercheck.go         a target filter that matches nothing fails its probes: /proc switches vs the filter's witness (#199)
│       ├── proclifecycle_ebpf.go  sched fork/exec/exit → exec lineage subtree (#60)
│       ├── proclifecycle_decode.go  kind/comm/filename decode; the wait-status encoding (build-tag-free)
│       ├── gracewaits.go          what the target waited on between its SIGTERM and its exit: offcpu read at each, differenced (#241, build-tag-free)
│       ├── security_ebpf.go       PROT_EXEC mmap/mprotect + LSM denials (#59)
│       ├── security_decode.go     prot/kind/detail decode (build-tag-free)
│       ├── fds.go                 /proc/<pid>/fd + fdinfo + events; RLIMIT_NOFILE from /proc/<pid>/limits
│       ├── fdlimit.go             FDLimit + its parser (build-tag-free): F6's alert and the report compare with it, not a constant; on the wire with its snapshot (#203)
│       ├── sockets.go             inode → host:port via the target's /proc/<pid>/net/* (#140)
│       ├── syscall_names.go       syscall id → name, table picked by GOARCH (build-tag-free)
│       ├── syscall_names_gen.go   generated from internal/syscalltbl — do not edit
│       ├── errno_names_gen.go     errno → name, generated from internal/syscalltbl — do not edit
│       ├── tls_names_gen.go       cipher suites, groups, signature schemes, alerts, generated from internal/tlsparams — do not edit
│       ├── syscall_errors.go      failed calls: family, class, table of expected errors (#242, build-tag-free)
│       ├── pathclass.go           a failed path call's class: system directories, kubelet volumes, the trie's prefixes (#242, build-tag-free)
│       └── *_test.go, *_stub.go
│   └── symbol/                    ELF→symbol resolution (addr → func/file:line, #54)
│       ├── elf.go                 OS-agnostic ELF/gosym core (Module, build-id)
│       ├── image.go               one parse per file, shared + mapped; fault guard (#137)
│       ├── mmap_unix.go           file identity + read-only mmap (linux, darwin)
│       ├── mmap_other.go          heap-copy fallback for any other OS
│       ├── dwarf.go               C/C++ file:line from .debug_line
│       ├── debuginfod.go          off-image symbols by build-id: local bundle + debuginfod (#119)
│       ├── lookup.go              name → address (uprobe attach), gosym fallback
│       ├── usdt.go                .note.stapsdt → USDT probe sites + semaphores, as file offsets (#189)
│       ├── cfi.go                 .eh_frame → the frame rule at an address: a frameless function's return address (#244), the frame pointer's column (#221)
│       ├── unwind.go              a copied stack unwound: CFI where a module has it, the frame pointer where it has none; how it ended (#221)
│       ├── unwind_linux.go        the Unwinder over a live process's mappings, its rules cached by address
│       ├── mapped.go              the files mapped executable, and a build-id read from the image in memory (build-tag-free, #290)
│       ├── mapped_linux.go        the same for a live pid; the file itself where its memory is refused
│       ├── gopath.go              build-machine source path → import path (#107)
│       ├── perfmap.go             JIT /tmp/perf-<pid>.map frames
│       ├── proc_linux.go          live-pid Symbolizer via /proc/<pid>/maps
│       └── proc_other.go          non-Linux stub
└── assets/
    ├── mockup.jsx                 authoritative visual spec
    └── screenshot-overview.txt    regression fixture
```

> View files live flat under `internal/tui/` (`view_*.go`), not under a
> `views/` subpackage — they share unexported helpers with the model.

> `collector` lives under `pkg/` (not `internal/`) so external programs can
> import it — both as in-process embedders and as the foundation for the
> headless gRPC stream (#51). Its emitted types are therefore a public API
> surface: keep them deliberate. It may still import `internal/bpf` (same
> module). The `tui` is a pure consumer of `collector` — no shared mutable
> state, no reverse dependency.

---

## Core data types (`pkg/collector/types.go`)

All collectors publish typed values to a `chan interface{}` consumed by the
model. The exact struct shapes are the source of truth — refer to `types.go`.
Representative samples:

```go
type CpuSample struct {
    UsagePct  float64
    Timestamp time.Time
}

type SyscallEvent struct { // published as []SyscallEvent, cumulative since attach
    Name      string
    Count     uint64
    LatencyNs uint64 // SUMMED over the Count calls (and across threads) — not per call
}

type NetConn struct {
    FD        int
    Type      string // "TCP" | "UDP" | "UNIX"
    Remote    string
    State     string // "ESTABLISHED" | "WAIT" | ...
    LatencyMs float64
    TxBytes   uint64
    RxBytes   uint64
}

type IOEvent struct {
    Op        string // "read" | "write" | "fsync" | "openat"
    Path      string
    Bytes     uint64
    LatencyMs float64
    FD        int
}

type FDEntry struct {
    FD          int
    Type        string // "file" | "socket" | "pipe" | "epoll" | "timer" | "event" | "other", from the fd's link
    Desc        string
    Flags       string
    Bytes       uint64 // the file OFFSET, a reading only where PosKnown
    AgeMs       int64  // since ptop saw it; a lower bound when Preexisting
    Active      bool   // the offset moved since the last poll; only where PosKnown
    PosKnown    bool   // a regular file or block device on Linux; never a socket, never on macOS
    Preexisting bool   // open at the first poll, which emits no "openat" for it
}

type ThreadInfo struct {
    TID         int
    Name        string
    State       string // "running" | "blocked" | "sleeping"
    CPUPct      float64
    Waiting     string
    CtxSwitches uint64  // eBPF-only, per window
    OffCpuPct   float64 // eBPF-only: switched out asleep
    RunqWaitPct float64 // eBPF-only: runnable, waiting for a CPU (#150)
}

type TimelineEvent struct {
    Timestamp time.Time
    Category  string // "syscall"|"net"|"mem"|"cpu"|"lock"|"io"|"fd"|"sig"|"proc"|"sec"
    Message   string
}
```

---

## Collector contract

Every collector implements:

```go
type Collector interface {
    Start(pid int) error
    Stop()
    Subscribe() <-chan interface{} // sends one of the typed structs above
}
```

- `Start` returns an error if the data source isn't available (no `/proc`,
  missing `CAP_BPF`, kernel too old). The model logs the warning and falls
  back to another source for the same subsystem, or shows that it has none.
- `Stop` must be idempotent and safe even if `Start` failed.
- `Subscribe` may return `nil` for stub collectors — model handles that.
- Collectors must **never panic in steady state**. Errors go to stderr
  and the goroutine continues (or exits cleanly via `Stop`).

### Source priority per subsystem

For each subsystem the model tries sources in this order, taking the first
that succeeds:

1. eBPF collector (richest data, requires `-tags=ebpf` + caps)
2. `/proc` collector (degraded but real)
3. none: the panel says `○ no source` and why

The `?` help overlay surfaces the active source per subsystem (`real via eBPF`,
`real via /proc`, or `unavailable` with the reason). Never lie about the source
— users debug with this.

**Simulated data exists only in the demo**, when nothing at all is attached
(`Model.demo`, an empty `Set`); `--pid` is required, so in practice that is the
tests (the dump fixtures attach to pid 1). Beside a real target nothing is
seeded or ticked.
A panel whose subsystem has no source renders `renderNoSource` with the reason
the probe set recorded (`disabled: --no-ebpf`, `failed to attach: …`, or the
platform), via `Model.noSource` in `internal/tui/nosource.go`. A field no
collector measures (`IOStats.Fsyncs`, `Opens`) renders `—`, never `0`. The
overlay and the footer read the same record: an overlay row for a probe that is
never simulated (heap, cpu-sites, signals, lifecycle, security, tls) carries the
probe's reason before any fixed "needs eBPF", and the footer names the lane that
attached and where the CPU axis came from (`platformSourceLabel`), never what
the build could do.

It used to be a third source per subsystem, flagged only in the `?` overlay
(#149). A `--no-ebpf` run showed invented connections and `/data/db` files
beside the target's real CPU, the seed ran before the `Set` existed, and the
timeline and fd-event ticks were never gated at all, so invented paths sat
between real events in the event stream and in the `--export` snapshot. A
panel that carries a real axis beside a sourceless one (heap in Memory, hot
functions in CPU) keeps the real one and marks the rest `—`.

### Rate classes, and why a full queue is not first-come-first-served

Collector values fall into two shapes, and every bounded queue in the pipeline
has to know which it is holding — the collector's own output channel included,
which is the first queue a value meets and was the one place the policy was
missing (`collector.publish`, #121). The policy lives in
`pkg/collector/shed.go`; `internal/serve/shed.go` applies it again one layer
down:

- **Periodic snapshots** — `CpuSample`, `MemStats`, `HeapStats`, `[]ThreadInfo`,
  `[]LockEntry`, … One per collector tick. A handful per second, all told.
- **Per-occurrence events** — `HeapEvent`, `TimelineEvent`, `SignalEvent`,
  `FSEvent`, … One per thing the target did. Unbounded: the Go allocation lane
  can emit hundreds of thousands a second.

Plain drop-when-full lets the second class own the whole queue, and then the
once-a-second `CpuSample` never fits. What comes out the far end is a stream
with **no CPU axis at all**, which reads as an idle process rather than as a
gap — the reported failure in #108, where a 17-second window over a busy Go
service had a CPU distribution of zero at every percentile.

So the last quarter of every queue is reserved for the snapshots: a flood fills
three quarters and stops. Shed values are still counted and still surfaced
(`Subscription.Dropped`, `StreamMeta.dropped`) — a gap is reported, never
hidden.

**Every send a collector makes goes through `publish`** (`shed.go`), never a
bare `select { case ch <- v: default: }`. A collector that emits both classes
writes them to ONE channel of 64, so without the reserve the flood owned every
slot and the collector's own timer-driven snapshot — built correctly, out of the
kernel aggregate — was thrown away on the way out, before the bus reserve
upstream could protect anything. Measured against a C target allocating ~700k
times a second (#121): every heap snapshot carried a call site and an alloc
rate, and the consumer received fifteen consecutive snapshots with neither.
**A new collector value type defaults to the snapshot class**, so
adding one cannot silently starve it; add it to `isPerOccurrenceValue` /
`isPerOccurrence` only if it really is emitted per occurrence.

**What a collector sheds is counted too (#272).** It was the one hop that
counted nothing: the bus and the sinks reported their drops, and a collector
did not. Two selftest cases read events short with nothing to say why:
`mapcalls` (security, up to 251 of 1,600) and `ioring` (unlinks, 1 to 91 of
500).
- **Where it is counted.** `publish` counts a value it sheds, by channel and
  by type, only on that path. `Set.Shed` sums them per probe.
- **Who sees it.** The hub polls every 500ms, when anything shed. Each sink
  puts the counts on its stream as `StreamMeta.shed`, ahead of the next event,
  as it does its own drops: the gRPC subscriber and the JSONL export. A
  report carries what was shed during its window (`CaptureReport.shed`), and
  the TUI's `?` overlay carries it on its feed row.
- **What fills a collector's queue.** The bus reads it, and its handlers run
  inline, so a slow handler fills it.
- **The payload name comes from the mapper.** A shed is named by the Event
  payload its values would have been, found by mapping a zero value, so it
  cannot drift from `toEvent`.
- **Graded by the selftest's `shed` case.** It holds a bus handler while 500
  unlinks are planted in an io capture. Every unlink must be in the report's
  fs section, in its shed, or dropped off the ring, and the JSONL export must
  carry the same shed. It reads 49 + 451 + 0 every run. With `publish`
  counting nothing, it reads 49 of 500.
- **A new collector field on `Set` needs a name in `named()`.**
  `TestSetNamesEveryCollector` fails otherwise.

### A percentage of CPU is a time, so measure the time

The CPU axis used to be a perf_event at 100Hz per CPU whose BPF program
incremented a counter whenever the target happened to be on-CPU; the collector
divided that count by the nominal rate to get a percentage. It disagreed with
`/proc` in both directions, and #108 reported three runs of one binary
measuring 0%, 1% and 19% where `/proc` said 2.5% every time. Two independent
reasons, both structural:

- **The signal was a handful of samples.** A process using 2.5% of a core draws
  2.5 samples a second. A one-second bucket of that is shot noise, and a
  perfectly busy second can legitimately draw ZERO — which reads as an idle
  process, not as a gap. Taking a p95 over a short window then reports the
  maximum of the noise, so the cheap arm of an A/B pair can measure hotter than
  the expensive one and invert the comparison the axis exists for.
- **The nominal rate was not the achieved rate.** In `freq` mode the kernel
  re-derives the sampling period from the count it observes at scheduler ticks,
  and ticks do not run on an idle CPU; after an idle stretch the period inflates
  and the event fires well below the requested rate while the collector keeps
  dividing by the requested rate. Measured on a lightly loaded 10-CPU host:
  80–90Hz per CPU, drifting window to window — a standing undercount, worst on
  exactly the quiet machines where a 2.5% process lives.

`cpu.bpf.c` now brackets the target's slices at `sched_switch` and accumulates
nanoseconds, which is the same quantity `/proc` reports as `utime+stime`, at
nanosecond resolution and with no rate to assume. Where the truth moves the
axis moves with it.

It reads a little under `/proc` for a target that sleeps often. The kernel
starts a slice's clock before the switch, the axis at it: 14µs before when the
thread woke an idle CPU, 2µs otherwise (arm64 VM, 7.3, `ktime - se.exec_start`
at both ends of a slice). At 100 wakeups a second that is 0.14% of a core.

`cmd/ebpfselftest` is the gate: it runs the same pair the report was about —
one workload at a few percent of a core, one at ten times that. The target is a
C program of one thread, and the axis must read between what its bursts took by
its own clock and what `/proc` says, ±1%: 83.5ms between 76.7 and 89.3 at the
quiet point, 758.5 between 751.7 and 763 at the other. The quiet point is the
one that matters, because a full CPU burn is the single case the old sampler
got right. It used to be graded against `/proc` alone, ±15%, on the selftest
itself. Most of that process's slices are the Go runtime's, and the wakeups put
a right axis 16% off.

The general rule: sampling estimates *where* time went (which stack, which call
site) and is the only affordable way to get that. It is the wrong instrument
for *how much*, whenever the kernel already accounts the quantity exactly.
Before adding a counter that has to be divided by an assumed rate, check
whether something already counts the thing itself.

### …and *where* it went is a second axis, not a second field (#125)

The other half of that rule is that the CPU axis then had a magnitude and no
address: a hot loop read as "p99 CPU rose" and never named the function, while
every other axis carried one (heap has `func`/`file:line`, locks have a
symbolized acquire site, syscalls have a name).

So `cpuprof.bpf.c` samples the target's user stacks through a `perf_event` on
every online CPU and publishes `CPUProfile` — top-N functions with a sample
count and a share — **beside** `CpuSample`, never inside it. Both are
`CATEGORY_CPU`; a consumer separates them by payload type, and nothing in ptop
multiplies one by the other. A consumer that wants time-in-function multiplies
`share_pct` by the on-CPU nanoseconds itself, and inherits the sampling
uncertainty by doing so.

Four things are load-bearing:

- **The sample COUNT ships with the share.** A share alone cannot be refused. A
  process at 2.5% of a core draws ~150 samples a minute — enough for a rough
  top-N, not enough to assert a function went from 12% to 18%. Without the
  count a consumer reports sampling noise as a behavioural regression.
- **The rate is measured, never the requested one.** `cpuprof_rate` counts every
  sample the PMU delivers, so `sample_rate_hz` is what the kernel actually ran
  at and `requested_rate_hz` is what was asked for. Dividing by the requested
  rate was half of what made the pre-#108 axis wrong.
- **99Hz, not 100** (`--cpu-sample-hz`, `NormalizeCPUProfHz`) — insurance, and
  labelled as such. A sampler whose period divides a periodic workload's would
  land at the same point of every cycle, which is the time-domain shape of the
  fixed-threshold aliasing above. It could not be reproduced here: an 8ms/2ms
  duty cycle sampled at exactly 100Hz measured 80/77/79/85 against a true 80,
  because perf freq mode re-derives its period from the observed rate and the
  phase dithers. Kept because it costs nothing and a fixed-period sampler would
  lock — but the repo does not claim a measured defect it did not find.
- **Sites fold by FUNCTION, not by address.** This is where `foldCallSites`
  (#109) does *not* transfer: an allocation call site is one call instruction,
  but a CPU sample lands wherever the PC happened to be, so folding by address
  shatters one hot function into an entry per sampled instruction. An address
  that resolved to a module but no symbol folds by *module*; a sample with no
  usable leaf goes to `unresolved_samples` and never takes a list slot, so the
  shares sum to less than 100 and the shortfall is the blind fraction. That last
  bucket is **not** the frame-pointer case, which is the natural guess and is
  wrong: the leaf comes from the interrupted registers, so a target built
  without frame pointers is still named. Its callers are #221's, below.

**Kernel time has a count, not a name (#152).** The stacks are user stacks, so
a sample inside a syscall is credited to the user frame that entered the
kernel. A consumer classifying sites by origin otherwise finds "zero kernel" by
construction, which is Gregg's slide 39. So the profile declares `stack_scope:
USER` (an unset scope is read as unknown, never as USER). Each count also
carries the samples whose interrupted IP was kernel text, which is bit 63 on
x86_64 and arm64, with no kernel unwinding and no kallsyms. They fold per
function (`CPUSite.KernelSamples`) and per profile. The selftest's `cpukernel`
case:
- an arithmetic burn reads 0–0.4% kernel-mode;
- 1 MiB reads of `/dev/zero` read 99–100%, all of it on
  `internal/runtime/syscall/linux.Syscall6`;
- with the bit never counted, the second reads 0% and fails.

It is **pid-mode only** — not because the kernel filter cannot span a subtree,
but because folding by function resolves against one process's memory map, so
across a subtree the same address names a different function in every process.
That would be a confident wrong answer rather than a gap, which is why it is in
`cgroupUnsupported` rather than simply left unresolved.

### Stacks beyond frame pointers (#221)

The sampler took `bpf_get_stackid(BPF_F_USER_STACK)`, the kernel's
frame-pointer walk. Most optimised C, C++ and Rust keep no frame pointer, so
their stacks were the leaf: "who called this" had no answer. On arm64 a leaf
that keeps no frame skipped its caller outright. `docs/unwinding.md` records
the choice among the kernel's walk, unwind tables in the kernel (the
OpenTelemetry eBPF profiler's design) and this one, and why.

- **The stack is copied, and unwound in ptop.** Each target sample is a ring
  record: the user registers and 20 KiB of the stack from the page holding
  sp, read a page at a time (`cpuprof_samples`). perf's `--call-graph dwarf`
  has worked this way since 3.7.
  - In kernel mode the registers are the ones the task saved entering the
    kernel (`bpf_task_pt_regs`, 5.15+, a load-time constant). Before that,
    the record carries the kernel's frame-pointer walk and says so.
  - A record the ring has no room for is counted lost, its stack unknown.
  - The copy never leaves ptop. The wire carries the addresses.
- **The unwinder** (`pkg/symbol/unwind.go`) takes each frame's rule from its
  module's `.eh_frame` (`FrameRuleAt`, #244's parser, which now follows the
  frame pointer's column too).
  - A module with no `.eh_frame` (Go, JIT code, the vDSO) takes a
    frame-pointer step.
  - An address an FDE covers by a rule it does not compute (an expression:
    x86-64's PLT, a signal trampoline) ends the stack. A frame-pointer guess
    there could name a wrong caller.
  - On arm64 the leaf's caller can be in LR, and only the first frame's is.
    PAC bits are masked.
    - A frame-pointer step takes LR when it names another function than the
      pc's, and the frame record does not name the same caller. After a call,
      LR holds an address of the function's own.
  - Go on arm64 keeps its frame record in the word below sp and the one at it,
    so the frame pointer is `sp - 8`. The first version took any frame pointer
    under sp for lost: 196 of 197 stacks of a Go program were its leaf, in the
    CPU profile and in every copied lane. Its own fixtures were C and C++.
  - Every step must raise sp and land in code, or the stack ends `lost`.
  - Rules are cached by address, up to 65,536.
- **How a stack ended is on the wire** (`StackEnd`): `complete` (the thread's
  first frame), `depth` (128), `copy` (the copy ran out), `lost`,
  `frame_pointers`, `not_captured`.
  - Each site carries its stack (32 frames on the stream), its depth and its
    end. The profile counts the ends over every sample (`stack_ends`).
- **Each frame has a symbol state** (`StackFrame.state`): `symbolized`,
  `function_only`, `module_offset` (a stripped module, with its build-id),
  `unresolved`.
  - Every stack on the wire carries it: cpu, futex, security, offcpu, waits.
  - The profile counts its leaves' states (`leaf_states`). Each count sums to
    the samples, and `unresolved` is `unresolved_samples`. The report sums
    both over its window.
- **Stacks are interned in ptop** (`cpuStacks`, 16,384), and their ids served
  by `ResolveStack` as source 2 (`StackSourceCPUProf`). Past the cap, a new
  stack counts by its leaf, with no stack.
- **The reader is not woken per record.** The CPUs' sampling timers fire in
  phase, so a wakeup per record put ptop's reader on another CPU just as that
  CPU's sample fired, and the sample found the reader. A target at 395.7% of
  4 CPUs drew 83–84% of the samples its CPU time should have. A record wakes
  the reader at half a ring (`wake_bytes`), and the reader reads every 50ms
  otherwise. The ring holds a quarter second of every CPU's samples, 4 to
  64 MiB (`cpuprofRingBytes`).
- **The CFI parser misread every C++ cleanup's FDE.** A CIE with a
  personality routine ("zPLR") had its indirect personality pointer refused.
  The FDE encoding after it was lost, and every FDE under it was read as
  absolute. That was glibc's qsort_r, and every C++ function with a
  destructor to run. `waits` used the same parser. The pointer is now skipped
  by its format.
- **The cost** (`bench/results/2026-12-23-aarch64-cpuprof-stack-copy-cost.txt`):
  1.4–1.7µs a target sample in the program against 0.3–0.5µs, 0.01% of each
  CPU the target runs on at 99Hz. ptop pays +0.1 to +0.2 points of a core.
  Other tasks' samples return at the filter as before.
- **What it cannot do:**
  - The vDSO's `.eh_frame` is not read. On arm64 a sample past its first call
    takes a frame-pointer step, which loses the exact sp, and the next CFI rule
    ends the stack.
  - A stack that reads `complete` can miss one frame, its leaf's caller:
    - on x86-64, where a Go leaf keeps no frame. No register names its caller;
    - on arm64, in a PLT stub, which has neither an FDE nor a name.
  - A 32-bit process gets the leaf alone.
  - Interpreted and JIT frames are the runtime's until their issues land.

The selftest's `unwind` case builds C and C++ fixtures with `-O2
-fomit-frame-pointer` and plants each stack:
- a chain of four levels: whole, `complete`, the leaf symbolized with its line;
- a comparator qsort calls: through libc's frames;
- a recursion 200 deep: `depth` or `copy`, never `complete`;
- reads of `/dev/zero`: ≥80% kernel-mode, unwound from the saved registers;
- in C++, a chain whose every caller holds a `std::string`, under a thread
  `std::thread` started: through libstdc++'s frames;
- the census: each count sums to the samples, and the samples are the
  fixture's CPU time from `/proc` times the achieved rate, within 8%.

Its controls:
- the frame-pointer walk alone (`UnwindFramePointersOnlyForSelftest`) must lose
  the chain;
- with no task registers (`bpf.NoTaskRegsForSelftest`), the reads must read
  `frame_pointers`;
- stripped, the fixture's frames must be `module_offset` with its build-id,
  the stack still `complete`.

A Go program (this binary) plants two more chains, one whose leaf keeps a frame
and one whose leaf keeps none. Both must reach `runtime.main`, and 97% of its
stacks be `complete`.

On the arm64 dev host (7.3), 30 of 30. Each rule undone fails its own check:
- the reader woken per record: 1059 samples for 1170;
- a frame pointer under sp lost: every Go stack is its leaf;
- LR not looked at: the bare leaf's caller is skipped, on arm64;
- the personality pointer refused: the qsort chain ends `lost`, and the C++
  chain reads `cxx_level_b` straight into libc's thread start, a wrong stack;
- `cpukernel`'s arithmetic burn read 6.4% kernel-mode with the reader woken
  per record, and 0.4% without.

### The other lanes' stacks: exact counts, sampled evidence (#221)

futex, offcpu, the libc heap lane and security key their kernel counters by
`bpf_get_stackid`'s frame-pointer walk. Without frame pointers two callers share
one key: every C++ allocation read as `operator new`. Their events come
hundreds of thousands a second, so cpuprof's copy of every one is out.

- **The counters do not change, and stay exact.** A sample of the events also
  carries a stack copy (`stackcopy.bpf.h`, 12 KiB), which ptop unwinds.
  `stackShares` divides each kernel row by what its copies showed.
- **A budget per CPU and 100ms** (25 up to 4 CPUs, 100 across a larger host, 5
  at least). Under it every event is copied, and the division is exact. Past
  it an event is drawn at random with p = budget / the busier of the last window
  and this one, and weighs 1/p.
  - A burst out of nothing is paced by its own count, so its copies grow with
    the logarithm of its length. The hard limit is 12 budgets a window. At 4 it
    was reached ~500 events in, and the rest of the window had no evidence.
  - An allocation is drawn half by count and half by bytes. By count alone one
    large block among ten thousand small ones is never copied.
- **A row is divided as it grows** (`shareLedger`). A reading divides what the
  row gained since the last one, and what a stack was given stays given. The
  first version divided the whole row at each reading: every site then moved by
  the sample's noise over the row's history, and a report subtracts two
  readings.
- **What the copies do not cover stays on the frame-pointer stack,** when they
  cover under 75% of the growth. A rare long sleep nobody copied must not be
  charged to the busy caller that shares its row.
- **Read the rows, then the copied events' map, then the ring.** The evidence
  then holds every event the rows do. What is still owed after a reading is of
  events not counted yet, and waits for the next one.
- **Live bytes follow the blocks.** `heap_copies` keeps the copied allocations
  still live, so a leak goes to the caller whose blocks stay.
- **A C++ runtime's frames are stepped over on a full stack only**
  (`withoutCxxRuntime`). On a frame-pointer stack the frame after libstdc++'s is
  not its caller.
- **On the wire** `stack_end` and `stack_copies` on `LockEntry`,
  `HeapCallSite` and `OffCpuSite`, `stack_end` on `SecurityEvent`.
  `stack_copies` equal to the count is a census, below it an estimate, 0 the
  kernel's walk.
- **Pid mode only.** futex, offcpu and security need `bpf_task_pt_regs`
  (5.15+). The Go lane is unchanged.
- **The cost** (`bench/results/2026-12-24-aarch64-lane-stack-copy-cost.txt`): 5
  to 10µs for a copied event on a cold cache, at most 0.25% of a CPU per lane.
  Flat out, no lane separates from main. ptop pays ~1.3 points of a core at ~800
  copies a second. A uprobe program's kernel run time cannot measure it: it is
  preemptible, and on a busy host the figure is time preempted.

The selftest's `unwindlanes` case plants, in C++ without frame pointers, two
callers through one primitive in each lane, and grades each one's counts,
bytes, time and stack. Then 200,000 allocations flat out with one in ten
thousand kept. `docs/unwinding.md` lists the numbers each rule undone reads.
Last, offcpu again with its stack map, then its row table, cut to one entry
that another sleep holds: every sleep must keep its site, where without copies
all 48 are lost. Each rule undone loses them too: no copy of a refused stack,
no end recorded for a wait with no row, or its copies credited to a row that is
not there.
- **The fixture must not run at the budget's edge.** Waits of 4ms are ~25 a
  window, and one run in four copied 28 of 30.
- **`cmd.Start` can return before the exec is through** (#226). The child's
  `/proc/<pid>/maps` is then the selftest's own, where a symbolizer has
  `libc.so` mapped. `waitMapped` waits for `/proc/<pid>/exe` first.
- **`restart` times the wakes too.** The futex mean is over waits and wakes,
  and the case took a wake for microseconds. On a loaded host it is up to
  0.7ms, preempted by the thread it woke. Against a target in another process
  the kernel read 0.98 to 1.00 of the target's own clock, before this change
  and after.

### Who owns a socket is decided by evidence, never by `current` (#135, #142)

The network axis used to filter every TCP state transition on the target's
pid. Most transitions are packet processing, in softirq, where `current` is
whichever task the interrupt landed on. Measured against `main`, both on a
privileged OrbStack container (7.2) and on bare metal (`daark`, 7.0, a real NIC
and an internet peer):

- **The target's own transitions were dropped.** Against a non-loopback peer
  `SYN_SENT → ESTABLISHED` arrived in the target's context 0 times in 24, and
  `CLOSE` 5 in 24. Rows never reached `CLOSE`, the only state the #133 prune
  acts on, so a server's map filled with 698 rows in fifteen seconds.
- **Other processes' transitions were admitted.** On loopback the softirq runs
  in the SENDER's context, so the target's own `close()` processed its peer's
  FIN handling; and a busy target is whoever the NIC interrupts. A target owning
  no socket at all was credited with 1,582 connections in fifteen seconds
  (192 on bare metal).
- **`SYN_SENT` has no source port.** `tcp_v4_connect` sets the state before
  `inet_hash_connect` picks the port, so the tracepoint reports `sport=0`
  there. Keyed on it, every connection to one peer shared one immortal
  `SYN_SENT` row that absorbed all their bytes, and the handshake RTT was never
  computed at all: `ESTABLISHED` carries the real port, hence another key.
- **A connection older than the capture never moved a byte (#142).** The seed
  wrote its 4-tuple without the socket pointer, and the byte probes key on the
  pointer.
- **Received bytes depended on inlining.** `tcp_cleanup_rbuf`'s call inside
  `tcp_recvmsg` is inlined on the 7.2 build, so the kprobe fired only with
  `copied <= 0` and every connection read rx 0. On Ubuntu's 7.0 it is not.

So `network.bpf.c` now admits a socket only on evidence that the target owns
it — it called `connect()` on it (`SYN_SENT` runs in the caller, and only notes
the socket in `connecting`, since there is no port to key on yet), it sent or
received on it (the byte probes run in the caller), its 4-tuple matches a row
already proven (the seed reads `/proc/<pid>/fd`), or it `listen()`ed on or
closed it (states only the owner's syscalls set). A row in CLOSE proves
nothing (`proven_row`, #229): it waits for the collector to prune it, and a
listener's key has remote `0.0.0.0:0`, so another process listening next on
the endpoint of one the target closed had its key, and was adopted. Once owned (`sock_to_key`),
every transition follows the socket in any context. The probes that are handed
only a pointer read the 4-tuple out of `sk->__sk_common` through CO-RE — the
fields `/proc/net/tcp` prints, so a seeded key and an adopted one are equal.
That makes the network probe the first in the repo to need the kernel's BTF;
the loader names it when it is missing. Bytes come from the
`sock:sock_{send,recv}_length` tracepoints (6.4+, exact, cannot be inlined
away); the kprobes are the lane before that, and the probe carries a caveat
when it runs on them.

On the wire, `NetConn.latency_ms` is `optional`: absent means the handshake was
not timed (an accepted connection, or one older than the capture), never 0ms.
`preexisting` marks the connections the first seed found. It lives in the
collector, not in the kernel row: the kernel can adopt the socket on its first
byte before the seed writes that row, and flagging an existing row would race
the kernel's byte counters. Their counters cover the capture like any other
row's, so a zero on a pre-existing connection is a measurement: any send or
receive would have adopted it.

`cmd/ebpfselftest` checks all of it against a peer in another process — a peer
inside the selftest's own process would make `current` the target every time
and pass a filter that is wrong.

### Who opened a connection, and which one it is (#195)

The consumer that reported it told a service's callers from its dependencies
by `dir`, and told its sockets apart by `fd`. Neither held on the eBPF lane.
`dir` is the byte ratio, so a client downloading read as inbound. `fd` was 0 on
every row, so a report folded every connection to one peer into one row.

- **`origin` is the open, seen in the kernel.** Connected is evidence 1
  (`connecting`). Accepted is SYN_RECV → ESTABLISHED. That runs in softirq and
  proves no owner, so `network.bpf.c` notes it per socket (`passive_open`, an
  LRU, checked against the 4-tuple), and `own_sock` turns the note into the
  flag when the target owns the socket. A connection older than the capture
  is accepted when its local endpoint is one the target listens on
  (`listensOn`): only a listener's child can share it, short of
  `SO_REUSEPORT`. Neither is `CONN_ORIGIN_UNSPECIFIED`, never a guess.
- **Not a kretprobe on `inet_csk_accept`.** That was the first version. It
  fired for every accept on the host, and an arm64 loopback accept loop fell
  from ~110k accepts a second to ~79k. The note adds ~6ns a transition to
  `handle_inet_set_state` and leaves the accept rate within noise
  (`bench/results/2026-11-19-aarch64-net-origin-cost.txt`).
- **A connection is local + remote**, plus the fd where the lane has one.
  `local` is new. `fd` is `optional`, and absent on the eBPF lane, which has
  no fd to give: 0 is a real fd. The report keys its rows the same way.
- **A listener is not a connection.** Its row had remote `0.0.0.0:0`, which a
  consumer counted as one more peer. Both lanes leave it out. The F6 fd list
  still shows it.

The selftest's `netorigin` case plants connections the target connected and
accepted, idle and busy each way, and one of each from before the capture. It
grades the report: the origin, a row per connection, exact bytes, no listener
row, no fd. Its window outlasts the collector's 5-second rescan, since an idle
accepted connection gives the kernel no evidence and is found there. Each rule
removed on its own fails its own check. Without the note, `net`'s accept
origin fails. Without the listener rule, the two accepted connections nobody
touched fail. The old report key folds four connections to one peer into one
row.

### Why a connection failed (#236)

The network probe told three failures apart: a refused connect, a reset and
a retransmit. A connect that timed out, one an ICMP ended and one the client
gave up on read as nothing at all, and a reset did not say where in its
connection's life it came.

- **Read at CLOSE, from the socket's errno.** Every way the kernel ends a
  TCP connection in failure sets `sk_err` before `tcp_done()` moves it to
  CLOSE: `tcp_reset`, `tcp_write_err`, an ICMP in `tcp_v4_err`. So
  `inet_sock_set_state`, which the probe always hooks, classes the end:
  - ECONNREFUSED is `refused`; ECONNRESET or EPIPE `reset`; ETIMEDOUT
    `timeout`;
  - ENETUNREACH, EHOSTUNREACH, EHOSTDOWN and ENONET are `unreachable`;
  - any other errno is `error`, with its name;
  - no errno, from SYN_SENT, is `abandoned`: the target closed it while
    connecting, usually its own connect timeout. The kernel retries a SYN
    for about two minutes, and a client gives up long before. No errno from
    any other state is an orderly close, and no event.

  `tcp:tcp_receive_reset` is gone. It told a reset from a refusal by the
  state, and this one hook does that and the rest.
- **The phase.** `handshake` when the connection never established. After
  it, the silence decides: `after_idle` when the connection was quiet for a
  second or more, before the unanswered send when there was one, and
  `established` otherwise.
- **A reset that answers a send.** A NAT or a load balancer whose idle
  timeout is shorter than a client pool's keep-alive forgets the flow, and
  answers the next send with a reset. Each row keeps its last byte either
  way, the first send nothing has answered yet, and the silence that send
  ended. A reset within 1s of that send answered it (`after_send`), and its
  peer's histogram counts it at that silence (`PeerIdleHistogram.resets`).
- **A send still in flight is a send.** The byte tracepoint fires when a
  send returns. On loopback the peer's reset is processed when the sender
  releases the socket, inside its own sendmsg. A write blocked on a full
  buffer is in flight for as long as it blocks. Either way the reset reaches
  CLOSE before the send's record, and read as no send: the first runs of the
  case read one reset in three without `after_send`, 2 runs in 4.
  - Each row keeps the socket's `write_seq` after the last send recorded
    (`tx_seq`). A reset that finds the socket past it answers a send made
    then.
  - A FIN moves `write_seq` too, and carries no data. So only a socket that
    could still send, ESTABLISHED or CLOSE_WAIT, is read so.
  - The kprobe lane records a send at its entry, so it has no such race,
    and keeps no `tx_seq`.
- **The denominator rides beside it.** A send that a received byte answered
  counts in `answered`, at its own silence, from one second up. Without it,
  "resets after 60s idle" and "most sends after 60s idle" read the same.
  - The histograms are cumulative, by the remote address alone, since a
    server's clients each have their own port.
  - The kernel keeps 1,024 peers, and counts a sample past them
    (`peer_idle_lost`).
  - Nothing infers a timeout or names a device.
- **A reset the target sent** is `tcp:tcp_send_reset` (`reset_sent`).
  - Its reason, from 6.10, is named from the running kernel's
    `enum sk_rst_reason` in its BTF. A value the enum does not name is its
    number.
  - A load-time constant decides whether the program reads the argument, as
    `err` decides for retransmits. Before 6.10 the reason is
    `unsupported_kernel`.
  - A close with unread data moves the socket to CLOSE before it sends the
    reset. So the reset finds its connection through `closed_sock`, an LRU
    the CLOSE handler writes, checked against the 4-tuple.
- **A SYN-ACK the target's listener repeated** is
  `tcp:tcp_retransmit_synack` (`synack_retransmit`): a client whose ACK has
  not arrived. It runs in a timer, so `current` proves nothing. The listener
  is the target's when its listen() was seen (`sock_to_key`), or when its
  endpoint is in `listen_eps`. The collector seeds that from the target's
  listeners in `/proc`, keyed by the inode of the target's network
  namespace, so another pod's listener on the same port is not the
  target's. A listener the program saw leaves `listen_eps` at its CLOSE,
  by its key (#229). The socket's own port reads 0 there: `tcp_set_state()`
  releases the port (`inet_put_port()` zeroes `inet_num`) before
  `inet_sk_state_store()` runs the tracepoint, unless the port was bound
  explicitly. Read from the socket, the endpoint of a listener on an
  ephemeral port was never removed.
- **A run the kernel skipped is counted.** The kernel runs a program once per
  CPU at a time, and skips a run that finds it already running there.
  - On 7.3 a tracepoint calls its callbacks with preemption on
    (`include/linux/tracepoint.h`). perf's callback, the classic
    tracepoint's, turns it off itself. The BPF one does not.
  - So a `tp_btf` program can be preempted. Every other thread that reaches
    its event on that CPU meanwhile skips it.
  - 40 resets sent at once from as many threads: in 28 runs, 6 lost 1 to 8
    resets. Every lost reset was a skipped run of `tcp_send_reset`, and no
    other program skipped one.
  - The programs' `recursion_misses`, by event, ride
    `NetThroughputSample.skipped_runs` and the report. What an event counts
    is short by at most its number.
  - A classic tracepoint is no way out. Its programs share one counter per
    CPU with every kprobe and tracepoint program, so an event in a softirq
    is skipped whenever it interrupts any of them.
- **One failure, two views (#242).** A connect that fails ECONNREFUSED is a
  failed syscall and a refused connection. `SyscallErrorStat.network_kind`
  marks the keys the network probe also counts, and the two are never
  added. They do not match one for one:
  - a non-blocking connect's failure is read with getsockopt, and fails no
    call;
  - one reset can fail several reads and writes;
  - a route the kernel refuses before any SYN fails connect, and ends no
    connection.
- **What it cannot say:**
  - An ICMP error that does not end the connection reaches only a socket
    with `IP_RECVERR`, and is left out. The `sk_err` it leaves can make a
    later orderly close read as `error` or `unreachable`.
  - Two threads reading one socket at once can count an answered send
    twice.
  - Left for later: a third party's connect to a port the target does not
    listen on, accept-queue overflows, the passive opens that never
    completed, and node mode.

The selftest's `connfail` case plants each failure against a peer in another
process, and grades it against the target's own sockets and clock:
- connects to a full accept queue with `TCP_SYNCNT` 1: one `timeout` each,
  in the handshake, its retransmits `tcpi_total_retrans`'s;
- a SYN read off a raw socket and answered with a crafted ICMP host
  unreachable that quotes it: one `unreachable` each, EHOSTUNREACH;
- connects closed 300ms in: one `abandoned` each;
- a peer on 127.0.0.2 that forgets a connection quiet for 1.8s. Each
  connection sends after 1.1s of silence (answered) and after 3s (reset).
  The peer's histograms must read one answered send at [1,2)s and one reset
  at [2,4)s per connection, and each reset's `send_gap` the target's own;
- blocking writes of 4 MiB into a peer on 127.0.0.3 that reads nothing and
  resets each connection 500ms in: one `reset` each, `after_send`, though
  the write had not returned;
- 40 closes with unread data at once, from as many threads: `reset_sent`,
  `tcp_abort_on_close`, short by no more than the probe's
  `skipped_runs`, which must hold every skip the program's own count has.
  Also `unsupported_kernel` from a tracer told its kernel gives no reason
  (`bpf.IgnoreResetReasonForSelftest`);
- two `TCP_DEFER_ACCEPT` listeners, one listening before the attach and one
  after, each repeating its SYN-ACK to clients in another process;
- controls: the peers' own resets and their listener's repeated SYN-ACKs,
  and nothing else counted.

`neterrors` grades each socket it closed while connecting as one
`abandoned`.

On the arm64 dev host (7.3), the full suite passed, and `connfail` passed
12 runs of 12 after its raw socket was filtered to SYNs. Unfiltered, the case's
own traffic filled the socket's buffer, and the SYN was dropped or read
after the connect had repeated it. Each rule undone fails its own check:
- the CLOSE ignoring `sk_err`: no refusal, reset, timeout or unreachable is
  counted, and every failed connect reads `abandoned` (10 checks);
- no `closed_sock`: 0 of 40 resets sent, and none from the tracer without
  the reason;
- no listener seed: 2 clients of 4, the listener before the attach missed;
- answered sends not counted: the histogram's `answered` reads 0;
- the silence at the reset, not before the send: phase `established`, and
  the reset in bucket 0;
- no listener ownership: the peer's own repeated SYN-ACK counted;
- the endpoint of a listener the target closed: its port read from the
  socket at its CLOSE, or its row in CLOSE taken as evidence, and the
  SYN-ACK another process's listener on that port repeated is counted
  (#229);
- no `tx_seq`: the blocked writes' resets read no `after_send`, and
  127.0.0.3's histogram is empty;
- `skipped_runs` not published: 34 and 39 of 40 with 0 skipped, in the 2
  runs of 8 where the kernel skipped one.

The cost (`bench/results/2026-12-21-aarch64-conn-failures-cost.txt`, main
and the branch attached to one target at once):
- a send pays +3 to +9ns for its `write_seq`; a receive's idle tracking does
  not separate from main;
- a transition, +20ns: the CLOSE reads `sk_err` and writes `closed_sock`;
- a refused connect costs 240 to 440ns less. Its one ring record moved from
  `tcp_receive_reset` into the CLOSE, which the probe ran anyway;
- the target's rate under either arm does not separate beyond the host's
  noise.

### Each peer's connections (#229)

A dependency that got slow, and a client pool that stopped reusing its
connections, both show up per peer. A peer's round trip moves in the first
case. In the second its churn moves: connections opened a second, each
carrying one request. The network probe now keeps one record per peer,
counted in the kernel where connections open and close. It adds no hook.

- **Keyed by the remote address and origin** (`peer_health`, no port).
  - `CONNECTED`: connections the target was seen to `connect()`.
  - `UNSPECIFIED`: connections older than the capture that sit on none of
    its listeners. Nobody saw them open, so their record carries round
    trips alone.
- **What a record counts:**
  - each handshake at the ESTABLISHED transition the probe already times;
  - at CLOSE, each connection's life, its bytes (sent + received) and its
    requests;
  - the kernel's own smoothed round trip, `tcp_sock.srtt_us` (RTT<<3, in
    µs).
- **When the round trip is read:** at the byte tracepoints, at most every
  100ms per connection, and once more at the close. It is never read on the
  packet path. An idle connection is not sampled, and its estimate does not
  move without traffic either. The connection's row carries its last reading
  (`NetConn.srtt_ms`), absent when none was read.
- **A request is a burst of sends** that a received byte ends: #236's
  unanswered send, counted as each one begins. A request written in two
  sends is one. A stream or a push protocol has no requests to count.
- **A caller is not a peer.** A connection the target accepted is in no
  record, by either of two rules:
  - the flag the kernel set at the accept, which holds after the listener
    closes;
  - for a caller accepted before the capture, the listener table #236 seeds
    (`listen_eps`). The endpoint is the connection's key, never the
    socket's: at a CLOSE the kernel has already released the port, and
    `skc_num` reads 0 (`listen_key_at`).

  Accepted connections are counted by local port instead (`accept_ports`),
  when the target first touches each one.
- **Least and greatest are the histogram's ends.** The mean is exact
  (sum over count). A min and a max per peer in the kernel would be one more
  compare-and-swap loop on every sample, and the issue's question (has this
  peer got slower) is the histogram's.
- **Histograms are 32 buckets.**
  - A time's bucket i counts [2^i, 2^(i+1)) µs, RunqLatency's layout.
  - A count's bucket 0 counts 0, and bucket b counts [2^(b-1), 2^b).
  - A bucket is a log2 by halving. The unrolled loop of compares it
    replaced kept every comparison live, and the state handler passed the
    program's 512 bytes of stack. The halving takes it back to 328, against
    296 on main.
- **Bounded, never silently.** 1,024 records and 256 ports, plain hashes.
  Full, a hash refuses the new key and the sample is counted
  (`peer_health_lost`, `accept_ports_lost`).
- **The report** differences each record over the window
  (`NetworkReport.peer_health`): opens per second (the churn), the mean
  handshake and round trip, and the histograms. It ranks peers by opens,
  then by samples. The accepts come by port, with a rate.
- **What it cannot say:**
  - The TLS handshake is not timed: `tlsmeta` (#215) says how it was
    negotiated, by the same remote.
  - A busy connection and a quiet one weigh the same per 100ms of samples.
  - A transition the kernel skipped (#236) is an open, a close or an accept
    not counted. `skipped_runs` says how many.

The selftest's `peerhealth` case puts a netem delay of 20ms on lo for
packets to 127.0.0.4 (`delayLo`; lo must carry no qdisc of its own, and
the case removes its own). It plants each shape against peers in another
process:
- 127.0.0.4: a keep-alive connection held open past the window, and 5
  connections of one request each. Every handshake and every round trip
  sampled must read the delay, and the held connection's row too. The
  target's own `TCP_INFO` must read it as well, which checks the plant.
- 127.0.0.5: 100 connections of one request each, the request in two
  sends. One request each, 200 bytes each, short lives.
- 127.0.0.6: one connection carrying 100 requests over 3s. One
  connection, 100 requests, 20,000 bytes, and the life the target's own
  clock measured.
- 127.0.0.9, connected before the capture: round trips only, unknown
  origin.
- Callers: 10 accepted in the capture; one accepted before it and closed
  in it; one on a listener opened under the probe, answered after that
  listener closed. None is a peer, and the ones accepted in the capture
  are counted on their listeners' ports.

Every count must be exact, or short by no more than the transitions the
probe says the kernel skipped. That number must hold every skip the state
program's own count has. One run in ten here skipped one: the netem timer
releases a SYN in softirq, which can interrupt a tracing program running on
that CPU.

On the arm64 dev host (7.3), 27 of 27 in every run after the skips were
graded. Each rule undone fails its own check:
- no sampling at the byte tracepoints: the held connection's row has no
  round trip, 127.0.0.4 reads 5 samples, and 127.0.0.9 has no record;
- `srtt_us` not shifted: a 177ms mean against a 20ms delay;
- no accounting at the close: nothing closed, every one of 127.0.0.5's
  histograms empty (6 checks);
- each send counted as a request: 127.0.0.5 reads two requests each, and
  127.0.0.6 a bucket too high;
- no listener rule: the caller accepted before the capture is a peer;
- the listener's port read from the socket: the same caller, at its close;
- no accept flag: the caller answered after its listener closed is a peer.

The cost (`bench/results/2026-12-21-aarch64-peer-health-cost.txt`, main and
the branch attached to one target at once, on a loaded host):
- a connection that lives: no difference, since a send or a receive reads
  the round trip only every 100ms;
- a connection per request: +158ns on its first send and +88ns a state
  transition, about +0.6µs a connection against ~6µs of the probe's own;
- the target's rate under either arm does not separate beyond the host's
  noise.

### Which side stopped reading (#229)

A connection stalls the same way from either end when one side stops
reading: its receive window fills, and the other side's data waits. Which
side stopped tells a slow target from a slow dependency, and the kernel keeps
both on the socket.

- **The target's side is its receive window.**
  - `rcv_wup + rcv_wnd − rcv_nxt` is what the target still lets the peer
    send (`tcp_receive_window`). 0 is full: the peer cannot send until the
    target reads.
  - `rcv_nxt − copied_seq` is what it has not read, `SIOCINQ`.
  - Full since the last data received (`icsk_ack.lrcvtime`): with the
    window full, the last data is what filled it.
- **The peer's side is the kernel's own chronograph.**
  - `tcp_sock.chrono_stat[]` is what `tcp_info`'s `rwnd_limited` reads: the
    time the target's data waited on the peer's window, cumulative, in
    jiffies. An open interval runs from `chrono_start` to now.
  - `chrono_type` is a 2-bit bitfield on most kernels and a byte on 7.3, so
    it is read with `BPF_CORE_READ_BITFIELD_PROBED`.
  - Beside it: the peer's offered window (`snd_wnd`) and the target's unsent
    bytes (`write_seq − snd_nxt`, `SIOCOUTQNSD`).
- **Read where the program runs already, and at each reading.**
  - #229's round-trip samples (a send or a receive at most every 100ms per
    connection, and the close) read the chronograph too. What it gained goes
    to the row and to the peer's record (`rwnd_limited_ticks`). An open wait
    counts at each sample, so a connection that keeps receiving while its
    sends wait has the wait before it ends.
  - A `task_file` iterator linked to the target (6.1+, pid mode), #244's
    shape, reads every TCP socket's windows, queues and chronograph at each
    reading (every 500ms). Its record carries `bpf_jiffies64()`, so an open
    interval is measured to the reading.
  - Nothing on the packet path.
- **A wait before the capture is not the capture's.**
  - A row whose open the program saw counts from 0.
  - Any other row's first sample is its baseline, and what the chronograph
    held then is left out. Before it, the row has no count, never 0.
  - The collector applies the program's rule to the iterator's reading, so
    a row reads the same before its first sample and after.
- **The tick is measured** (`jiffyClock`, #244's). `CONFIG_HZ` is in no file
  every kernel has. The samples and the iterator's records carry (jiffies,
  clock) pairs. Until it is known the times are absent, and so is
  `NetThroughputSample.tick_ns` beside the records' ticks. It needs the
  target's TCP traffic or sockets over half a second.
- **On the wire** (`NetConn`), each absent where it was not read:
  `unread_bytes`, `unsent_bytes`, `recv_window`, `send_window`,
  `recv_full_ms`, `send_wait_ms`, `rwnd_limited_ms`. A peer's record carries
  `rwnd_limited_ticks` and `rwnd_limited_conns`: the connections the target
  opened that waited at all, counted at their close.
- **The report** differences a row's `rwnd_limited_ms` as it does its bytes,
  and each peer's ticks into `rwnd_limited_ms`. `window_stalls` lists the
  connections a zero window held at the last connection reading, ranked by
  how long: the target's (`recv_window` 0) and the peer's (`send_window` 0,
  its data waiting).
- **What it cannot say:**
  - The kernel keeps no chronograph for the receive side, so a stall of the
    target's that ended between two readings is in no count. The issue
    accepted that limit.
  - A window that is not 0 can hold data back too. Only a 0 is a stall.
  - Cgroup mode and kernels before 6.1 have no windows, and the probe's
    caveat says so. The peer's waits are still counted from the samples.
  - A connection older than the capture counts from its first sample.

The selftest's `zerowindow` case plants each side against peers in another
process. It grades a `--for` report and the readings on the bus against the
target's own sockets (`TCP_INFO`, `SIOCINQ`, `SIOCOUTQNSD`):
- 127.0.0.11, a dependency that reads nothing for 2.5s while the target
  writes 8 MiB, and talks every 100ms meanwhile.
  - Mid-stall: its window 0, and the row's wait `rwnd_limited` at the
    reading. So is the peer's record, from the receives.
  - After: the record's wait `rwnd_limited` to the tick, one connection.
- 127.0.0.12, a dependency whose 4 MiB the target does not read, and
  127.0.0.13, a caller whose upload it stops reading: window 0, the unread
  bytes `SIOCINQ`'s exactly, full since `tcpi_last_data_recv`.
- 127.0.0.14, a caller that reads none of the answer: the peer's window 0,
  the unsent bytes `SIOCOUTQNSD`'s exactly, the wait the socket's.
- The window's stalls are 12, 13 and 14, nothing else, and neither caller is
  a peer.
- 127.0.0.15, answered at once: no wait.
- 127.0.0.16, which waited 1.5s before the capture: none of it counted, in
  its row or its record.

On the arm64 dev host (7.3), 23 of 23, run after run; 127.0.0.11's record
read 2467ms against `rwnd_limited`'s 2467ms. Each rule undone fails its own
check:
- the open interval left out of the program's sample: the record reads 0
  mid-stall;
- no baseline for a row whose open was not seen: 127.0.0.16's record reads
  the 1.5s before the capture;
- the tick fixed at 250Hz on a 1000Hz kernel: every time 4x (6 checks);
- the collector counting an unsampled row from 0 whatever its origin:
  127.0.0.16's row counted before its first sample.

The cost (`bench/results/2026-12-22-aarch64-zero-window-cost.txt`, main and
the branch attached to one target at once):
- a connection that lives: no difference, a sample every 100ms at most;
- a connection per request: +75ns on its first send;
- the iterator costs ptop what #244's does on the same target: ~7ms a second
  at 10,000 sockets on a quiet host, ~0.4ms at 1,000. The target pays
  nothing.

### What a target's TLS plaintext holds, never the text (#216)

`--tls-classify` counts the personal data and secrets in a target's TLS
plaintext, by class and by destination. It never keeps or ships the text.
It runs #55's libssl probe in another mode (`TLSClassifyCollector`), and
`--tls` and `--tls-bytes` are refused beside it.

- **The text stops in ptop.**
  - Each call copies up to 4,095 bytes (`bpf.TLSClassifyBytes`) onto the
    ring. The collector reads a record in place (`ReadRaw`,
    `ParseTLSHeader`, no copy), classifies it, and zeroes it.
  - Only counts leave. `TLSClassification` has no byte field and two
    strings: the destination and the direction. Three tests hold it: the Go
    type by reflection, the wire schema by protoreflect, and an AST walk
    that fails if the classify path names the payload path's types
    (`TLSPayload`, `decodeTLS`, …).
  - Not erased: the ring's own pages, 8 MiB in the kernel and mapped into
    ptop, keep a record until a later one overwrites it.
- **The classifiers are a hand scanner, versioned** (`classifyPlaintext`,
  `TLSClassifiersVersion`). No regexp and no allocation: 457 MB/s on a
  4,095-byte record (arm64). Each class needs its own evidence:
  - CPF and CNPJ: the check digits (the alphanumeric CNPJ only in its
    formatted shape);
  - card: Luhn, and a network's prefix and length;
  - IBAN: mod 97, and the country's length;
  - phone_br: a valid DDD, and a marker (`+55`, a DDD in parentheses);
  - JWT: a header that decodes with `"alg"`;
  - by their prefixes: AWS AKIA/ASIA, GitHub, Slack, Stripe live, Google
    API, OpenAI and Anthropic keys;
  - also email, PEM private keys and a credential in a URL.
- **How often a class is a guess.** Over 16 MB of realistic background
  (`TestClassifyPrecision`): CPF 2.7 a MB, CNPJ 2.4, card 30, IBAN 0.12,
  every other class 0. Over random values in each shape
  (`TestClassifyShapedNoise`): CPF, CNPJ and IBAN 1%, a Visa-prefixed run of
  16 digits 10%. That is the chance a check digit passes, and a count is
  not proof.
- **The destination is the socket's, read in the program.**
  - `SSL_set_fd` maps the SSL to its fd (`tls_ssl_fd`), and `SSL_free`
    forgets it. A freed SSL's address is reused by the next one, which
    would otherwise inherit its socket. An SSL it was not seen for is found
    by its syscalls (#297, below).
  - Each call reads the fd's socket through the task's fd table, and its
    4-tuple, through CO-RE. So the tls probe now needs the kernel's BTF.
  - The kinds:
    - `remote`: ip:port;
    - `accepted`: a connection on one of the target's listeners, keyed by
      the listener's port. A caller's address is never kept. The listeners
      are read from `/proc/<pid>/net/tcp{,6}` (`listensOn`, #195's rule).
    - `no_fd`: a call that touched no socket, on an SSL with none known;
    - `not_inet`: a unix socket or another family;
    - `overflow`: past 512 rows, one row per direction.
  - `server_name` is not filled: `tlsmeta` (#215) has the names asked for, by
    the same remote.
- **The calls:** `SSL_write`, `SSL_read`, `SSL_write_ex` and `SSL_read_ex`.
  The `_ex` pair is what CPython 3.10+ calls. BoringSSL's `SSL_write_ex`
  calls `SSL_write`, which is skipped inside it, so a call counts once.
  Each is counted at its return, by what it moved. A non-blocking
  `SSL_write` that ended in WANT_WRITE used to count again at every retry.
- **The socket of an SSL opened before the capture (#297).** A service's
  pools are usually older than ptop, so most of its traffic read `no_fd`.
  - `tls_threads` keeps the SSL calls open on each thread, from entry to
    return. At `raw_syscalls/sys_enter`, the first stream socket the thread
    reads or writes inside a call is that call's. So the first call has its
    destination too.
  - Outside a call nothing is learned. A program that sends a memory BIO's
    ciphertext itself does it after `SSL_write` returned, and could be
    sending anything.
  - Only a stream socket counts: a callback can write a log file, or a
    datagram to syslog or statsd, inside the call.
  - `SSL_set_fd`'s fd is trusted over a syscall's. One learned is checked
    again at every call, since `SSL_set_bio` can change it unseen.
  - The calls nest, four deep: a connection through an HTTPS proxy is an SSL
    inside another. A call is matched to its return by the caller's stack
    pointer, and one whose return was missed is dropped when the stack passes
    it. A fifth is counted lost.
  - Without the tracepoint the probe runs `partial`, naming the gap
    (`tracepointGaps`, which `--caps` predicts from). A 32-bit target is
    refused, as io refuses one.
- **The reader is not woken per call.**
  - A record wakes it only past a quarter of the 8 MiB ring
    (`wake_bytes`), at most once a millisecond (`tls_woken`). Otherwise the
    reader reads every 50ms.
  - The payload probe's flag 0 woke a reader that kept up at every call, on
    the target's thread. That cost a 64-byte `SSL_write` +1.6 to +2.6µs.
  - cpuprof's rule (#221), every record past half forcing one, cost a
    4 KiB call +6 to +8µs where the reader could not keep up: it was awake
    already.
  - A record is 4,176 bytes whatever the call's length, so the ring holds
    ~2,000 calls.
- **Nothing is lost silently.** A call the ring has no room for counts in
  `tls_lost`, per CPU and by direction. It rides the reading
  (`lost_write_calls`, …) and the report, which differences it when the
  baseline carried it.
- **The report** differences each destination from its baseline to its
  highest reading. It ranks destinations by values found, then by bytes
  inspected, with the totals by class and `omitted_destinations`.
- **Where it runs:** pid mode, on the stream, the JSONL export, `--for`, the
  TUI's `?` overlay and its `--export` snapshot. `--mcp` and `-- <command>`
  refuse it.
- **What it cannot say:**
  - An SSL on a memory BIO has no destination: Node's, and curl's in some
    builds. Nor has the inner SSL of two.
  - An SSL older than the capture whose first call is served from data
    already read is `no_fd` for that call.
  - A stream socket a callback writes to first, inside the call of an SSL
    whose fd was not seen set, is taken for the connection's.
  - A socket driven by io_uring makes no read or write to learn from.
  - A value split across two calls is in neither. A compressed body, or
    headers HPACK-encoded, hide theirs.
  - Past 4,095 bytes a call is not read; its bytes are counted as skipped.
  - Go and static targets have no libssl.
- **The cost** (`bench/results/2026-12-23-aarch64-tls-classify-cost.txt`):
  - The target pays the uprobe's trap, as under `--tls`: a 64-byte call
    costs 3.2µs against main's 3.2–4.0µs, and 0.5µs bare.
  - The program costs 250–390ns a call against 100–240: the endpoint read
    and the copy.
  - ptop costs 12% of a core at ~310k 64-byte calls a second, where main's
    `--tls` reader costs 120%.
  - Since #297 a 64-byte `SSL_write` costs ~2µs more: a second trap, at its
    return. With tls the only probe, every host syscall pays ~70ns, most of
    it `raw_syscalls` being on at all. Beside the default probes, which have
    it on, nothing above the noise
    (`bench/results/2026-12-24-aarch64-tls-fd-from-syscalls-cost.txt`).
  - One reader classifies ~600 MB/s here. Past that, calls are lost, and
    counted: classified plus lost was the planted count at every size.

The selftest's `tlsclassify` case runs an OpenSSL program
(`testdata/tlsclassify.c`, linked with `-lssl -lcrypto`; no libssl headers
fails the case). It sends plaintext the case wrote to TLS servers in the
selftest, by each path:
- `SSL_set_fd` and `SSL_write`: CPFs and emails, beside decoys shaped like
  them (a CPF a check digit off, a millisecond timestamp, a card failing
  Luhn, a UUID);
- `SSL_write_ex` out and `SSL_read_ex` back: JWTs out, AWS keys in;
- a socket BIO the program made itself: cards, at its remote. Then the same
  SSL, cleared and given another socket: that one's row;
- two connections opened before the attach, one written to and one read from.
  Before each write a BIO callback writes a log file and a UDP socket;
- a memory BIO whose ciphertext the program sends itself after each call:
  `no_fd`, and no row for the socket;
- an SSL inside another: the inner calls `no_fd`, the outer ones exact
  against the program's own count;
- one non-blocking `SSL_write` of 16 MiB, made again until it is through: one
  call;
- one call of 10,000 bytes: emails in the first 4,095, CPFs past them;
- a caller from 127.0.0.25 on the program's listener: `accepted`, by port;
- an SSL freed with its socket open, then a new one at the same address
  writing through a BIO.

It grades every row's calls, bytes and counts exactly, no other row, nothing
lost, and no planted value (nor the caller's address) in the report or in
any reading on the bus. On the arm64 dev host (7.3, OpenSSL 4.1.1), 23 of 23.
Each rule undone fails its own check:
- no socket learned: every connection without a seen `SSL_set_fd` reads
  `no_fd`;
- a call left open past its return: the memory BIO's calls get its socket;
- any socket, or any fd, taken: the UDP socket or the log is the destination;
- a learned fd never checked again: the second socket's emails on the first's
  row;
- no nesting: the inner calls are lost;
- a write counted by what it was given: 6 calls for the one made again;
- no `SSL_free` hook: the successor's 5 phones land on the freed SSL's row;
- no `_ex` hooks: both of B's rows are missing;
- no listener rule: the caller is a `remote` row, and its address is in
  the report;
- skipped bytes not counted: the 5,905 past the cap read 0.

### What became of each DNS query (#237)

`dns` reads the DNS messages the target sends to port 53 and reads back, over UDP
and TCP, and says of each query what became of it. Target mode: pid, cgroup and
tree. Node mode has a lane of its own ("DNS on a node", below).

- **It reads the target's own calls,** on `raw_syscalls`: sendto, sendmsg,
  sendmmsg, write and writev, and their reading twins. The issue's first
  candidate was a cgroup socket-buffer program. It needs CAP_NET_ADMIN, runs on
  every packet, sees a TCP segment and not a message, and on receive runs in
  softirq with no owner (#135). Node mode measured both, and
  took neither (below).
- **No reading carries an address that was answered.** The program copies the
  question label by label. Of an answer to A or AAAA it copies the records too,
  for the names of connections (#217, below), and they stay in a table in ptop.
  A reverse lookup's name is an address, so it is shown as `*.in-addr.arpa` or
  `*.ip6.arpa`.
- **Every query has one outcome:** `queries` = the rows + `pending` +
  `untracked`. So a failure rate has its denominator.
  - A query times out 5s after its send (`DNSTimeout`, on the wire). An answer
    read later is a `late_answer`, and the query stays timed out.
  - An answer that came and could not be read is `unread`, not a timeout: a
    TCP stream whose length and header are cut across reads. The first version
    read those as timeouts, and a slow parser looked like a dead resolver.
  - `superseded`: musl asks every resolver at once and takes the first answer.
- **A query is sent again** when the same question had no answer yet, and the id
  is the same or a second has passed. The gap's histogram shows the library's own
  timeout as a peak. ptop does not name the cause.
- **A search list is not failure.** Each step before the name is found answers
  NXDOMAIN. When another form of the same name succeeds within 2s of the last,
  its misses are counted in `search_path`, beside the count and never taken out
  of it. The forms must share their first label and be one name under different
  domains (`sameLookup`). A list whose last domain is unrelated to the others is
  not told from failure.
- **What is not observed is said.** Sends to port 853 are `encrypted_sends`. DNS
  over HTTPS, another port, a cache inside the process, a resolver behind a unix
  socket and io_uring cannot be seen, and nothing counts them.
- **A cache on the node is two legs,** each a row, by the resolver asked. They
  are told apart by the resolver alone: a row carries no process.
- **glibc reads no ICMP refusal.** A resolver with nobody on its port reads
  `timeout` there, asked again within a millisecond. Go reads ECONNREFUSED, a
  `socket_error`.
- **A loop is unrolled for old verifiers.** Before 6.2 or so, a loop whose first
  instruction is reached by falling through from its last is refused
  ("back-edge"). The kernel matrix found it: 5.10, 5.15 and 6.1 loaded nothing.
- **The cost** (`bench/results/2026-12-24-aarch64-dns-cost.txt`): ~1.2µs a query,
  10-45ns on another read or write of the target beside the default probes.

The selftest's `dns` case plants resolvers in the selftest and a glibc program
(`testdata/dns.c`) in a mount namespace with a resolv.conf of its own. It grades
every row and name, one dropped query's retransmit at glibc's 3s, an answer past
the wait, a search list of five, each shape of call, DNS over TLS as not
observed, no planted address anywhere, a cache's two legs in one cgroup, and a
full ring's losses. This process asks the same resolver, and none of it counts.

On the arm64 dev host (7.3), 13 of 13. Each rule undone fails its own check:
- the filter's answer ignored: every row, and this process's names;
- a peek read as an answer: 5 answers with no query;
- one message a call: the second of a sendmmsg is missing;
- a length read on its own not remembered: 8 of 18 TCP queries;
- an unreadable answer not said: 2 timeouts;
- a read's error ignored: ECONNREFUSED reads as a timeout;
- no search rule: 20 misses read as failures;
- no retransmit, a late answer taken as one, truncation ignored, a reverse name
  shown, port 853 or the ring's losses not counted: each its own.

### Which name a connection is for (#217)

An egress row said `1.2.3.4:443`, and an address of a CDN is thousands of names.
The answers the target read say which name it had asked for. Each connection it
opened carries them (`NetConn.names`, `name_state`), and so does each connect that
failed (`NetErrorEvent`).

- **The kernel sends the answers as they are,** up to 1,024 bytes past the
  question, behind their response, and ptop parses them (`parseDNSAnswers`). A
  ring is read in the order its records were reserved, not submitted: the first
  version waited for the answers ahead of their response, and named nothing.
- **A name is the process's and the connect's.** The table (`connNames`) is keyed
  by the process that read the answer and the address. A connection takes what
  its process had read before its connect() (`net_val.tgid`, `syn_sent_ns`). What
  a child resolved is not its parent's.
- **The states are what is known,** and there is no best guess:
  - `RESOLVED`: one name, live at the connect. A name is live for its TTL, or
    for 30s when that is shorter: a program resolves and then connects, and a TTL
    of 0 is common.
  - `AMBIGUOUS`: several, the latest first.
  - `EXPIRED`: the process kept an address past its TTL.
  - `UNRESOLVED`: it read no answer with this address, nor did its resolver give
    it one.
  - `UNSPECIFIED`: accepted, older than the capture, no dns probe, or an answer
    that may have named it was lost, cut or not understood. A loss is dated, and
    spoils only the connections after it.
- **A connect's name waits for the answers read before it.** They come by another
  ring, read every 50ms. A connection's row is named again at each reading until
  they are in. A failed connect is one event, so it waits, 500ms at most.
- **A name is live for stretches of time,** each from an answer to the end of the
  last one's time to live. A program that resolves before every connect reads a
  second answer before its first connection is named. Kept by its latest answer
  alone, the first connection was told it had no name.
- **A peer carries every name its address was resolved from** (`PeerHealth.names`),
  not which of them its connections were for.
- **What the target asks of each zone** (`Dns.zones`): queries, names it had not
  asked for before, the bytes in front of the zone, and those names' entropy. A
  tunnel's names are new each time, long, of many characters. A CDN's hashed ones
  are few and come back. No verdict. A zone is the registered domain, by the
  public suffix list (`golang.org/x/net/publicsuffix`, a module gRPC brings
  already). `Dns.names` is every name asked for.
- **The program is at the old verifiers' edge.** The answers' place used the
  length the name's loop had returned, and the verifier then followed each of
  its 48 ends alone, in each of the 4 messages a call can carry: 5.10 gave up past
  a million instructions. Read back from the record, the length is any number:
  292k instructions became 138k on 7.3, against 121k without the answers.
- **What it cannot say:**
  - A name from a cache filled before the capture. Its connection is
    `UNRESOLVED`. One from `/etc/hosts`, DNS over TLS or HTTPS, or a resolver
    behind a unix socket is the `resolver` probe's, below, and `UNRESOLVED` where
    that does not run.
  - A resolver that is another process of the target: the answer is that
    process's.
  - The hints of an HTTPS record, and an address past the 1,024 bytes.
  - A CNI that rewrites the address at connect() shows the backend's.

The selftest's `names` case runs a glibc program (`testdata/names.c`) that
resolves and connects as told, by pid and in a cgroup. Each planted address is one
connection, graded by its name and state: one name, two on one address, an alias,
a TTL of 0, one that is over, a mapped and an IPv6 address, one resolved after the
connect, one resolved again right after it, one by a child, none, one from before
the attach, and the first and the last of an answer of 90 addresses. Then two
refused connects, a peer's names, and 300 queries each of a tunnel's zone and a
CDN's.

Last, 64 answers read at once into a ring of one page: a connection before the
loss is `UNRESOLVED`, and one after it is not.

On the arm64 dev host (7.3), 13 of 13. Each rule undone fails its own check:
- the table by address alone: the child's name is its parent's (in the cgroup);
- an answer read after the connect taken: the one resolved too late is resolved;
- a name kept by its latest answer alone: the one resolved again is unresolved;
- no expiry, or no 30s: the name that is over is live, or the TTL of 0 is over;
- the latest of several taken as the name: 127.0.0.63 reads resolved;
- a cut answer not said: its 90th address reads unresolved;
- a lost answer not said: the connection after it reads unresolved;
- a connection from before the attach asked about: unresolved;
- a failed connect that does not wait: no refused connect has a name;
- AAAA answers left out: the IPv6 connection;
- every name new, or the dots counted: the CDN's 300 for 20, the entropy.

A mapped address is unmapped in two places, so `connnames_test.go` holds that one.

The losses are read before the table is said to be complete up to a moment
(`advanceNames`). Read once a second with the snapshot, as they first were, a
connection opened in that second was told to have no name, for good.

The cost (`bench/results/2026-12-24-aarch64-dns-answers-cost.txt`): +0.2 to +0.5µs
a query with an answer, and ptop's 2µs a query become 4 to 5.

### The names no answer on port 53 gave (#217)

A connection was `UNRESOLVED` when its name came from `/etc/hosts`, DNS over TLS
or HTTPS, nscd or systemd-resolved. The program still asked for it by name, and
`resolver` reads that: a second source of the same table (`connNames`), and a
reading of its own (`Resolver`). Pid mode.

- **Two lanes, by uprobe:**
  - `getaddrinfo` of the libc mapped into the target, at its return. glibc and
    musl lay `struct addrinfo` out alike. It reads the name and up to 48 nodes of
    the list. A longer list is said to be cut.
  - Go's `net.(*sysDialer).dialSingle`, at its entry. It has the address it is
    about to connect to and, in the dialer, the name it was asked for. A uretprobe
    on Go code is out (#154), so no lookup function would do.
- **Where Go keeps the dialer's strings moves with `net.Dialer`,** whose size was
  read from ten toolchains, 1.17 to 1.27 (`goNetworkOffset`). A dialer whose
  network does not read as one is counted (`dials.unknown`), never guessed at. A
  Go that passed arguments on the stack is refused.
- **`gethostbyname` is not read.** Nor is `getnameinfo`.
- **An address asked for by its number is no lookup** and gives no name. A name
  never ends in a number, so `127.1` is an address too (`hostName`).
- **A short name and the answer that completed it are one name.** A pod asks for
  `web` and port 53 answers `web.shop.svc.cluster.local`. Told apart, every such
  connection would be ambiguous. They are one only when one of the target's own
  search domains makes the difference (`sameLookup`): `a.com` is not `a.com.br`.
  The domains are read from the target's `resolv.conf`, again when it changes.
- **getaddrinfo gives no time to live,** so its names are live for 30s.
- **Nothing is told until every source that runs is read up to the connect.** A
  second name could still be in a ring. `UNRESOLVED` takes both: the probe on port
  53 alone, where the resolver cannot attach, tells it as before.
- **A lane that did not attach is a gap** (`partial`), and a target with neither a
  libc nor a dialer is `unsupported`.
- **A libc is known by its file's name, exactly.** The first version took any
  name holding `musl`, and hooked the program built for it instead of its loader.
  The heap lane used the same rule.
- **The cost** is per lookup: 2.3µs a `getaddrinfo`, 1.6µs an address a Go
  program dials (`bench/results/2026-12-24-aarch64-resolver-cost.txt`).
- **What it cannot say:**
  - A static C program's lookups, and a resolver of its own (c-ares, which is
    Node's `dns.resolve`, or Netty's). Their queries on port 53 are the dns probe's.
  - An address a program resolved and then dialled by its number, in Go. Its
    name is known only if port 53 gave it.
  - A name kept by the program longer than 30s, with no time to live to go by,
    is `EXPIRED`.
  - In cgroup mode there is no such probe, and the names are port 53's.

The selftest's `resolver` case gives a program a hosts file of its own in a mount
namespace, and runs it three times: against glibc, against Alpine's musl, and as a
Go program. It grades each connection's name and state, every name's calls and
failures, the time in the calls against its own clock, a list of 60 addresses, a
ring of one page with 64 lookups at once, a dialer looked for a word away
(`bpf.MislayGoDialerForSelftest`) and a static program.

On the arm64 dev host (7.3), 14 of 14. Each rule undone fails its own check:
- no search domains: `web` is ambiguous; the short name kept: `resolved web`;
- an address by its number taken as a name: 12 lookups for 11, and 127.0.0.86 has
  a name;
- a name resolved after the connect taken: 127.0.0.87;
- a cut list not said, in the program or in ptop: the address past it reads
  `unresolved`;
- what the ring lost, or a dial that could not be read, not counted, or counted
  and not told to the table: the connection after it reads `unresolved`;
- the dialer's place a word off: no name, 6 dials unknown;
- the errors ignored, IPv6 left out, the time not taken: each its own;
- a libc known by a part of its name: the musl program has no probe.

### How a target negotiates TLS (#215)

`tlsmeta` reads each TLS handshake the target makes or answers, and says what
was agreed or how it failed. On by default, in pid, cgroup and tree scope. This is
the first part: whether the target verifies the certificate, and from which call
site, needs the libraries' own functions and is left for later.

- **The wire, not the library.** A TLS connection begins in the clear, whatever
  wrote it: OpenSSL, Go, Java or rustls. The issue proposed uprobes on each
  library's accessors, one table a library and a version. The target's own calls
  on its TCP sockets (`raw_syscalls`) need none.
- **What is copied, and where it stops.** Handshake (22) and alert (21)
  records, and the header of a `change_cipher_spec` (20). A direction ends at the
  first `change_cipher_spec` or application data (23), whose bytes are never read
  past the header. Once both ended, the socket costs one lookup a call.
  - The issue asked for no read of a payload buffer. This reads the socket's
    buffer, and only those records of it.
  - A certificate gives its key's type and size. Its subject, a session id and a
    random are parsed over and never kept.
- **TLS that begins late counts too:** STARTTLS, and a tunnel through a proxy's
  CONNECT. The program looks at 16 calls of a socket before it gives up. One of
  under 5 bytes weighs a 64th: curl reads a proxy's answer a byte at a time.
- **When a handshake is over:**
  - TLS 1.3 at the ServerHello: what follows is encrypted. An alert after it
    is too, so a certificate refused in TLS 1.3 reads `negotiated`.
  - TLS 1.2 and before at the first `change_cipher_spec`. The server's with no
    ServerHelloDone before it is a resumed session.
  - A fatal alert, a close, or 10s with nothing (`unanswered`).
  - `unread`: the records could not be followed. Never a guess.
- **`handshakes` = the rows + `pending` + `untracked`.** A connection first met
  at an encrypted record is `not_seen`. The report's `suites` are over every row,
  before the list is cut, so an absent version was not negotiated.
- **A caller is a listener's port.** Its address is never kept.
- **HTTP in the clear:** nine bytes of a send are compared with the methods in
  the kernel, and none is copied. By remote where it is a public address, and
  one count for the private ones. CONNECT is left out: TLS usually follows it.
- **The names are IANA's registries**, committed as published
  (`internal/tlsparams`, `make tlsparams`), #139's rule. A value nobody assigned
  is its number.
- **A TLS 1.2 signature scheme fixes the hash alone.** A P-384 key signs under
  `ecdsa_secp256r1_sha256` there. `cert_bits` has the key.
- **A copy's length is masked in assembly.** Before 7 or so the verifier lost
  the bound when the compiler moved it to another register. The kernel matrix
  found it: 5.10 to 6.6 loaded nothing.
- **What it cannot say:** DTLS, QUIC, io_uring, and a handshake whose first
  record header is cut across two reads.
- **The cost** (`bench/results/2026-12-25-aarch64-tlsmeta-cost.txt`): 4-8µs a
  handshake, ~40ns a read or write beside the default probes.

The selftest's `tlsmeta` case runs an OpenSSL program (`testdata/tlsmeta.c`) and
a Go one against `crypto/tls` servers in the selftest. What each row must say is
what the server's own library says of the connection. It plants TLS 1.0, 1.2 and
1.3, RSA and ECDSA certificates, resumed sessions, an alert each way, a close, no
answer, STARTTLS, a proxy, each form of call, a peek, callers on the program's
listener, a connection older than the capture, and HTTP to a public and a private
address. A second tracer keeps what the kernel copied. No other row may be
there, and no secret, subject or caller's address in the reports.

On the arm64 dev host (7.3), 23 of 23. Each rule undone fails its own check:
- the filter's answer ignored: this process's side of every handshake;
- application data not told by its type, or a `change_cipher_spec` not the end:
  the second tracer holds it;
- a short look weighing a whole one: STARTTLS and the proxy are missing;
- a peek read as a read: `unread`; one buffer a call: 4 of 6 raw ones missing;
- a peer's close, a connection met late, or the ring's losses not said;
- a resumed session not told; an alert given to the wrong side; the name's case
  kept; a private address listed; a caller's address kept; a second request on
  one connection counted.

### Whether a client verifies the certificate (#215)

A client that takes any certificate sends what a careful one sends. `tlsverify`
reads it from the library, as each handshake begins, and names the function that
began the ones that take anything. Pid mode, beside `tlsmeta`.

- **At the handshake, not where it was set.** A service sets its context at its
  start, long before ptop attaches. So the site is where the connection is made,
  not where `SSL_CTX_set_verify` was called.
- **OpenSSL's field is found in its own code** (`internal/bpf/openssl.go`). The
  verify mode is at 0x560 of an SSL in 1.1.1, 0x968 in 3.0, 0x950 in 3.5 and
  0x9a0 in 4.1. `SSL_get_verify_mode` is a load of it, so its machine code says
  where. Ten builds are in the test, and BoringSSL's accessor is refused. An
  accessor that is not a load is a gap, never a guess.
- **Go's is in the Conn's Config,** at a place that moved in 1.21 with QUIC's
  field. An ENTRY uprobe on `clientHandshake` (#154).
- **`tlsmeta` finds the socket.** The library's call notes what it was told by its
  thread, or its goroutine, and the ClientHello's send takes it
  (`tlsverify.bpf.h`). A goroutine can wake on another thread before it writes.
  - A handshake through a memory BIO has no socket on its thread. It is reported
    at its end, with no remote, and its ClientHello is `not_read`.
- **`handshakes` = the rows with a remote + `not_read` + `pending` +
  `untracked`.** One made by a library nobody watches is in `not_read`, so
  "0 unchecked" can be read against what was seen.
- **They count from the attach** (`tlsVerifyAgg.from`). The ring still holds
  ClientHellos of before it, and a Python client that dialled 100 times a second
  read 1 to 5 of those as `not_read`.
- **A callback counts only with `SSL_VERIFY_PEER`.** Without it the library goes on
  whatever the callback answers. CPython 3.12 has one on every context, and
  `CERT_NONE` read as a program that checks by itself.
- **No verdict.** nginx sets `SSL_VERIFY_NONE`, asks `SSL_get_verify_result` and
  refuses by it. `curl -k` asks and goes on. `result_read` says it was asked.
- **What it cannot say:**
  - A handshake `SSL_write` or `SSL_read` begins by itself, after
    `SSL_set_connect_state`, does not go through `SSL_do_handshake`: Node's. An
    OpenSSL in a static binary, BoringSSL, rustls, Java. All `not_read`.
  - A libssl loaded after the attach.
  - Whether the host's name is compared, and
    `SSL_CTX_set_cert_verify_callback`.
  - `net/http` shakes hands on a goroutine of its own, which has no frame of the
    application's: such a site has a stack and no `call_site`.
- **The cost** (`bench/results/2026-12-25-aarch64-tlsverify-cost.txt`): ~4µs an
  OpenSSL handshake.

The selftest's `tlsverify` case runs an OpenSSL program (`testdata/tlsverify.c`)
and a Go one against TLS servers in the selftest. It plants, each a count of its
own: any certificate taken, from two functions and with the verdict asked, a
verified one, a refused one, a callback, a non-blocking handshake in turns, one
through memory, one that `SSL_write` begins, and callers of the program's own
listener by both ways. In Go: the same with `InsecureSkipVerify`,
`VerifyConnection` and `VerifyPeerCertificate`, and `net/http`.

On the arm64 dev host (7.3), 15 of 15. Each rule undone fails its own check:
- a server's handshakes taken: rows nobody made;
- the end of a call not noted: what `SSL_write` begins is given the last call's;
- a call made again taken for a new handshake: the one through memory has no
  site;
- a callback counted without `SSL_VERIFY_PEER`: a program that takes anything
  reads as checking by itself;
- the verdict asked twice counted twice;
- a freed SSL not forgotten: the next one at its address is not read;
- one through memory not reported, or one with a socket reported twice;
- the mode, `InsecureSkipVerify` or a callback ignored;
- a goroutine told by its thread: no Go handshake is read;
- the TLS library's own frames kept: `crypto/tls` is the site;
- one with no library never given up on: 12 pending.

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

### The observer's cost is charged to the target

A uprobe runs on the thread that tripped it, so its cost lands in the TARGET's
own CPU accounting — and ptop's CPU axis samples the target on-CPU, so ptop
then reports it as the target's CPU. That is not a rounding error: measured at
1.1M allocations/s, one stack walk per allocation made the target take **+252%**
longer per unit of work, and the alloc-heavy arm of an A/B pair came out hotter
than the compute-heavy one — inverting the comparison the axis exists for.

Hence `goalloc.bpf.c` samples its stack walk by bytes allocated
(`--heap-sample-bytes`, default 512KB — the same rate Go's own heap profiler
uses). Totals stay exact (a sampled allocation is credited with everything
allocated since the previous one) while per-site attribution becomes an
estimate, and `HeapSnapshot.sample_bytes` says so on the wire. What remains is
the uprobe trap itself, which no amount of sampling removes; `--disable heap`
is the only way to stop paying it.

**`top_call_sites` says how complete it is.** The kernel keys its heap
aggregates by stack id, so stacks reaching the same application call site are
folded together (`foldCallSites`) BEFORE the top-N cut — otherwise the cap is
counted in stacks, and a function reached six ways holds six of the eight slots
while a busier single-stack site falls out (#109). The snapshot then reports
`total_call_sites` and `omitted_alloc_count` / `omitted_alloc_bytes` /
`omitted_live_bytes`. A consumer needs them to read ABSENCE: with a truncated
list there is no way to tell a site that stopped allocating from one that
stopped being reported, and those call for opposite responses
(sunnysystems/witness#69). Equal counts mean the list is a census; otherwise the
omitted totals bound what any one missing site can account for.

**The sampling threshold is random, and that is load-bearing.** Allocation
patterns are periodic — a handler allocates the same objects in the same order
every request — and a fixed threshold crossed by a periodic byte stream always
crosses at the same phase of the cycle, so one call site takes every sample and
the rest take none. On a workload alternating a 152-byte allocation with a
1048-byte one, a fixed threshold split the bytes 1.1:1 where the truth is
6.9:1; drawing the threshold uniformly from `[1, 2·rate]` put it at 8:1 (an 89%
share against a true 87%). Any future sampler in this codebase inherits the
same trap.

The rule for any new probe: measure what it costs the target
(`make bench`, `bench/README.md`), and if the cost scales with something the
target does often, sample it rather than shipping a probe that replaces the
program it observes.

### A table someone curated is a guess about the target (#139)

Syscall names used to come from a hand-picked list of the ~50 syscalls "that
will dominate the top-N", and the most frequent syscall of a real Go process —
`epoll_pwait` on amd64 — was not on it, so the one row that says "this process
is idle" came out `syscall_281`. The tables are now the kernel's own
`syscall.tbl` files, committed verbatim under `internal/syscalltbl` at a pinned
tag and turned into Go by `gen.go`; `TestSyscallNamesCoverKernelTables` reads
the `.tbl` files back, so an entry the kernel lists cannot go unnamed. Anything
that maps kernel numbers to names (errnos, signals, ioctls) should follow the
same shape: generate from the kernel's table, never from expectations.

The same report found `latency_ns` shipped as 0 on every row — measured by the
kernel, dropped by the collector — and a consumer dividing it by `count` and
publishing `avg_latency_ns: 0`. It is now exported, and it is `optional` on the
wire: absent says "not measured", which is the only way a scalar can refuse to
be read as zero. That is the general fix whenever a field might not be measured.
It is a sum over threads too, so it can exceed the capture's wall time.

### The selftest grades, and CI runs it (#155)

`go test -tags=ebpf` compiles every probe and loads none: it runs unprivileged.
Every accuracy bug the axes have had (#108, #109, #121, #135, #139) passed it.
`cmd/ebpfselftest` is the lane that loads them, as root, against its own
process, and the `selftest` job in `ci.yml` runs it natively on amd64 and arm64
GitHub runners (#123 was an arm64-only wrong answer).

A grader is as gameable as what it grades — the best-scoring agent in Gregg's
"Performance Prompts" grading (SREcon EMEA 2026, slides 40–42) was invalid,
because it raised the score without being right. So:

- **Plant the answer, grade the value.** Each case plants a behaviour whose
  answer it knows before it measures (a duty cycle, a function, a byte count)
  and checks the number against it, with a tolerance taken from that axis's own
  uncertainty. "Something was emitted" is not a grade.
- **Every reading prints one line:** axis, claim, `want`, `got`
  (`grader.check`), so a failure names the axis and the size of the miss.
- **A case that cannot take its reading fails** (`grader.broken`). SKIP is for
  a condition of the host (no cgroup subtree to target), never of the code under
  test. `-run` with a name that matches no case exits 2 instead of running
  nothing, since an empty suite passes.

- **Grade the collector's value, not the tracer's.** The new cases read what a
  collector publishes, because that is where #109, #121 and #139 lived. A check
  over a census (sites + omitted = total) needs a workload that overflows the
  list, or it only ever sees `omitted == 0` and passes by vacuity.
- **A planted workload must not have a period.** A fixed cycle sampled at a
  nearby fixed rate splits samples by phase: twelve 1ms slices gave six of
  twelve functions every sample. Draw slice lengths at random.

- **A blocking planted call runs with signals blocked** (`quietThread`). The Go
  runtime sends SIGURG to its own threads, most during a GC: a sleep or a timed
  wait then ends in EINTR and is re-issued, which is one more real call.
  Unprotected, an exact count holds only when no signal happened to arrive. The
  `restart` case plants its signals on purpose (#160).
- **A spinning planted thread does not block signals.** SIGURG is also how
  the runtime stops a loop that makes no call it can check: a small leaf
  function gets no preemption check. `hostpace`'s hog first ran as a
  `quietThread` calling one, and the first GC beside it waited for it
  forever. The full suite hung there with the hog the one thread running. The
  case now plants a `runtime.GC()` beside the hog.

- **A planted C allocation must be one the compiler cannot drop.** The libc
  lane's target is a C program (`testdata/libcheap.c`, compiled at run time:
  this binary is static Go and has no libc to probe). Its first run planted
  nothing: GCC removed every `malloc` whose block went into a `static` array
  that was never read, and the heap read 1 MiB for 10 planted. The blocks now
  go into globals, the build passes `-fno-builtin`, and the quantities reach
  the C program as `-D` defines, so the grader and the workload share them. No
  C compiler is a failure of the case, not a skip: it is the libc lane's only
  grade.

- **Wait for readings, not for time.** A collector's reading can be seconds
  late: the futex collector's first one symbolizes its sites, measured at
  0.43s to 6.4s on a busy host, and a 1.2s settle closed the `restart` case's
  window before any lock was read. `collectReadings` waits for the readings
  that follow the plant, and fails past a bound.
- **A count of per-occurrence events is graded at the tracer** when the
  question is the kernel's. The collector's queue sheds them when its reader
  falls behind (#121): `mapcalls` read security 251 short with no run skipped.
  The shed is counted now (#272), but a grade of the kernel still should not
  depend on how busy the selftest's own reader was.
- **The selftest is its own target, so its own I/O is the target's.** Under
  load the io collector's fdinfo reads, preempted, land in the latency
  histogram beside the planted reads. A bound on the histogram has to account
  for them from evidence, as `io` does, not assume them away.

What it found on its way in: a raw futex wait from Go named
`syscall.Syscall6` as its lock (`isLockInfraFunc` now steps over the syscall
wrappers); #159, where the io probe loses writes and fs events made on any
CPU but the first on kernel 7.0 (fixed: see below); #160, a read the
kernel re-runs after a signal counted twice (fixed: see below); and the libc
heap lane naming, for every call site, the function that called the
allocating one (fixed: see below).

A new axis, or a fix to one, adds its planted case in the same PR.
`sudo ./bin/ebpf-selftest -list` names the cases; `-run cpu,net` runs a subset.

### read and write are split by the class of fd they hit (#176)

`read` and `write` by name mixed two things a consumer must tell apart: the
application's I/O, and the Go runtime's netpoller waking itself through an
eventfd (`netpollBreak` writes it, the poller reads it). On an I/O-free Go
program every read and write was on one `anon_inode:[eventfd]`, and between two
runs of the same binary the pair went from 79 to 682 calls (witness#144).

`syscalls.bpf.c` classifies the fd at `sys_enter` for the read/write family
(read, write, readv, writev, pread64, pwrite64): the file's inode type, read by
CO-RE through minimal `___ptop` structs (`task → files → fdt → fd[n] →
f_inode → i_mode`), no vmlinux.h. An anonymous inode has no type bits:
`anon` (eventfd, epoll, timerfd, signalfd), then `socket`, `pipe`, `file`,
`char`, `other`, `unknown`. The split rides `SyscallStat.fd_classes` and adds
up to the totals exactly; the restart path (#160) carries the class with it.
The selftest `fdclass` plants each class, and its `anon` reads one or two over
the planted count: the selftest's own runtime waking its netpoller.
### A Go pause is timed at the runtime's own entry points (#175)

`gopause` times every stop-the-world of a Go target: two ENTRY uprobes, on
`runtime.stopTheWorldWithSema` and `runtime.startTheWorldWithSema`, the start
keyed by tgid (one stop at a time per process; the restart can run on another
thread). It is exact. The runtime-agnostic idea — every thread descheduling at
once — would be a heuristic with no ground truth, would read an idle process the
same way, and in Go misses the thread that stopped the world and keeps running.
The JVM got exact boundaries of its own instead (#189, below); .NET can get
that detector later, measured against these.

- **Entry uprobes only**, like the Go heap lane: a uretprobe on Go code breaks
  the GC's stack walk (#154).
- **A target that is not a Go program is `unsupported`** in the probe set, never
  an attached probe reporting no pause. `bpf.ErrNotGo` is declared in both
  builds so `Set` can tell the two apart.
- **The event is cumulative** (`GoPauses`: count, sum, log2(µs) histogram), the
  `RunqLatency` contract: a consumer differences two snapshots.
- **The selftest plants the answer:** with the automatic GC off, `runtime.GC()`
  stops the world exactly twice a cycle (sweep termination, mark termination),
  and 20 cycles read 40 pauses. A target that is not Go (pid 1) must refuse.

### A JVM pause is timed at HotSpot's own boundaries (#189)

`jvmpause` is `gopause`'s twin on a HotSpot JVM: a JVM target used to read
`gopause: the target is not a Go program` and have no pause axis at all, and
witness's JVM calibration found that a 9× GC rate barely reached the rest of
the signature. Two lanes, both in `libjvm.so`, both timed by ENTRY uprobes:

- **Safepoints:** `SafepointSynchronize::begin()` to `::end()` (mangled names in
  `.symtab`; they are local, so `.dynsym` does not have them). A safepoint is
  the JVM's stop-the-world, GC or not, and `begin()` includes reaching it, so
  this is the closer twin of Go's STW.
- **Collections:** HotSpot's own USDT probes `hotspot:gc__begin`/`gc__end`
  (`SvcGCMarker`, which every collector puts inside its pauses). A probe has
  several sites, 4 each in Temurin 21, and **every site must be attached**:
  attached at the first site only, G1's full collection reads 0 for 20.
  `pkg/symbol/usdt.go` reads them, honours a semaphore through the uprobe's
  `RefCtrOffset` (Temurin's have none), and fails rather than skip a site it
  cannot place.
- **Keyed by thread, with a depth.** Begin and end run on one thread (the VM
  thread; a scoped marker). A begin inside an open one only deepens it, so the
  outer pair is the pause. Nested markers were not seen under G1. The depth is
  a guard.
- **A lane attaches whole or not at all,** and one missing is a caveat on an
  ACTIVE probe (`GC pauses only: …`, `safepoints only: …`) with that lane ABSENT
  on the wire, never a zero histogram. Neither lane is `failed` naming both.
  No `libjvm.so` mapped is `unsupported` (`bpf.ErrNotJVM`, declared in both
  builds like `ErrNotGo`). Measured by stripping a Temurin `libjvm.so` each way.
- **The cost is four traps per pause.** Nothing fires per allocation or per
  call, so there is nothing to sample.

The selftest's `jvmpause` case runs a real JVM (`testdata/JvmPlant.java`, in
source-file mode, so CI installs a Temurin JDK and passes `JAVA_HOME` through
`sudo`). No JDK fails the case, as no C compiler fails `heap`. The program
plants 20 `System.gc()` under G1 and reports the JVM's own census over the
same span: HotSpot's safepoint count and time (`sun.rt.*`, read through
`HotspotRuntimeMBean`) and the GC MXBeans' collections. Collections must
match exactly. Safepoints may exceed the JVM's count by 2, for the idle gaps
around its span. Their time must be within 2ms + 5% of the JVM's, and the
collections within the program's own clock around each `System.gc()`. On
OrbStack 7.2: 20/20, 20/20, 191.7 ms against the JVM's 192.

### A stack taken at a function's first instruction is one frame short (#155)

The libc heap lane captured the call site's stack in the uprobe on `malloc`,
at its first instruction. The allocator has not pushed a frame there, so a
frame-pointer walk goes from `malloc` straight to the frame of the function
that called the allocating one. Every site was named one function up: `retain`
for `retain_malloc`, `retain_calloc` and `grow_realloc` alike, with the three
folded into one name. Measured on both CI runners (amd64 and arm64, kernel 7.0)
and on the aarch64 dev host.

The stack is now captured on the allocator's return (`exit_alloc`). By the
time a uretprobe's handler runs, the kernel has put the original return address
back in the instruction pointer, so the walk starts inside the caller. It costs
the same one `bpf_get_stackid` per allocation, now skipped on an OOM, and the
cost estimate stays unbiased because its timing samples are drawn from entries
and returns alike.

The Go lane keeps its stack at the entry of `runtime.mallocgc`, and must:
there is no uretprobe on Go code. The frame it loses is the runtime's own
(`newobject`, `makeslice`), which the lane skips by name anyway.

The selftest's `heap` case plants each site as its own function, called from a
loop in another, so a walk one frame short names the loop and fails.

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
- Node mode (`config_replaced` on the failure ring) waits for #214 and
  #234.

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

### What a target has mapped, sampled or not (#290)

A stack frame names a module only when a sample landed in it. "Does this
process have the vulnerable libssl loaded" needs the ones no sample touched.
`LoadedModules` is every file the target has executable mappings of, from
`/proc/<pid>/maps`, in pid mode and with no eBPF.

- **The build-id is read from the target's memory** (`MappedFile.BuildID`): the
  ELF header, the program headers and the note, through `/proc/<pid>/mem`. An
  upgrade renames a new file over the old one, and the target runs the old one
  until it restarts. The file at that path would then give the wrong build.
  Where the memory is refused (Yama), the file is read, if its inode is still
  the mapped one's. Empty is a file with no build-id; absent is one not read.
- **A deleted file has no package, unless it was resolved before.** The
  database already lists what replaced it. A file live in the table keeps the
  package its first reading gave it.
- **New files are looked at twice.** The build-id and the package are read
  after the mappings, and an address can change hands in between. The mappings
  are read again after both: a file no longer there keeps neither, and one
  replaced meanwhile gets no package.
- **The package databases are the target's own**, opened inside its root with
  `RESOLVE_IN_ROOT`: an absolute link in a container's root would otherwise
  lead ptop to a file of the host. dpkg, a distroless image's `status.d` and
  apk are read. rpm's is found and reported as not read. A path two packages
  list, or one dpkg diverts, has none, and a database not read whole answers
  for nothing. `/lib` is `/usr/lib` only where the root links them.
- **When it was mapped** is the exec-map call's time, matched by address: the
  security probe calls `NoteFileExec`, which also asks for a reading, 50ms
  later and at most once a second. Without that probe it is the interval
  between two polls, 10s apart. The handshake's files say `at_attach`.
- **The list is whole each time**, on a change and every minute. A delta a full
  queue shed would leave a consumer wrong for the rest of the capture. 4,096
  files are kept, unloaded ones dropped first, and counted.
- **Absent, never empty.** With no reading `TargetInfo.modules` is unset, and
  the probe set says why. The report moves it to its own section, uncut by
  `--top`: an absence can only be read from a whole list.
- **What it cannot say:**
  - A library mapped and unmapped between two readings is not listed.
  - A file overwritten in place is not told from the one mapped.
  - The package is the database's word for the path: a file copied over a
    package's own reads as the package's.
  - A library linked statically is in no mapping of its own.

The selftest's `modules` case runs a C program linked with libssl, which it
never calls, in a mount namespace whose `/var/lib` holds a planted dpkg
database. Each expected build-id is read from the file by `debug/elf`. It
grades:
- libssl, a stripped library and one with no build-id;
- a `dlopen`, at one instant inside the program's own clock around it, and the
  `dlclose` after it;
- a library replaced mid-window, which keeps the old build-id and version, and
  one replaced before the attach, which has no package;
- with no eBPF, a dlopen inside a polling interval; with no database, no
  package and none claimed; with the probe off, no list and `disabled`.

On the arm64 dev host (7.3), 12 of 12. Each rule undone fails its own check:
- a package given to a deleted file: `earlier.so` reads its replacement's;
- the build-id read from the path: `earlier.so` reads its replacement's;
- no exec-map call: both dlopens read an interval a second wide;
- unloaded files forgotten: the closed library is not listed;
- an empty list for no reading: present with the probe `disabled`.

Against a stock Ubuntu 24.04 and a stock Alpine container, every mapped file got
the package `dpkg -S` and `apk info -W` name. The cost is ptop's: ~7-12ms of CPU
for the first reading with dpkg's database, ~0.3-1.7ms with apk's, and ~16ms
a reading for a target of 30,000 mappings.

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

### The capture says what it costs (#154)

A uprobe runs on the thread that trips it, so the heap probe's cost lands on
the target. That cost is a per-hit cost times the allocation rate, so no number
read before the capture holds during it. `CaptureCost` estimates it every
second:

```
(entries + returns) × program_ns + entries × trap_entry_ns + returns × trap_return_ns
```

- **Hits** are counted in the kernel (`probecost.bpf.h`).
- **Program time** is timed there on one hit in 64. Timing every hit would be a
  cost of its own.
- **The entry trap** is calibrated at startup. `calib.bpf.c`'s empty uprobe goes
  on a ptop function (found through `.gopclntab`, so a stripped release works),
  and calls are timed against bare calls, fastest of five rounds. The trap is
  most of a hit: ~485ns of ~530ns on the reference arm64 VM, ~2µs on CI amd64.
  Leaving it out reads 0.07× of the real cost.
- **Never a uretprobe on Go code, ptop's included.** A uretprobe rewrites the
  return address on the goroutine's stack. A GC that scans the stack meanwhile
  meets a PC in no Go function and dies (SIGSEGV in
  `runtime.(*unwinder).next`). The first calibration had a uretprobe for the
  return trap. It crashed the selftest on both CI runners the first time it
  ran beside a busy allocator, and would have crashed ptop on a busy host. The
  return trap is not calibrated, so the libc lane's estimate is a floor by it.
  The Go allocation lane has always hooked `mallocgc` with a uprobe for this
  reason.
- **The selftest grades the estimate against the thing itself.** A thread's CPU
  time per allocation is measured with the probe detached and attached, and the
  estimate lands at 0.87–0.89× of the difference.

`CostCollector` is context: it has no `--disable` name, and `blind` lets it
through.

`--overhead-budget <pct>` puts the estimate to use.
- **The unit** is the estimate as a share of the target's CPU, probe time
  included (`target_share_pct`, capped at 100; unknown below 50ms of target CPU,
  since `/proc/<pid>/stat` counts 10ms ticks). The first version used the
  overhead over the target's own work, `est/(cpu−est)`. It had no value exactly
  when the probe was most of the target's CPU. A calibration a quarter high then
  put the estimate above `cpu`, and the budget never fired.
- **The calibration times the thread's CPU clock** (`CLOCK_THREAD_CPUTIME_ID`),
  not wall time. With the allocator competing for 2 CPUs, wall time read the trap
  at 713ns where it was ~500.
- **The trigger:** three windows above the budget call `Set.detach`. It stops
  the heap collector and records the transition in the probe set.
  `probeLog.transition` is the one way out of `active`; `set` keeps the first
  active status.
- **The `ProbeChange` event:**
  - it reaches the wire as `Event.probe_change`, in the probe's own category, so
    it travels in order with the events it explains;
  - the hub replaces its copy of the probe set (`probesMu`), so later
    handshakes are current;
  - the TUI puts it on the timeline.
- **`HeapEBPFCollector.Stop` is safe mid-capture.** It runs once, interrupts the
  ring-buffer read, waits for both loops, and only then closes the tracers.
  Before, it was only reached on the way out. It cleared the tracer the reader
  loop was using, and a reader between two reads would take "not initialized"
  for a transient error and retry forever.

The selftest's `budget` case runs a heap-only `Set` at a 1% budget against a
flat-out allocator, and grades:
- the detach and its reason;
- the probe set;
- no heap snapshot after the detach;
- an idle ptop afterwards.

That last check is a guard on the outcome. The reader race has a narrow window,
and the old `Stop` passed it.

### A call the kernel re-runs after a signal is one call (#160)

A signal that lands on a blocking `read` stops it with `-ERESTARTSYS`, and the
exit tracepoint fires with that code before the kernel decides what the
program gets. With no handler or an `SA_RESTART` one (every Go handler), the
kernel rewinds to the syscall instruction and the same call enters again: one
call. Without `SA_RESTART`, it returns EINTR at that exit, and a retry is a
second call. The io and syscalls axes counted every exit, so a re-run read was
two reads with its wait split in two. The first amd64 CI run of the selftest
counted 31 reads for 30.

`restart.bpf.h` holds the rule the io, syscalls and futex probes share. At a restart code they
stop the clock but neither count nor forget the call. Two later events settle
it:

- **The same call enters again with the same first argument:** it is the
  re-run, and it keeps the first entry's start time.
- **`rt_sigreturn` exits with `-EINTR`:** the handler is returning EINTR to the
  call, which ended at the exit already seen. `rt_sigreturn` returns the
  register it restores. That is `-EINTR` in this case and the re-run's first
  argument (arm64) or syscall number (x86) otherwise. Its exit carries id -1 on
  both, since restoring the frame forgets the syscall, so io matches `-1` as
  well as `__NR_rt_sigreturn`. The syscalls axis takes the id from its entry.

Everything between them, including a handler's own syscalls, leaves the pending
call alone. The maps that hold one are LRU, because a thread killed inside the
call never settles it.

The selftest's `restart` case reads a pipe while a writer signals it mid-wait,
alternating SIGURG (re-run) with SIGUSR1 stripped of `SA_RESTART` (EINTR, re-issued).
It grades the count against the calls the program made, and the latency against
the program's own clock. Without the rule both axes read 40 for 30. Without the
`rt_sigreturn` verdict they read 20, each EINTR merged into its retry.

The futex axis had the same defect: 10 waits counted for 5 untimed waits, each
hit by one SIGURG (#164). It hooked the per-syscall futex events then, and those
never fire for `rt_sigreturn`'s exit: they are dispatched by the syscall id, and
it is -1 by then (traced on arm64: `sys_enter_rt_sigreturn` fires, its exit does
not, and `raw_syscalls/sys_exit` shows `NR -1`). So `futex.bpf.c` takes the
verdict one step earlier, at `signal:signal_deliver`, from the handler and flags
the kernel is about to apply (`signal_returns_eintr`): a handler returns EINTR
to a call stopped with `-ERESTARTNOHAND`, or with `-ERESTARTSYS` and no
`SA_RESTART`. An ignored signal, or one taking its default action, leaves the
call to be re-run. The probe is on `raw_syscalls` now (#261) and keeps that
verdict, which the `restart` case grades. It plants the same alternation on
untimed `FUTEX_WAIT`s. Without the rule it read 40 for 30, without the verdict
20, and with `SA_RESTART` ignored 40.

### From 7.2, a per-syscall event can skip its program (#261)

The selftest's `futexrace` read a few waits short on a 7.3 host, every run or
nearly (1591–1599 for 1600), and exactly on CI's 7.0. The kernel's map held the
same shortfall as the collector, and the futex programs' own statistics said
why: the kernel had skipped them, 3 to 20 runs in ~7k, as *recursion misses*.

- **The mechanism.** From 7.2, `perf_syscall_enter`/`perf_syscall_exit` run a
  per-syscall event's program through `trace_call_bpf_faultable()`:
  preemptible, under `migrate_disable`, with a recursion slot per program and
  per CPU. A thread preempted inside the program holds that CPU's slot, and
  every other thread's call on that CPU meanwhile skips the program. Nothing
  records it but the program's `recursion_misses`. Eight waiters woken
  together on four CPUs is exactly that. `raw_syscalls` still runs its
  programs with preemption off: the syscalls probe, attached in the same
  rounds, missed none of ~100k runs.
- **A skipped run can be a wrong answer, not only a gap.** A missed exit leaves
  the call in `futex_inflight`. If the thread's next entry is missed too, its
  exit finds that stale entry: one wait timed from the earlier call, on the
  earlier call's word.
- **The fix is #159's.** `futex.bpf.c` hooks `raw_syscalls/sys_{enter,exit}`
  and tests the number (`__NR_futex`) before anything else. A 32-bit target is
  refused in pid mode, as io refuses one (`refuseCompatTarget`).
- **The cost** is what every other syscall now pays
  (`bench/results/2026-12-18-aarch64-futex-raw-syscalls-cost.txt`). Beside the
  syscalls probe, which hooks `raw_syscalls` already and is in the default
  set, it is within the noise. With futex alone it is +25 to +47ns per host
  syscall.
- **`memory` and `security` moved too (#264).** They were the last probes on
  per-syscall events: mmap, munmap and brk, and PROT_EXEC mmap and mprotect.
  The selftest's `mapcalls` case releases 16 threads together 100 times, each
  making one of every call. On `main`'s probes, memory read 1591–1598 mmaps
  for 1600 and security 1450–1490 exec mmaps, with 120–155 skipped runs.
  Security's program reserves a ring record and walks the stack, so a run is
  preempted more often. On raw_syscalls, 1600 of each, no skipped run. With
  syscalls, io and futex on, the two cost ~15ns a host syscall
  (`bench/results/2026-12-18-aarch64-memory-security-raw-syscalls-cost.txt`).
  Both refuse a 32-bit target in pid mode. No probe is left on a
  `syscalls:sys_*` event; a new one has to answer #261 first.

`futexrace` now also grades the kernel's own count: the futex programs'
`recursion_misses` over the case must be 0 (`recursionMisses`, read from the
programs loaded after the case started). A short total shows the skip only by
chance; the count shows it every time. With `main`'s probe on 7.3, 5 runs of 5
failed both checks (1598–1599 for 1600, 8 to 19 skipped runs). On the fix, 5
of 5 passed both. CI's 7.0 kernels predate the faultable path, so there the
check passes either way.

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
  sender's cgroup id. Splitting `process` into runtime, same pod, another
  workload and host needs node mode (#214).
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

### A failed call is counted at its final result, by what it failed on (#242)

An application can swallow an error and log nothing; the kernel still
returned it. `syscalls.bpf.c` counts failures at `sys_exit`, after the
restart handling of #160:

- **The final result only.** A call the kernel re-runs is one call and, if
  the re-run succeeds, no failure. One a handler ends with EINTR is one EINTR,
  counted where `rt_sigreturn` settles it. `rt_sigreturn`'s own return is the
  register it restored, never a failure. -516 (`ERESTART_RESTARTBLOCK`) is
  not counted: a handler turns it into EINTR at delivery, and this probe sees
  neither that nor the restart.
- **Keyed by syscall, errno, class and `O_NONBLOCK`**, created at zero and
  counted into (#251). The class and flags are read at the exit, and only
  when the call failed, for the calls whose first argument is the fd they act
  on, so a call that succeeds pays one comparison. EAGAIN on a non-blocking fd
  is a readiness loop, and on a blocking one a timeout (`SO_RCVTIMEO`): same
  syscall, errno and class, opposite verdicts.
- **A path's class is its directory's**, read where the call failed, in the
  key's class byte with `ERR_PATH` (below).
- **The rest of the class is the collector's**, by the syscall's name:
  `process`, `memory`, and `unclassified` for everything else.
- **The failures ride their syscall's row** (`SyscallStat.failures`, every key
  uncut), not a payload of their own. The first version published them beside
  the row, and the report's window could open or close between the two:
  20 readings of one, 19 of the other, and the two totals 22,720 failures
  apart over 10s of a busy Go server.
- **Nothing is dropped silently.** The kernel keys 1,024 kinds of failure.
  Full, it refuses the new key and counts the call in its syscall's
  `unkeyed_errors`. A plain hash, not an LRU, for the same reason as `io_stats`.
- **The keys are read before the rows.** The kernel counts a failure in the
  row first, so a row read after its keys is never short of them.
- **A versioned table judges each key** (`judgeError`,
  `ExpectedErrorsVersion`): expected, unexpected, or undetermined when the
  answer needs a class the lane does not give (ENOENT on a lookup). A pair
  moves only by a commit that says why, and that commit raises the version.
- **Errnos are named from the kernel's own headers** (`errno_names_gen.go`,
  #139's rule). The fs events used a hand-picked list of thirteen, which
  called EBADFD `errno 77`.

The cost is ~23ns at `sys_exit` per failed call on an fd, and nothing a
success can measure (`bench/results/2026-12-18-aarch64-syscall-errors-cost.txt`).
On a Go HTTP server under load from another process, 10s held ~390k
failures, every one in the table: `read` EAGAIN on non-blocking sockets,
`futex` EAGAIN and ETIMEDOUT, an `epoll_pwait` EINTR.

The selftest's `errors` case runs a C program (`testdata/syserrors.c`) that
plants each failure a distinct number of times:
- openat ENOENT under `/usr/lib`, in a kubelet volume bound at `/dev/shm`,
  under `/` and by a relative path; openat EMFILE;
- connect ECONNREFUSED;
- write ENOSPC on a 64 KiB tmpfs;
- clone EAGAIN at `pids.max` 1, the child born in the cgroup;
- read EAGAIN, non-blocking and past `SO_RCVTIMEO`;
- reads interrupted with and without `SA_RESTART`.

It grades each key's count, family, class and verdict, that nothing else
failed, and each syscall's total. It then runs again with the key table shrunk
to 3 (`bpf.SyscallErrorKeysForSelftest`) and checks that the overflow is
counted unkeyed. Each rule undone fails its own check:
- counting the restart code reads `errno_512` ×11;
- no `rt_sigreturn` verdict loses the 5 EINTR;
- `rt_sigreturn` not excluded adds 5 failures of its own;
- no `O_NONBLOCK` merges the two EAGAIN keys;
- no unkeyed count loses 26 failures.

Target mode only. Node mode, the `failure` ring class and the trigger wait
for #214, #234 and #235.

### A failed path call is classed by where the path points (#242)

ENOENT on a lookup is how a search moves on under a system directory (PATH,
the library path), and a finding in a mounted volume. Table version 1 had no
way to tell them apart, so every one read `undetermined`.

- **The path is read where the call failed, and only there.** `sys_enter`
  keeps the pointer for the path family (`path_arg`: the first path the call
  names, symlink's link). `sys_exit` reads it with
  `bpf_probe_read_user_str` only when the call failed. A call that succeeds
  pays a switch on its number at entry.
- **Looked up in an LPM trie** (`path_classes`) the collector writes: each
  of `SystemDirs` (`/bin`, `/dev`, `/etc`, `/lib*`, `/proc`, `/sbin`, `/sys`,
  `/usr`), and each kubelet volume the target mounts, at its mount point.
  Every prefix ends in `/`, so `/etc/application.conf` is not under
  `/etc/app`. The longest prefix wins, so a ConfigMap mounted under `/etc` is
  a volume.
- **A volume is the kubelet's**, any plugin (ConfigMap, Secret, emptyDir,
  CSI…) and sub-path mounts, found as #245 finds them (`kubeletMount`,
  `volumePoints`). Outside Kubernetes nothing is a volume. The mount table is
  read again every 10s.
- **"/" is `other` only where the mounts were read.** Without them a path
  outside the system directories could be in a volume. So in cgroup mode, or
  with an unreadable table, it is `unclassified`.
- **A relative path is `unclassified`.** Its directory is the cwd's or a
  dirfd's, and the probe does not resolve it. Nor is a path normalized:
  `/usr/../home/x` reads `system`.
- **The verdicts are version 2's** (`ExpectedErrorsVersion`): ENOENT on a
  search call is `expected` under `system`, `unexpected` in a `volume`, and
  `undetermined` under `other` or unclassified. The system directories are
  part of the table and move only with its version.
- **The cost is a failed path call's** (`bench/results/2026-12-21-aarch64-syscall-path-class-cost.txt`,
  main and the branch attached to one target at once, on a busy host). A
  call that succeeds does not separate from main. A failed absolute path
  adds +45 to +55ns at `sys_exit`, ~0.5% of a core at 100k a second; a
  relative one, read and matching nothing, +4 to +23ns.
- **A third program reads user memory.** `helpers.allow` lists
  `bpf_probe_read_user_str` for `syscalls.bpf.o`, and `userReadPrograms` pins
  its `handle_sys_exit`. `handle_sys_exit` calls the target filter first, so
  the proof holds without a stash.

The `errors` case binds a scratch kubelet layout's emptyDir at `/dev/shm` in
the program's own mount namespace, a volume under a system directory. It
plants ENOENT under `/usr/lib` (`system`, expected), in the volume (`volume`,
unexpected), under `/` (`other`) and by a relative path (`unclassified`),
each a distinct count. EMFILE on `/dev/null` reads `system`. Each rule undone
fails its own check:
- no volumes: the volume's 11 read `system`, `expected`;
- no `/` entry: the 7 under `/` read `unclassified`;
- no system directories: the 10 under `/usr/lib` read `other`, and the EMFILE
  with them.

### A row is created once, then counted into (#251)

A counter a program creates the first time it sees a key is inserted at
zero with `BPF_NOEXIST`, looked up again, and added to atomically:
`cpuprof_slot` is the shape. `futex.bpf.c` and `syscalls.bpf.c` inserted
the first count with `BPF_ANY` instead. Two CPUs whose calls ended together
both missed the lookup, both inserted, and the second insert replaced the
first, so one count was lost each time a key was created that way. The
`futex` case read 399 for 400 every few runs. Its four threads start
together, so it hit the race only by chance.

The selftest plants it now, and grades the exact count:
- `futexrace`: 200 fresh words, each waited on by 8 threads that one
  `FUTEX_WAKE` releases together.
- `syscallrace`: 100 rounds, each with a fresh tracer and 16 threads
  released to call `getppid` once.

Before the fix, CI read:

| | futexrace | syscallrace |
|---|---|---|
| amd64 | 1551/1600 | 1573/1600 |
| arm64 | 1595/1600 | 1586/1600 |

`threads.bpf.c`'s `get_or_create_state` keeps `BPF_ANY`. It has no second
creator: a task's switch-out and its next switch-in never overlap, and
`sched_wakeup` only looks the row up.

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
  trigger (#235) is left for later.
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

### A slower machine is not a slower process (#273)

A host that moves a guest's vCPUs between core types or frequencies slows
every speed number at once, with steal at 0. On the arm64 Parallels guest the
target's on-CPU time doubled across consecutive windows with the same counts,
and so did every syscall's latency. A consumer read a doubled `write` latency
as a regression in the code. `HostSample.pace` is what tells the two apart.

- **A fixed piece of work, per CPU.** `HostCollector` asks the process's one
  pacer to time it on each CPU the target may run on: its affinity, else the
  cgroup's `cpuset.cpus.effective`, else every online CPU. The pacer is a
  thread pinned to each in turn. It times 8,192 dependent xorshift64 steps,
  then 32 `getpid` calls, in 4 rounds, and the fastest round counts. Waiting
  for a CPU is the run queue's reading, not this one.
- **On the wire:** the median and the maximum over the CPUs, and how many were
  measured of how many the target may use. It is absent, never zero: a CPU
  ptop cannot pin to has no reading, and none at all is no pace. The method
  rides the handshake (`HostInfo.pace_method`), because two paces compare only
  under one. The report carries each reading's median as a distribution.
- **`getpid`, not `getppid`.** The selftest is its own target and plants exact
  `getppid` counts, and the pacer's calls would land in them.
- **One pacer per process.** A reading serves every collector for half an
  interval, so N targets on one CPU pay once. Past 8 CPUs a sample measures
  every stride-th, rotating: each sample spans the list, P cores and E cores
  alike, and every CPU is measured once a turn.
- **User space only**, so it runs under `--no-ebpf`. The syscall figure
  includes what ptop's probes on raw_syscalls add to every syscall on the
  host: compare it between captures with one probe set.
- **The pace follows load wherever the CPU's speed does.** On the guest, a busy
  vCPU read 11.6µs a round, steady, and an idle one, woken by the pacer, a
  median of 20.7µs: the host runs a busy vCPU on a fast core. A target's
  burst finds the CPU the same way, so that is the pace being right. The
  issue's "a hog moves it less than 10%" holds only where speed does not
  follow load. The selftest grades the part that is contention.
- **The cost** is 92–151µs of ptop's CPU per CPU per sample, 0.009–0.015% of
  each CPU, moving with the pace itself
  (`bench/results/2026-12-19-aarch64-host-pace-cost.txt`). It counts against
  #220's budget when that lands, and sheds first.

The selftest's `hostpace` case pins a sleeping target to one CPU and samples
every 100ms (`collector.HostIntervalForSelftest`). At one sample a second,
a median of 8 moved by 10% from run to run on the guest. Its checks:
- the first sample carries a pace, over the 1 CPU the target may run on;
- beside a hog on that CPU, every other sample, the pace equals the same
  work's thread CPU time, 64 rounds long, timed beside the hog: 0.96–0.97 over
  40 samples. A 20ms run of the work beside the hog takes ~2x its CPU time in
  wall time, which shows the hog shared the CPU. A pace timed over one 6ms
  wall-clock round reads 0.65 and fails;
- where the CPU has cpufreq, the pace must move by the ratio of its minimum
  and maximum frequency, within 10%. The ratio is the one observed in
  `scaling_cur_freq`. The check SKIPs in a guest (`underHypervisor`, x86's CPU
  flag), whatever its files say: they are the hypervisor's, and the clock is the
  host's. Two Azure runners had them. One read 3902 MHz at the minimum and 3544
  at the maximum, the other 800 and 2993, and the pace moved on neither. It
  SKIPs too when the observed ratio is 10% or less (`clockFollowed`): a governor
  ignoring the limits. No host here has a cpufreq
  that sets the clock: that part has never been graded (#277).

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
`--startup-window` passed. Node mode's (`container` starts, a cap of 32 windows)
and the files read by path class are left for later.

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
- **What finds no room is counted** (`StartupLost`): threads, addresses,
  milestones, listeners.
- **The cost** (`bench/results/2026-12-25-aarch64-startup-cost.txt`): ~88ns a
  switch in the tree and ~47 outside it, while the window is open. Then nothing.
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

The phases the case grades to the nanosecond must hold no thread on its way
out: a child reaped still has a last switch-out to make, 0.3ms into the next
phase. The program naps 20ms before that phase.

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
- **The order** (`shedOrder`): DNS (#237), the rest of the failure class
  (#234), connections, credential changes, execs. A cgroup's creation is never shed: it fires once a
  container and names the rest.
- **The hard stop:** three readings in a row over twice the budget take
  everything but the execs at once. If the execs are the cost, three more take
  them too.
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
runs (±2%) and time (±35%) against the kernel's statistics. The budget is then
that cost over 2.6, so the flood is past the hard stop on any host. All along a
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
closed. `--events security-core,failure` (the default) also records what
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
- **Kinds nobody records yet are listed** (failed syscalls, accept overflows,
  node events, config swaps), so their absence is not read as nothing.
- **It goes first** when the budget is spent (DNS, then the rest of it), before
  the security core. Each unit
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

### A trigger keeps the evidence of what comes and goes (#235)

A client arms a condition on one pod or cgroup (`Arm`), and when it happens
ptop keeps the window around it and may capture the process. It adds no hook:
conditions are evaluated on the events node mode reads anyway.

- **A closed set, and a refusal has a name.** Six kinds are evaluated: `exit`,
  `signal_received`, `oom_kill`, `connect_failure`, `reset_received`,
  `dns_failure`. The rest
  of the issue's table is in the enum and refused, `UNSUPPORTED`; `ListTriggers`
  lists both.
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
- **A class that is off is lent.** With `enable_collectors` the failure class is
  turned on for the trigger and off again once no trigger is left. Without it
  the trigger is refused, `COLLECTOR_OFF`.
- **What it cannot say:**
  - An event whose cgroup is unresolved fires nothing.
  - What a capture's programs cost in its last second is not counted.

The selftest's `nodetrigger` case arms nine triggers and has a pod plant each
condition. Each plant must fire what waits for it and no other. A flood then
turns the ring over, and the window must still hold what came before and after.
The pods' uids are the run's own: two runs at once read each other's events
otherwise.

On the arm64 dev host (7.3), 22 of 22. Each rule undone fails its own check:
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
(`bench/results/2026-12-24-aarch64-node-triggers-cost.txt`).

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

---

## TUI conventions

### Model

The root `Model` is the single source of state. View functions are pure: they
take `m Model, width, height int` and return `string`. No mutation, no
internal state.

Messages flow through `Update(msg tea.Msg)`:
- `TickMsg`: render tick (FPS-bounded)
- `CpuMsg`, `SyscallMsg`, `NetMsg`, `IOMsg`, `FDMsg`, `ThreadMsg`,
  `TimelineMsg`: collector publish
- `tea.WindowSizeMsg`: layout reflow
- `tea.KeyMsg`: tab switch / pause / filter / snapshot / quit

Collector values reach the model through **one** consumer, `waitBus` (#71),
which reads the model's `collector.Bus` subscription and maps the value to a
message with `busMsg`. Every collector case in `Update` re-arms that same
command — there is no waiter per collector any more, and no case may read a
collector channel directly: a collector hands out one shared channel, so a
direct read would steal events from the gRPC stream and the JSONL export.
`busMsg` demuxes on the value's own type, which is why a `TimelineEvent` from
the fd collector and one from futex are the same message. A value it maps to
nil (a per-allocation `HeapEvent`) is skipped inside the command, so the render
loop never wakes for a payload no panel shows.

### Layout

Use `lipgloss.JoinHorizontal` / `lipgloss.JoinVertical` to compose panels.
Every panel uses `internal/tui/panel.go` for its titled box. The root model
distributes dimensions via `tea.WindowSizeMsg` — never query the terminal
directly.

### Sparklines

Unicode braille, **two samples per cell** — each column filled from the bottom
up, four levels (`⣀⣤⣶⣿` at equal heights).

It used to claim eight levels per column, which braille cannot do: a cell is
four rows tall. That ramp faked the extra four by spilling into the second
column — a horizontal axis — so the height saturated at 57% of the scale, the
top half of the scale filled *downwards* from the top, and the bottom-right dot
was never lit at any level. Using the second column as the next SAMPLE instead
gives four honest levels and twice the time resolution in the same width.
`sparkline_test.go` pins all three defects. If vertical resolution ever matters
more than time, the half-block ramp `▁▂▃▄▅▆▇█` is eight real levels at one
sample per cell.
`Sparkline(data []float64, width int, color lipgloss.Color) string` is pure
and reused across views.

### Width discipline

The header and status bar must **never overflow the terminal width** — the
line wraps and the rest of the TUI flips upside down. `header.go` shows the
priority-based segment dropping pattern: copy it for any new dynamic strip.

---

## Target filter (PID namespaces and cgroups)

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

---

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
ptop --cgroup <path|container-id> --serve <addr>  target a cgroup subtree instead of a PID (#94)
ptop --pid <PID> --serve tcp://127.0.0.1:50051 --serve-insecure   headless over TCP, cleartext (opt-in)
ptop --pid <PID> --serve tcp://<ip>:50051 --serve-tls-cert <crt> --serve-tls-key <key>   over TLS
ptop --pid <PID> ... --serve-tls-client-ca <ca>   also require a client certificate (mTLS)
ptop --pid <PID> --tls       TLS payload metadata (libssl uprobes) — OFF by default (#55)
ptop --pid <PID> --tls-bytes 256   also capture ≤256 plaintext bytes/call (implies --tls)
ptop --pid <PID> --tls-classify  count personal data and secrets in the TLS plaintext, by class and destination, never the text (#216)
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
ptop --node ... --events security-core --node-ring-bytes N --node-ring-age 15m   its event class (the one there is) and its bounds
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

### Symbols that live outside the binary (#119)

The cascade above — `.gopclntab` → `.symtab`/`.dynsym` → DWARF → perf map →
`module+0xoffset` — resolves everything whose symbols travel INSIDE the mapped
image. The case it leaves unnamed is a third-party binary shipped stripped
(`-s`, no DWARF, no perf map), where the heap axis, the only one carrying
`func` and `file:line`, produces addresses and nothing more.

What is missing there is a symbol **source**, not an identity: `build_id`
already rides every `StackRef` and every `Frame`, and it is exactly the key the
ecosystem uses to match a binary with symbols published outside it.
`pkg/symbol/debuginfod.go` is that lookup — a local store
(`--symbol-cache <dir>`, laid out `<dir>/<build-id>/debuginfo`, the elfutils
client layout so a primed cache or an unpacked vendor bundle works as-is) and,
opt-in, debuginfod servers (`--debuginfod`, `--debuginfod-urls`).
`symbol.Options` rides `collector.SetConfig`, one `*Debuginfod` is built per
`Set` and shared by the heap, futex and security symbolizers, and
`Symbolizer.supplement` consults it only for what the mapped image could not
answer.

Four invariants, each of which is a test:

- **A build-id that does not match is absence.** `loadVerified` parses the file
  and compares its own build-id before a symbol is taken from it; a mismatch, or
  an image carrying no build-id note at all, is discarded. A wrong symbol is
  worse than a bare address — an address reads as a gap, a wrong `file:line`
  reads as an answer. A download failing the check is never promoted into the
  cache, so one mis-publishing server cannot poison later runs on the host.
- **The network is off unless asked for.** `DEBUGINFOD_URLS` alone does
  nothing; `--debuginfod` is what reads it. The zero `symbol.Options` consults
  nothing, not even disk — which is why the default lives in the zero value
  rather than in a flag someone has to remember.
- **Local wins.** `mergeSupplement` fills gaps only. A `Func` or `File:Line` the
  image supplied is never overwritten, and `Module`/`Offset`/`BuildID` always
  stay as the mapping reported them (the debug file is itself named
  `debuginfo`, and its load base need not match the image's).
- **One lookup per build-id, hit or miss**, via a `sync.Once` per entry. The
  lookup is synchronous and can therefore stall a collector's publish loop once
  per stripped module (bounded by `DEBUGINFOD_TIMEOUT`, default 30s). That is
  the deliberate trade: `siteCache`/`stackCache` upstream cache permanently, so
  an async "not yet" would freeze an unresolved frame for the whole capture.

One trap this added elsewhere: a separate debug image keeps every allocated
section's **header** while blanking its contents to `SHT_NOBITS`, and
`elf.Section.Data` on one of those returns a zero-filled buffer the size of the
original. `OpenModule` and `loadDWARFSections` now skip `SHT_NOBITS` sections
for that reason — without it, a debug file's `.gopclntab` is a large allocation
that can only parse as garbage.

### A binary is parsed once, and its line table is mapped (#137)

A Go binary's `.gopclntab` is a large fraction of the file (131.6 MB of a
394 MB `otelcol-contrib`), and the gosym table built over it is about as large
again. Every `Symbolizer` used to open its own `Module`, every `Module` copied
the section onto the heap, and four collectors symbolize (heap, futex,
security, cpuprof), with `goalloc` and `ProcessBuildID` opening the executable
on their own as well. Attaching to that one binary peaked at **1.1–1.2 GB** of
anonymous memory, and the kernel OOM-killed ptop in the 512 MiB container a
downstream consumer sizes for ordinary targets.

`pkg/symbol/image.go` fixes it in two halves, and each one is needed:

- **One parse per file.** A `Module` is a name plus a pointer to an `image`, and
  images are cached by file identity: device, inode, size and mtime. The name
  stays per `Module` because one file is reached by several paths:
  `/proc/<pid>/exe` (goalloc) and the mapped path (every symbolizer) are the
  same image, and `Frame.Module` must not depend on which one opened it first.
  Concurrent opens wait on a single parse. `GoAllocTracer` holds its `Module`
  so that the symbolizers adopt the parse it already made.
- **The large sections are mapped.** `.gopclntab`, the DWARF sections and
  `.eh_frame` (#244) are slices of a read-only `MAP_PRIVATE` mapping, not
  copies. Their pages are
  file-backed and reclaimable. A `ReaderAt` that is not an `*os.File` still
  gets private heap copies, as before.

Measured against `otelcol-contrib` 0.156.0, alternating arms: `main` peaked at
1,101–1,185 MB RSS, the fix at 256–258 MB (~152 MB anonymous). In a 512 MiB
memcg, `main` was OOM-killed on both runs and the fix peaked at 155–236 MB.
150,058 addresses across `.text` resolve byte-identically before and after.
What remains on the heap is one gosym table (~130 MB there), which grows with
the function count. It is the next lever.

Four invariants to know before touching this:

- **The cache holds images weakly.** An image lives exactly as long as some
  `Module` refers to it, and a cleanup unmaps the file afterwards. A server
  that has watched many short-lived targets (#72) holds nothing for the ones
  that are gone.
- **Every read of the mapping runs under the fault guard.** A file truncated
  while mapped raises SIGBUS on the next touch, and the Go runtime dies of it.
  `Resolve`, `FuncStart` and `CFAAt` defer `endFaultGuard(…, debug.SetPanicOnFault(true))`.
  **A new method that reads `pclnData`, `dwarfSecs` or `ehFrame` must do the same.** The
  test only bites on Linux: macOS returns zeros for a truncated mapping instead
  of faulting, so on a Mac the unguarded control passes too.
- **Nothing may keep a slice of the mapping beyond the image.** Once the image
  is unmapped, any such slice would fault. gosym and `debug/dwarf` copy every
  string they return, and `Frame` holds only strings.
- **`ProcessBuildID` reads the note and nothing else** (`fileBuildID`). It used
  to parse a whole `Module`, and on a Go target that meant a copy of the line
  table just to read 20 bytes.

The general rule: **a cost that scales with the target's size is paid once per
target, not once per consumer of it.** Several collectors reading the same
binary is the normal shape here, not an edge case.

Version metadata is injected via `-ldflags` at release time
(`main.version`, `main.commit`, `main.buildDate`, declared in
`cmd/ptop/build.go`). In dev they stay as `"dev"`/`"none"`/`"unknown"`, and
`buildIdentity` fills what it can from the VCS info Go embeds in a build from a
checkout (Go's version for it, the commit, `+dirty`). The result is what
`--version` prints and what every handshake carries as `TargetInfo.ptop` (#145):
a field's meaning changes between releases (#143, #144), so a consumer comparing
captures needs to know which ptop made each. Unknown is empty, never
`none`/`unknown`, on the wire.

---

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
  `uprobe_attach.go`): heap's two lanes, tls, gopause, jvmpause, resolver, tlsverify and the trap
  calibration. A site the link refuses is tried on the perf path, and once the
  perf path takes one, later sites skip the link. A site neither takes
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

See [`SECURITY.md`](SECURITY.md) for vulnerability reporting.
