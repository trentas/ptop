# ptop — process top

[![CI](https://github.com/trentas/ptop/actions/workflows/ci.yml/badge.svg)](https://github.com/trentas/ptop/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/trentas/ptop?display_name=tag&sort=semver)](https://github.com/trentas/ptop/releases)
[![Go Reference](https://pkg.go.dev/badge/github.com/trentas/ptop.svg)](https://pkg.go.dev/github.com/trentas/ptop)
[![Go Report Card](https://goreportcard.com/badge/github.com/trentas/ptop)](https://goreportcard.com/report/github.com/trentas/ptop)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

`ptop` is an interactive TUI for deep inspection of processes. Linux is the
rich target (eBPF); macOS runs a reduced "Tier 1" set via libproc + Mach.
Live diagnosis of CPU, syscalls, network, I/O, memory, threads, and file
descriptors — without restarting, instrumenting, or changing a line of code
in the target.

| Tab | Shows | eBPF source |
|---|---|---|
| **F1 Overview** | CPU sparkline, top syscalls, threads, I/O, FDs, network, heap/leak, events | aggregate |
| **F2 Syscalls** | per-call frequency, latency, live event stream | `raw_syscalls:sys_{enter,exit}` |
| **F3 Network**  | TCP/UDP/UNIX connections with state, RTT, Tx/Rx | `sock:inet_sock_set_state` + `sock:sock_{send,recv}_length` (kprobes before 6.4) |
| **F4 Threads**  | per-TID state; on-CPU, asleep and run-queue % of each window; lock graph (futex) | `sched:sched_switch` + futex tracepoints |
| **F5 I/O**      | dual throughput, top files, latency histogram | VFS read/write/fsync syscall tracking |
| **F6 FDs**      | live FD table by type, with bytes and active flag; loaded modules and mounted config files | `/proc/<pid>/fd` + open/close events, `/proc/<pid>/maps` |
| **F7 Timeline** | unified event stream tagged by category | all of the above |
| **F8 DNS/TLS** | queries by resolver and outcome, names that failed, search list cost, resolver calls; TLS versions, failed handshakes, certificate checks | `raw_syscalls` + uprobes on libc, libssl and Go |

## Snapshot

A real `go test` dump from `internal/tui/dump_test.go`. Every panel matches
what the live binary renders against a real PID.

```text
⬡ ptop │ api-server  PID 1   Go 1.25   RUNNING   15 fds                                                          uptime 00:00  │  18:06:31
  F1 Overview  │  F2 Syscalls  │  F3 Network  │  F4 Threads  │  F5 I/O  │  F6 FD  │  F7 Timeline  │  F8 DNS/TLS  q quit · / filter · p pause
┌──────────────────────────────────────────────────────────────────────────────────┐┌──────────────────────────────────────────────────────┐
│ ▸ CPU                                                                            ││ ▸ I/O THROUGHPUT                                     │
│     ⡀⡀⡀ ⡀⡀ ⡄  ⡀ ⡀⡀  ⡀⡀⡄ ⡀⡄⡀⡀⡀⡄⡄⡀⡄⡀  ⡀⡄⡀⡀⡀ ⡀⡄⡀ ⡄⡀⡄⡀⡀   ⡀⡄⡀⡀ ⡀⡀ ⡀⡀        20%││  ⡏⡆⡏⡄⡇ ⡄ ⡟⡟⡏⡄⡟ ⡟⡟⡄⡆⡏ ⡏⡟⡇ ⡆ ⡆⡟⡇⡀⡀⡏⡇⡿⡀⡀⡀⡇  read/s  │
│                                                                         cpu usage││                                          494.2KB     │
│                                                                                  ││⡄⡇⡇⡟⡆  ⡇ ⡆⡀⡏ ⡆⡄⡇⡄⡄⡀⡄⡏⡇⡏⡏⡀⡇⡀⡀⡀⡏⡏⡿⡄⡇⡄⡆⡏⡀ ⡟  write/s│
│                                                                                  ││                                          333.5KB     │
└──────────────────────────────────────────────────────────────────────────────────┘└──────────────────────────────────────────────────────┘
┌──────────────────────────────────────────────────────────────────────────────────┐┌──────────────────────────────────────────────────────┐
│ ▸ TOP SYSCALLS                                                                   ││ ▸ FILE DESCRIPTORS                                   │
│poll          ████████████████████████████████████████████████████████████     195││file     ████████████████████████████████████████    5│
│read          ███████████████████████████████████████████████████████████░     194││socket   ████████████████████████████████░░░░░░░░    4│
│write         ████████████████████████████████████████████████████████░░░░     184││pipe     ████████████████████████████████░░░░░░░░    4│
│openat        ███████████████████████████████████████████████████████░░░░░     181│└──────────────────────────────────────────────────────┘
│fstat         ██████████████████████████████████████████████░░░░░░░░░░░░░░     151│┌──────────────────────────────────────────────────────┐
│getpid        ████████████████████████████████████████████░░░░░░░░░░░░░░░░     143││ ▸ NETWORK                                            │
│epoll_wait    ███████████████████████████████████████████░░░░░░░░░░░░░░░░░     142││TCP   → 10.0.1.5:5432            WAIT            42ms │
│recvmsg       █████████████████████████████████████████░░░░░░░░░░░░░░░░░░░     135││TCP   ↔ 10.0.0.1:443             ESTABLISHED      8ms │
└──────────────────────────────────────────────────────────────────────────────────┘└──────────────────────────────────────────────────────┘
┌──────────────────────────────────────────────────────────────────────────────────┐┌──────────────────────────────────────────────────────┐
│ ▸ THREADS                                                                        ││ ▸ EVENT STREAM                                       │
│▶ main        ███████████████░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░   34%               ││18:06:31.367 CPU  preempted after 12ms                │
│■ worker-1    ░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░    -- ⏳ mutex-A    ││18:06:31.367 SYS  futex WAIT mutex-A                  │
│▶ worker-2    ████████░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░   18%               ││18:06:31.367 LCK  mutex-A released                    │
│· gc          ░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░    -- ⏳ nanosleep  ││18:06:31.367 I/O  write /var/log/app/api.log 512B     │
│■ http-pool   ░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░    -- ⏳ epoll_wait ││18:06:31.367  FD  openat → fd=15 /tmp/tmpXXXX         │
└──────────────────────────────────────────────────────────────────────────────────┘└──────────────────────────────────────────────────────┘
 F1-F8 tabs  ·  q quit  ·  p pause  ·  / filter  ·  s snapshot  ·  e export                                       eBPF kernel 6.8 · cpu from sched_switch
```

A live recording (vhs script in [`assets/demo.tape`](assets/demo.tape)) will
replace this section soon.

## Requirements

- Linux, kernel **5.8+** (BTF + ring buffer + `CAP_BPF`)
  - `offcpu` and `waits` need **5.15+**, and are reported `unsupported` before it
  - What each collector does on each kernel, measured in CI:
    [docs/kernel-matrix.md](docs/kernel-matrix.md)
- `amd64` or `arm64`
- For full mode: root, or the binary with the capabilities below. On a kernel
  that takes the uprobe multi link without it (6.6+; measured on 7.0 and 7.3),
  four: `cap_bpf,cap_perfmon,cap_dac_read_search,cap_sys_ptrace+ep`. Otherwise
  five, with `cap_sys_admin`. `ptop --caps` says which one this kernel is.
- For building from source: Go (the version in `go.mod`; Go 1.21+ fetches it
  by itself), `clang`, `libbpf-dev`, `bpftool`

## Platform support

macOS has no eBPF and never will — XNU is a different kernel. ptop falls back
to libproc + Mach ("Tier 1") and tells you which tier it started in. Most
panels still carry real data; the ones backed by kernel probes stay empty by
design, and the `?` overlay marks them.

| Subsystem | Linux (eBPF) | macOS (libproc + Mach) |
|---|---|---|
| CPU, threads, memory, heap | full | yes |
| File descriptors + events | full | yes |
| I/O throughput + history | full | yes |
| Network connections | full | yes |
| Syscall counts (aggregate) | full | yes |
| Timeline | full | yes |
| Per-syscall trace (F2) | full | **no public API** |
| Per-file I/O latency (F5) | full | **no public API** |
| Lock graph (F7) | full | **no public API** |
| Signals, exec lineage, LSM events | full | **no public API** |

The three unavailable panels would need DTrace, which SIP restricts, or
kdebug, which is undocumented and root-only. See issue #22 for the research.

## Install

Homebrew (Linux and macOS):

```bash
brew install trentas/tap/ptop
```

Or grab the pre-built Linux binaries (amd64/arm64) published on each tag. The
asset name carries the version, so resolve it first:

```bash
VER=$(curl -fsSL https://api.github.com/repos/trentas/ptop/releases/latest \
      | sed -n 's/.*"tag_name": *"v\([^"]*\)".*/\1/p')
curl -fsSL "https://github.com/trentas/ptop/releases/download/v$VER/ptop-$VER-linux-$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/').tar.gz" | tar xz
sudo install ptop /usr/local/bin/
```

Or build from source:

```bash
git clone https://github.com/trentas/ptop.git
cd ptop
make            # gen + vet + test + build-ebpf
```

## Run

```bash
sudo ./bin/ptop --pid <PID>            # full mode (eBPF)
./bin/ptop --pid <PID> --no-ebpf       # /proc-only, no root
sudo ./bin/ptop --pid <PID> --fps 10   # higher render rate
sudo ./bin/ptop --pid <PID> --export   # save JSON snapshot on exit

# Stream events headless (no TUI) over gRPC + JSONL
sudo ./bin/ptop --pid <PID> --serve unix:///run/ptop.sock --export

# Same stream over TCP, encrypted and mutually authenticated (see below)
sudo ./bin/ptop --pid <PID> --serve tcp://10.1.2.3:50051 \
  --serve-tls-cert /etc/ptop/tls/tls.crt \
  --serve-tls-key  /etc/ptop/tls/tls.key \
  --serve-tls-client-ca /etc/ptop/tls/ca.crt

# Target a whole container/pod by cgroup instead of a PID (headless only)
sudo ./bin/ptop --cgroup /kubepods.slice/.../cri-containerd-<id>.scope --serve unix:///run/ptop.sock
sudo ./bin/ptop --cgroup <container-id> --serve unix:///run/ptop.sock

# Record every process on the machine, in memory, and send a window only when asked
sudo ./bin/ptop --node --serve unix:///run/ptop.sock

# Capture TLS plaintext around libssl (OFF by default; sensitive — see below)
sudo ./bin/ptop --pid <PID> --tls-bytes 256 --serve unix:///run/ptop.sock --export

# Count the personal data and secrets in that plaintext, by class and destination, never the text
sudo ./bin/ptop --pid <PID> --for 30s --tls-classify

# Say what a database server is, where its first bytes or its port do not (repeat it)
sudo ./bin/ptop --pid <PID> --for 30s --db-peer 10.0.0.5:6432=postgres --db-peer :6379=redis

# Heap probe: drop it entirely, or make it exact instead of sampled (see below)
sudo ./bin/ptop --pid <PID> --disable heap
sudo ./bin/ptop --pid <PID> --heap-sample-bytes 0
sudo ./bin/ptop --pid <PID> --overhead-budget 5   # detach it if it costs the target > 5% for 3 windows

# Name the functions the CPU is going into — sampled, beside the exact ns
sudo ./bin/ptop --pid <PID> --serve unix:///run/ptop.sock   # on by default
sudo ./bin/ptop --pid <PID> --cpu-sample-hz 250             # finer, costs more
sudo ./bin/ptop --pid <PID> --disable cpuprof               # off

# One fixed window, then a bounded JSON report on stdout — for agents and scripts
sudo ./bin/ptop --pid <PID> --for 10s > report.json        # every probe but heap
sudo ./bin/ptop --pid <PID> --for 30s --probes cpu,cpuprof,syscalls --top 20

# Observe a command and everything it starts, from its first instruction; exit as it did
sudo ./bin/ptop --report report.json -- make test
# A server's start: where the time went from its exec to the first connection it took
sudo ./bin/ptop --report start.json --probes startup --startup-window 60s -- ./server

# The same capture as an MCP tool, over stdio, for an agent host (a scope is required)
./bin/ptop --mcp --mcp-allow-uid 1000                         # processes running only as uid 1000
./bin/ptop --mcp --mcp-allow-cgroup /system.slice/app.service # that unit's processes, or the unit itself

# Which collectors will run with the privileges you actually have (no PID needed),
# and which will run only in part on this kernel
./bin/ptop --caps
./bin/ptop --caps=json          # the same, for a preflight script

# Name a STRIPPED third-party binary: symbols by build-id, off-image (see below)
sudo ./bin/ptop --pid <PID> --symbol-cache /srv/symbols   # a bundle on disk, no network
sudo ./bin/ptop --pid <PID> --debuginfod                  # servers from $DEBUGINFOD_URLS
```

> **Capture report** (`--for`, #156): ptop attaches its probes, opens a window
> of the length asked for (1s to 5m), and prints one `CaptureReport`
> (`proto/report.proto`) as JSON on stdout. Nothing else goes to stdout. It is
> what an agent reads instead of writing its own bpftrace: per-axis totals over
> the window, distributions of what is read reading by reading, and top-N lists
> (`--top`, default 10, at most 50) that carry the totals of what they cut. The
> rules a reader needs are on the message itself; the one that trips people:
> **a total covers its section's `span_ms`**, from the axis's first reading in
> the window to its last, not the whole window. Heap is off unless `--probes`
> names it, and named, it runs under a 5% `--overhead-budget` unless you set
> one. `--tls` is refused; `--tls-classify` is not. `--export` beside it also writes the window's raw
> events. Exit codes: `0` the window ran (some probes may not have attached:
> `target.probes` says which), `3` the target exited first (the report covers
> what was seen), `4` nothing attached, `130` interrupted, `1`/`2` an error
> before the window opened or a usage error.

> **A command's tree** (`-- <command>`, #226): ptop puts the command in a
> cgroup of its own, attaches every probe there and waits for each axis's
> first reading, then starts the command inside it, so nothing it starts runs
> unobserved, however briefly it lives. Where ptop may not make a cgroup (a
> container whose cgroup tree is read-only), the kernel follows the tree
> instead, from the command's exec, and the report says which of the two it
> was. The report (`--report <file>`, or the
> raw events with `--export`) covers it until it exits, and a little after,
> for the last readings: execs by path (never argv), exits by code or signal,
> syscalls, file I/O, network and locks, scope `tree`. ptop then exits as the
> command did, with its code or of its signal. Its stdio and environment are
> its own; ptop's lines go to stderr. A terminal's SIGINT reaches the command
> from the terminal, and ptop passes on SIGTERM and SIGHUP. Exit codes for a
> command that did not run: `127` not found, `126` not executable, `125`
> ptop's own failure, `130` interrupted while the probes attached. Under
> `sudo`, the command runs as root.

> **A start** (#243): the report of a command carries `startup`, from its exec
> to the first connection a listener of its tree takes, or its exit, or
> `--startup-window` (2m by default, 10m at most). It has the milestones (each
> exec of the command's own process, the first DNS query, the first connect,
> each port's listen, the first accept or the exit), and between each two of
> them where the time of every thread went: on a CPU, waiting for one, asleep in
> a timer, on the network (by address), on the disk, or on something else (a
> lock, a poll, a child…). The categories of a phase add up to its threads'
> lives in it. Each dependency has its attempts, what became of them, the
> retries, and the time waited on it. Its files are told by the class of their path
> (the system's directories, a kubelet volume, other), never by name: the opens,
> the bytes read, and the opens that failed by errno. The first accept is a handshake the kernel
> completed on the command's listener, what a client sees: not that the program
> is ready. A connection of the program's to itself does not count, and is
> reported. Without one, `no_accept` says whether nothing listened or nobody
> called. The times are of every thread, idle ones included.

> **MCP tool** (`--mcp`, #187): `ptop --mcp` serves that capture to an agent
> over the Model Context Protocol, on stdin and stdout, as two tools:
>
> - **`capture`** (`pid` or `cgroup`, `seconds`, optional `probes` and `top`)
>   runs one window and returns the same `CaptureReport`. The JSON comes as text
>   and again as `structuredContent`. It keeps every default of `--for`, and the
>   input schema states the bounds. A window in which no probe attached is a tool
>   error that still carries the report, whose probe set says why.
> - **`caps`** returns the `ptop --caps` inventory and which targets this server
>   may capture, so an agent can learn why an axis will be missing before it
>   spends a window on it.
>
> The host launches ptop, so ptop must hold its capabilities on its own:
> `setcap` them on the binary (see [Permissions](#permissions)), since there is
> no one to type a `sudo` password. With them, ptop can attach to any process on
> the host, and a report carries file paths and remote addresses as they are.
> So **`--mcp` refuses to start without a scope**:
>
> - `--mcp-allow-uid <uids|users>` allows a process whose uids (real, effective,
>   saved and filesystem) are all on the list. A setuid program started by an
>   allowed user is refused.
> - `--mcp-allow-cgroup <paths|container-ids>` allows the processes in those
>   subtrees, and the subtrees themselves as `cgroup` targets.
> - `--mcp-allow-any` allows every process on the host, and has to be asked for.
>
> One capture runs at a time, and a second call gets `busy` at once. With a
> progress token, the client hears from the capture every second. A cancelled
> call releases its probes and returns nothing, as MCP's cancellation rule
> requires. Operator flags such as `--disable`, `--no-ebpf`, the symbol sources
> and `--overhead-budget` apply to every capture. A subsystem `--disable` names
> cannot be asked for.
>
> ```json
> { "mcpServers": { "ptop": {
>     "command": "/usr/local/bin/ptop",
>     "args": ["--mcp", "--mcp-allow-uid", "1000"] } } }
> ```

> **CPU attribution** (`--cpu-sample-hz`, #125): the CPU axis reports two
> different things and keeps them apart. `cpu` is *how much* — nanoseconds the
> scheduler actually accounted, exact. `cpu_profile` is *where* — the functions
> a stack sampler caught the target running in, with a sample count and a share.
> Sampling is the only affordable way to get the second and the wrong way to get
> the first, so the two are separate payloads and ptop never multiplies one by
> the other. **The sample count is published with every share on purpose**: a
> process at 2.5% of a core draws ~150 samples a minute, which is enough for a
> rough top-N and not enough to claim a function went from 12% to 18%. The
> profile also reports the rate the kernel *actually* delivered next to the one
> requested — those differ by 10-20% on a quiet host — and how many samples it
> could not name at all. (That last one is *not* about frame pointers: a
> sample's leaf comes from the interrupted registers, not from unwinding, so a
> target built without them still gets named.)
>
> Each site also carries its **stack**, and a target built without frame
> pointers gets that whole too (#221): the sampler copies the top of the stack
> and ptop unwinds it with each module's `.eh_frame`, as `perf --call-graph
> dwarf` does. A stack says how it ended: `complete`, cut at `depth` or at the
> end of the `copy`, or `lost` where no rule could step past a frame. A frame
> says how much of its name was found: `symbolized`, `function_only`,
> `module_offset` (a stripped module: module, offset and build-id, which
> `--symbol-cache` or debuginfod can name later) or `unresolved`. The profile
> counts both over all its samples (`stack_ends`, `leaf_states`), so a consumer
> knows how much of it is readable before reading any of it.
> [`docs/unwinding.md`](docs/unwinding.md) records why it unwinds this way.
>
> The lock, off-CPU, libc heap and security sites get their callers the same
> way, from a sample of their events: every event is still counted in the
> kernel, exactly, and the sampled stacks say which caller each count belongs
> to. A site says how many of its events were unwound (`stack_copies`). As many
> as it has events, and its figures are exact; fewer, and they are an estimate
> from that many samples; none, and the site is the kernel's frame-pointer walk
> (`stack_end: frame_pointers`), as every site is under `--cgroup`.
>
> Its sites are user frames only, and the profile says so with `stack_scope:
> USER` (#152). Time the target spends in the kernel, such as a syscall, a page
> fault or an interrupt taken on its behalf, is credited to the user frame that
> entered the kernel. `kernel_mode_samples`, on the profile and on each site,
> counts the samples that caught the CPU in kernel mode. A function at 40%
> carrying 35 points of syscall then reads as such instead of as 40% of
> application code. The kernel functions themselves are not named, because
> that needs kallsyms.

> **TLS payload capture** (`--tls` / `--tls-bytes N`): uprobes the target's
> libssl (`SSL_write`/`SSL_read`) to record plaintext before encryption / after
> decryption — handy for debugging your own service's encrypted traffic without
> a MITM proxy. It is **off by default**, **stream/export-only** (no live panel),
> and the payload bytes (which may contain credentials/PII) are captured only
> with `--tls-bytes N` (capped at 4096/call). Go and statically-linked targets
> have no libssl, so capture is unavailable there.

> **DNS** (#237): every query the target sends to port 53 has one outcome, so
> the rows add up to `queries`. A name asked for through a search list misses
> once a domain before it is found: those answers are counted in `search_path`,
> and `count - search_path` are the failures. The names asked for are on
> the stream, but no address that was answered is: ptop keeps those in memory, to
> name the target's connections, and a reverse lookup's name is
> `*.in-addr.arpa`. Not seen: DNS over HTTPS, a port
> other than 53, an answer from a cache inside the process, a resolver reached
> over a unix socket (nscd, systemd-resolved's own API), and a socket driven by
> io_uring. With a cache on the node, target the cache too (`--cgroup`): each
> leg is a row of its own, by the resolver it asked.
>
> Each connection the target opened carries the **name** it had resolved to that
> address (#217), and `name_state` says how sure that is: one name, several (an
> address of a CDN serves many), one whose time to live was over, or none. The
> names also come from the target's own resolver, with `--pid`: what
> `getaddrinfo` returned to it (glibc and musl), and the names a Go program
> dialled. So one from `/etc/hosts`, nscd or systemd-resolved is known
> too. A program with a DNS client of its own (Netty's, Node's
> `dns.resolve`, c-ares) is known by port 53 alone. A failed connect carries its
> name too. `zones` has what the target asked of each registered domain: how many
> names were new, how long and how random. A DNS tunnel stands out there, and ptop gives no verdict.

> **TLS handshakes** (#215): how the target negotiates TLS, on by default and
> whatever library it uses: a handshake begins in the clear, so ptop reads its
> records at the target's own calls. Each row is what was agreed with one peer
> (version, cipher suite, group, the server name asked for, resumed or not) or
> how it failed: the alert and which side sent it, a close, no answer in 10s.
> With TLS 1.2 and before, the certificate's key type and size too; TLS 1.3
> encrypts it. A report's `suites` answers "does anything here still speak TLS
> 1.0" and "is the exchange post-quantum" over every handshake. HTTP requests sent
> in the clear are counted, by remote where the address is public. No
> application data is copied. Not seen: a handshake older than the capture
> (`not_seen` counts the connections met past it), QUIC and DTLS, and io_uring.

> **Certificate checks** (`tlsverify`, #215): whether the target's TLS clients
> refuse a certificate they cannot verify, and which function begins the
> handshakes that take any. Nothing on the wire says it, so ptop reads the
> library's own setting as each handshake begins, with `--pid`:
>
> | Library | Verify mode | Where from | Limits |
> |---|---|---|---|
> | OpenSSL 1.1.1, 3.x, 4.x (shared) | `SSL_VERIFY_PEER` or not, a callback, whether `SSL_get_verify_result` was asked | the function that called into it | not the host name comparison, nor `SSL_CTX_set_cert_verify_callback`; a handshake begun by `SSL_write`/`SSL_read` (Node) is `not_read` |
> | Go `crypto/tls`, Go 1.17+ (1.18+ on arm64) | `InsecureSkipVerify`, `VerifyPeerCertificate`, `VerifyConnection` | the application's function, where it is on the goroutine that shakes hands: `net/http` does it on one of its own | Linux 5.15+ |
> | OpenSSL linked statically, BoringSSL, GnuTLS, NSS, rustls, Java | no | no | counted in `not_read` |
>
> The TLS 1.3 certificate and signature scheme are known from none of them. A row
> that is not `checked` is a program that told its library to take anything. It
> may still check by itself: nginx asks for the verdict and refuses by it, and
> `curl -k` asks and ignores it. ptop says it was asked (`result_read`) and gives
> no verdict of its own.

> **TLS classification** (`--tls-classify`, #216): the same probe, reading up
> to 4,095 bytes of each call and shipping only counts. Each value found is
> counted by class (CPF, CNPJ, email, card, IBAN, Brazilian phone, JWT, and
> AWS, GitHub, Slack, Stripe, Google, OpenAI and Anthropic keys, private keys,
> credentials in a URL) and by destination: the socket's remote address, or
> the listener's port for a connection the target accepted (a caller's address
> is never kept). Each class needs its own evidence (check digits, Luhn, mod
> 97, a key's prefix), and the classifiers are versioned. The text is zeroed
> once classified, and nothing on the wire can carry it. It runs on the
> stream, the export and `--for`, not beside `--tls`, and `--mcp` refuses it.
> A connection opened before ptop attached has its destination too, from the
> socket its first call uses (#297). An SSL on a memory BIO (Node, some curl
> builds) touches no socket and reads `no_fd`; a value split across two calls or compressed is not
> seen. Calls the ring had no room for are counted, never dropped silently.

### Keys

| Key | Action |
|-----|--------|
| `F1`–`F8` (or `1`–`8`, `Tab`/`Shift+Tab`) | switch tab |
| `p`, `Space` | pause / resume |
| `/` | filter (cycles types in F6) |
| `c` | F3: connections or peers; F6: fds or loaded files; F8: DNS or TLS |
| `?` | help overlay (collector status with eBPF/proc/mock source) |
| `s` | one-shot JSON snapshot |
| `e` | toggle continuous JSONL export |
| `q`, `Ctrl+C` | quit |

### Permissions

The recommended setup is to grant capabilities once and run unprivileged.
The set depends on the kernel, so ask the binary first:

```bash
sudo ./bin/ptop --caps          # its last lines are the setcap this kernel needs
```

On a kernel that takes the uprobe multi link without `CAP_SYS_ADMIN` (6.6+,
measured on 7.0 and 7.3), four capabilities run every probe:

```bash
sudo setcap cap_bpf,cap_perfmon,cap_dac_read_search,cap_sys_ptrace+ep ./bin/ptop
./bin/ptop --pid <PID>
```

On one that does not, the uprobe probes (`heap`, `--tls`, `gopause`,
`jvmpause`, `resolver`, `tlsverify`) need the fifth:

```bash
sudo setcap cap_bpf,cap_perfmon,cap_sys_admin,cap_dac_read_search,cap_sys_ptrace+ep ./bin/ptop
```

`--caps` decides by attaching a uprobe multi link to ptop itself from a thread
without `CAP_SYS_ADMIN`, never by the kernel's version: upstream gated the perf
path in 6.16 and may gate this one too. ptop tries the multi link first and the
perf path after it, and the probe set says which one each probe took
(`ProbeInfo.attach`, #218). Both end in the same uprobe trap, and measured the
same cost (`docs/uprobe-multi-caps.md`).

`cap_bpf,cap_perfmon` — what this README taught until v1.4 — is **not** the
full set. It loads, and then silently runs about three quarters of the probe
set (#117). The remainder does not announce itself: the capture comes out
well-formed and the dropped axes publish as zeros, and zero is a measurement —
it asserts the process did not allocate. `ptop --caps` prints exactly which
collectors the privileges you have will run, before you take the capture:

```
$ ./bin/ptop --caps
...
collectors, with the privileges this process holds
  ✓ cpu          will run
  ✗ heap         WILL NOT COLLECT — CAP_SYS_ADMIN (uprobe PMU in perf_event_open)
  ~ memory       eBPF lane blocked, /proc lane still reports — /sys/kernel/tracing unreadable …
```

It also checks, against the running kernel, every kernel function and event a
probe hooks (#210), because a probe can attach and still miss calls. That part
does not depend on privileges:

```
attach points on this kernel
  ✓ tp_btf tcp:tcp_retransmit_skb       network   attaches whole: a tracepoint (its prototype has err)
  ✓ tp_btf tcp:tcp_send_reset           network   attaches whole: a tracepoint (its prototype has reason)
  ✓ tp_btf tcp:tcp_retransmit_synack    network   attaches whole: a tracepoint
  - kprobe tcp_sendmsg                  network   not used here (bytes, on kernels before 6.4)
  - kprobe tcp_cleanup_rbuf             network   not used here (bytes, on kernels before 6.4)
```

A kprobe whose function has a different prototype on this kernel is refused,
because it would read the wrong register. One that attaches is partial: a
call site the compiler inlined never reaches it, and so does a call into a
`.isra`/`.constprop`/`.part` clone, which `--caps` names.

A tracepoint's program reads the event's record at offsets fixed when it was
compiled, and a record can move between kernels: `sched:sched_process_fork`'s
did in 6.16. Each field a program reads is checked against the event's
`format` in tracefs before it loads. A field somewhere else refuses the
program. A probe that needs the event fails, naming the field and both
offsets, and one that can do without it is partial. `--caps` needs to read
tracefs for this, as the tracepoint collectors do, so an unprivileged one
says the layouts were not checked.

`--caps=json` prints all of it for a script (`collectors[].partial`,
`attach_points[].verdict`): [`docs/caps-json.md`](docs/caps-json.md) is the
contract.

CI also runs these checks against kernels it does not boot: eight Ubuntu
builds, 5.8 to 6.8, as described by the
[DepSurf dataset](https://github.com/ShawnZhong/DepSurf-dataset) (EuroSys
'25). The verdicts are in
[`internal/bpf/testdata/depsurf/verdicts.txt`](internal/bpf/testdata/depsurf/verdicts.txt).

What each capability buys, and what its absence costs:

| Capability | Without it | Why |
|---|---|---|
| `cap_bpf` | nothing loads | creates maps and loads programs (`bpf(2)`) |
| `cap_perfmon` | nothing attaches | opens the perf events tracepoints and kprobes hang off |
| `cap_sys_admin` | nothing, on a kernel that takes the uprobe multi link without it. Elsewhere **no `heap`**, `gopause`, `jvmpause`, `resolver`, `tlsverify` or `--tls` | the dynamic `perf_uprobe` PMU in `perf_event_open(2)` is gated on it, and **`CAP_PERFMON` does not satisfy that gate**. A `BPF_TRACE_UPROBE_MULTI` link (6.6+) checks no capability of its own, and ptop takes it first. The heap lanes attach by uprobe, and heap is the only axis carrying `func` and `file:line` |
| `cap_dac_read_search` | **most of the set**: every tracepoint collector, plus `heap` and `--tls` | see below — the `setcap` above is itself the cause. Two reads it restores: `<tracefs>/events/…/id`, which every tracepoint attach needs, and `/proc/self/mem`, which every `kprobe`- *and* `uprobe`-type program's load needs |
| `cap_sys_ptrace` | **nothing at all**, for a target owned by another user | pid-mode targeting stats `/proc/<pid>/ns/pid` to resolve the target's pid namespace, so *every* eBPF collector fails its filter — not just the uprobe and symbolization paths that read `/proc/<pid>/{exe,maps,map_files,root}`. All ptrace-mode reads. The `waits` probe also reads the target's memory (`/proc/<pid>/mem`, a ptrace *attach*), which Yama's `ptrace_scope=1`, Ubuntu's default, refuses for any process that is not ptop's descendant, its own user's included: without it, `waits` names no stack past the registers and no lock owner, and says so |

**The trap in `cap_dac_read_search`.** The kernel marks a process
non-dumpable at `exec` whenever the new credentials are not a subset of the old
— which is exactly what happens when your shell execs a `setcap`'d binary — and
a non-dumpable process's own `/proc/self/*` is reassigned to `root`. ptop, running as uid 1000, then cannot
read its own `/proc/self/mem` — which is precisely where cilium/ebpf reads the
running kernel's version out of the vDSO, and every `kprobe`-type program is
loaded with that version stamped in. The one collector whose object file
contains a `SEC("kprobe/…")`, `network`, therefore fails to *load*, before any
attach is attempted (`memory` had one too, until #210 removed it). So do `heap` and `--tls`: a `SEC("uprobe/…")`
program loads as `BPF_PROG_TYPE_KPROBE` and takes the same version read, which
is why **granting `cap_sys_admin` without `cap_dac_read_search` recovers
nothing** — heap never reaches the PMU it was missing. `/sys/kernel/tracing`,
where every tracepoint attach reads its numeric event id, is `0700 root:root`
besides. **The mechanism recommended so you do not need root is the one that
needs `CAP_DAC_READ_SEARCH` to undo itself.**

Measured on Linux 7.0.0, everything else granted: against a **root-owned**
target, nine of the twelve collectors fail —
`stat pid namespace of <pid>: permission denied` for eight of them and
`open /proc/<pid>/exe` for `heap`. Only `signals` and `lifecycle` survive, and
only because they filter on a global pid of their own. Adding `cap_sys_ptrace`
recovers all nine. Against a target that is **yours**, the same four caps
without `cap_sys_ptrace` attach everything — so omitting it costs nothing if
ptop only ever watches your own processes.

**`cap_sys_admin` is close to root**, and in a container sharing the host pid
namespace it *is* root. On a kernel that takes the uprobe multi link, leave it
out. Elsewhere, grant it deliberately, and say so to whoever owns the host.
Running without it is a legitimate choice — `--caps` is then the record of what
you gave up, and `--disable heap` makes the omission explicit rather than
incidental.

Running as root grants all five and is the simplest thing that works:

```bash
sudo ./bin/ptop --pid <PID>
```

If something is wrong (kernel too old, `unprivileged_bpf_disabled=1`, missing
caps), `ptop` prints an actionable error before opening the TUI:

```
$ ./bin/ptop --pid 1234
error: eBPF not available

Kernel 5.4 detected — ptop requires Linux 5.8+ (BTF + CAP_BPF).
On older kernels, use --no-ebpf (/proc-only mode).
```

And if it starts with a *partial* set, it says so on stderr before collecting
rather than leaving it to be inferred from the data:

```
[ptop] ⚠ capability gap: heap, memory, network will not collect.
       Missing: CAP_SYS_ADMIN, CAP_DAC_READ_SEARCH
       Their axes publish as zeros, which is not the same as the target not doing it.
```

## Collector sources

Each subsystem is fed by one of three sources, picked at startup. The `?`
overlay shows which one is active per tab.

| Tab | `--no-ebpf` (Linux) | full mode (eBPF) |
|---|---|---|
| **F1 Overview** | ✅ CPU + Mem + Threads + I/O + FDs | ✅ refined by tracepoints |
| **F2 Syscalls** | ❌ no `/proc` source | ✅ raw_syscalls tracepoint |
| **F3 Network**  | ✅ via `/proc/<pid>/net/{tcp,udp,unix}` | ✅ + per-conn RTT/bytes |
| **F4 Threads**  | ✅ state + CPU% + wchan | ✅ + off-CPU and run-queue % + futex lock graph |
| **F5 I/O**      | ✅ throughput + iowait | ✅ + top files + histogram |
| **F6 FDs**      | ✅ resolved sockets, bytes, active | ✅ same + active socket detection |
| **F7 Timeline** | partial — only `fd` events | ✅ all categories |
| **F8 DNS/TLS**  | ❌ no `/proc` source | ✅ port 53, getaddrinfo, Go's dialer, TLS handshakes and checks |

`/proc` sources used in `--no-ebpf`:

- `cpu_proc.go` — `/proc/<pid>/stat` fields 14-15 (utime+stime)
- `threads_proc.go` — `/proc/<pid>/task/*/stat` + `wchan`
- `mem_proc.go` — `/proc/<pid>/statm` (RSS, the data segment) + `RssAnon` from `status` + page faults; none of it is the heap (#205)
- `iowait_proc.go` — field 42 (delayacct_blkio_ticks) of every thread's `/proc/<pid>/task/<tid>/stat`; needs `kernel.task_delayacct=1` (#204)
- `io_proc.go` — `/proc/<pid>/io`
- `fds.go` + `sockets.go` — `/proc/<pid>/fd`, and the target's own socket tables
  `/proc/<pid>/net/{tcp,tcp6,udp,udp6,unix}` (its network namespace, not ptop's — #140)
- `proccontext_linux.go` — `/proc/<pid>/{status,cgroup,ns/*}` → namespace +
  cgroup + uid/gid (the execution/container context, #60). When the target runs
  in a container the derived id (`docker:…`, `containerd:…`, `kubepods:…`, …)
  shows in the header; the full context rides the `--serve`/`--export` stream
  (a periodic `ProcContext`, plus uid/gid/cgroup_id stamped on every event).

eBPF programs in `internal/bpf/programs/`:

- `syscalls.bpf.c` — raw_syscalls/sys_{enter,exit}
- `cpu.bpf.c` — sched_switch → the target's on-CPU nanoseconds
- `cpuprof.bpf.c` — a perf_event at 99Hz on every CPU: each sample that finds the target running is a ring record of its registers and a copy of the top of its user stack, which ptop unwinds with `.eh_frame` (#125, #221). Needs only `CAP_PERFMON`. Pid mode only
- `io.bpf.c` — read/write + filesystem semantics (denials/deletes/renames), on `raw_syscalls` (#159)
- `network.bpf.c` — sock tracepoints, plus kprobes for the bytes on kernels before 6.4; why each connection failed, read where it reached CLOSE from the errno the kernel left on the socket: refused, timed out, unreachable, abandoned, reset, with the silence a reset answered (#236); retransmits, resets the target sent with the kernel's reason, and SYN-ACKs its listeners repeated at the kernel's BTF tracepoints `tcp_retransmit_skb`, `tcp_send_reset` and `tcp_retransmit_synack` (#210, #236); reads the socket's address through the kernel's BTF; says who opened each connection, connected or accepted (#195); each peer's handshakes, round trips, lives, bytes and requests, and the accepts by local port (#229); which side stopped reading: the time the target's data waited on a peer's window, from the kernel's own chronograph at each sample, and each socket's windows and queues from a `task_file` iterator linked to the target (#229)
- `threads.bpf.c` — sched_switch → per-thread time on-CPU, asleep and runnable (by `prev_state`), with the interval still open counted at read time (#150); sched_wakeup ends a sleep where it ends, and every wait for a CPU goes into a log2 histogram (#151)
- `offcpu.bpf.c` — the classifier `threads.bpf.c` tail-calls when a target thread goes to sleep (#228): the syscall it sleeps in, the class of the fd a read or write waits on, the kernel's own I/O wait flag, and the user stack. Every asleep interval is charged to a reason (lock, disk, net, poll, sleep, fault, other) and a call site, and the reasons add up to the threads' asleep time. Needs the kernel's BTF. Pid mode only
- `waits.bpf.c` — a task iterator (#244), run once a second: every thread of the target with its state, the syscall it sleeps in and the registers a stack walk starts from. The collector walks each blocked thread's stack and reads its futex word through `/proc/<pid>/mem`, names who holds the lock where the lock records an owner (a glibc mutex, musl's errorcheck, recursive and robust ones, a priority-inheritance one; musl's default mutex records none), and folds the owners into deadlocks and the roots of convoys. A second iterator walks the target's fds (6.1+): each TCP socket with the kernel's stamps of the last data each way and the last ACK, so a thread blocked on a socket names its peer, and a connection waiting on an answer is listed whether or not a thread waits on it. Attaches to nothing that fires. Needs the kernel's BTF. Pid mode only
- `tlsmeta.bpf.c` — the TLS handshakes the target makes, on `raw_syscalls` (#215): the handshake, alert and `change_cipher_spec` records of its TCP sockets, up to where a direction is encrypted, and never an application data record. An HTTP request's method is compared in the kernel and not copied. Needs the kernel's BTF
- `tlsverify.bpf.c` — whether the target's TLS clients verify the server's certificate (#215): uprobes on `SSL_do_handshake`, `SSL_get_verify_result` and `SSL_free` of the libssl mapped into it, and on the entry of Go's `crypto/tls.(*Conn).clientHandshake`. Reads the library's setting and samples the stack. Runs beside `tlsmeta`, which finds the socket. The Go lane needs `bpf_task_pt_regs` (5.15). Pid mode only
- `noderunq.bpf.c` — node mode's waits for a CPU (#238): how long each cgroup's threads were on a CPU's queue, by the kernel's own mark, at `sched_switch`; which cgroups ran in the long ones; and what a CPU quota held, at `unthrottle_cfs_rq`. Needs the kernel's BTF
- `nodestall.bpf.c` — node mode's other stalls (#238): memory that a thread had to free before it got any, at `mm_vmscan_direct_reclaim_*` and `mm_vmscan_memcg_reclaim_*`, and the time of softirqs by the cgroup they were taken from. Needs the kernel's BTF
- `nodeblock.bpf.c` — node mode's disks (#238): each request's time queued and at the device, at `block_rq_issue` and `block_rq_complete`, by the cgroup that the kernel charged it to. Needs the kernel's BTF
- `nodecred.bpf.c` — node mode's fetches of cloud credentials (#225): the method and path of a request to a metadata address, at `tcp_sendmsg`, and the opens of the known token and credential files, at `path_openat`. Never an answer. Needs the kernel's BTF, and on arm64 Linux 6.4
- `startup.bpf.c` — a command's start, or under `--node` each new container's (#243): each thread's time from its fork, at `sched_switch` and `sched_wakeup`, divided at the milestones in the kernel; connects and what became of them; files opened and read, by the class of their path; the first connection a listener takes. Needs `bpf_task_pt_regs` (5.15) and the kernel's BTF
- `dns.bpf.c` — the DNS messages the target sends to port 53 and reads back, over UDP and TCP, on `raw_syscalls` (#237): the header and the question, and of an answer to A or AAAA its records, for the names of connections (#217). Sends to port 853 (DNS over TLS) are counted as not observed. Needs the kernel's BTF
- `drops.bpf.c` — the target's packets that the kernel threw away, and why (#232): `skb:kfree_skb`, with the target's ports and connections learned as it opens them
- `dbclient.bpf.c` — how long each PostgreSQL and MySQL server the target asks takes to answer (#230): the protocol from the first bytes of a connection, compared in the kernel and never copied out; `tcp_sendmsg`, `tcp:tcp_rcv_space_adjust` and the socket's state
- `resolver.bpf.c` — what the target asks its resolver for (#217): `getaddrinfo` of the libc mapped into it, glibc or musl, and the entry of Go's dialer (`net.(*sysDialer).dialSingle`), by uprobes. The names that never go over port 53 (`/etc/hosts`, DNS over TLS, nscd, systemd-resolved) come from here. Pid mode only
- `futex.bpf.c` — wait/wake → lock graph; `signal:signal_deliver` settles a wait a signal stopped (#164)
- `memory.bpf.c` — mmap/munmap/brk counters, on `raw_syscalls` (#264). Page faults come from `/proc` (#205)
- `heap.bpf.c` — libc malloc/free uprobes → live-heap + lifetime + leak suspects
- `calib.bpf.c` — an empty uprobe: the trap cost, calibrated on the host at startup (#154)
- `goalloc.bpf.c` — `runtime.mallocgc` uprobe → Go allocation sites (rate + volume),
  stack sampled by bytes allocated
- `gopause.bpf.c` — entry uprobes on the Go runtime's stop and restart of the world →
  every stop-the-world pause, exact, as a histogram (Go targets only)
- `jvmpause.bpf.c` — its twin on a HotSpot JVM (#189): entry uprobes on
  `SafepointSynchronize::begin`/`end` in `libjvm.so` → every safepoint, GC or
  not; and HotSpot's own `hotspot:gc__begin`/`gc__end` USDT probes → which of
  them were collections. Two histograms. A `libjvm.so` stripped of `.symtab`, or
  built without DTrace probes, loses one lane, and the probe set says which
  (JVM targets only)

Any subsystem can be switched off with `--disable <name,...>` — see
[what it costs](#what-it-costs-the-process-it-watches) for why you might. Naming
one switches off **every** lane it has, its `/proc` reader included, because the
flag is a statement about what is running and a subsystem still reporting
through its cheaper lane would make that statement false. The view for it then
simulates, as it does for any subsystem with no collector behind it, and the
stream's probe set reports it `disabled`.
- `signal.bpf.c` — `signal:signal_generate` → signals delivered, with sender
- `proc.bpf.c` — `sched_process_{fork,exec,exit}` → exec-lineage subtree
- `node.bpf.c` — node mode's hooks (`--node`, #214): every exec, TCP connect and accept, and credential change on the machine, each with its cgroup's id; and each cgroup's creation, so a container that has ended still has a name. Every failed exit, signal and OOM kill too, and failed connections counted by interval (#234); and what the machine itself did wrong: a disk's failed requests, ext4's errors, hung tasks, machine checks, and who sets the clock (#239). No target filter, and nothing on the path of a syscall, a packet or a context switch. Needs the kernel's BTF
- `nodedns.bpf.c` — node mode's DNS (#237): `fentry`/`fexit` on the kernel's UDP send and receive, so a TCP packet and any other syscall cost nothing. A datagram that is not to or from port 53 stops at its port; of one that is, the header and the question are read. Needs the kernel's BTF and BPF trampolines (arm64: 6.4+)
- `security.bpf.c` — PROT_EXEC `mmap`/`mprotect` + SELinux AVC denials
- `tls.bpf.c` — libssl `SSL_write`/`SSL_read` (and `_ex`) uprobes → plaintext (opt-in `--tls`), or counts by data class and destination (`--tls-classify`, #216). Reads each call's socket endpoints through the kernel's BTF, and finds the socket of an SSL whose fd it never saw set on `raw_syscalls/sys_enter` (#297)

### What it costs the process it watches

Measured, not asserted — the harness, methodology and raw data are in
[`bench/`](bench/). ptop used to claim `overhead <0.5%` with nothing behind it;
that claim is gone, and this is what replaced it.

The cost is **not a constant**. ptop's expensive probe hangs off the
allocator, so what it costs depends on how often the target allocates:

| target allocation rate | all probes | without the heap probe | heap probe alone | heap probe unsampled |
|---|---|---|---|---|
| 0 (no allocations) | +0.8% | +0.0% | +1.8% | +0.3% |
| 11k/s | −0.3% | −0.9% | −2.2% | +14.1% |
| 97k/s | +4.8% | −3.7% | +2.3% | +78.6% |
| 1.2M/s | +65.1% | +0.8% | +65.6% | +289.3% |
| 9.6M/s | +824.4% | +31.8% | +739.7% | +1968.8% |

Target CPU time per unit of work, median of 3 runs, on a 10-core aarch64 host
(kernel 7.0). The noise floor there is **±1.8%**, measured from the row that
allocates nothing — where every cell should read 0% and does not. Nothing below
that magnitude is resolved, which is why several cells read as zero rather than
as their literal sign. The 97k/s row carries a ±50% spread of its own and
resolves only its last column; the per-cell spreads are in
[`bench/results/`](bench/results/).

Three things follow, all actionable:

**Everything except the heap probe is free**, at every rate tested — syscalls,
CPU, threads, I/O, network, locks, signals, security and lifecycle together sit
inside the noise floor. The old `<0.5%` was, by accident, about right for them.

**The offcpu probe (#228) costs per sleep, not per wall second.** It runs
when a target thread goes to sleep, and the table predates it. Measured with
the kernel's own run time
([`2026-12-19-aarch64-offcpu-cost.txt`](bench/results/2026-12-19-aarch64-offcpu-cost.txt)):
~110ns a sleep that takes a user stack, ~20ns a futex wait, which takes none.
That is ~1% of a core at 100k sleeps a second, charged to the target. A
ctx-switch storm sleeping ~550k times a second lost 4-5% of its round trips.
`--disable offcpu` drops it and leaves the threads probe as it was.

**The dns probe (#237) costs per query.** Measured
([`2026-12-24-aarch64-dns-cost.txt`](bench/results/2026-12-24-aarch64-dns-cost.txt)):
~1.2µs a query, and 10-45ns on any other read or write of the target beside the
default probes (80-110ns with nothing else on `raw_syscalls`). ptop pays ~2µs a
query. Reading the addresses of an answer (#217) adds 0.2-0.5µs to a query, and
2-3µs to ptop's
([`2026-12-24-aarch64-dns-answers-cost.txt`](bench/results/2026-12-24-aarch64-dns-answers-cost.txt)).
`--disable dns` drops it all.

**The resolver probe (#217) costs per lookup.** Measured
([`2026-12-24-aarch64-resolver-cost.txt`](bench/results/2026-12-24-aarch64-resolver-cost.txt)):
2.3µs a call to `getaddrinfo`, 3µs when it returns 40 addresses, and 1.6µs an
address a Go program dials for a name. Nothing else the target does pays
anything. `--disable resolver` drops it.

**The drops probe (#232) costs per packet the kernel lets go of,** anywhere on
the machine, and per socket opened. Measured
([`2026-12-30-x86_64-drops-cost.txt`](bench/results/2026-12-30-x86_64-drops-cost.txt)):
~230ns a packet, 61ns in a flood, where one in 16 is counted, and 0.6-0.9µs a
connection opened and accepted. `--disable drops` drops it.

**The dbclient probe (#230) costs per TCP send and read,** of any process.
Measured
([`2026-12-30-x86_64-dbclient-cost.txt`](bench/results/2026-12-30-x86_64-dbclient-cost.txt)):
0.12% of a core at 1,000 queries a second, and 2-3% fewer queries from a client
that makes 100,000 a second. `--disable dbclient` drops it.

**The tlsmeta probe (#215) costs per handshake, and little per connection.**
Measured
([`2026-12-25-aarch64-tlsmeta-cost.txt`](bench/results/2026-12-25-aarch64-tlsmeta-cost.txt)):
4-8µs a TLS handshake (1-3% of it), and once a connection is encrypted, or known
not to be TLS, ~40ns a read or write beside the default probes (~140ns with
nothing else on `raw_syscalls`). ptop pays ~9µs a handshake. `--disable tlsmeta`
drops it.

**The tlsverify probe (#215) costs per handshake.** Measured
([`2026-12-25-aarch64-tlsverify-cost.txt`](bench/results/2026-12-25-aarch64-tlsverify-cost.txt)):
~4µs an OpenSSL handshake (2% of it) on top of `tlsmeta`'s. Nothing else the
target does pays anything. `--disable tlsverify` drops it.

**The waits probe (#244) costs ptop, not the target.** A snapshot is a task
iterator read by ptop once a second, and the wait lengths come from the threads
probe's own map. Measured
([`2026-12-19-aarch64-waits-cost.txt`](bench/results/2026-12-19-aarch64-waits-cost.txt)):
a target of 200 threads costs ptop ~0.5ms a snapshot, 2,000 threads 4-6ms, and
the first snapshot, which symbolizes every stack, up to 37ms. From kernel 6.1 the
iterator walks the target's threads alone; before, it walks every task on the
host and says so in the probe's caveat. The stack walks and futex reads go
through `/proc/<pid>/mem`, which holds the target's `mmap_lock` for reading for
each one; no slowdown of a mapping-heavy target showed above the host's noise.
The socket list
([`2026-12-21-aarch64-waits-sockets-cost.txt`](bench/results/2026-12-21-aarch64-waits-sockets-cost.txt))
costs ptop 33µs a read for a target holding 100 sockets, 0.18ms for 1,000 and
3.4ms for 10,000, plus ~0.85ms to rank 10,000; a target read nonstop showed no
slowdown above the host's noise.

**The heap probe samples**, and the last two columns are why. A uprobe runs on
the thread that tripped it, so a stack walk per allocation lands in the
*target's* CPU accounting — and ptop's CPU axis samples the target on-CPU, so
ptop then reported its own probe as the target's CPU (#108). Taking one stack
per 512KB allocated instead of one per allocation turns +14.1% into nothing at
11k/s and +289.3% into +65.6% at 1.2M/s, and drops ptop's own CPU from 22–72%
of a core to under 1%. `--heap-sample-bytes 0` is the unsampled column.

**The heap probe is still the entire cost above a million allocations a
second**, and sampling does not remove the uprobe trap — only the walk. On a
target allocating that hard, `--disable heap` is the answer, and it keeps
everything else:

```
ptop --pid <PID> --disable heap
```

**The capture says what it is costing, every second** (#154).
- **What is sent:** a `CaptureCost` event carries the heap probe's estimated
  CPU charge to the target's threads, as % of one core, and ptop's own CPU beside
  it.
- **How it is computed:** `(entries + returns) × program_ns + entries ×
  trap_entry_ns + returns × trap_return_ns`, published with every term.
- **Where the terms come from:**
  - **hits:** counted in the kernel;
  - **program time:** timed there on one hit in 64;
  - **trap cost:** the entry trap is calibrated on the host when the capture
    starts. An empty uprobe goes on a function of a small process ptop runs for
    it, and calls are timed against calls with nothing attached. A uretprobe's
    return trap is not calibrated. The libc lane's estimate leaves it out, so it
    is a floor there; the Go lane has no uretprobe.
- **Why calibrate:** the trap is most of a hit: on the reference arm64 VM,
  ~485ns of a ~530ns hit. It differs by CPU and kernel by more than a constant
  could cover: ~2µs on a CI amd64 runner with the same kernel.
- **How close it gets:** the selftest's `cost` case compares the estimate with
  what an allocation costs a thread with the probe attached, by that thread's own
  CPU clock. The estimate lands at 0.87–0.89× of the measured cost.

The table above is the expectation before the capture. The estimate is what
the capture itself is costing.

**`--overhead-budget <pct>` acts on it**, and is off unless you ask for it.
- **The unit** is the estimate as a share of the target's CPU in the window,
  probe time included (`target_share_pct` on the estimate, 0–100). It is not
  quite the table's overhead: a share `s` is an overhead of `s/(1−s)`, so 5% is
  ~5.3% and 50% is +100%. The overhead has no value once the probe is most of
  what the target does, and that is the case a budget is for.
- **When it acts:** once the estimate stays above the budget for three windows
  in a row, ptop detaches the heap probe. Sampling does not remove the uprobe
  trap, so detaching is the only remedy.
- **How it says so:**
  - **Mid-stream:** a `probe_change` event, in the heap's category, carries
    `heap: disabled` and the reason. Without it, a consumer diffing the capture
    would see the heap sites vanish and read a −100% regression.
  - **Later handshakes:** a subscriber that arrives afterwards gets the
    current probe set.
  - **Operators:** a line on stderr, and one on the TUI's timeline.

```
ptop --pid <PID> --serve unix:///run/ptop.sock --overhead-budget 5
```

### Heap: two lanes, picked from the target

`heap.bpf.c` probes the libc allocator. The Go runtime never calls it —
`runtime.mallocgc` carves out of per-P caches backed by mmap'd spans — so a Go
process observed on that lane produces an **empty** call-site axis. Since the
call-site axis is the only part of the heap surface carrying `func`/`file:line`,
that means no link from allocation behaviour back to source for an entire
runtime family.

`goalloc.bpf.c` attaches one uprobe to `runtime.mallocgc`, the single funnel
every Go heap allocation passes through (`newobject`, `makeslice`, `growslice`
and `reflect.unsafe_New` all call it; the size-specialised fast paths are
dispatched from inside it). ptop picks the lane from the target's own
executable — a Go image gets the Go lane, including a cgo build with libc
mapped, since that is where a Go program's allocations actually are.

The lanes measure different things, and the snapshot says which:

| | `lane="libc"` | `lane="go"` |
|---|---|---|
| allocation rate + volume, total | exact | exact |
| per-site split | exact | **sampled** — `sample_bytes > 0` |
| completeness of the site list | `total_call_sites` + `omitted_*` | same |
| `func` / `file:line` per site | via `.symtab` + DWARF | via `.gopclntab` |
| live bytes, lifetime, leak suspects | yes | **no** — `live_measured=false` |

Nothing frees a Go allocation at a point a probe can observe: the GC sweeper
reclaims spans in bulk, asynchronously, naming no object. So the Go lane sets
`live_measured=false` and leaves those fields at 0 to mean *not measured*,
never *measured, and zero* — a consumer diffing two deploys must check the flag
before comparing them.

The Go lane takes a stack every `--heap-sample-bytes` of allocation on average
(512KB by default, the rate Go's own heap profiler uses) rather than on every
allocation, because that stack walk is charged to the target — see
[what it costs](#what-it-costs-the-process-it-watches). A sampled allocation is
credited with everything allocated since the previous one, so the **totals and
rates stay exact**; what becomes an estimate is the split BETWEEN sites, and
`sample_bytes` on the snapshot says so. Allocations at or above Go's 32KB
large-object boundary always take a sample, so they are never estimated away.
The interval is randomized around that average, because allocation patterns are
periodic and a fixed one would cross at the same point of every cycle and hand
one call site all the samples. `--heap-sample-bytes 0` records every allocation,
which is exact and costs what the table below says.

### The call-site list says how complete it is

`top_call_sites` carries the largest few sites, not a census. Three fields say
what it left out, on both lanes:

| field | meaning |
|---|---|
| `total_call_sites` | distinct call sites the snapshot aggregated, before the cut |
| `omitted_alloc_count` / `omitted_alloc_bytes` / `omitted_live_bytes` | volume carried by the sites that did not fit |

When `total_call_sites` equals the length of the list, the list **is** a census
and a site's absence from it means the site allocated nothing. Otherwise a site
absent from the list did strictly less than the omitted totals — the bound that
lets a consumer read absence instead of guessing at it.

That distinction is not academic. A consumer diffing two deploys watches a site
drop out of the list and cannot otherwise tell *"it stopped allocating"* from
*"it stopped being reported"*; those are opposite situations, and reading the
first where the second holds reports the largest regression such an engine can
express over no evidence at all (#109, sunnysystems/witness#69).

The count is in call sites, which is also the unit of the cut. The kernel keys
its aggregate by stack id, and one call site is reached through as many stacks
as there are paths into the allocator beneath it — a map that grows produces a
fresh one per growth path. Stacks reaching the same site are folded together
**before** the ranking, so a function reached many ways no longer holds several
of the slots and pushes out a busier one reached a single way.

Symbolization works on stripped release builds (`-ldflags="-s -w"`): `.symtab`
is gone but `.gopclntab` survives, because the runtime needs it for tracebacks.

### Symbolization

A captured stack address becomes `func (file:line)` through whichever of three
sources the module carries, in that order:

| Source | Gives | Present in |
|---|---|---|
| `.gopclntab` | func + file:line | every Go binary, stripped ones included |
| `.symtab` / `.dynsym` | func | C/C++ not built with `-s` |
| DWARF line program | file:line | anything built with `-g` |
| `/tmp/perf-<pid>.map` | func + file:line | JIT runtimes (Node, JVM) |

A module with none of them degrades to `module+0xoffset` rather than guessing.

Symbolization costs ptop memory in proportion to the target binary, not to how
many collectors use it. Each binary is parsed once and shared, and its line
table and DWARF are mapped from the file instead of copied (#137). What stays
on ptop's heap is the Go function index: about 130 MB for a 394 MB
`otelcol-contrib`, where a capture peaks at around 260 MB RSS. Size a memory
limit for the largest binary you will attach to.

#### Symbols that live outside the binary

Those four sources all travel *inside* the mapped image. The case they leave
unnamed is a third-party binary shipped stripped — built with `-s`, no DWARF,
no perf map — where the heap axis, the only one carrying `func` and
`file:line`, produces addresses and nothing more.

What is missing there is a symbol *source*, not an identity: every frame
already carries the module's GNU build-id, which is the key the ecosystem uses
to match a binary with symbols published separately. Two flags turn that key
into names (#119):

```
ptop --pid <PID> --symbol-cache /srv/symbols        a bundle on disk, no network
ptop --pid <PID> --debuginfod                       servers from $DEBUGINFOD_URLS
ptop --pid <PID> --debuginfod-urls https://debuginfod.example   named outright
```

`--symbol-cache <dir>` is a local symbol store laid out as
`<dir>/<build-id>/debuginfo` — the same layout elfutils' debuginfod client
uses, so an already-primed client cache works as-is, and so does a vendor
symbol bundle unpacked into it. On its own it reaches no network at all. With
a server configured it is also where a fetched file is written, so a module is
downloaded once per host rather than once per capture; it then defaults to
`$DEBUGINFOD_CACHE_PATH`, else `$XDG_CACHE_HOME/debuginfod_client`, else
`~/.cache/debuginfod_client`.

Four properties are deliberate:

- **A build-id that does not match is absence.** A file is parsed and its own
  build-id compared to the one asked for before a single symbol is taken from
  it; anything else is discarded and the frame stays `module+0xoffset`. A wrong
  symbol is worse than no symbol — unlike a bare address it does not look like
  a gap, and it points a reader at a line of source that has nothing to do with
  what ran. A download that fails the check is not written to the cache either,
  so one mis-publishing server cannot poison later runs on the host.
- **The network is off unless asked for.** `$DEBUGINFOD_URLS` alone does
  nothing: `--debuginfod` is what reads it. A profiler that reaches out to the
  internet because a binary happened to be stripped is a posture decision, not
  a convenience. With no flag at all, nothing off-image is consulted — not even
  a cache directory.
- **Local resolution stays local.** This source is consulted only for what the
  mapped image could not answer, and it fills gaps only: a name or a
  `file:line` the binary supplied is never overwritten, and `module`, `offset`
  and `build_id` always stay as the mapping reported them.
- **One lookup per build-id, per process.** The hit and the miss are both
  remembered, so a stripped module costs one query rather than one per frame.
  The lookup is synchronous, so the first frame in such a module waits on it
  (bounded by `$DEBUGINFOD_TIMEOUT`, default 30s) — the alternative is caching
  an unresolved frame for the life of the capture.

Symbolization is pid-mode only, here as elsewhere: `--cgroup` has no single
memory map to resolve against.

JIT'd code has no ELF behind it — V8 and the JVM compile into anonymous
executable memory — so an address in no file-backed mapping is resolved from
the runtime's perf map instead. Node writes one under `--perf-basic-prof`, the
JVM under perf-map-agent; it is the same side file `perf(1)` consumes. The
frame's module is reported as `[jit]`, because there is no file to name.

V8 emits the same function once per optimization tier, distinguished only by a
marker: `JS:~hotSmall`, `JS:+hotSmall`, `JS:^hotSmall`. Those are one function
at three addresses. The marker is stripped so they normalize to one identity —
without that, a deploy diff keyed on call-site name would show functions
appearing and vanishing purely because V8 re-tiered them during warm-up.

The map is located through the target's own namespaces: the runtime names the
file with the pid it can see (`perf-1.map` inside a container), and puts it in
its own `/tmp`, so ptop reads `NSpid` from `/proc/<pid>/status` and crosses
into the target's mount namespace via `/proc/<pid>/root`.
DWARF sections are copied in while the file is open and parsed on demand, so a
`Module` still holds no file handle; past a size budget the copy is skipped and
the frame keeps its function name without a line, which is what a
debug-info-heavy C++ image gets instead of hundreds of pinned megabytes.


## Event stream (`--serve`)

The TUI is one consumer of a richer event model. `ptop --pid <PID> --serve
<addr>` runs headless and streams every observation as a typed protobuf `Event`
over gRPC (package `ptop.v1`) to any number of unprivileged subscribers — and,
with `--export`, also to a JSONL file: one protojson `SubscribeResponse` per
line — the same messages, so a file and a live stream parse identically. ptop
holds `CAP_BPF`/`CAP_PERFMON`; subscribers connect with none.

Add `--tui` to watch the process while it streams: the TUI and the subscribers
become consumers of the *same* running collectors, so nobody sees half a stream.
Quitting the TUI stops the server.

```bash
sudo ./bin/ptop --pid <PID> --serve unix:///run/ptop.sock --tui
```

Started **without** `--pid`, the server has no target of its own: each
subscriber names the process it wants in `SubscribeRequest.pid`, that pid's
collectors start with its first subscriber and are released when its last one
disconnects. `--serve-max-targets` (default 8) caps how many run at once, since
each target carries its own eBPF programs.

```bash
sudo ./bin/ptop --serve unix:///run/ptop.sock          # subscribers pick the target
```

### Transport security

The stream carries process internals — heap call sites, filesystem paths and,
with `--tls-bytes`, the target's TLS plaintext. What protects it depends on the
endpoint:

| Endpoint | Protection | Flags |
|---|---|---|
| `unix:///path` | Filesystem: the socket is created `0600` and unlinked on exit | none (TLS flags are refused here) |
| `tcp://host:port` + TLS | Encrypted; the subscriber verifies ptop | `--serve-tls-cert` + `--serve-tls-key` |
| `tcp://host:port` + mTLS | Encrypted **and** only subscribers holding a certificate from your CA are served | the two above + `--serve-tls-client-ca` |
| `tcp://host:port` cleartext | None — anyone who reaches the port reads everything | `--serve-insecure` (explicit opt-in, warns on stderr) |

A `tcp://` endpoint with no certificate and no `--serve-insecure` is **refused
at startup**: cleartext on the wire is a decision, not a default. Binding all
interfaces (`0.0.0.0`/`::`) is refused either way — bind loopback or a specific
interface IP. TLS 1.2 is the floor.

The certificate and the client CA bundle are re-read from disk whenever they
change, so a rotated secret (cert-manager and friends) is picked up on the next
handshake with no restart. If a rotation lands broken — a key caught
half-written — the last good material keeps serving and the reason goes to
stderr, because dropping every subscriber is the worse failure.

> Not to be confused with `--tls`/`--tls-bytes`, which are the opposite
> direction: those capture the *target's* TLS plaintext. `--serve-tls-*`
> encrypts *ptop's own* stream.

### Targeting: one PID, or a whole cgroup

`--pid` names one process. `--cgroup` names a **cgroup subtree** — a container
or a whole pod — and needs no PID at all, so you can attach to a workload
chosen by Kubernetes identity rather than by looking up what it happens to be
running as. The spec is a cgroup path (absolute, or the root-relative form
`/proc/<pid>/cgroup` prints) or a container id, which is resolved by searching
the tree; an ambiguous id is refused rather than guessed. Forks and execs
inside the subtree are covered automatically, because the filter matches the
cgroup, not a process.

Every subscriber is told which mode it is getting, as a `TargetInfo` handshake
in the first `StreamMeta` of the stream, before any event. That matters because
the modes aggregate differently: in cgroup mode `Event.pid` is 0 on aggregate
payloads (there is no single process to name) and any pid inside a payload is a
**root-namespace** pid, since a subtree can span pid namespaces.

The same handshake carries the **probe set**: every collector this server tried
to run and what became of it — `active` (with its source, `eBPF` or `/proc`),
`partial`, `disabled`, `failed`, or `unsupported`, plus why. A probe that is not running
emits nothing, which in the events alone is indistinguishable from a target that
never did the thing, so a consumer comparing two captures has to compare their
probe sets before it compares their numbers. `active` versus `failed` is the
distinction that is not cosmetic: a probe someone switched off is a knob they can
turn back on, one that failed to attach is a broken deployment. The server says
the same thing on stderr when it starts:

```
[ptop] probes: 9 active, 0 partial, 1 failed, 3 disabled, 0 unsupported
[ptop] ⚠ 1 collector(s) asked for but NOT attached — … : syscalls (open tracefs: no such file or directory)
```

**`partial`** is a probe that attached and has evidence it cannot see every
call it counts (#210). Its numbers are real, and a count may be short of the
truth by calls that never reached it. A zero from it is not proof of absence.
Its detail names each gap:

- a kprobe, which misses every call site the compiler inlined into its caller.
  Nothing on a host without the kernel's DWARF can rule one out, so every
  kprobe is a gap. On a kernel since 6.4 the network probe uses none, and
  before 6.4 it counts bytes at two;
- a call into a `.isra`, `.constprop` or `.part` clone of the function, which
  is another function and never reaches the probe;
- a point the probe can do without that did not attach, such as the event
  behind the reset and retransmit counts, or lifecycle's OOM event on a
  kernel that lays its record out differently.

`partial` does not mean every gap was found. Inlining is the one that cannot
be checked, and it is reported whether or not it happened. `active` means no
such gap was found: every point the probe hooks there is a tracepoint, or an
event the kernel declares with its prototype, and it attached. A kprobe whose
prototype differs from what its program reads is refused, never `partial`:
it would read the wrong register, and that is a wrong answer, not a gap. So
is a tracepoint whose record has a field the program reads somewhere else.
`ptop --caps` reports all of this before a capture, from the running kernel.

A probe can also fail **after** it attached, when its target filter matches
nothing (#199). Every probe but signals and lifecycle decides what is the
target's through one shared filter, and twice that filter loaded, matched
nothing, and left every probe `active` beside an axis of zeros: in cgroup mode
inside a cgroup namespace (#193), and in pid mode from an ancestor pid namespace
(#197). So ptop now checks the filter while it runs. It counts the target's
context switches in `/proc`, which the filter plays no part in, and watches the
cpu probe's program, which records the first time the filter says yes. Twenty
switches with no yes is a filter that matches nothing. Every probe behind it
then fails, with a `probe_change` giving both numbers, and nothing those probes
publish reaches the stream from then on:

```
[ptop] ⚠ cpu probe is now failed: the target filter matches nothing: in 1s /proc counted 973 context switches of pid 14's threads, and the cpu probe's filter matched 0 of them. …
[ptop] ⚠ cpuprof probe is now failed: the same reason as above
```

`io` stays active on `/proc` (iowait and throughput) with the reason it lost
its per-file view, and a `--for` report leaves out the sections of the probes
that failed: their zeros were the filter's, not the target's. An idle target
never fails: no switches is no evidence either way. The check needs the cpu or
threads probe on eBPF, and runs in both pid and cgroup mode.

And it names the **ptop that produced the stream** — `ptop { version, commit,
build_date }` — for the same reason one level up: what a field means changes
between releases (until v1.8.1 a connection's `latency_ms` was never a
measurement), so two captures are only comparable once you know which side of
such a change each is on. A release carries its tag; a build from a checkout
carries Go's version for it and its commit, `+dirty` for a modified tree.

In pid mode it also carries **what the target is built from**, `target_build`:
the Go version, the main package and module, and every dependency module with
its version, checksum and `replace`. ptop reads it from the target executable's
own build info, which survives `strip`. A frame's name does not tell
application code from a dependency's (`github.com/acme/svc/internal/db.Get` and
`github.com/jackc/pgx/v5/pgconn.(*PgConn).receiveMessage` look alike). The main
module path does, and two captures' module lists give the dependency diff of a
deploy. Of the build settings only `vcs.*` is sent. `-ldflags` lands among the
others, and `-X main.apiKey=...` is a known way to put a secret into a binary.
The field is absent for a target with no Go build info (C, Rust, JVM), for an
executable ptop cannot read, and in cgroup mode, where one process's build would
not be the subtree's. Absent means unknown.

And in pid mode it carries **what the target has loaded**, `modules` (#290):
every file it has mapped executable, sampled or not, so a consumer can answer
"does this process have the vulnerable library mapped" for a library no stack
ever passed through.
- Each file has its path in the target's root and its GNU build-id, read from
  the target's memory: the build that is running, stripped or not, even when an
  upgrade has replaced the file on disk. That one is flagged `deleted`.
- Where the target's root has a dpkg or apk database, each file also has its
  package, name and version as installed. `packages` lists the databases found
  and whether each was read: rpm's is found and not read. A file already
  replaced when ptop first saw it has no package, since the database then
  describes its replacement.
- A `LoadedModules` event follows each change. A file loaded during the capture
  carries when: the time of the call that mapped it with the security probe on,
  an interval of up to ten seconds without.

It needs no eBPF, so it is there under `--no-ebpf`. The field is absent, never
an empty list, when there is no reading (cgroup mode, `--disable modules`,
another user's process without `cap_sys_ptrace`), and the `modules` entry of
the probe set says why. A `--for` report carries it as its own `modules`
section.

It also carries **the machine and the limits** the target runs under (#153).
- `host` is read once from `/proc` and `/sys`:
  - the kernel release and `uname -m`;
  - the CPU as `/proc/cpuinfo` names it, the online CPU count and SMT;
  - the core types of a hybrid CPU;
  - whether the host is virtualized, and the DMI vendor and product.
- `limits` is the target cgroup's `cpu.max`, `cpu.weight`, `memory.max` and
  `cpuset.cpus.effective`, verbatim, at subscribe time.

Version N on arm64 against N−1 on x86, on another CPU generation, or under a
lowered `cpu.max`, moves every CPU number and most latencies without a line of
code changing. Two things change while a capture runs: steal on a VM, and limits
under an in-place pod resize. So a `HostSample` event carries them every second.

A machine can also get slower as a whole, with steal at 0: a host moving a
guest's vCPUs between core types, frequency scaling, a burstable instance out of
credit. Every speed number moves together, and two captures of one binary
differ without a line of code changing. So the sample carries the host's
**pace** (#273). A thread pinned to each CPU the target may run on times a
fixed dependent sequence and one trivial syscall, and keeps the fastest of 4
rounds. The sample carries the median and the slowest CPU, and the handshake
names the method (`host.pace_method`): compare two paces only under one method.

The same sample carries the target cgroup's **saturation** (#151):
- `throttling`: the CPU bandwidth counters from `cpu.stat` (`nr_periods`, `nr_throttled`, `throttled_usec`);
- `pressure`: PSI for cpu, memory and io (`some` and `full`, avg10/60/300 and the stalled total).

Utilization says how much CPU was used; saturation says whether more was wanted. A good average with a bad p99 inside a container is usually throttling under `cpu.max`.

The counters are cumulative, as the kernel keeps them. Take the difference between two samples, and a sample dropped under backpressure loses no time.

A file that cannot be read leaves its part absent: no cpu controller for the cgroup, or PSI off (`psi=0`, cgroup v1). A measured zero is present with zeros, so the two never look alike.

arm64 has no CPU flag for virtualization, so its verdict there is unknown unless
`/sys/hypervisor` says otherwise. The hostname, instance id, and DMI serial and
UUID are never read: a comparison needs the hardware class, not which machine it
was.

An empty probe set means the server does not report one — never that every probe
ran.

Cgroup mode is `--serve` only (the TUI's header, thread table and fd list are
all one process's) and needs eBPF, since the filter runs in the kernel. It
starts a deliberately smaller set of collectors — syscalls, I/O, network,
locks, CPU and security — and the omissions are structural, not unfinished:

| Not available in cgroup mode | Why |
|---|---|
| memory, threads | RSS and thread enumeration come from `/proc/<pid>/statm` and `/proc/<pid>/task` |
| heap (#53), TLS (#55), the resolver (#217), certificate checks (#215) | uprobes attach into one process's mapped libc/libssl |
| signals (#58), exec lineage (#60) | they filter on a global pid of their own |

Two collectors that do run lose a pid-shaped detail: I/O reports no file paths
(resolving an fd means reading `/proc/<pid>/fd`) and security call sites stay
in hex (symbolization reads one process's memory map).

Beyond the seven TUI tabs, the stream carries the full process-behavior surface
(each event tagged by `category`, with `uid`/`gid`/`cgroup_id` stamped on every
envelope):

| Category | Event | What it captures |
|---|---|---|
| `MEMORY` | `HeapEvent` / `HeapSnapshot` | allocations by call site (symbolized). libc lane: malloc/free paired → live-heap, lifetime, leak suspects. Go lane: rate + volume, `live_measured=false` |
| `NETWORK` | `NetErrorEvent` | TCP failures, by phase: refused, timeout, unreachable, abandoned, reset, a reset sent with its reason, retransmits, repeated SYN-ACKs (#236) |
| `NETWORK` | `NetThroughputSample.peer_health` | each peer the target connects to, counted in the kernel as connections open and close: handshakes and their lengths, round trips (the kernel's smoothed RTT, sampled at the sends and receives), lives, bytes and requests per connection (histograms, cumulative), and the time the target's data waited on the peer's window (`tcp_info`'s `rwnd_limited`, in the kernel's ticks, `tick_ns` beside); and the connections the target accepted, by local port (#229) |
| `NETWORK` | `NetworkSnapshot` | the target's connections; on Linux 6.1+ in pid mode each carries its windows and queues: unread and unsent bytes, the target's receive window and the peer's, how long the target's window has been full, how long its data has waited on the peer's, and the time waited since the capture. A report lists the connections a zero window held at its end (`window_stalls`) (#229). Each connection the target opened carries the name it had resolved to the peer's address, from an answer on port 53 or from its resolver, and how sure that is (#217) |
| `NETWORK` | `TLSPayloadEvent` | pre-encryption / post-decryption plaintext (opt-in `--tls`) |
| `NETWORK` | `TlsClassification` | the values found in the TLS plaintext, counted by data class and destination, with the calls and bytes read and skipped and the calls the ring lost; never the text (opt-in `--tls-classify`, cumulative, every second) (#216) |
| `NETWORK` | `TlsHandshakes` | the TLS handshakes the target made and answered, by role, peer (a caller only by the listener's port), server name, version, cipher suite, group, resumption and outcome: negotiated, alert (which, and who sent it), closed, unanswered or unread; the certificate's key type and size and the signature scheme before TLS 1.3; the connections met past their handshake; the HTTP requests sent in the clear. Never a certificate, a session id or a byte of application data (cumulative, every second) (#215) |
| `NETWORK` | `TlsVerification` | the handshakes the target began as a client, by library, whether it verifies the certificate, whether the program checks it itself, peer and server name; of those that take any certificate or check it themselves, the functions that began them, with their stacks; and the handshakes no watched call began (`not_read`) (cumulative, every second) (#215) |
| `NETWORK` | `Dns` | the DNS queries sent, by resolver, type and what became of each: answered, no data, no such name, SERVFAIL, REFUSED, truncated, timed out (5s), or failed at the socket, with a latency histogram; the names that failed, by kind; the queries sent again and how long after; a search list's misses told from failures; what is not observed (DNS over TLS); the names asked for, and per registered domain the new ones, their length and entropy (#217). Never an address that was answered (cumulative, every second) (#237) |
| `NETWORK` | `PacketDrops` | the target's TCP and UDP packets that the kernel threw away, by its own reason (`netfilter_drop`, `no_socket`, `socket_rcvbuff`), the function that did it, sent or received, and the other ends that had the most; those let go of with no cause given are apart (`freed`), and so are those of nobody known in its network namespace (`UNATTRIBUTED`). From Linux 5.17 (cumulative, every second) (#232) |
| `NETWORK` | `DbClients` | each database server the target is a client of (PostgreSQL and MySQL by their protocol, with TLS too; others with `--db-peer`), and how that is known: the exchanges, how long until each answer came and how long it then lay unread, each a histogram; the round trip; those that wait now; whether several requests were out at once. Never a query (cumulative, every second) (#230) |
| `NETWORK` | `Resolver` | what the target asked its resolver for, whatever answered: the calls to `getaddrinfo` (glibc, musl), the time in them and their failures by code (`EAI_NONAME`…); the names a Go program dialled; the names, most asked first. Never an address that was given (cumulative, every second, pid mode) (#217) |
| `IO` | `FSEvent` | filesystem semantics: permission denials, deletes, renames (real paths) |
| `IO` | `ConfigReads` | the target's ConfigMap, Secret and projected volumes, found from its mount table: each key's opens since the attach, the kubelet's replacements of each volume (seen by polling `..data`, so placed in an interval), and per key whether its last open got the current payload, told by the inode; sub-path mounts flagged, never a file's content (a snapshot, every second, pid mode) (#245) |
| `SIGNAL` | `SignalEvent` | signals delivered to the target, with the sending process |
| `PROCESS` | `ProcContext` | namespace + cgroup + uid/gid (container/execution context) |
| `THREAD` | `RunqLatency` | every wait for a CPU the target's threads finished, by length (log2 µs histogram, cumulative) (#151) |
| `THREAD` | `Waits` | the threads blocked right now, at least 5s long: what each waits on (lock, condition, socket, poll, disk, sleep, fault), how long (exact, or since the attach and flagged), its stack; the locks they wait on and who holds each, or why that is unknown; deadlocks; and where each chain of owners ends, with the threads behind it. A thread blocked on a TCP socket carries its peer and how long since each side last spoke; the connections waiting on an answer are listed, sent without reply (acknowledged by the peer's kernel or not) or received without reply, longest first, whether or not a thread waits on them (a snapshot, every second) (#244) |
| `THREAD` | `OffCpu` | where the threads' asleep time went: by reason (lock, disk, net, poll, sleep, fault, other) with a histogram each, and by call site; the reasons add up to the threads' asleep time, a futex wait's site is the lock probe's, `partial` when a stack was lost (cumulative) (#228) |
| `PROCESS` | `LoadedModules` | every file the target has mapped executable, with its build-id, its package, whether it was replaced on disk, and when it was loaded or unloaded (the whole list on each change and every minute, pid mode, no eBPF) (#290) |
| `PROCESS` | `Startup` | a command's start, with `-- <command>` alone: its milestones, each thread's time between them by category and by address, its dependencies' attempts and retries, the files it opened and read by class of path, and why it ended (once, when the window ends) (#243) |
| `PROCESS` | `CaptureCost` | the heap probe's estimated cost to the target and ptop's own CPU, every second, with the estimate's basis (#154) |
| `PROCESS` | `HostSample` | host steal per second; the target cgroup's limits re-read (#153), its CPU throttling and its PSI for cpu, memory and io (#151); the host's pace (#273) |
| `PROCESS` | `ProcLifecycleEvent` | exec lineage: fork/exec/exit across the descendant subtree |
| `SECURITY` | `SecurityEvent` | runtime PROT_EXEC mappings (JIT/RWX), SELinux LSM denials |

High-rate events reference a captured stack by id; the `ResolveStack` RPC
symbolizes it on demand (`addr → func (file:line)`, build-id keyed).

Some `Event` payloads, shown unwrapped for readability — on the wire and in the
JSONL each one arrives inside a `SubscribeResponse` (`{"event":{…}}`), which is
also where the target handshake and the drop notices live:

```jsonl
{"tsUnixNano":"…","pid":4242,"category":"CATEGORY_PROCESS","uid":1000,"gid":1000,"cgroupId":"2817","procContext":{"pidNs":"4026532630","cgroup":"/docker/3127f7e31dab…","container":"docker:3127f7e31dab"}}
{"tsUnixNano":"…","pid":4242,"category":"CATEGORY_PROCESS","procLifecycle":{"kind":"exec","pid":4310,"comm":"sh","filename":"/usr/bin/sh"}}
{"tsUnixNano":"…","pid":4242,"category":"CATEGORY_NETWORK","netError":{"kind":"refused","remote":"10.0.0.9:5432"}}
{"tsUnixNano":"…","pid":4242,"category":"CATEGORY_SIGNAL","tid":4242,"signal":{"signal":"SIGPIPE","signo":13,"code":128,"targetTid":4242}}
{"tsUnixNano":"…","pid":4242,"category":"CATEGORY_SECURITY","security":{"kind":"exec-map","op":"mprotect","prot":5,"callSite":{"func":"jit_emit"}}}
```

The schema lives in [`proto/event.proto`](proto/event.proto); collectors and
their source-priority selection are shared verbatim between the TUI and the
server, so both see identical data.

### Node mode: a flight recorder

`ptop --node --serve <addr>` has no target. It records what every process on
the machine does, keeps it in memory, and **sends nothing until a client asks
for a window** (#214). The question it answers comes after the fact: an alert
names a pod and a minute, and what ran there is still held.

| Recorded | With |
|---|---|
| every program start | the path (never the arguments), whether it has a terminal, whether its file was deleted, its pid in the container, and whether its file changed after the container started |
| every TCP `connect()` | who made it, and the address |
| every TCP connection accepted | the listener's container and port, and the caller |
| every change of uid, euid or effective capabilities | before and after |
| every process that failed, and every container's end | the code or the signal, and whether the OOM killer chose it |
| every signal that ends, stops or faults a process | who sent it, and whose they are |
| every OOM kill | whose limit was reached, the limit, and the victim's memory |
| every TCP connection refused, timed out, reset, unreachable or given up | counted by 10s intervals, with the address |
| every DNS query that failed, over UDP | counted by 10s intervals: what became of it, its type, the name and the resolver |
| every connection a full accept queue dropped, and every handshake with a listener not over in a second | counted by 10s intervals: the listener's port, and whether the client had answered; never the client's address |
| every refusal at a ceiling: a connect with no local port left, a full conntrack table, a fork past `pids.max`, a descriptor past `RLIMIT_NOFILE` | counted by 10s intervals: the pod, and the destination, or the process's name and whose `pids.max` it was |
| every write, `fsync`, `fallocate` or open that a full disk or a quota refused | counted by 10s intervals: the pod, the process's name, the errno, the filesystem and where it is mounted, whether it was the container's own layer, and the volume |
| every packet the kernel dropped, with its own reason (`netfilter_drop`, `no_socket`, `socket_rcvbuff`), from Linux 5.17 | counted by 10s intervals: the pod, the reason, the function that dropped it, the addresses and the port. What it let go of with no cause, as every connection that closes does, is a count apart |
| every connection refused because nobody listens on the port | counted by 10s intervals: the pod, the port, and whether the client was the pod itself, the machine (a kubelet probe) or elsewhere |

The last nine are the failure class (#234), in a ring of its own.
`--events security-core` leaves it off.

**Failed syscalls** (#242) are a class of their own, and off unless
`--events security-core,failure,disk-writes,syscall-errors` asks for them: every syscall of the
machine then costs 25ns more, 0.25% of a core at 100,000 a second. They are counted
by call, errno and what the call was made on, and each says whether it is a failure
healthy programs have too. A path is never read, so whether a missing file matters
is not said there: `ptop --pid` says it.

**Who writes to the disks** (#240) is `ReadDisks`: for a window, by filesystem, the
workloads that wrote the most and what kind of place it was: the container's own layer, an
emptyDir, a volume, a hostPath, its logs (the pod's, though its runtime writes them), an
image's layers. Each has its files with the most. It counts the pages of files as they
turn dirty, whatever wrote them, so it is in units of 4 KiB; `O_DIRECT` is not seen, nor a
scratch volume in memory, which is on no disk. Beside that it says how full each disk is and
was as the window began, what is in each scratch volume in memory, and which deleted files
are still held open, by whom, and how much of the disk they keep.

**Why a rollout is slow** (#243) is `ReadStartups`, with `startups` added to `--events`: for
each new container, how long it took from its first exec to the first connection it got, to
its exit, or to `--startup-window` (2m); where its threads' time went in between; and what it
turned to, with the attempts, the refusals and the retries of each address, and the files it
opened, read and missed, by class of path. It has the last 8
starts of a pod. 32 are followed at once, and the ones that found no room are counted. While
a container starts, every switch of a thread on the machine costs some 125 to 175ns more,
and nothing once none does. A first connection to a pod is mostly the kubelet's probe: it does not
say that the pod is ready. Needs Linux 5.15.

**Whether a neighbour has a workload's CPU** (#238) is `ReadInterference`, with
`interference` added to `--events`: how long the threads of each cgroup waited for a CPU, with
a histogram, and for the waits of 1ms and over which cgroups ran meanwhile. The time a
workload's own CPU quota held it is apart, and so is what its own threads took. What could not
be told is a figure of its own. It costs every switch of a thread on the machine some 140ns.

The same answer has the time a workload's threads spent freeing memory before they got any,
with the machine's want of it apart from the workload's own limit; the time softirqs took from
them; and for the machine, the steal of each CPU and the kernel's pressure figures. A softirq
costs some 80 to 130ns more.

And it has each disk: how long it took over its requests, with a histogram, and which cgroups
kept it the busiest. A page that the kernel writes later is told as the workload's that wrote
it, where the filesystem remembers (ext4, btrfs, xfs). A request costs some 350ns.

**Which process took a cloud identity** (#225) is `ReadCredentialAccess`, with `credaccess`
added to `--events`: each program that asked an instance's metadata address for a role's
credentials or a token, or opened a token or credential file at one of the places that AWS,
Google Cloud, Azure, Oracle and Alibaba document. It has the pod, the role's name where the
request names it, whether it is on the machine's network, and how often. ptop reads the
request's path and nothing after it: no header, and no answer, which is the credential. A file
in a place of your own is not seen. It costs some 85ns an open of any file, and 13ns a send
over TCP.

Each event says whose it is: a pod (namespace, name and uid), a container, or
the host, from the cgroup it ran in. Where that cannot be told it says
`UNRESOLVED`, never a guess, and the dump's header counts those.

```bash
sudo ./bin/ptop --node --serve unix:///run/ptop.sock --node-ring-bytes 67108864 --node-ring-age 15m
```

The ring is bounded by memory (60 MiB, 16 MiB for the failures and 4 for the disk
writes) and by age
(15 minutes), whichever comes first. `NodeRecorderService.Dump` ([`proto/node.proto`](proto/node.proto))
takes a window, pods, containers and kinds, and answers with a header and then
the events. The header is what makes an absence readable: how far back the ring
goes, whether the window is whole, and how many records were lost in it and
when.

**`Summarize` answers with counts** (#234): a window, and pods or cgroups. It
says how many of each kind each one had, by code, signal or errno, with no path
and no address in it. A 0 there means it was watched all through the window and
did not happen. Where that cannot be said there is no number but a reason: the
ring does not go back that far, the kind was shed, this kernel cannot see it.

**DNS failures** (#237) are told by the rules of the `dns` probe: a name that
did not exist, SERVFAIL, REFUSED, no answer in 5s, or an error at the socket.
A step of a search list is not one, and it takes 2 seconds to tell (10 at
most): a count that may yet change has no number, and says `UNDECIDED`. A cache
on the node and the pod that asked it each have their own failures. Past 1,000
queries a second on the machine a part is followed, and the count is replaced
by an estimate marked as one (`SAMPLED`). Not seen: DNS over TCP, TLS or HTTPS.
arm64 kernels before 6.4 cannot run it, and the probe says so.

**A replaced ConfigMap or Secret** (`CONFIG_REPLACED`, #245) is told as the kubelet
puts the new payload in the pod's volume, by the pod, the volume's name and its
kind. A sync that changed nothing is no event. No file of the volume is read.
Whether the program read it again is told by `ptop --pid` (`config_reads`).

**What the machine itself did wrong** (#239) is in the same answer, whichever pods
it was asked for: requests a disk failed or did not answer in time, errors a
filesystem found in itself, one that became read-only, tasks the kernel reports
as hung, CPU lockups, RCU stalls, machine checks (x86), steps of the wall clock
with who made them, network interfaces that went down or up. Each has the device,
the CPU or the process, and a 0 only where this kernel looks for that class.
Some are told by the kernel's log (`/dev/kmsg`): ptop reads it, never sends a line
of it, and counts as `UNCLASSIFIED` the errors it does not know.

**How near the kernel's ceilings are** (#231) is `ReadLimits`, read when it is asked
for: the level, the ceiling and the setting it comes from, and who holds the most of
it. It covers connections tracked, ports to one destination, accept queues, the
neighbour table, descriptors, open files, tasks, threads, memory, and inotify
instances and watches. A ceiling of a network namespace, a cgroup, a user or a
process is told where it applies, not summed over the machine. A level that could
not be read has a reason and no number. ptop says what the level is now, not when it
will be reached. Of the connections the machine tracks for everybody it tells whose
they are, which side opened them and where most of them go.

**Triggers keep the evidence of what comes and goes** (#235). A client arms a
condition on one pod or cgroup with `Arm`, for up to 14 days: a process that
ends badly (`exit`), a signal, an OOM kill, a connect that fails, a connection
that is reset, a DNS query that fails, a listener whose accept queue is full
(`accept_overflow`), a packet the kernel dropped, for any reason or for one
(`packet_drop`), a syscall that fails with one errno
(`syscall_error`, which can turn its class on for as long as it is armed).
`node_event` is armed on the node, for one class of the machine's own trouble.
`throttled` fires when a workload's CPU limit
was hit in so many percent of the periods of the last 10 seconds. `blocked_wait`
fires when a thread has waited so many seconds for a lock, a disk or a peer, or a
request has had no reply for as long; idle pools, polls and servers between
requests do not fire it (kernel 6.1 or later). `limit_near` fires when a ceiling that
binds the workload is so many percent full: any of those `ReadLimits` tells, its own
or one above it. `latency_above` fires when something the workload talks to is so many
milliseconds away or slower: a peer, by the kernel's own round trip of the connections in
use (`peer_rtt`), or a PostgreSQL or MySQL server, by how long it takes to answer
(`db_client`). The second runs programs at every TCP send and read of the machine for as
long as it is armed, so it has to be asked for with `enable_collectors`. A reset can be
told by what came before it: a connection that had been idle for so long
(`after_idle`). When it happens ptop:

- keeps the window around it, which the ring would otherwise overwrite: the
  workload's events from a minute before to ten seconds after, by default;
- runs a capture of the process, 30 seconds of it by default, if the client
  asked for one. A failed connection names no process, so that capture is of
  its cgroup. For an exit or an OOM kill there is no process left, and the
  window is the evidence;
- sends the fire to whoever is on `WatchFires`, at once and again when the
  evidence is whole. `Dump` with its `fire_id` sends the window.

A trigger fires 3 times at most, a minute apart, unless it says otherwise, and
16 can be armed at once (`--node-max-triggers`). A capture counts against the
budget below: one that does not fit is skipped, one that overruns is ended
early, and the fire says so. With both rings full there is no memory left for
one within the default 160 MiB: raise `--node-max-memory` to about 240, or make
the rings smaller.

Sixteen armed triggers add under 1µs of ptop's CPU to each failure
([raw data](bench/results/2026-12-24-aarch64-node-triggers-cost.txt)). Triggers live
in memory: after a restart, arm them again.

What it costs, measured
([the core](bench/results/2026-12-24-aarch64-node-mode-cost.txt),
[with the failures](bench/results/2026-12-24-aarch64-node-failures.txt)): under
3µs a program start, 1 to 2µs a TCP connection, and about 1µs a signal, on the
thread that makes them. On an idle machine it all takes 0.4% of a core. ptop
itself takes ~4% of a core at 11,000 program starts a second, and ~135 MiB with
both rings full. DNS costs ~3.8µs a query, on the thread that asks, and ~125ns
any other UDP datagram sent and read; ptop takes 1.1 to 1.6% of a core at 500
queries a second ([raw data](bench/results/2026-12-24-aarch64-node-dns-cost.txt)).

**It has a budget** (#220): 5% of one core (`--node-max-cpu`), the probes and
ptop together, and 160 MiB (`--node-max-memory`). Past a burst it stops
watching one kind at a time: the disk writes first, then the refused writes, the packet
drops, DNS, the replaced volumes, the refused descriptors, the other failures, connections, credential changes and program starts. Far past it,
everything but program starts goes at once, or only the first of those when they are the cost: a pod that
does nothing but write has no connection or credential change go unseen. Each comes back when the excess has
been paid for. A dump that overlaps such a time lists it, so "no connection" and
"not watching between 14:02 and 14:09" do not read the same. `ptop --node
--dry-run` prints the budget and the order.

Measured from outside ptop, with every default
([raw data](bench/results/2026-12-24-aarch64-node-dns-cost.txt)):

| Load | CPU, of one core | What was shed |
|---|---:|---|
| an idle machine | 0.7% | nothing |
| 7,500 failed program starts a second, 200s | 4.9% | DNS, failures |
| connections and program starts at once, 200s | 4.7% | DNS, failures, connections |
| 160,000 refused connects a second, 60s | 5.9% | DNS, failures, connections |
| 1.1 million signals a second, 60s | 5.7% | DNS, failures |

The first minute of a flood can go a point or two over, by the bursts it lets
through before it sheds. That is paid back before anything is watched again.

It takes the capabilities of the default grant (`ptop --caps` has its row), and
in a container the host's pid namespace too: cgroup paths and pod names are read
through pid 1's root. Without it, what is older than ptop stays unresolved.

Not there yet: the names behind connections (#217), credential-file reads (#225), failed
syscalls and accept overflows (#234). There is no dump
command in the CLI either: a client speaks gRPC. On a host whose containers are
in cgroup v1 most events stay unresolved, and the probe says so.

## Architecture

```
ptop/
├── cmd/ptop/                 entrypoint
├── proto/                    event-stream schema (package ptop.v1)
├── internal/
│   ├── bpf/                  eBPF programs + loader (build tag `ebpf`)
│   ├── node/                 node mode's recorder: owners, ring, dumps (ptop --node)
│   ├── serve/                headless gRPC server (ptop --serve)
│   └── tui/                  Bubbletea + Lipgloss views
├── pkg/                      importable API surface
│   ├── collector/            /proc + eBPF collectors + shared types
│   ├── streampb/             generated gRPC / protobuf bindings
│   └── symbol/               ELF → symbol resolution (addr → func/file:line)
└── assets/                   visual references + vhs script
```

See [`CLAUDE.md`](CLAUDE.md) for the rules and
[`docs/design/`](docs/design) for the full implementation guide, type
contracts, and conventions.

## Development

```bash
make            # gen + vet + test (both lanes) + build-ebpf — default goal
make gen GOARCH=arm64   # eBPF objects FOR arm64 — build them on an arm64 host
make test       # go test -race ./...
make vet        # vet in both modes (default + tags=ebpf)
make clean      # rm -rf bin/ + the compiled eBPF objects
make lint       # golangci-lint (must be installed)
```

CI runs both lanes (`-tags=ebpf` and default) on `ubuntu-latest`. See
[`CONTRIBUTING.md`](CONTRIBUTING.md) for the PR flow and commit conventions.

## License

MIT. See [`LICENSE`](LICENSE).
