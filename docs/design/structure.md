# Project structure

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
├── cmd/ptop/dbpeer.go             --db-peer: a name looked up once (#230)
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
│   │   │   ├── compat.bpf.h       whether a call is numbered by another table: a 32-bit program's (#242, #243)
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
│   │   │   ├── inotify.bpf.c      task_file iterator: who holds inotify instances, and the kernel's counts by user (#231)
│   │   │   ├── unlinked.bpf.c     task_file iterator: who holds files that were deleted (#240)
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
│   │   │   ├── startup.bpf.c      a command's start, or each new container's: thread time by milestone, connects, files by path class, the first accept (#243)
│   │   │   ├── dns.bpf.c           DNS messages on port 53, on raw_syscalls: header and question (#237); the answers to A and AAAA, for the names of connections (#217)
│   │   │   ├── dnsmsg.bpf.h       a DNS message's record, and its question copied a label at a time: dns and nodedns (#237)
│   │   │   ├── resolver.bpf.c     getaddrinfo uprobe + uretprobe, and the entry of Go's dialer → the names no answer on port 53 gave (#217)
│   │   │   ├── tls.bpf.c          libssl SSL_write/read (and _ex) uprobes → plaintext (#55); the socket's endpoints read through CO-RE, a reader woken at a quarter of the ring (#216); the socket of an SSL whose fd was never seen set, from the syscalls inside its calls (#297)
│   │   │   ├── proc.bpf.c         sched fork/exec/exit → exec lineage subtree (#60); exit status, grace window, OOM victim (#241); the fork's child pid through CO-RE (#210); a command's tree by its cgroup or kept here, its root picked out at its exec, what it could not record counted, what outlived it (#226)
│   │   │   ├── node.bpf.c         node mode: exec, TCP connect/accept, commit_creds, cgroup_mkdir, of every process; no target filter (#214); exits, signals, OOM kills, replaced volumes (#245), failed connections counted by interval (#234), what a ceiling (#231) or a full disk (#240) refused
│   │   │   ├── nodesyscall.bpf.c  node mode's failed syscalls: raw_syscalls/sys_exit alone, the arguments from the saved registers (#242)
│   │   │   ├── nodedisk.bpf.c     node mode's disk writes: pages that turn dirty, by cgroup and file; the place a path names (#240)
│   │   │   ├── drop.bpf.h         a dropped packet's kind, addresses and sampling: drops and nodedrop (#232)
│   │   │   ├── dbclient.bpf.c     a database's answers: the first bytes of a connection, a send, a read, a close (#230)
│   │   │   ├── drops.bpf.c        the target's dropped packets: its ports and connections as it opens them, and tp_btf on kfree_skb (#232)
│   │   │   ├── nodedrop.bpf.c     node mode's dropped packets, by reason, place and owner; tp_btf on kfree_skb (#232)
│   │   │   ├── noderunq.bpf.c     node mode's waits for a CPU, by cgroup, and who ran meanwhile; tp_btf on sched_switch (#238)
│   │   │   ├── nodestall.bpf.c    node mode's memory reclaims and softirq time, by cgroup (#238)
│   │   │   ├── nodeblock.bpf.c    node mode's disk requests: their time, and the cgroup the kernel charges (#238)
│   │   │   ├── nodecred.bpf.c     node mode's fetches of cloud credentials: a request's path, a file's open (#225)
│   │   │   ├── syscallerr.bpf.h   which calls act on an fd, and which returns are failures: syscalls and nodesyscall (#242)
│   │   │   ├── msgbuf.bpf.h       where a msghdr's first buffer is, across kernels: dbclient and nodedns (#230)
│   │   │   ├── nodedns.bpf.c      node mode's DNS: fentry/fexit on the four UDP functions; the port is the filter; sampled past 1,000 queries a second (#237)
│   │   │   ├── nodecost.bpf.h     node mode's programs count their runs and time one in 64 (#220)
│   │   │   └── security.bpf.c     PROT_EXEC mmap/mprotect on raw_syscalls (#264) + SELinux AVC (#59)
│   │   ├── calibrate.go           what a uprobe's trap costs on this host (#154)
│   │   ├── calibproc.go           the program the calibration probes, by hand, for each architecture; calibproc_linux.go runs it (#379)
│   │   ├── available.go           runtime feature flag (build-tag based)
│   │   ├── target.go              target resolver: pid-namespace + cgroup (shared)
│   │   ├── target_spec.go         bpf.Target + cgroup path/level/id helpers (#94)
│   │   ├── tree.go                a command's tree the kernel follows: the members every program filters on, the launch (#226)
│   │   ├── cpulist.go             /sys CPU-list parser (build-tag-free, #108)
│   │   ├── goalloc.go             runtime.mallocgc uprobe loader + sampling rate
│   │   ├── gobody.go              past a Go function's stack check, where one call is one hit
│   │   ├── goalloc_spec.go        GoAllocDefaultSampleBytes (build-tag-free)
│   │   ├── gopause.go             runtime stop/start-the-world uprobe loader (#175)
│   │   ├── jvmpause.go            libjvm.so: safepoint symbols + every gc__begin/gc__end site; a lane attaches whole (#189)
│   │   ├── pause_spec.go          PauseTotals + ErrNotJVM (build-tag-free)
│   │   ├── caps.go                capability + measured-read detection (#117)
│   │   ├── capgates.go            which cap gates which collector; --caps report
│   │   ├── capjson.go             --caps=json: the same inventory, for a preflight script (#210)
│   │   ├── attachcheck.go         every kprobe and tp_btf point against the running kernel: BTF prototype, clones, inlining (#210)
│   │   ├── tracing.go             a fentry or fexit program attached again, where the kernel takes each once (#231)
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
│   │   ├── nodestartup.go         32 windows under --node: attached while a container starts, read as each ends (#243)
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
│   │   ├── inotify.go             the inotify iterator, run when it is read; inotify_types.go its record, inotify_stub.go without eBPF (#231)
│   │   ├── unlinked.go            the iterator of deleted files, run when it is read; unlinked_types.go its record, unlinked_stub.go without eBPF (#240)
│   │   ├── futex.go               futex wait/wake loader + contention stacks
│   │   ├── signal.go              signal_generate loader (#58)
│   │   ├── proc.go                sched fork/exec/exit loader → exec lineage (#60)
│   │   ├── security.go            PROT_EXEC + SELinux AVC loader + stack (#59)
│   │   ├── node.go                node mode's loader: a hook that does not attach is a gap (#214)
│   │   ├── node_spec.go           its record, parsed (build-tag-free)
│   │   ├── nodedns.go             its DNS lane: a collection, a ring and a reader of its own (#237)
│   │   ├── nodedns_spec.go        its record, the limit, the counts' key (build-tag-free)
│   │   ├── nodesyscall.go         its failed syscalls: a collection loaded once it is wanted, read in one batch (#242)
│   │   ├── nodesyscall_spec.go    the counts' key (build-tag-free)
│   │   ├── nodedisk.go            its disk writes: a collection of its own, read in batches (#240)
│   │   ├── nodedisk_spec.go       the counts' key and names (build-tag-free)
│   │   ├── dbclient.go            the databases the target asks: the tick measured, the rows read (#230)
│   │   ├── dbclient_spec.go       its keys, kinds and ports (build-tag-free)
│   │   ├── drops.go               the target's dropped packets: seeded from /proc, read as rows (#232)
│   │   ├── drops_spec.go          its keys (build-tag-free)
│   │   ├── nodedrop.go            its dropped packets: a collection of its own, read in batches (#232)
│   │   ├── nodedrop_spec.go       the counts' key, the reasons by the kernel's BTF, the functions' names (build-tag-free)
│   │   ├── noderunq.go            the waits for a CPU, read as an interval ends (#238)
│   │   ├── noderunq_spec.go       its records and buckets (build-tag-free)
│   │   ├── nodestall.go           the reclaims and softirqs, read as an interval ends (#238)
│   │   ├── nodestall_spec.go      its records and the vectors' names (build-tag-free)
│   │   ├── nodeblock.go           the disks' requests, read as an interval ends (#238)
│   │   ├── nodeblock_spec.go      its records (build-tag-free)
│   │   ├── nodecred.go            the fetches of credentials, read as an interval ends (#225)
│   │   ├── nodecred_set.go        the addresses and the files, each with its document (build-tag-free)
│   │   ├── nodecred_spec.go       its records (build-tag-free)
│   │   ├── runtime.go             what another process's programs have run for: a capture's cost (#235)
│   │   └── *_stub.go              stubs for non-Linux / no-ebpf builds
│   ├── oom/                       whose limit an OOM kill enforced, from memory.events.local; global only on evidence: the lifecycle collector's and node mode's (#241, #265, #234)
│   ├── node/                      node mode (#214)
│   │   ├── class.go               the event classes, and every kind: its class, its hook, or that no ptop records it yet (#234)
│   │   ├── volume.go              a rename of the kubelet's → the pod's volume it replaced (#245)
│   │   ├── owner.go               a cgroup id → host, container or pod: the kernel's mkdir records, and a walk for the older ones
│   │   ├── ring.go                the events held, by bytes and by age, and since when all of them are; one ring a class
│   │   ├── clock.go               the recorder's own time, which a step of the wall clock does not move, and the wall clock's on the wire (#239)
│   │   ├── recorder.go            the read loop, the counted failures filed, the losses placed in time, a window's dump
│   │   ├── dns.go                 the DNS queries that failed, counted by interval as the kernel counts connections (#237)
│   │   ├── syscalls.go            the syscalls that failed: judged, cut to 16 kinds a workload, and their trigger (#242)
│   │   ├── levels.go              how full the disks are, each interval; the deleted files held open, as it is asked; levels_linux.go the statfs (#240)
│   │   ├── refused.go             where a write was refused: the filesystem and its mount, by the last three mount tables (#240)
│   │   ├── drops.go               whose a dropped packet was: its socket's, its namespace's, or the pod's with its address (#232)
│   │   ├── disks.go               who writes to the disks: the kind of place by its path, cut to 128 rows an interval, and ReadDisks (#240)
│   │   ├── latency.go             the latency_above trigger: round trips from inet_diag, a database's answers from dbclient's programs (#235)
│   │   ├── startups.go            the starts of the last containers, their budget, and ReadStartups (#243)
│   │   ├── interference.go        who waited for a CPU and who had it: rows by interval, the budget, ReadInterference (#238)
│   │   ├── stalls.go              its reclaims and softirqs, steal, and the kernel's pressure files (#238)
│   │   ├── blocks.go              its disks: a row a disk, and whose requests (#238)
│   │   ├── credentials.go         who fetched a cloud identity's credentials (#225)
│   │   ├── credpath.go            what such a request was for, by its path
│   │   ├── window.go              a window, taken at one instant, and per kind whether all of it was recorded (#234)
│   │   ├── summary.go             its counts by workload: a number, or why there is none (#234)
│   │   ├── host.go                what the machine itself did wrong, by class: coverage, counts, devices' names (#239)
│   │   ├── kernellog.go           the kernel's log, read from /dev/kmsg and counted by class; its time and its losses (#239)
│   │   ├── logtable.go            the texts of the log ptop knows, by class, with their source files
│   │   ├── links.go               the machine's network interfaces, down and up, from a routing socket (links_linux.go)
│   │   ├── sender.go              what a signal's sender is to who got it, and the runtimes' names (#353)
│   │   ├── throttle.go            the throttled trigger: cpu.stat of the cgroups it is armed on
│   │   ├── blocked.go             the blocked_wait trigger: a look a second at the processes it is armed on (#235)
│   │   ├── mounts.go              which filesystems became read-only, from the mount table
│   │   ├── netns.go               a network namespace → the pod or container that has it, and the machine's addresses (netns_linux.go, #236)
│   │   ├── limits.go              the kernel's ceilings and the level against each, read when asked for (#231)
│   │   ├── limits_net.go          the ones of a network namespace: conntrack, neighbours, ports, accept queues (limits_linux.go enters it)
│   │   ├── limits_track.go        whose the connections in the machine's conntrack table are, by the address
│   │   ├── limits_users.go        the ceilings users have: inotify instances and watches
│   │   ├── near.go                the limit_near trigger: a look a second at most at the ceilings that bind a workload (#231)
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
│       ├── keys.go                keybindings F1-F8, q, p, /, s, e
│       ├── styles.go              palette + Lipgloss styles
│       ├── sparkline.go           braille sparkline component
│       ├── format.go              human-readable formatters (bytes, ns, ...)
│       ├── panel.go               titled box layout helper
│       ├── printable.go           the target's text, made safe for the terminal
│       ├── panels.go              reusable inner panel renderers
│       ├── header.go              top bar (badges + uptime + clock)
│       ├── tabbar.go              F1-F8 tab bar
│       ├── statusbar.go           footer with keybindings
│       ├── help.go                ? overlay (collector source visibility)
│       ├── nosource.go            a panel with no source says why; simulation is demo-only (#149)
│       ├── snapshot.go            JSON / JSONL export
│       ├── view_overview.go       F1
│       ├── view_syscalls.go       F2
│       ├── syscall_failures.go    F2's failed calls: order by verdict, what is not counted or not shown (#326)
│       ├── view_network.go        F3
│       ├── view_threads.go        F4
│       ├── peers.go               F3's table by peer, and the accepts by port (#328)
│       ├── cost.go                what the probes cost the target, and what they lost (#334)
│       ├── held.go                F1's lines on what held the target back: throttling, run queue, steal, pace, runtime pauses (#329, #330)
│       ├── blocked.go             F4's threads blocked right now: deadlocks, queues, owners, connections (#324)
│       ├── offcpu_window.go       F4's asleep time over the last readings, by reason and site (#325)
│       ├── view_io.go             F5
│       ├── view_fd.go             F6
│       ├── view_files.go          F6's other half: loaded modules, mounted config files (#333)
│       ├── view_tls.go            F8's other half: handshakes, certificate checks, HTTP in the clear (#332)
│       ├── view_dns.go            F8: DNS queries by outcome, failed names, resolver calls (#331)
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
│       ├── waits_memory_ebpf.go   a target's stacks, futex words and fds, by its pid; libc's frames alone for node mode (#244, #235)
│       ├── waits_long.go          the long waits of a cgroup, timed from look to look; what is a hang and what an idle worker (build-tag-free, #235)
│       ├── waits_long_ebpf.go     reads the processes for it; waits_long_ebpf_stub.go without eBPF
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
│       ├── dbclient.go            a line for each server; --db-peer parsed (build-tag-free, #230)
│       ├── dbclient_ebpf.go       DBClients every second
│       ├── drops.go               the target's dropped packets by reason and other end (build-tag-free, #232)
│       ├── drops_ebpf.go          PacketDrops every second
│       ├── drops_seed_linux.go    the sockets and addresses the target already has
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
│       ├── syscall_node.go        the same of node mode's counts, which know less of a call (#242, build-tag-free)
│       ├── syscall_errors.go      failed calls: family, class, table of expected errors (#242, build-tag-free)
│       ├── pathclass.go           a failed path call's class: system directories, kubelet volumes, the trie's prefixes (#242, build-tag-free)
│       ├── pathclass_other.go     none: a process's mounts are read on Linux alone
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
