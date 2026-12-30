# Collector types, contract, sources and queues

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

**A tracer that is closed, or never had a ring, answers `io.EOF` and nothing
else.** A read loop takes any other error for a bad record and reads on. Seven
tracers dropped their ring on `Close`, and a reader that was between two records
at that moment then read "tracer not initialized" for ever: one core, until ptop
exited, for a target `--serve` had let go of or the TUI had moved on from. `Close`
keeps the ring now (closing it twice is harmless), and the `stopped` selftest case
stops a collector twenty times with records coming in.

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
