# TUI and visual reference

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

### Text that is not ptop's

The target chooses its files' and threads' names and its own, and a peer some of
the rest. A file named with an escape sequence sent it to the terminal, which is
often root's: `ESC ] 0 ;` set the title from the timeline.

- **Text is made printable where it enters the Model** (`printableValue`, in
  `busMsg` and `NewModel`), not in each view. A new collector type is covered
  with no work of its own.
- **What is not a character to show is drawn as its escape**, `\x1b` or `\n`, and
  not dropped: a name that holds one is worth seeing. So are the runes that turn
  the text's direction.
- **The value is copied only when it changes**: the bus's other consumers get the
  bytes as they were. An export from the TUI has the escaped form.
- Walking 500 connections costs 0.5ms, twice a second.

### Layout

Use `lipgloss.JoinHorizontal` / `lipgloss.JoinVertical` to compose panels.
Every panel uses `internal/tui/panel.go` for its titled box. The root model
distributes dimensions via `tea.WindowSizeMsg` — never query the terminal
directly.

A box is exactly as tall as asked. `MaxHeight(0)` in lipgloss is no maximum, and a
title too wide wraps: both drew boxes taller than their share, and at 80×24 F1's
Memory and Event Stream were off the screen. `growRow` gives each box a body row.

### What F2 and F3 say of failures and windows

- **`SyscallRows` nil is "nobody counted", not "none failed".** The ERR column
  then reads "—" and the Failed Calls panel says so. A measured none is a blank
  cell and "✓ no failed syscalls".
- **Failures are ordered by verdict before count**: unexpected, undetermined,
  expected. A busy event loop's EAGAIN is the most frequent failure there is,
  and by count alone it buried the rest.
- **Every count on F2 is since attach**, failures included, so ERR is a share of
  COUNT.
- **"(F3)" marks a failure F3 counts too**, from its connection. One event, two
  views: the two are never added.
- **A stall is a window that is 0**, the report's rule (`connStalls`). A wait on
  a window that is not 0 is no stall. The line names the side that stopped
  reading, not whose fault it is.
- **ORIGIN is a word and the arrow is a direction.** The arrow is where most
  bytes went and moves with them.
- **Columns that do not fit go whole.** A row one column too wide wraps inside
  its panel and pushes the last rows out of it.

### What F4 says of waits

Two panels, two questions. **Blocked Now** (`Waits`, #244) is this instant: a
hang never ends, so no total holds it. **Off-CPU** (`OffCPU`, #228) is a total
over the last 10 readings.

- **Idle-shaped waits go last, and muted**: a condition variable, a poll, a
  sleep. A parked pool is always the longest wait there is, and longest first
  alone put it above the hang. Within each group the longest is first.
- **A deadlock is the one row no size drops.** The rest is cut from the bottom,
  and the last row counts what is cut, the collector's own cut included.
- **"≥" is a wait older than the attach**: the time since it, a lower bound.
- **A missing owner says why, and an unreadable memory says that a deadlock
  would not show.** Without that note, no cycle reads as no deadlock.
- **A connection line says which side sent last.** A long poll looks the same as
  a stuck request, so it is not colored as a fault.
- **The off-CPU window is a sum of steps** between readings (`offCPUWindow`),
  each against the highest total seen: a wait that ends during a reading is in
  neither half, so a total can dip once. A step over 5s is a paused display, and
  the window starts again; shown, it would be a spike nobody measured.
- **A site that enters a cut list has no known past.** Its first value is its
  baseline, and its time meanwhile is "in places not listed".
- **A lock wait older than the attach is since-attach time only.** The lock
  probe counts waits that begin while it watches, so the lock graph never saw
  that one: neither panel sends the reader there for it. Counted in both
  buckets, it hid the time no site holds.
- **`collector.WaitCallSite` picks the frame shown**, by the rules that name lock
  and off-CPU sites, so F4 never names libc or the Go runtime.

### What F1 says held the target back

The CPU panel says how much CPU was used. `held.go` adds why it was not more:
the cgroup's limit and throttling, the wait for a CPU, pressure, the host's steal
and pace (#329), and the runtime's own stops (#330).

- **A line is there only with something to say.** With no limit and nothing held,
  the panel is the one it was. The thresholds (`showPressurePct` and the rest)
  choose what is worth a row and judge nothing.
- **Every total is the change over the last ten readings** (`trail`). A gap over
  5s starts the window again, and so does another cgroup or another limit: the
  old limit's throttling is not the new one's.
- **Beside a limit, a throttling count that was not read is said not to be.**
  Silence there reads as "never throttled". The `?` overlay names what else of
  the host could not be read.
- **"waited for a CPU" is summed over threads**, so it can pass the window. A
  throttled thread waits there too: the two figures overlap.
- **The pace is a ratio to the session's first reading**, from the median of the
  last five: one reading is one instant of the CPU's clock. Below 1 is slower.
- **The longest stop is a range**, the histogram's bucket. Nobody measured more.
- **JVM safepoints and collections are two lines, never a sum**: a collection
  lies inside a safepoint. A lane that did not attach is "not measured".
- **A Go or JVM target whose probe failed says so.** Any other target has no
  line, and the overlay says it is not one.
- **A second with 5% or more of it stopped goes on the timeline.**

### F3 by peer (#328)

`c` switches F3's table between connections and peers. A target that opens a
connection per request has rows that come and go; by peer it is one row, with NEW
high and REQ/CONN at 1, beside a pool with NEW at 0.

- **Every figure is the change over the last ten readings.** The order is by the
  totals since the attach: a window's would shuffle the rows every second.
- **A median is written as its bucket**, a range.
- **A connection from before the capture is a row of its own**, with round trips
  alone. Its other columns are blank, not 0.
- **OPEN counts the connection list by origin**: a caller at the same address is
  not the peer's.
- **With several names, none stands alone** ("a or 5 more"): which one a
  connection was for is not known.
- Columns go by `drop` on a narrow panel. NEW and REQ/CONN go last, since they are
  what tells the two kinds of client apart.

### F8, what became of the lookups (#331)

- **IN 10s and TOTAL are both there.** Lookups are rare, and a window alone is
  empty most of the time. TOTAL is exact, since the attach.
- **A step of a search list is a row of its own**, not NXDOMAIN, and its names are
  not under "Names that failed": with `ndots:5` they are most of the queries, and
  none of them is a failure.
- **What is not seen is said**: queries over TLS are counted without their names,
  and a target with no query on port 53 reads as that, not as one that asks
  nothing. Of `getaddrinfo` and Go's dialer, the one that is not watched is "not
  measured".
- **Timeouts and SERVFAIL go on the timeline**, as the change between two
  readings. The first tells no news: its counts can be older than the view.
- On a short terminal the zones go first, then the lookups.
- With eight tabs the short labels need a padding of 1 at 50 columns.

### F8, how the target uses TLS (#332)

`c` switches F8 between DNS and TLS. Side by side, neither fits its rows below 180
columns.

- **Failures first, then the lowest version.** A service that still takes TLS 1.0
  has it on a few handshakes of many.
- **A row is segments, not columns.** What a handshake did not say in the clear is
  left out; an empty cell reads as "none". TLS 1.3 hides the certificate.
- **The checks say what the library was told, and no verdict.** "own check alone"
  can take more or less than the library would. A line over the rows says that the
  name's comparison is not known, so that "checked" does not suggest it.
- **What is not in the list is on the summary line**: connections older than the
  capture, handshakes of a library that is not watched, and which of OpenSSL and
  Go is not measured. Without them an empty list reads as "no TLS".
- With ECH the name is marked: it can be a cover.

### F6, the files behind the process (#333)

`c` switches F6 between the descriptors and the files the target runs from.

- **What is no longer the file on disk comes first**, then what was loaded after
  the attach. "replaced or removed" is one state: the mapping does not say which.
- **An empty column says why.** A build-id is "none" or "not readable"; the summary
  line says when a package database was not read.
- **The config files have a panel only where there is a kubelet volume.** A key is
  "opened" and never "applied", and a volume with no replacement seen says from
  when: one before the watch is unknown.
- **The timeline compares inventories by path and count.** By build-id, one read
  late looked like a module unloaded and another loaded. One entry a reading: a
  runtime loads fifty at once.
- `/` filters by path and package here. Over the descriptors it cycles types.

### What the capture costs and lost (#334)

- **The status bar says the cost from 1% of the target's CPU**, or from half of
  `--overhead-budget` when that is less: the budget acts after three windows, and
  the user should see it coming. A budget is per probe, so the segment names the
  probe nearest to it. On a narrow bar it outlives the source label.
- **The overlay has the estimate on its probe's row**, ptop's own CPU, and one row
  that says the other probes are not estimated. Repeated on twenty rows it would
  hide the one figure there is. A share that was not weighed shows the share of a
  core, and never 0%.
- **A loss is said on the panel it makes short**, with what is missing. F1's
  panels have no row to spare: their title says `incomplete`.
- **A lost close is not said** (`IORingLost.Closes`): the file's final counts are
  read from the kernel's map, so nothing on the panel is short.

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
