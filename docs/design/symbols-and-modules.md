# Loaded modules, symbols and the image cache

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
