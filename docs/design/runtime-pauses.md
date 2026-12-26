# Go and JVM pauses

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
