# Uprobes without CAP_SYS_ADMIN: the uprobe multi link (#218)

Measured 2026-12-18 with `bench/uprobemulti`:

```
make uprobe-multi
sudo bench/uprobemulti/run.sh bin/uprobemulti
```

The `uprobe multi caps` workflow runs the same thing on the amd64 and arm64
runners. It runs when the tool changes, and by hand.

## The answer

**On kernels 7.0 and 7.3, x86_64 and arm64, every kind of uprobe ptop
attaches also attaches without `CAP_SYS_ADMIN`, through a
`BPF_TRACE_UPROBE_MULTI` link: a function's entry in a shared library and in
a Go executable, a return, and a USDT site with a semaphore. Its events
arrive, the pid filter holds, and the kernel honours the semaphore.** The perf path ptop takes today fails on the same kernels with
`EACCES` from `perf_event_open(2)`, which is the gate #117 met.

That is the first outcome in #218: the multi link becomes the attach path on
kernels that have it, with the perf path as a fallback.

## Method

**Two capability sets,** granted as file capabilities on the measuring
binary:

| Set | Capabilities |
|---|---|
| A | `cap_bpf,cap_perfmon,cap_sys_ptrace,cap_dac_read_search,cap_sys_admin` (today's five, the control) |
| B | A without `cap_sys_admin` |

**How the binary runs.**
- It runs as an ordinary user: uid 1000 here, the runner's 1001 in CI.
- It is exec'd behind a plain binary (`setpriv … timeout …`), so it gains its
  capabilities at its own exec. That makes it non-dumpable, which is what a
  deployment meets. #117 explains why.
- Each run prints the binary's `CapEff` and its dumpable state. In every run
  it was dumpable 2, and the set matched.

**The targets** run as root, which is another user than the probe. Each one
makes exactly *n* = 100,000 calls a round, and a twin beside it makes the same
calls. A count of 2*n* is a pid filter that leaked.
- **libc:** `malloc(64)` then `free`. The probes are `malloc`'s entry and
  return, and `free`'s entry. These are the libc heap lane's.
- **Go:** heap allocations, each one `runtime.mallocgc`, by entry. This is the
  Go heap lane.
- **libssl:** `SSL_write`, and `SSL_read`'s return, on an SSL object with no
  connection. Each call fails at once, and its entry and return run anyway.
  These are the TLS lane's.
- **USDT:** a `nop` inside a function, with a semaphore in a writable,
  file-backed section. The target calls the site only while the semaphore is
  non-zero. To the kernel that is what a USDT site is: an offset and a
  semaphore's offset. The JVM itself was not run (see below).

**The program** is one atomic add into a one-slot array, built with
cilium/ebpf's assembler. Each probe is attached twice:
- through the perf PMU, by cilium/ebpf, as ptop does;
- through a raw `BPF_LINK_CREATE`, so the errno is the kernel's. cilium/ebpf
  answers a failed link with its feature probe's error when that probe fails
  too.

Both paths take the same file offsets and the target's pid.

## The matrix

Each cell is the events counted in one round of 100,000 calls, or the
errno the attach failed with.

| Kernel | Probe | A perf | A multi | B perf | B multi |
|---|---|---|---|---|---|
| 7.3.6 aarch64 (Arch, here; 3 runs) | malloc entry | 100,002 | 100,002 | EACCES | **100,002** |
| | malloc return | 100,002 | 100,002 | EACCES | **100,002** |
| | free entry | 100,002 | 100,002 | EACCES | **100,002** |
| | runtime.mallocgc entry | 100,032–100,043 | 100,032–100,034 | EACCES | **100,032–100,043** |
| | SSL_write entry | 100,000 | 100,000 | EACCES | **100,000** |
| | SSL_read return | 100,000 | 100,000 | EACCES | **100,000** |
| | USDT site + semaphore | 100,000 | 100,000 | EACCES | **100,000** |
| 7.0.0 x86_64 (Ubuntu azure, CI) | the same seven | the same counts | the same counts | EACCES | **the same counts** |
| 7.0.0 aarch64 (Ubuntu azure, CI) | the same seven | the same counts | the same counts | EACCES | **the same counts** |

The counts:
- **libc:** reads two over the calls on every path. The target's `fopen` of
  its round report allocates before the count is read.
- **Go:** reads 32–48 over. The runtime allocates for itself during the round.
- **Twins:** every twin made all its calls, and no count includes them.
- **USDT:** the target saw its semaphore at 1 while either link was attached,
  and at 0 before and after. Its twin maps the same file and called the site
  0 times, so its semaphore stayed at 0. The kernel raises the semaphore only
  in the process the link filters on.

The errno on the perf path is `EACCES`, from `perf_event_open`:
`creating perf_uprobe PMU: … opening perf event: permission denied`. #212's
comment traces it to `perf_uprobe_event_init()`.

## What a hit costs, by each path

ns added per event, over a round with nothing attached, by the target's own
clock. Here it is the median of three runs, with the range where it is wide.
The CI runners ran once each.

| Probe | path | 7.3 arm64 | 7.0 x86_64 | 7.0 arm64 |
|---|---|---|---|---|
| malloc entry | A perf | 776 | 2371 | 485 |
| | A multi | 512 | 2330 | 457 |
| | B multi | 676 (618–751) | 2333 | 458 |
| malloc return | A perf | 673 | 3070 | 709 |
| | A multi | 646 | 2992 | 668 |
| | B multi | 644 | 3014 | 664 |
| free entry | A perf | 124 | 2397 | 265 |
| | A multi | 127 | 2310 | 240 |
| | B multi | 125 | 2319 | 240 |
| runtime.mallocgc entry | A perf | 541 | 2356 | 564 |
| | A multi | 527 | 2334 | 516 |
| | B multi | 520 | 2325 | 523 |
| SSL_write entry | A perf | 616 | 2453 | 500 |
| | A multi | 608 | 2418 | 478 |
| | B multi | 597 | 2417 | 478 |
| SSL_read return | A perf | 774 | 3097 | 720 |
| | A multi | 727 | 3068 | 693 |
| | B multi | 728 | 3169 | 685 |

The multi link costs what the perf path costs, or a little less:
- on the CI runners, 1–9% less;
- here, within 7% on five of the six probes;
- `malloc` entry here ranges 506–787 by either path. It is each run's first
  measured cell.

Both paths end in the same uprobe trap, which is most of a hit, so the
cost `--overhead-budget` estimates (#154) does not depend on the path. It does
depend on the probe: on arm64, `free`'s entry costs a fifth of `malloc`'s here
and half on the runner; on x86_64 the two cost the same. Why was not looked
into.

## What could have explained it otherwise

| | Here | CI runners |
|---|---|---|
| `perf_event_paranoid` | 2 | 4 (Ubuntu) |
| `unprivileged_bpf_disabled` | 2 | 2 |
| LSMs | lockdown, capability, landlock, yama, bpf, ima, evm | the same, plus apparmor |
| How it ran | a privileged container (`--pid=host`) over the host's root filesystem; seccomp and AppArmor are off in a privileged container | natively on the runner VM, as root |

The two hosts differ in AppArmor, `perf_event_paranoid` and container versus
VM, and the result is the same on both. Set A's perf cells attach on both,
and set B's fail, so the grant is what decides the perf path. Nothing in the
environment does.

## Not measured

- **6.6 LTS and 6.12 LTS.** No host here runs them, and there is no KVM to
  boot them. #212's comment reads `bpf_uprobe_multi_link_attach()` in
  `linux-6.6.y` and `linux-6.12.y`, and finds no `capable()` call of its own.
  A deployment must not assume either way: see below.
- **The JVM itself.** The USDT case above is the shape of a HotSpot site,
  with a semaphore. Temurin's sites have no semaphore (design/runtime-pauses.md, #189), so it
  would not exercise `ref_ctr_offsets` at all.
- **A container with a default seccomp profile.** The privileged container
  and the runner VM have none. A runtime's profile is a gate of its own, above
  the kernel's.

## What the result does not license

- **Upstream may close this path.** The kernel's argument for the 6.16 revert
  is that a uprobe in the middle of an instruction is destructive to the
  target (#212). That argument applies to the multi link too, so a later
  kernel may gate it the same way. The attach code must try the multi link
  and fall back per kernel and per probe, and `--caps` must report the path
  that attached. Neither may infer it from the version.
- **ptop attaches only where that argument does not bite:**
  - function entries, found by symbol;
  - kernel-managed returns, where the kernel rewrites the return address;
  - USDT sites, which the compiler placed as `nop`s at instruction
    boundaries.

  ptop computes no offset into the middle of a function on its own.

## Landed

As #218's first outcome says:
- **The attach path.** The multi link is the attach path wherever the kernel
  takes it, with the perf path as the fallback (`internal/bpf/uprobe_attach.go`).
- **The probe set says which path.** It does so in `ProbeInfo.attach`, not in
  `source` as first planned. `source` is part of the comparison key, and the
  two paths are the same measurement.
- **`--caps` measures the link,** from a thread without `CAP_SYS_ADMIN`. The
  README states the capability set per kernel.
- **#212, the bpftime mode,** is left to justify itself on overhead alone.

The selftest's `uprobemulti` case grades it on every CI run. End to end on
7.3, as uid 1000 with the four capabilities, heap (libc and Go) and gopause
attach on the link. With the same grant, the build before failed all three
with `permission denied`.
