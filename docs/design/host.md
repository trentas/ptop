# Host pace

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
  and base frequency, within 10%. The ratio is the clock's own, from the
  cycle counter, the median of 64 rounds of work (`coreClockKHz`), or `scaling_cur_freq`
  where there is no counter. The check SKIPs in a guest (`underHypervisor`, x86's CPU
  flag), whatever its files say: they are the hypervisor's, and the clock is the
  host's. Two Azure runners had them. One read 3902 MHz at the minimum and 3544
  at the maximum, the other 800 and 2993, and the pace moved on neither. It
  SKIPs too when the observed ratio is 10% or less (`clockFollowed`): a governor
  ignoring the limits.
  - The limits go on every thread of the core. A core has one clock, and it runs
    at the most any of its threads asks for. On an i7-11800H (bare metal, 7.3,
    `intel_pstate`), CPU 15 limited alone said 800 MHz and the pace moved 1.05x.
    With its sibling limited too it moved 5.6x (#277).
  - `scaling_cur_freq` is no reading of a mostly idle CPU's clock. Held at 4600
    MHz, that CPU's file read 4600, 2954 and 3301 in three runs, while the pace
    moved 5.63x, 5.63x and 5.51x.
  - The upper limit is `base_frequency` where the kernel names one. Past it the
    clock is what the other cores leave of the turbo. Held at 4600 MHz, that CPU
    ran at 4480 alone and at 4180 beside seven busy cores. The pacer and the
    counter do not run at one time, and at that limit the pace moved 5.63x where
    the counter said 5.25x, run after run.
  - The clock is a median of rounds: a CPU just moved to is still raising it.
    The first round ran at 1.1 to 1.6 GHz and the rest at 4.53.
