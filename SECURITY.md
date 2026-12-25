# Security policy

## Threat model

ptop runs as root (or with the capability set in [`README.md`](README.md#permissions)
— `cap_bpf`, `cap_perfmon`, `cap_sys_admin`, `cap_dac_read_search`,
`cap_sys_ptrace`) and loads eBPF programs into the kernel. Bugs in this code
path can affect the host kernel directly — we treat security reports
accordingly.

### What each capability is for

| Capability | Why ptop needs it |
|---|---|
| `cap_bpf` | load programs and create maps |
| `cap_perfmon` | load tracing programs, and the CPU sampler's perf events |
| `cap_dac_read_search` | read tracefs (every tracepoint's id) and `/proc/self/mem` (cilium/ebpf reads the kernel version out of the vDSO there) once the capability grant has made ptop non-dumpable |
| `cap_sys_ptrace` | read a target owned by another user: its pid namespace, maps and executable |
| `cap_sys_admin` | create the uprobe PMU in `perf_event_open(2)`, and nothing else |

`cap_sys_admin` is close to root, and in a container that shares the host pid
namespace it is root. It is needed by the uprobe collectors and no others:
`heap`, `gopause`, `jvmpause`, `resolver`, `tlsverify` and `tls`. `internal/bpf/capgates.go` is that
table in code, and `ptop --caps` prints it for the binary it runs as. On
kernels 7.0 and 7.3, a uprobe attaches without it through a uprobe multi link
([`docs/uprobe-multi-caps.md`](docs/uprobe-multi-caps.md), #218). Moving the
attach path there is the route to dropping it.

### What ptop's programs may call

The paper this section answers is "Cross Container Attacks: The Bewildered
eBPF on Clouds" (USENIX Security '23). It turns a tracing program loaded with
`CAP_SYS_ADMIN` into a container escape through four helpers. The question it
raises is what stops ptop's programs from doing the same. The answer is a test
over the compiled bytecode, not a reading of the source (#211):

- **[`internal/bpf/helpers.allow`](internal/bpf/helpers.allow)** lists, for
  each program, every BPF helper it may call. CI reads every compiled object,
  on amd64 and arm64, and fails on a call that the list does not name for that
  program, and on any kfunc. Adding a helper is a reviewed change to that file.
- **Never called, whatever the list says:**
  - `bpf_probe_write_user` (writes into a process's memory);
  - `bpf_override_return` (changes a kernel function's return value);
  - `bpf_send_signal` and `bpf_send_signal_thread` (signal whatever task is
    running).

  A committed object that calls `bpf_probe_write_user` is the guard's own
  test, so a scan that found nothing cannot pass by vacuity.
- **What ptop reads from a process's memory.** `bpf_probe_read_user[_str]`
  is allowed in four programs:
  - `io` reads the path an `open`, `unlink` or `rename` passed;
  - `syscalls` reads the path of a call that failed, to class its directory.
    The path stays in the kernel;
  - `cpuprof` copies the target's stack, to unwind it in ptop. Only addresses
    leave ptop;
  - `tls`, only with `--tls` or `--tls-classify`, reads the plaintext of
    `SSL_write`/`SSL_read`. Only with `--tls-bytes` does it leave ptop, and
    with `--tls-classify` counts do.

  For every such call, a test proves from the bytecode that each path to it
  consults the target filter first, either directly or through an entry that
  only a filtered path could have written. A read is never filtered after the
  fact. The programs that read are pinned by name, so a new one fails until it
  is listed.
- **The release publishes the allowlist** beside the binaries
  (`helpers-<version>.allow`, covered by `SHA256SUMS`). The set for a pinned
  version can be checked without the source.

- **Node mode (`--node`, #214) has no filter to prove.** Its programs watch
  every process on the machine, and read no process's memory: what they record
  comes from the kernel's own structures. That is an exec's path (never its
  arguments), a connection's addresses, and credentials before and after. It
  stays in ptop's memory until a client of `--serve` asks for a window, so
  whoever can reach that endpoint can read what every container did. The
  endpoint's rules are `--serve`'s: a unix socket only its owner opens, and TCP
  only with TLS or an explicit `--serve-insecure`.
- **A client of node mode can have a process captured** (#235). A trigger's
  capture runs ptop's target-mode probes on a process or cgroup of the workload
  the trigger names, for 5 minutes at most. It never runs `heap` or `tls`.
  `--node-max-triggers 0` turns triggers off.

### What the guard does not cover

The guard proves what **ptop's programs** can do. A process holding
`cap_sys_admin`, in a container with the host's pid namespace, is root on the
node, and a tampered binary could load anything. So the binary has to be the
one that was built:
- verify the release against `SHA256SUMS`;
- pin it by digest where it is deployed.

Releases are not signed yet.

BPF tokens (kernel 6.9+) let a privileged parent delegate a narrower set of
BPF commands, program types and attach types to an unprivileged process,
through a bpffs mount, in place of `cap_bpf`. ptop does not use them.
Adopting them needs the deployment to create that mount and ptop to load
through the token. That is its own piece of work.

## Reporting a vulnerability

**Do not open a public issue for security reports.**

Please use GitHub's private vulnerability reporting:

1. Go to <https://github.com/trentas/ptop/security/advisories/new>
2. Provide:
   - the affected version (commit hash if from `main`)
   - kernel version (`uname -r`) and distro
   - reproduction steps and impact
   - suggested mitigation, if you have one

You should receive an acknowledgement within **5 business days**. Once a fix
is ready, we coordinate disclosure with you (typically a 30–90 day window
depending on severity).

If GitHub Security Advisories aren't an option for you, open a public issue
that asks for a private contact and says nothing about the vulnerability
itself.

## Scope

In scope:
- Memory corruption, panics, or kernel issues triggered by ptop's eBPF
  programs or loader.
- Privilege escalation paths (e.g. an unprivileged process exploiting ptop
  while it's running with elevated caps).
- Snapshot/export files containing data the user didn't expect (sensitive
  paths, credentials in command lines, etc.).
- Supply chain: tampered release artifacts, compromised dependencies.

Out of scope:
- Running ptop with `--pid` against a process the operator can't legitimately
  inspect — that's an OS permission question, not a ptop bug.
- Information disclosure inherent to having `CAP_BPF` — by design, ptop
  exposes data that requires that capability.
- Denial of service via resource exhaustion when monitoring an extremely busy
  process; please open a regular issue instead.

## Hardening recommendations for operators

- Prefer a file capability over running as root — but know what you are
  granting. `CAP_SYS_ADMIN` is the gate on the uprobe PMU ptop's heap and TLS
  lanes need, and it is close to root in practice; in a container sharing the
  host pid namespace it *is* root. `cap_bpf,cap_perfmon+ep` alone is a real
  hardening choice, and it costs the `heap`, `memory` and `network` collectors
  (#117) — run `ptop --caps` to see exactly which collectors a given grant
  will run, and pick the trade knowingly rather than discovering it in the
  shape of a capture.
- Don't run ptop binaries from untrusted sources. Verify release archives
  with the published `SHA256SUMS`.
- The release binaries are built with `CGO_ENABLED=0` and no dynamic linking
  — your distro's package manager should not see ptop pulling in extra
  shared libraries.
