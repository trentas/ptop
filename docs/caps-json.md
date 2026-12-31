# `ptop --caps=json`: the preflight contract (#210)

`ptop --caps` answers before a capture, with no target: which collectors this
ptop will run with the privileges it holds, and which will run only in part on
this kernel. `--caps=json` prints the same answer for a script. It attaches
nothing, and its exit status is 0 whatever it finds. Read the fields.

Fields are only ever added. A script should ignore the ones it does not know.

## What `partial` means

A probe is `partial` when it attached and has evidence it cannot see every
call it counts. Its numbers are real, and a count may be short by calls that
never reached it. **A zero from a partial probe is not proof the target did
nothing.** The capture's probe set says the same thing on the wire:
`PROBE_STATE_PARTIAL`, with each gap in `detail`.

The gaps ptop knows how to find:

- **A kprobe.** A call site the compiler inlined into its caller never reaches
  it. Only the kernel's DWARF records such a site, and hosts do not keep it, so
  every kprobe that attaches is a gap, whether or not anything was inlined. On a
  kernel since 6.4 no probe uses one. Before 6.4 the network probe counts bytes
  at two.
- **A clone.** A call into `tcp_sendmsg.isra.0` (or `.constprop`, `.part`) is a
  call into another function, and never reaches a probe on `tcp_sendmsg`. The
  clones are named.
- **A point the probe can do without that did not attach.** The network probe
  without `tcp:tcp_send_reset` still counts connections, bytes and why each
  failed, and does not count the resets the target sent. The lifecycle probe without
  `oom:mark_victim` still follows the lineage, and names no OOM victim.

What `partial` does **not** promise:

- That every gap was found. Inlining cannot be checked, which is why it is
  reported for every kprobe.
- That the numbers are wrong. A partial probe's count may well be complete.
  It cannot be shown to be.

And what `active` does not mean: that the probe saw everything. It means ptop
found no gap. Every point the probe hooks on this kernel is a tracepoint, or an
event the kernel declares with its prototype, and it attached.

A point whose prototype differs from what its program reads is **refused**,
never partial. It would read the wrong register, and a number read from the
wrong register is a wrong answer, not a short one. So is a tracepoint whose
record has a field the program reads at another offset or size on this
kernel: `sched:sched_process_fork` moved `child_pid` from 44 to 20 in 6.16.
A refused point the probe needs fails the probe. One it can do without is a
gap, and a refused byte tracepoint moves the network probe to its kprobes.

## The fields

A root ptop on a 5.15 kernel, which predates the byte-lane tracepoints
(trimmed):

```json
{
  "os": "linux",
  "kernel": "5.15",
  "ebpf_in_binary": true,
  "privilege": "root",
  "capabilities": [
    {"cap": "CAP_BPF", "held": true, "fatal": true, "why": "…"}
  ],
  "reads": {
    "proc_self_mem_readable": true,
    "tracefs_path": "/sys/kernel/tracing",
    "tracefs_readable": true,
    "non_dumpable": false,
    "file_caps": false,
    "uprobe_multi": false
  },
  "collectors": [
    {"name": "memory", "will_run": true, "degraded": false, "partial": false},
    {"name": "network", "will_run": true, "degraded": false, "partial": true,
     "gaps": ["tcp_sendmsg: a call site inlined into its caller never reaches it, …",
              "tcp_cleanup_rbuf: a call site inlined into its caller never reaches it, …"]}
  ],
  "attach_points": [
    {"collector": "network", "kind": "tp_btf", "point": "tcp:tcp_retransmit_skb",
     "used": true, "required": false, "verdict": "whole"},
    {"collector": "network", "kind": "kprobe", "point": "tcp_sendmsg",
     "used": true, "lane": "bytes, on kernels before 6.4", "required": true,
     "verdict": "partial", "gaps": ["a call site inlined into its caller …"]},
    {"collector": "cpu", "kind": "tracepoint", "point": "sched:sched_switch",
     "used": true, "required": true, "verdict": "whole"},
    {"collector": "lifecycle", "kind": "tracepoint", "point": "sched:sched_process_fork",
     "used": true, "required": false, "verdict": "whole", "relocated": true},
    {"collector": "network", "kind": "tracepoint", "point": "sock:sock_send_length",
     "used": false, "lane": "bytes, on kernels from 6.4", "required": false,
     "verdict": "whole", "absent": true}
  ],
  "recommended_setcap": "setcap cap_bpf,cap_perfmon,…+ep"
}
```

On 7.3 the byte lane is the tracepoints, and its two kprobes read `used: false`.
`network` is `partial` there too: what never reached the target's accept is
counted at kprobes on every kernel (#236).

`collectors[]` is one entry per eBPF collector:

| Field | Meaning |
|---|---|
| `will_run` | its eBPF lane will attach with these privileges, on this kernel |
| `degraded` | it will not, and a `/proc` lane still reports for it |
| `partial` | it will, and cannot see every call it counts: `gaps` says why |
| `blocker` | why it will not run: a capability, an unreadable file, or a point the kernel refuses |

`attach_points[]` is one entry per kernel function or event a probe hooks.
A kprobe or `tp_btf` point is checked against the running kernel's BTF and
`/proc/kallsyms`, whatever the privileges. A tracepoint is checked against its
`format` in tracefs, which needs the privileges the tracepoint collectors
need:

| Field | Meaning |
|---|---|
| `kind` | `kprobe`, `tp_btf` (a BTF-typed tracepoint), or `tracepoint` (one whose program reads the event's record at fixed offsets) |
| `point` | the function, or `group:event` |
| `used` | this kernel would attach it. The network probe's kprobes stand in for tracepoints a kernel before 6.4 lacks, and are unused elsewhere |
| `required` | the collector fails without it, rather than running partial |
| `verdict` | `whole` (a tracepoint that attaches, with its record where the program reads it), `partial` (it attaches, with `gaps`), `refused` (it will not be attached, with `refused` saying why) |
| `clones` | the function's compiler clones in this kernel |
| `relocated` | a tracepoint whose program reads the record through the kernel's BTF (CO-RE), so it was checked against the BTF instead of the format |
| `absent` | a tracepoint this kernel does not have, which its probe runs without: not used, and not refused |

`attach_points` is absent when the kernel's BTF could not be read, and
`attach_points_error` then says why. When tracefs could not be read, the
tracepoint entries are absent and `tracepoint_layouts_error` says why.

A preflight that only needs a verdict per collector reads `collectors[]`. A
collector with `will_run` and `partial` both true will run, and its zeros will
not be proof.
