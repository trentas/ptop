# The statements of a database server (#213)

`--enable db`, on a PostgreSQL (15 to 18) or a MySQL (8.0, 8.4): `DbStatements`, every second and
cumulative. For each statement template, its calls, their time as a histogram, and what they waited
on. `dbclient` (`network.md`) is the other end: what an application waits for an answer.

It is off by default: it is the one probe whose cost is per statement of a server that may do
nothing else. Naming it in a capture's `--probes db` turns it on too. An agent's `ptop_capture` does
not: the operator has to have passed `--enable db`.

## Where it is attached

The issue names `exec_simple_query` and `exec_execute_message`. Both are `static`: a packaged
PostgreSQL is stripped and has neither. These are exported, for extensions, in every image looked at
(Debian's and Alpine's of 15 to 18, Ubuntu's 16):

| Function | What it says |
|---|---|
| `pgstat_report_activity(state, text)` | "running", at each message that has a statement: a query, or a parse, a bind, an execute. Another state when the client has its answer. |
| `PortalRun` | the statement runs: a parse or a bind alone never gets here |
| `my_wait_event_info` | a variable: what the server itself says it waits on, read at `sched_switch` |

For MySQL: `dispatch_command`, its entry and its return, `mysqld_stmt_prepare` for the text of a
prepared statement and `mysqld_stmt_execute` for its use.

- **The version decides.** `STATE_RUNNING` is 2 up to PostgreSQL 17 and 3 in 18, which put a state
  before it: read with the wrong one, every statement is idle. PostgreSQL's version is a constant in
  `.rodata`. MySQL writes its own at startup, so it is read from the process. A version that was not
  checked is `unsupported`, and named. So is MariaDB, whose `dispatch_command` takes other
  arguments. The two tables are in `internal/bpf/db_spec.go`: run `dbreal` on a new version before
  it gets a row.
- **Past the `ENDBR64`.** On amd64 these functions begin with one, which the kernel has the CPU step
  over: a second trap. The `push` after it the kernel runs by itself. The probe is there, the
  return probe of MySQL too, and a statement costs 40% less.
  - The program finds `my_wait_event_info` from where it was hit, so those 4 bytes are in the
    distance. Without them every wait is the kernel's word and `ClientRead` counts. Arch's gcc emits
    no `ENDBR64`: the selftest asks for it, or it could not fail.
- **Before 5.15** there is no `bpf_task_pt_regs`, and nothing is seen of the waits: `partial`, with
  `waits_off` from the start. The statements are measured all the same.

## Whose statements

- **`--pid` on a postmaster** is its children's statements (`child_processes`), whenever they
  connect. The uprobes are on every process of that executable and the program compares the parent,
  in its own pid namespace. Any other server of the same image is let go of there, at the price of a
  trap.
- **`--pid` on one backend** is that backend's. MySQL is one process.
- **`--cgroup`** takes the first server found in it. Another is named in the probe's gaps.
- A process tree followed in the kernel is `unsupported`.

## A statement

From the first message that has it to the end of its answer, less what the server then waited for
the client to send (`ClientRead`).
- An `END`, or a statement in no transaction, has its commit in it: the client waits for that too.
  `pg_stat_statements` puts the commit in none. Under `pgbench` it says 0.3µs for `end` where this
  says 3ms, most of it `LWLock` and `IO`, the WAL's.
- Several statements in one message are one.
- A driver that sends a batch before it reads makes one statement of what the server ran up to the
  answer, under the text of the last.
- `not_run`: prepared, bound or refused, with nothing run. `unfinished`: its process ended first.
- `unnamed_calls`: a MySQL statement prepared before the attach has its text nowhere the probe
  reads. Its time is known.
- `max_ns` is since the attach, in a report too.

**What it waited on** is by the server's own class where it says one (`Lock`, `LWLock`, `IO`,
`IPC`…), and otherwise by the kernel's reason, as `offcpu` has it. `source` says which. MySQL says
nothing, so its waits are the kernel's: a row lock and a `SLEEP()` are both a futex, `lock`.
- What is left of `sum_ns` is CPU. `runq_ns` is preempted time.
- A parallel query's workers are other processes. The leader's wait for them is `IPC`; what they
  did is in no statement.
- Of eight kinds of wait in one statement the ninth is `unclassed_waits`, and reads as CPU.

## No literal leaves

The statement's text comes to ptop's memory and is cleared once a template is made of it
(`pkg/collector/sqltemplate.go`). What leaves is the template, up to 512 bytes, and 16 hex digits of
its hash.
- **Where a string ends depends on the session**: `standard_conforming_strings`,
  `NO_BACKSLASH_ESCAPES`, `ANSI_QUOTES`. `'a\' or b = 'x'` has two readings, and the wrong one shows
  the literal. The text is read every way. A way that leaves a string open is dropped. If what is
  left differs, the template ends where they part, with `text_cut`.
- A quoted name that is not written like a name is `"?"`: in MySQL `"…"` is a string unless the
  session says otherwise.
- Up to 4,095 bytes of a statement are read. Past that `text_cut`, and the hash is of its start.
- A table or a column is named. That is what a template is for, and a schema with a person's name in
  it would show.

## The budget

This probe has one without `--overhead-budget`: 10% of the server's CPU, for three windows in a row.
`--overhead-budget` replaces it and 0 lifts it. The server's CPU is the postmaster's children's, or
the cgroup's: the target's own would be a postmaster that sleeps.

It goes in two steps. First the two programs at `sched_switch`: the statements go on without what
they waited on, the probe is `partial` and `waits_off` is set. Each row's `waits.calls` says how many
of its calls have them. Still over for three more, the rest.

**Why 10% and not the 3% of #213.** A statement costs the server about 3 to 4µs, whatever it does
([raw data](../../bench/results/2026-12-31-x86_64-db-cost.txt)):
- `pgbench -S`, statements of 20µs at 200,000 a second: 14 to 16% fewer. Over the budget.
- TPC-B, 5,400 a second: no fewer that could be told from its own variation, and still 4 to 5.6% of
  the CPU, for a server that mostly waits on its disk. Within the budget.

At 3% an ordinary busy server lost its waits after three seconds and its statements after six, so
the probe said least where it was wanted most. At 10% that is left to a server of nothing but short
statements, where the cost shows: what is lost is said, and the server is let go.

## The selftest

`dbstatements` builds a server of each kind from `testdata/dbserver.c`: the functions, by those
names, around statements of a known length, with a second server beside it. `dbreal` has PostgreSQL
and MySQL themselves, under each protocol, against the client's own clock. It was run on PostgreSQL
16 and MySQL 8.0 as Ubuntu packages them, and on MySQL 8.4. Each rule undone fails `dbstatements`:
- the parent not compared: 100 calls of 50, the other server's too;
- `ClientRead` left in: 14.1ms of a statement of 5; the server's own word not read: `sleep`, no `Lock`;
- the start moved by each message: 4.1ms, the parse left out; `PortalRun` not asked: 46 unnamed;
- the statement's address not kept: 30 unnamed; a process's end not seen: 0 unfinished;
- the `ENDBR64` not in the distance: `sleep` for `Lock`, and 15.2ms;
- a cut not said, a literal kept, a version not checked, the waits known after they are off.

`skipped_runs` is not graded: the kernel counts one against every program of `sched_switch`, for a
switch that can be anybody's.
