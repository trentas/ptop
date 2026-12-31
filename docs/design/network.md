# Network: ownership, origin, failures, peers, windows

### Who owns a socket is decided by evidence, never by `current` (#135, #142)

The network axis used to filter every TCP state transition on the target's
pid. Most transitions are packet processing, in softirq, where `current` is
whichever task the interrupt landed on. Measured against `main`, both on a
privileged OrbStack container (7.2) and on bare metal (`daark`, 7.0, a real NIC
and an internet peer):

- **The target's own transitions were dropped.** Against a non-loopback peer
  `SYN_SENT → ESTABLISHED` arrived in the target's context 0 times in 24, and
  `CLOSE` 5 in 24. Rows never reached `CLOSE`, the only state the #133 prune
  acts on, so a server's map filled with 698 rows in fifteen seconds.
- **Other processes' transitions were admitted.** On loopback the softirq runs
  in the SENDER's context, so the target's own `close()` processed its peer's
  FIN handling; and a busy target is whoever the NIC interrupts. A target owning
  no socket at all was credited with 1,582 connections in fifteen seconds
  (192 on bare metal).
- **`SYN_SENT` has no source port.** `tcp_v4_connect` sets the state before
  `inet_hash_connect` picks the port, so the tracepoint reports `sport=0`
  there. Keyed on it, every connection to one peer shared one immortal
  `SYN_SENT` row that absorbed all their bytes, and the handshake RTT was never
  computed at all: `ESTABLISHED` carries the real port, hence another key.
- **A connection older than the capture never moved a byte (#142).** The seed
  wrote its 4-tuple without the socket pointer, and the byte probes key on the
  pointer.
- **Received bytes depended on inlining.** `tcp_cleanup_rbuf`'s call inside
  `tcp_recvmsg` is inlined on the 7.2 build, so the kprobe fired only with
  `copied <= 0` and every connection read rx 0. On Ubuntu's 7.0 it is not.

So `network.bpf.c` now admits a socket only on evidence that the target owns
it — it called `connect()` on it (`SYN_SENT` runs in the caller, and only notes
the socket in `connecting`, since there is no port to key on yet), it sent or
received on it (the byte probes run in the caller), its 4-tuple matches a row
already proven (the seed reads `/proc/<pid>/fd`), or it `listen()`ed on or
closed it (states only the owner's syscalls set). A row in CLOSE proves
nothing (`proven_row`, #229): it waits for the collector to prune it, and a
listener's key has remote `0.0.0.0:0`, so another process listening next on
the endpoint of one the target closed had its key, and was adopted. Once owned (`sock_to_key`),
every transition follows the socket in any context. The probes that are handed
only a pointer read the 4-tuple out of `sk->__sk_common` through CO-RE — the
fields `/proc/net/tcp` prints, so a seeded key and an adopted one are equal.
That makes the network probe the first in the repo to need the kernel's BTF;
the loader names it when it is missing. Bytes come from the
`sock:sock_{send,recv}_length` tracepoints (6.4+, exact, cannot be inlined
away); the kprobes are the lane before that, and the probe carries a caveat
when it runs on them.

On the wire, `NetConn.latency_ms` is `optional`: absent means the handshake was
not timed (an accepted connection, or one older than the capture), never 0ms.
`preexisting` marks the connections the first seed found. It lives in the
collector, not in the kernel row: the kernel can adopt the socket on its first
byte before the seed writes that row, and flagging an existing row would race
the kernel's byte counters. Their counters cover the capture like any other
row's, so a zero on a pre-existing connection is a measurement: any send or
receive would have adopted it.

`cmd/ebpfselftest` checks all of it against a peer in another process — a peer
inside the selftest's own process would make `current` the target every time
and pass a filter that is wrong.

### Who opened a connection, and which one it is (#195)

The consumer that reported it told a service's callers from its dependencies
by `dir`, and told its sockets apart by `fd`. Neither held on the eBPF lane.
`dir` is the byte ratio, so a client downloading read as inbound. `fd` was 0 on
every row, so a report folded every connection to one peer into one row.

- **`origin` is the open, seen in the kernel.** Connected is evidence 1
  (`connecting`). Accepted is SYN_RECV → ESTABLISHED. That runs in softirq and
  proves no owner, so `network.bpf.c` notes it per socket (`passive_open`, an
  LRU, checked against the 4-tuple), and `own_sock` turns the note into the
  flag when the target owns the socket. A connection older than the capture
  is accepted when its local endpoint is one the target listens on
  (`listensOn`): only a listener's child can share it, short of
  `SO_REUSEPORT`. Neither is `CONN_ORIGIN_UNSPECIFIED`, never a guess.
- **Not a kretprobe on `inet_csk_accept`.** That was the first version. It
  fired for every accept on the host, and an arm64 loopback accept loop fell
  from ~110k accepts a second to ~79k. The note adds ~6ns a transition to
  `handle_inet_set_state` and leaves the accept rate within noise
  (`bench/results/2026-11-19-aarch64-net-origin-cost.txt`).
- **A connection is local + remote**, plus the fd where the lane has one.
  `local` is new. `fd` is `optional`, and absent on the eBPF lane, which has
  no fd to give: 0 is a real fd. The report keys its rows the same way.
- **A listener is not a connection.** Its row had remote `0.0.0.0:0`, which a
  consumer counted as one more peer. Both lanes leave it out. The F6 fd list
  still shows it.

The selftest's `netorigin` case plants connections the target connected and
accepted, idle and busy each way, and one of each from before the capture. It
grades the report: the origin, a row per connection, exact bytes, no listener
row, no fd. Its window outlasts the collector's 5-second rescan, since an idle
accepted connection gives the kernel no evidence and is found there. Each rule
removed on its own fails its own check. Without the note, `net`'s accept
origin fails. Without the listener rule, the two accepted connections nobody
touched fail. The old report key folds four connections to one peer into one
row.

### Why a connection failed (#236)

The network probe told three failures apart: a refused connect, a reset and
a retransmit. A connect that timed out, one an ICMP ended and one the client
gave up on read as nothing at all, and a reset did not say where in its
connection's life it came.

- **Read at CLOSE, from the socket's errno.** Every way the kernel ends a
  TCP connection in failure sets `sk_err` before `tcp_done()` moves it to
  CLOSE: `tcp_reset`, `tcp_write_err`, an ICMP in `tcp_v4_err`. So
  `inet_sock_set_state`, which the probe always hooks, classes the end:
  - ECONNREFUSED is `refused`; ECONNRESET or EPIPE `reset`; ETIMEDOUT
    `timeout`;
  - ENETUNREACH, EHOSTUNREACH, EHOSTDOWN and ENONET are `unreachable`;
  - any other errno is `error`, with its name;
  - no errno, from SYN_SENT, is `abandoned`: the target closed it while
    connecting, usually its own connect timeout. The kernel retries a SYN
    for about two minutes, and a client gives up long before. No errno from
    any other state is an orderly close, and no event.

  `tcp:tcp_receive_reset` is gone. It told a reset from a refusal by the
  state, and this one hook does that and the rest.
- **The phase.** `handshake` when the connection never established. After
  it, the silence decides: `after_idle` when the connection was quiet for a
  second or more, before the unanswered send when there was one, and
  `established` otherwise.
- **A reset that answers a send.** A NAT or a load balancer whose idle
  timeout is shorter than a client pool's keep-alive forgets the flow, and
  answers the next send with a reset. Each row keeps its last byte either
  way, the first send nothing has answered yet, and the silence that send
  ended. A reset within 1s of that send answered it (`after_send`), and its
  peer's histogram counts it at that silence (`PeerIdleHistogram.resets`).
- **A send still in flight is a send.** The byte tracepoint fires when a
  send returns. On loopback the peer's reset is processed when the sender
  releases the socket, inside its own sendmsg. A write blocked on a full
  buffer is in flight for as long as it blocks. Either way the reset reaches
  CLOSE before the send's record, and read as no send: the first runs of the
  case read one reset in three without `after_send`, 2 runs in 4.
  - Each row keeps the socket's `write_seq` after the last send recorded
    (`tx_seq`). A reset that finds the socket past it answers a send made
    then.
  - A FIN moves `write_seq` too, and carries no data. So only a socket that
    could still send, ESTABLISHED or CLOSE_WAIT, is read so.
  - The kprobe lane records a send at its entry, so it has no such race,
    and keeps no `tx_seq`.
- **The denominator rides beside it.** A send that a received byte answered
  counts in `answered`, at its own silence, from one second up. Without it,
  "resets after 60s idle" and "most sends after 60s idle" read the same.
  - The histograms are cumulative, by the remote address alone, since a
    server's clients each have their own port.
  - The kernel keeps 1,024 peers, and counts a sample past them
    (`peer_idle_lost`).
  - Nothing infers a timeout or names a device.
- **A reset the target sent** is `tcp:tcp_send_reset` (`reset_sent`).
  - Its reason, from 6.10, is named from the running kernel's
    `enum sk_rst_reason` in its BTF. A value the enum does not name is its
    number.
  - A load-time constant decides whether the program reads the argument, as
    `err` decides for retransmits. Before 6.10 the reason is
    `unsupported_kernel`.
  - A close with unread data moves the socket to CLOSE before it sends the
    reset. So the reset finds its connection through `closed_sock`, an LRU
    the CLOSE handler writes, checked against the 4-tuple.
- **A SYN-ACK the target's listener repeated** is
  `tcp:tcp_retransmit_synack` (`synack_retransmit`): a client whose ACK has
  not arrived. It runs in a timer, so `current` proves nothing. The listener
  is the target's when its listen() was seen (`sock_to_key`), or when its
  endpoint is in `listen_eps`. The collector seeds that from the target's
  listeners in `/proc`, keyed by the inode of the target's network
  namespace, so another pod's listener on the same port is not the
  target's. A listener the program saw leaves `listen_eps` at its CLOSE,
  by its key (#229). The socket's own port reads 0 there: `tcp_set_state()`
  releases the port (`inet_put_port()` zeroes `inet_num`) before
  `inet_sk_state_store()` runs the tracepoint, unless the port was bound
  explicitly. Read from the socket, the endpoint of a listener on an
  ephemeral port was never removed.
- **A run the kernel skipped is counted.** The kernel runs a program once per
  CPU at a time, and skips a run that finds it already running there.
  - On 7.3 a tracepoint calls its callbacks with preemption on
    (`include/linux/tracepoint.h`). perf's callback, the classic
    tracepoint's, turns it off itself. The BPF one does not.
  - So a `tp_btf` program can be preempted. Every other thread that reaches
    its event on that CPU meanwhile skips it.
  - 40 resets sent at once from as many threads: in 28 runs, 6 lost 1 to 8
    resets. Every lost reset was a skipped run of `tcp_send_reset`, and no
    other program skipped one.
  - The programs' `recursion_misses`, by event, ride
    `NetThroughputSample.skipped_runs` and the report. What an event counts
    is short by at most its number.
  - A classic tracepoint is no way out. Its programs share one counter per
    CPU with every kprobe and tracepoint program, so an event in a softirq
    is skipped whenever it interrupts any of them.
- **One failure, two views (#242).** A connect that fails ECONNREFUSED is a
  failed syscall and a refused connection. `SyscallErrorStat.network_kind`
  marks the keys the network probe also counts, and the two are never
  added. They do not match one for one:
  - a non-blocking connect's failure is read with getsockopt, and fails no
    call;
  - one reset can fail several reads and writes;
  - a route the kernel refuses before any SYN fails connect, and ends no
    connection.
- **What it cannot say:**
  - An ICMP error that does not end the connection reaches only a socket
    with `IP_RECVERR`, and is left out. The `sk_err` it leaves can make a
    later orderly close read as `error` or `unreachable`.
  - Two threads reading one socket at once can count an answered send
    twice.
  - What never became a connection of the target's: see "What never reached
    the target's accept", below.

The selftest's `connfail` case plants each failure against a peer in another
process, and grades it against the target's own sockets and clock:
- connects to a full accept queue with `TCP_SYNCNT` 1: one `timeout` each,
  in the handshake, its retransmits `tcpi_total_retrans`'s;
- a SYN read off a raw socket and answered with a crafted ICMP host
  unreachable that quotes it: one `unreachable` each, EHOSTUNREACH;
- connects closed 300ms in: one `abandoned` each;
- a peer on 127.0.0.2 that forgets a connection quiet for 1.8s. Each
  connection sends after 1.1s of silence (answered) and after 3s (reset).
  The peer's histograms must read one answered send at [1,2)s and one reset
  at [2,4)s per connection, and each reset's `send_gap` the target's own;
- blocking writes of 4 MiB into a peer on 127.0.0.3 that reads nothing and
  resets each connection 500ms in: one `reset` each, `after_send`, though
  the write had not returned;
- 40 closes with unread data at once, from as many threads: `reset_sent`,
  `tcp_abort_on_close`, short by no more than the probe's
  `skipped_runs`, which must hold every skip the program's own count has.
  Also `unsupported_kernel` from a tracer told its kernel gives no reason
  (`bpf.IgnoreResetReasonForSelftest`);
- two `TCP_DEFER_ACCEPT` listeners, one listening before the attach and one
  after, each repeating its SYN-ACK to clients in another process;
- controls: the peers' own resets and their listener's repeated SYN-ACKs,
  and nothing else counted.

`neterrors` grades each socket it closed while connecting as one
`abandoned`.

On the arm64 dev host (7.3), the full suite passed, and `connfail` passed
12 runs of 12 after its raw socket was filtered to SYNs. Unfiltered, the case's
own traffic filled the socket's buffer, and the SYN was dropped or read
after the connect had repeated it. Each rule undone fails its own check:
- the CLOSE ignoring `sk_err`: no refusal, reset, timeout or unreachable is
  counted, and every failed connect reads `abandoned` (10 checks);
- no `closed_sock`: 0 of 40 resets sent, and none from the tracer without
  the reason;
- no listener seed: 2 clients of 4, the listener before the attach missed;
- answered sends not counted: the histogram's `answered` reads 0;
- the silence at the reset, not before the send: phase `established`, and
  the reset in bucket 0;
- no listener ownership: the peer's own repeated SYN-ACK counted;
- the endpoint of a listener the target closed: its port read from the
  socket at its CLOSE, or its row in CLOSE taken as evidence, and the
  SYN-ACK another process's listener on that port repeated is counted
  (#229);
- no `tx_seq`: the blocked writes' resets read no `after_send`, and
  127.0.0.3's histogram is empty;
- `skipped_runs` not published: 34 and 39 of 40 with 0 skipped, in the 2
  runs of 8 where the kernel skipped one.

The cost (`bench/results/2026-12-21-aarch64-conn-failures-cost.txt`, main
and the branch attached to one target at once):
- a send pays +3 to +9ns for its `write_seq`; a receive's idle tracking does
  not separate from main;
- a transition, +20ns: the CLOSE reads `sk_err` and writes `closed_sock`;
- a refused connect costs 240 to 440ns less. Its one ring record moved from
  `tcp_receive_reset` into the CLOSE, which the probe ran anyway;
- the target's rate under either arm does not separate beyond the host's
  noise.

### What never reached the target's accept (#236)

A caller can fail with no call of the target's to see it. The same three kinds as node mode's
(`node.md`, "What a listener never got to accept" and "A connect to a port nobody listens on"),
at the same hooks, counted for one target. They sit by local port beside the connections it did
accept, `AcceptPort`, which is their denominator.

- **`queue_full_syn` and `queue_full_ack`: the accept queue was full, and the kernel dropped a
  SYN or a handshake's last ACK.** Packets, not clients: each retry is one more.
- **`late`: the kernel had to repeat its SYN-ACK.** Once an attempt, at the first repeat.
  - **`late_completed` is what node mode does not have.** The last ACK of a request whose
    SYN-ACK was repeated, with room in the queue, completes a late one. So `late` less
    `late_completed` is the handshakes that never completed: given up, or still waited for. The
    kernel tells nobody when it gives one up.
  - Over a window it is two differences, and one that was late before can complete in it. The
    report gives both counts and does not subtract.
- **The listener is the target's** by the evidence a repeated SYN-ACK's is (above):
  `target_listener`. The queue is asked first: on a healthy host it is never full, and no map is
  read.
- **`no_listener` is of the network namespace, not of the target.** No socket exists, so nothing
  says whose the connect was. For a container that is its own. For a process on the machine's
  network it is everything refused there, and the field says so. `target_listened` is the part
  that is the target's: a port it has listened on since the attach, or as it began.
  - The namespaces are the process's own, and those of the sockets the target connects or
    listens on: a cgroup has no one process to ask. Until one is known the count is absent, not 0.
  - 1,024 rows. A connect past them is in the total and in `unkept`.
  - The machine's addresses are pid 1's, read every 30s. One just added reads `OTHER` until then.
- **Absent is not measured.** Each set of kprobes attaches whole or not at all, and a gap says
  so: half of one would count IPv4 alone.
- **The network probe is `partial` on every kernel since.** A count at a kprobe is, as nothing on
  a host proves that no call site was inlined (`kernel-compat.md`). None of the five was in any
  kernel of DepSurf's.

Not told:
- the client's address, as in node mode: a SYN flood has one each;
- a listener that shares its endpoint with another process's (`SO_REUSEPORT`) and is older than
  the capture: `/proc` gives the endpoint, and both are taken for the target's;
- in cgroup mode, a listener older than the capture: the probe's caveat says so;
- two of a cgroup's containers that listen on one port are one row, as for `accepted`;
- what node mode does not tell either: an attempt behind a syncookie, a SYN dropped for another
  reason, a connect that a firewall rejects, UDP.

**Cost:** 93ns a connection, whoever's, and 149ns a refused connect
([raw data](../../bench/results/2026-12-31-x86_64-net-inbound-cost.txt)).

The `netinbound` case has the target's listeners, one from before the attach, and another
process's clients: two queues filled and then 10 SYNs; ten clients whose filter drops the first
SYN-ACK, so that they answer the next into a full queue; four that say nothing to a deferred
listener. One queue is then emptied, and its late clients complete. The sum is
`ListenOverflows`'s, less what the clients' own full listener dropped. The refused connects are to
a port the target never had and to two it had; then in a network namespace, from within and over a
veth pair, and a scan of 1,500 ports. Passed on 7.3 (x86_64). Each rule undone fails it:
- the queue taken for full one connection early: 44 of the kernel's 40;
- an IPv4 client counted in both functions: 52;
- every repeat counted: 15 late of 5; every last ACK a completed one: 22 of 5;
- `acked` not read: the deferred ones read as clients that are gone;
- only the listeners it saw open: none of the older one's; any listener: the other process's row;
- the current task asked: 0 SYNs of 10;
- any segment counted: 12 of 5; any namespace: 40 of 9;
- the ports of before the capture not kept: not `listened`; the machine's addresses not read: the
  client's place unknown;
- what had no row not counted: 1,024 of 1,500; a cgroup of no known namespace: 0, not absent.

### What a send waited behind (#249)

A small request written after a large one waits in the kernel until the large one has gone. No
call blocks, nothing is lost, no error is seen. `NetConn` has what the socket held back at the
target's last send:
- `notsent_bytes`: `write_seq - snd_nxt`, `tcp_info`'s own.
- `wmem_queued_bytes`: `sk_wmem_queued`, everything queued, what is not acknowledged included. It
  is memory, with the kernel's overhead, and so more than the bytes.
- `notsent_age_ms`: how long before the reading. A target that stopped writing because it is stuck
  leaves its last value, and only the age says so.

- **`unsent_bytes` (#229) is the same count at another time:** at each reading, every 500ms, from
  the iterator. A burst comes and goes between two readings, and a send finds it. This one also
  works in cgroup mode and before 6.1.
- **Each byte lane has its own side of the send**, and the probe's caveat says which.
  `sock_send_length` fires when the send returned: what it left, its own bytes included. The kprobe
  on `tcp_sendmsg` is on its entry: what it found. Neither is computed from the other, since a send
  transmits while it runs.
- **Read again at each retransmit** (`tcp_retransmit_skb`), where a target that stopped writing has
  no send to read it at. A SYN that is repeated reads 0.
- **Absent before the first of either since the attach**, not 0.
- `snd_nxt` is read before `write_seq`: it never passes it, so the difference is not negative.

It is on the stream and in `--for`, where it is the last reading's. It is not on F3. Not told: the
largest backlog of a window, and how long a byte waited. macOS keeps its send-buffer occupancy in
`tx_bytes`, which is not a byte count there.

**Cost:** 28ns a send ([raw data](../../bench/results/2026-12-31-x86_64-send-backlog-cost.txt)).

The `sendbacklog` case has a peer that reads nothing. The target fills its window, and writes 1,000
bytes more: its own `TCP_INFO` and `SO_MEMINFO` before that write and after it are the two answers.
A probe on each lane is graded at once, the kprobes' by mislaying a tracepoint. The peer talks, and
the value ages all the same. A second connection drops its acknowledgements, a third is answered, a
fourth is never written to. The socket's `TCP_NOTSENT_LOWAT` is raised: a host may set it to
128 KiB (`tcp_notsent_lowat`), and the write then waits for the peer. Passed on 7.3 (x86_64). Each
rule undone fails it: no reading at a retransmit; one at each receive; the age not computed; the
value 0 with no send; one caveat for both lanes.

### Each peer's connections (#229)

A dependency that got slow, and a client pool that stopped reusing its
connections, both show up per peer. A peer's round trip moves in the first
case. In the second its churn moves: connections opened a second, each
carrying one request. The network probe now keeps one record per peer,
counted in the kernel where connections open and close. It adds no hook.

- **Keyed by the remote address and origin** (`peer_health`, no port).
  - `CONNECTED`: connections the target was seen to `connect()`.
  - `UNSPECIFIED`: connections older than the capture that sit on none of
    its listeners. Nobody saw them open, so their record carries round
    trips alone.
- **What a record counts:**
  - each handshake at the ESTABLISHED transition the probe already times;
  - at CLOSE, each connection's life, its bytes (sent + received) and its
    requests;
  - the kernel's own smoothed round trip, `tcp_sock.srtt_us` (RTT<<3, in
    µs).
- **When the round trip is read:** at the byte tracepoints, at most every
  100ms per connection, and once more at the close. It is never read on the
  packet path. An idle connection is not sampled, and its estimate does not
  move without traffic either. The connection's row carries its last reading
  (`NetConn.srtt_ms`), absent when none was read.
- **A request is a burst of sends** that a received byte ends: #236's
  unanswered send, counted as each one begins. A request written in two
  sends is one. A stream or a push protocol has no requests to count.
- **A caller is not a peer.** A connection the target accepted is in no
  record, by either of two rules:
  - the flag the kernel set at the accept, which holds after the listener
    closes;
  - for a caller accepted before the capture, the listener table #236 seeds
    (`listen_eps`). The endpoint is the connection's key, never the
    socket's: at a CLOSE the kernel has already released the port, and
    `skc_num` reads 0 (`listen_key_at`).

  Accepted connections are counted by local port instead (`accept_ports`),
  when the target first touches each one.
- **Least and greatest are the histogram's ends.** The mean is exact
  (sum over count). A min and a max per peer in the kernel would be one more
  compare-and-swap loop on every sample, and the issue's question (has this
  peer got slower) is the histogram's.
- **Histograms are 32 buckets.**
  - A time's bucket i counts [2^i, 2^(i+1)) µs, RunqLatency's layout.
  - A count's bucket 0 counts 0, and bucket b counts [2^(b-1), 2^b).
  - A bucket is a log2 by halving. The unrolled loop of compares it
    replaced kept every comparison live, and the state handler passed the
    program's 512 bytes of stack. The halving takes it back to 328, against
    296 on main.
- **Bounded, never silently.** 1,024 records and 256 ports, plain hashes.
  Full, a hash refuses the new key and the sample is counted
  (`peer_health_lost`, `accept_ports_lost`).
- **The report** differences each record over the window
  (`NetworkReport.peer_health`): opens per second (the churn), the mean
  handshake and round trip, and the histograms. It ranks peers by opens,
  then by samples. The accepts come by port, with a rate.
- **What it cannot say:**
  - The TLS handshake is not timed: `tlsmeta` (#215) says how it was
    negotiated, by the same remote.
  - A busy connection and a quiet one weigh the same per 100ms of samples.
  - A transition the kernel skipped (#236) is an open, a close or an accept
    not counted. `skipped_runs` says how many.

The selftest's `peerhealth` case puts a netem delay of 20ms on lo for
packets to 127.0.0.4 (`delayLo`; lo must carry no qdisc of its own, and
the case removes its own). It plants each shape against peers in another
process:
- 127.0.0.4: a keep-alive connection held open past the window, and 5
  connections of one request each. Every handshake and every round trip
  sampled must read the delay, and the held connection's row too. The
  target's own `TCP_INFO` must read it as well, which checks the plant.
- 127.0.0.5: 100 connections of one request each, the request in two
  sends. One request each, 200 bytes each, short lives.
- 127.0.0.6: one connection carrying 100 requests over 3s. One
  connection, 100 requests, 20,000 bytes, and the life the target's own
  clock measured.
- 127.0.0.9, connected before the capture: round trips only, unknown
  origin.
- Callers: 10 accepted in the capture; one accepted before it and closed
  in it; one on a listener opened under the probe, answered after that
  listener closed. None is a peer, and the ones accepted in the capture
  are counted on their listeners' ports.

Every count must be exact, or short by no more than the transitions the
probe says the kernel skipped. That number must hold every skip the state
program's own count has. One run in ten here skipped one: the netem timer
releases a SYN in softirq, which can interrupt a tracing program running on
that CPU.

On the arm64 dev host (7.3), 27 of 27 in every run after the skips were
graded. Each rule undone fails its own check:
- no sampling at the byte tracepoints: the held connection's row has no
  round trip, 127.0.0.4 reads 5 samples, and 127.0.0.9 has no record;
- `srtt_us` not shifted: a 177ms mean against a 20ms delay;
- no accounting at the close: nothing closed, every one of 127.0.0.5's
  histograms empty (6 checks);
- each send counted as a request: 127.0.0.5 reads two requests each, and
  127.0.0.6 a bucket too high;
- no listener rule: the caller accepted before the capture is a peer;
- the listener's port read from the socket: the same caller, at its close;
- no accept flag: the caller answered after its listener closed is a peer.

The cost (`bench/results/2026-12-21-aarch64-peer-health-cost.txt`, main and
the branch attached to one target at once, on a loaded host):
- a connection that lives: no difference, since a send or a receive reads
  the round trip only every 100ms;
- a connection per request: +158ns on its first send and +88ns a state
  transition, about +0.6µs a connection against ~6µs of the probe's own;
- the target's rate under either arm does not separate beyond the host's
  noise.

### The packets of the target's that the kernel threw away (#232)

The same event as node mode's (`node.md`, "The packets the kernel dropped, and why"), with the
same two kinds and the same sampling (`drop.bpf.h`): a loss with the kernel's reason, and what
it lets go of with none. What differs is whose a packet is. Node mode asks for its pod. Here the
question is one process, and the event cannot answer: it runs in softirq, where `current` is
whoever was interrupted, and most packets have no socket left, or never had one.

- **What the target did before is the evidence.** Its sockets are learned in its own context,
  once in the life of each, never per packet: `tcp_connect` (the port is chosen by then),
  `security_sock_graft` (accepted), `inet_csk_listen_start` and `udp_lib_get_port` (the port is
  there as they return). A packet is the target's when its addresses are of one of these.
  kprobes, not fentry: arm64 has none before 6.4.
- **Those older than the capture** come from `/proc/<pid>/fd` and `/proc/<pid>/net/{tcp,udp}`,
  at the start and every 5 seconds, or for 1% of the time where that is longer (20,000 sockets
  take 0.3s). That also finds a socket the target was handed. Without it
  a server that ptop is attached to has no drops at all. A cgroup or a tree has no one process
  to read, and says so in the probe's detail.
- **For the target, or from it.** `RECEIVED` is asked first. With both ends the target's a
  packet is counted once, as received.
- **The port told is the one that was asked for:** the peer's when the target connected, its own
  (`own_port`) when it listens. The other would make a row of each connection.
- **`UNATTRIBUTED` is a line of its own:** in the target's network namespace, with no socket, and
  of no address that is known to be the target's. It can be anyone's in the namespace, and it has
  no address told. One that has another process's socket is that one's, and in no count. Before
  6.11 the event does not say which socket a received packet was for, so another's full buffer
  is unattributed there.
- **A packet can be dropped in another namespace,** as a pod's in the machine's, where a network
  policy is enforced: there is only its address, so the target's are kept, but for loopback's.
- **A port outlives its socket,** since a packet can come after. The next process to have it
  takes the target's claim away.
- **A listener that several processes accept from:** a connection is of the one that accepted it.
- **UDP ports the kernel chose** are kept apart with the connections, in an LRU of 32,768: a
  program that asks DNS has a new one a question, and they would fill the 2,048 of the others.
- **No room is said:** past 2,048 rows a packet is counted without its other end
  (`peer_unknown`), past 512 more it is in `lost`. A port or an address with no room is in
  `untracked_sockets`.

**Unsupported before 5.17,** but for the 5.15 that have the reason: without one a loss and a
closed connection are the same event.

Not told:
- sockets other than TCP and UDP: raw, ICMP, SCTP, MPTCP's own;
- a UDP port of the target's that it closed and another process took with `SO_REUSEADDR` or
  `SO_REUSEPORT`: two can have it at once, and it stays the target's;
- a packet with no socket yet to a port that the target shares is the target's, whoever would
  have had it;
- two containers with the same address: a packet dropped outside both goes to the target;
- a connection older than 32,768 newer ones;
- which end chose the port of a UDP socket older than the capture that is connected to nobody:
  its own is told, where the peer's would be of one opened since;
- what node mode does not tell either: XDP and driver drops, a dataplane's own reason.

**Cost:** 227ns a packet counted whole, 0.1% of a core at 5,000 a second. In a flood 61ns, 3.5%
of a core at 560,000 a second. A connection that opens and is accepted costs 0.6µs when neither
end is the target's and 0.9µs when both are, of 5.8µs without ptop. ptop itself takes 0.4% of a
core, and 1.6% with 20,000 sockets open
([raw data](../../bench/results/2026-12-30-x86_64-drops-cost.txt)).

The `drops` case has two processes in one network namespace, the target and another. It counts
datagrams and connections to closed ports, over IPv6 too; a full buffer each way, against what
the reader says it missed, its socket older than the capture and since; a rule in the namespace
and one of the machine's, against the rules' own counters; a listener both accept from; a port
the target had and the other has now; 200 connections that all work; a flood; no room. Only the
7.3 kernel here has nftables and veth. 5.10 is graded for saying it cannot tell. Each rule
undone fails it:
- `/proc` not read: the older reader has none, nor the listener, nor the rule of the machine's;
- the address not kept: 0 of the machine's 17;
- a shared listener's connections all the target's: 4 of 2;
- the port of the wrong end, or what it accepts not learned: the connection it accepted is
  under no port that is known. What it listens on not learned: 0 to the newer listener;
- a claim not taken away: the other's 196 datagrams, and its 2 connections, are the target's;
- another's socket not told from none, or the receiving one not read: 196 more are nobody's;
- the namespace not asked: the machine's own are nobody's too;
- the peer of an IPv6 connection not read: 0 of 9;
- a peer told of what is let go of: 200 for connections that worked;
- what had no other end not said, or what had no room at all: 0.

### How long a database takes to answer (#230)

`DbClients`, every second and cumulative: for each server the target is a client of, the
exchanges, how long each took, and the round trip beside it. No query is read, so with TLS it is
the same. `dbclient.bpf.c` runs at a send, at a read and at a close.

- **Two times, not one.** `answer` is from the request's last send until its answer came to this
  machine; `unread` is how long the answer then lay there. Up to the read alone, a program that
  is busy looks like a slow database. The issue asked for one time; the two add up to it.
- **When it came is the kernel's stamp, checked.** `tcp_mstamp` is in µs, but a send, an ACK of
  this machine's and, before 7.0, the read itself move it. `tcp_rcv_space_adjust` is hit in the
  reader's context before the read does. `icsk_ack.lrcvtime` moves with data that came and with
  nothing else, in ticks. Where the two agree to a tick the stamp is taken, elsewhere `lrcvtime`,
  and the exchange is counted in `estimated`: its parts are known to a tick, their sum exactly.
  It is seen when an answer is read 40ms late or more, once the delayed ACK has gone out. The
  loader measures the tick; `CONFIG_HZ` is not everywhere to be read.
- **Which database is told by what the client sends first:** PostgreSQL's startup, SSL and GSS
  requests, MySQL's handshake response and SSL request. Both ask for TLS in the clear. The server's
  greeting, which the issue also names, is not looked at: the client's bytes are enough. They
  stay in the program.
- **Older connections** have sent theirs (`bytes_sent` is not 0): by `--db-peer`, or by the port
  (5432, 3306). `detected_by` is the surest of the server's connections, and
  `unproven_connections` how many have no more than a port or the user's word. A connection seen
  from its start that speaks something else on such a port is no database's.
- **Several requests at once.** A second send before the answer is `overlapped`: a request in
  pieces, or a second one, which nothing outside of the protocol tells. When the answer had to be
  to an earlier send it is `early`: it came before the last one, or acknowledged none of it. That
  is what `pipelined` says, and no time there is one request's.
- **The first four exchanges of a connection that asked for TLS** send twice in a row by
  themselves. They are in `setup`, and not judged for overlap.
- **A request that waits** is in no exchange yet, so `waiting` and `longest_wait_ns` are of the
  moment of the reading. One whose connection broke is in `failed`.

Not told:
- which statement was slow, or how long one took whose answer is in several pieces: the time is
  to the last piece there at the first read;
- the login's exchanges from the statements': they are in the histogram;
- Unix sockets, kTLS, MPTCP, and PostgreSQL that begins with TLS (`sslnegotiation=direct`), which
  is known by its port alone;
- a pooler from its database: the time is of what the target talks to;
- MariaDB from MySQL, or other servers that speak PostgreSQL's protocol from it;
- two threads that write one connection at once: a row can have either's.

A name in `--db-peer` is looked up once, as ptop starts.

**Cost:** at 1,000 queries a second, 0.12% of a core for the target's and 0.09% for another
process's. With `pgbench` flat out, 100,000 a second on two connections, 2 to 3% fewer, whoever's
they are: both programs run at every TCP send and read of the machine, 30 to 150ns each when hot.
ptop itself takes under 1% of a core
([raw data](../../bench/results/2026-12-30-x86_64-dbclient-cost.txt)).

The `dbclient` case has servers of its own, that answer after a known time: at once, late, read
late, in pieces, with a pipeline, with a greeting, with TLS asked for, with another protocol, broken.
Its clock is the program's own around each call. A delay of 10ms put on loopback is in the round
trip and in the answer alike; only the 7.3 kernel here has `netem`. The `dbreal` case runs PostgreSQL
and MySQL themselves under `pgbench` and `mysqlslap`, with TLS and without: 300 statements that
sleep 5ms, whose sum is within 0.5% of the client's own (5% is allowed). A host without them
skips it; CI does not. Each rule undone fails `dbclient`:
- the stamp taken unchecked: 42ms of an answer that took 1; `lrcvtime` alone: 61 of 61 to a tick;
- from the first send always: 7.3ms where the last was answered in 1; no `mark`: an answer in 5µs;
- `early` not kept: 23 of 30; the ACK not asked: a request in pieces is taken for two;
- the TLS setup judged: 5 early; another protocol on 5432: listed as PostgreSQL;
- a TLS hello on 3306, an older connection, `--db-peer` with no address: not listed;
- another process's connections to the same server: counted;
- the greeting left out of the bytes, `srtt_us` not divided, a broken connection not removed.

### Which side stopped reading (#229)

A connection stalls the same way from either end when one side stops
reading: its receive window fills, and the other side's data waits. Which
side stopped tells a slow target from a slow dependency, and the kernel keeps
both on the socket.

- **The target's side is its receive window.**
  - `rcv_wup + rcv_wnd − rcv_nxt` is what the target still lets the peer
    send (`tcp_receive_window`). 0 is full: the peer cannot send until the
    target reads.
  - `rcv_nxt − copied_seq` is what it has not read, `SIOCINQ`.
  - Full since the last data received (`icsk_ack.lrcvtime`): with the
    window full, the last data is what filled it.
- **The peer's side is the kernel's own chronograph.**
  - `tcp_sock.chrono_stat[]` is what `tcp_info`'s `rwnd_limited` reads: the
    time the target's data waited on the peer's window, cumulative, in
    jiffies. An open interval runs from `chrono_start` to now.
  - `chrono_type` is a 2-bit bitfield on most kernels and a byte on 7.3, so
    it is read with `BPF_CORE_READ_BITFIELD_PROBED`.
  - Beside it: the peer's offered window (`snd_wnd`) and the target's unsent
    bytes (`write_seq − snd_nxt`, `SIOCOUTQNSD`).
- **Read where the program runs already, and at each reading.**
  - #229's round-trip samples (a send or a receive at most every 100ms per
    connection, and the close) read the chronograph too. What it gained goes
    to the row and to the peer's record (`rwnd_limited_ticks`). An open wait
    counts at each sample, so a connection that keeps receiving while its
    sends wait has the wait before it ends.
  - A `task_file` iterator linked to the target (6.1+, pid mode), #244's
    shape, reads every TCP socket's windows, queues and chronograph at each
    reading (every 500ms). Its record carries `bpf_jiffies64()`, so an open
    interval is measured to the reading.
  - Nothing on the packet path.
- **A wait before the capture is not the capture's.**
  - A row whose open the program saw counts from 0.
  - Any other row's first sample is its baseline, and what the chronograph
    held then is left out. Before it, the row has no count, never 0.
  - The collector applies the program's rule to the iterator's reading, so
    a row reads the same before its first sample and after.
- **The tick is measured** (`jiffyClock`, #244's). `CONFIG_HZ` is in no file
  every kernel has. The samples and the iterator's records carry (jiffies,
  clock) pairs. Until it is known the times are absent, and so is
  `NetThroughputSample.tick_ns` beside the records' ticks. It needs the
  target's TCP traffic or sockets over half a second.
- **On the wire** (`NetConn`), each absent where it was not read:
  `unread_bytes`, `unsent_bytes`, `recv_window`, `send_window`,
  `recv_full_ms`, `send_wait_ms`, `rwnd_limited_ms`. A peer's record carries
  `rwnd_limited_ticks` and `rwnd_limited_conns`: the connections the target
  opened that waited at all, counted at their close.
- **The report** differences a row's `rwnd_limited_ms` as it does its bytes,
  and each peer's ticks into `rwnd_limited_ms`. `window_stalls` lists the
  connections a zero window held at the last connection reading, ranked by
  how long: the target's (`recv_window` 0) and the peer's (`send_window` 0,
  its data waiting).
- **What it cannot say:**
  - The kernel keeps no chronograph for the receive side, so a stall of the
    target's that ended between two readings is in no count. The issue
    accepted that limit.
  - A window that is not 0 can hold data back too. Only a 0 is a stall.
  - Cgroup mode and kernels before 6.1 have no windows, and the probe's
    caveat says so. The peer's waits are still counted from the samples.
  - A connection older than the capture counts from its first sample.

The selftest's `zerowindow` case plants each side against peers in another
process. It grades a `--for` report and the readings on the bus against the
target's own sockets (`TCP_INFO`, `SIOCINQ`, `SIOCOUTQNSD`):
- 127.0.0.11, a dependency that reads nothing for 2.5s while the target
  writes 8 MiB, and talks every 100ms meanwhile.
  - Mid-stall: its window 0, and the row's wait `rwnd_limited` at the
    reading. So is the peer's record, from the receives.
  - After: the record's wait `rwnd_limited` to the tick, one connection.
- 127.0.0.12, a dependency whose 4 MiB the target does not read, and
  127.0.0.13, a caller whose upload it stops reading: window 0, the unread
  bytes `SIOCINQ`'s exactly, full since `tcpi_last_data_recv`.
- 127.0.0.14, a caller that reads none of the answer: the peer's window 0,
  the unsent bytes `SIOCOUTQNSD`'s exactly, the wait the socket's.
- The window's stalls are 12, 13 and 14, nothing else, and neither caller is
  a peer.
- 127.0.0.15, answered at once: no wait.
- 127.0.0.16, which waited 1.5s before the capture: none of it counted, in
  its row or its record.

On the arm64 dev host (7.3), 23 of 23, run after run; 127.0.0.11's record
read 2467ms against `rwnd_limited`'s 2467ms. Each rule undone fails its own
check:
- the open interval left out of the program's sample: the record reads 0
  mid-stall;
- no baseline for a row whose open was not seen: 127.0.0.16's record reads
  the 1.5s before the capture;
- the tick fixed at 250Hz on a 1000Hz kernel: every time 4x (6 checks);
- the collector counting an unsampled row from 0 whatever its origin:
  127.0.0.16's row counted before its first sample.

The cost (`bench/results/2026-12-22-aarch64-zero-window-cost.txt`, main and
the branch attached to one target at once):
- a connection that lives: no difference, a sample every 100ms at most;
- a connection per request: +75ns on its first send;
- the iterator costs ptop what #244's does on the same target: ~7ms a second
  at 10,000 sockets on a quiet host, ~0.4ms at 1,000. The target pays
  nothing.
