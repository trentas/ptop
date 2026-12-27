# DNS outcomes and the names of connections

### What became of each DNS query (#237)

`dns` reads the DNS messages the target sends to port 53 and reads back, over UDP
and TCP, and says of each query what became of it. Target mode: pid, cgroup and
tree. Node mode has a lane of its own ("DNS on a node", below).

- **It reads the target's own calls,** on `raw_syscalls`: sendto, sendmsg,
  sendmmsg, write and writev, and their reading twins. The issue's first
  candidate was a cgroup socket-buffer program. It needs CAP_NET_ADMIN, runs on
  every packet, sees a TCP segment and not a message, and on receive runs in
  softirq with no owner (#135). Node mode measured both, and
  took neither (below).
- **No reading carries an address that was answered.** The program copies the
  question label by label. Of an answer to A or AAAA it copies the records too,
  for the names of connections (#217, below), and they stay in a table in ptop.
  A reverse lookup's name is an address, so it is shown as `*.in-addr.arpa` or
  `*.ip6.arpa`.
- **Every query has one outcome:** `queries` = the rows + `pending` +
  `untracked`. So a failure rate has its denominator.
  - A query times out 5s after its send (`DNSTimeout`, on the wire). An answer
    read later is a `late_answer`, and the query stays timed out.
  - An answer that came and could not be read is `unread`, not a timeout: a
    TCP stream whose length and header are cut across reads. The first version
    read those as timeouts, and a slow parser looked like a dead resolver.
  - `superseded`: musl asks every resolver at once and takes the first answer.
- **A query is sent again** when the same question had no answer yet, and the id
  is the same or a second has passed. The gap's histogram shows the library's own
  timeout as a peak. ptop does not name the cause.
- **A search list is not failure.** Each step before the name is found answers
  NXDOMAIN. When another form of the same name succeeds within 2s of the last,
  its misses are counted in `search_path`, beside the count and never taken out
  of it. The forms must share their first label and be one name under different
  domains (`sameLookup`). A list whose last domain is unrelated to the others is
  not told from failure.
- **What is not observed is said.** Sends to port 853 are `encrypted_sends`. DNS
  over HTTPS, another port, a cache inside the process, a resolver behind a unix
  socket and io_uring cannot be seen, and nothing counts them.
- **A cache on the node is two legs,** each a row, by the resolver asked. They
  are told apart by the resolver alone: a row carries no process.
- **glibc reads no ICMP refusal.** A resolver with nobody on its port reads
  `timeout` there, asked again within a millisecond. Go reads ECONNREFUSED, a
  `socket_error`.
- **A loop is unrolled for old verifiers.** Before 6.2 or so, a loop whose first
  instruction is reached by falling through from its last is refused
  ("back-edge"). The kernel matrix found it: 5.10, 5.15 and 6.1 loaded nothing.
- **The cost** (`bench/results/2026-12-24-aarch64-dns-cost.txt`): ~1.2µs a query,
  10-45ns on another read or write of the target beside the default probes.

The selftest's `dns` case plants resolvers in the selftest and a glibc program
(`testdata/dns.c`) in a mount namespace with a resolv.conf of its own. It grades
every row and name, one dropped query's retransmit at glibc's 3s, an answer past
the wait, a search list of five, each shape of call, DNS over TLS as not
observed, no planted address anywhere, a cache's two legs in one cgroup, and a
full ring's losses. This process asks the same resolver, and none of it counts.

On the arm64 dev host (7.3), 13 of 13. Each rule undone fails its own check:
- the filter's answer ignored: every row, and this process's names;
- a peek read as an answer: 5 answers with no query;
- one message a call: the second of a sendmmsg is missing;
- a length read on its own not remembered: 8 of 18 TCP queries;
- an unreadable answer not said: 2 timeouts;
- a read's error ignored: ECONNREFUSED reads as a timeout;
- no search rule: 20 misses read as failures;
- no retransmit, a late answer taken as one, truncation ignored, a reverse name
  shown, port 853 or the ring's losses not counted: each its own.

### Which name a connection is for (#217)

An egress row said `1.2.3.4:443`, and an address of a CDN is thousands of names.
The answers the target read say which name it had asked for. Each connection it
opened carries them (`NetConn.names`, `name_state`), and so does each connect that
failed (`NetErrorEvent`).

- **The kernel sends the answers as they are,** up to 1,024 bytes past the
  question, behind their response, and ptop parses them (`parseDNSAnswers`). A
  ring is read in the order its records were reserved, not submitted: the first
  version waited for the answers ahead of their response, and named nothing.
- **A name is the process's and the connect's.** The table (`connNames`) is keyed
  by the process that read the answer and the address. A connection takes what
  its process had read before its connect() (`net_val.tgid`, `syn_sent_ns`). What
  a child resolved is not its parent's.
- **The states are what is known,** and there is no best guess:
  - `RESOLVED`: one name, live at the connect. A name is live for its TTL, or
    for 30s when that is shorter: a program resolves and then connects, and a TTL
    of 0 is common.
  - `AMBIGUOUS`: several, the latest first.
  - `EXPIRED`: the process kept an address past its TTL.
  - `UNRESOLVED`: it read no answer with this address, nor did its resolver give
    it one.
  - `UNSPECIFIED`: accepted, older than the capture, no dns probe, or an answer
    that may have named it was lost, cut or not understood. A loss is dated, and
    spoils only the connections after it.
- **A connect's name waits for the answers read before it.** They come by another
  ring, read every 50ms. A connection's row is named again at each reading until
  they are in. A failed connect is one event, so it waits, 500ms at most.
- **A name is live for stretches of time,** each from an answer to the end of the
  last one's time to live. A program that resolves before every connect reads a
  second answer before its first connection is named. Kept by its latest answer
  alone, the first connection was told it had no name.
- **A peer carries every name its address was resolved from** (`PeerHealth.names`),
  not which of them its connections were for.
- **What the target asks of each zone** (`Dns.zones`): queries, names it had not
  asked for before, the bytes in front of the zone, and those names' entropy. A
  tunnel's names are new each time, long, of many characters. A CDN's hashed ones
  are few and come back. No verdict. A zone is the registered domain, by the
  public suffix list (`golang.org/x/net/publicsuffix`, a module gRPC brings
  already). `Dns.names` is every name asked for.
- **The program is at the old verifiers' edge.** The answers' place used the
  length the name's loop had returned, and the verifier then followed each of
  its 48 ends alone, in each of the 4 messages a call can carry: 5.10 gave up past
  a million instructions. Read back from the record, the length is any number:
  292k instructions became 138k on 7.3, against 121k without the answers.
- **What it cannot say:**
  - A name from a cache filled before the capture. Its connection is
    `UNRESOLVED`. One from `/etc/hosts`, DNS over TLS or HTTPS, or a resolver
    behind a unix socket is the `resolver` probe's, below, and `UNRESOLVED` where
    that does not run.
  - A resolver that is another process of the target: the answer is that
    process's.
  - The hints of an HTTPS record, and an address past the 1,024 bytes.
  - A CNI that rewrites the address at connect() shows the backend's.

The selftest's `names` case runs a glibc program (`testdata/names.c`) that
resolves and connects as told, by pid and in a cgroup. Each planted address is one
connection, graded by its name and state: one name, two on one address, an alias,
a TTL of 0, one that is over, a mapped and an IPv6 address, one resolved after the
connect, one resolved again right after it, one by a child, none, one from before
the attach, and the first and the last of an answer of 90 addresses. Then two
refused connects, a peer's names, and 300 queries each of a tunnel's zone and a
CDN's.

Last, 64 answers read at once into a ring of one page: a connection before the
loss is `UNRESOLVED`, and one after it is not.

On the arm64 dev host (7.3), 13 of 13. Each rule undone fails its own check:
- the table by address alone: the child's name is its parent's (in the cgroup);
- an answer read after the connect taken: the one resolved too late is resolved;
- a name kept by its latest answer alone: the one resolved again is unresolved;
- no expiry, or no 30s: the name that is over is live, or the TTL of 0 is over;
- the latest of several taken as the name: 127.0.0.63 reads resolved;
- a cut answer not said: its 90th address reads unresolved;
- a lost answer not said: the connection after it reads unresolved;
- a connection from before the attach asked about: unresolved;
- a failed connect that does not wait: no refused connect has a name;
- AAAA answers left out: the IPv6 connection;
- every name new, or the dots counted: the CDN's 300 for 20, the entropy.

A mapped address is unmapped in two places, so `connnames_test.go` holds that one.

The losses are read before the table is said to be complete up to a moment
(`advanceNames`). Read once a second with the snapshot, as they first were, a
connection opened in that second was told to have no name, for good.

The cost (`bench/results/2026-12-24-aarch64-dns-answers-cost.txt`): +0.2 to +0.5µs
a query with an answer, and ptop's 2µs a query become 4 to 5.

### The names no answer on port 53 gave (#217)

A connection was `UNRESOLVED` when its name came from `/etc/hosts`, DNS over TLS
or HTTPS, nscd or systemd-resolved. The program still asked for it by name, and
`resolver` reads that: a second source of the same table (`connNames`), and a
reading of its own (`Resolver`). Pid mode.

- **Two lanes, by uprobe:**
  - `getaddrinfo` of the libc mapped into the target, at its return. glibc and
    musl lay `struct addrinfo` out alike. It reads the name and up to 48 nodes of
    the list. A longer list is said to be cut.
  - Go's `net.(*sysDialer).dialSingle`, past its stack check (below). It has the address it is
    about to connect to and, in the dialer, the name it was asked for. A uretprobe
    on Go code is out (#154), so no lookup function would do.
- **Where Go keeps the dialer's strings moves with `net.Dialer`,** whose size was
  read from ten toolchains, 1.17 to 1.27 (`goNetworkOffset`). A dialer whose
  network does not read as one is counted (`dials.unknown`), never guessed at. A
  Go that passed arguments on the stack is refused.
- **A Go function can begin twice in one call.** It checks its stack first, and
  when the stack has to grow, or the runtime wants the goroutine to stop, it
  calls the runtime and jumps back to its own first instruction. A probe there
  fired again: CI's arm64 counted 4 dials of 3. Under a debugger, with a
  collector that never rests, 200 dials were about 1,600 hits at the entry and
  200 on the instruction after the check. So the probe goes there
  (`goBodyOffset`), where the arguments and the stack are still as they were. A
  start that is not recognised is probed at the entry, and is a gap.
- **`gethostbyname` is not read.** Nor is `getnameinfo`.
- **An address asked for by its number is no lookup** and gives no name. A name
  never ends in a number, so `127.1` is an address too (`hostName`).
- **A short name and the answer that completed it are one name.** A pod asks for
  `web` and port 53 answers `web.shop.svc.cluster.local`. Told apart, every such
  connection would be ambiguous. They are one only when one of the target's own
  search domains makes the difference (`sameLookup`): `a.com` is not `a.com.br`.
  The domains are read from the target's `resolv.conf`, again when it changes.
- **getaddrinfo gives no time to live,** so its names are live for 30s.
- **Nothing is told until every source that runs is read up to the connect.** A
  second name could still be in a ring. `UNRESOLVED` takes both: the probe on port
  53 alone, where the resolver cannot attach, tells it as before.
- **A lane that did not attach is a gap** (`partial`), and a target with neither a
  libc nor a dialer is `unsupported`.
- **A libc is known by its file's name, exactly.** The first version took any
  name holding `musl`, and hooked the program built for it instead of its loader.
  The heap lane used the same rule.
- **The cost** is per lookup: 2.3µs a `getaddrinfo`, 1.6µs an address a Go
  program dials (`bench/results/2026-12-24-aarch64-resolver-cost.txt`).
- **What it cannot say:**
  - A static C program's lookups, and a resolver of its own (c-ares, which is
    Node's `dns.resolve`, or Netty's). Their queries on port 53 are the dns probe's.
  - An address a program resolved and then dialled by its number, in Go. Its
    name is known only if port 53 gave it.
  - A name kept by the program longer than 30s, with no time to live to go by,
    is `EXPIRED`.
  - In cgroup mode there is no such probe, and the names are port 53's.

The selftest's `resolver` case gives a program a hosts file of its own in a mount
namespace, and runs it three times: against glibc, against Alpine's musl, and as a
Go program. It grades each connection's name and state, every name's calls and
failures, the time in the calls against its own clock, a list of 60 addresses, a
ring of one page with 64 lookups at once, 5,000 Go dials while the garbage
collector never rests, a dialer looked for a word away
(`bpf.MislayGoDialerForSelftest`) and a static program.

On the arm64 dev host (7.3), 14 of 14. Each rule undone fails its own check:
- no search domains: `web` is ambiguous; the short name kept: `resolved web`;
- an address by its number taken as a name: 12 lookups for 11, and 127.0.0.86 has
  a name;
- a name resolved after the connect taken: 127.0.0.87;
- a cut list not said, in the program or in ptop: the address past it reads
  `unresolved`;
- what the ring lost, or a dial that could not be read, not counted, or counted
  and not told to the table: the connection after it reads `unresolved`;
- the dialer's place a word off: no name, 6 dials unknown;
- the errors ignored, IPv6 left out, the time not taken: each its own;
- a libc known by a part of its name: the musl program has no probe.
