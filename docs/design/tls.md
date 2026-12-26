# TLS: plaintext classes, handshakes, verification

### What a target's TLS plaintext holds, never the text (#216)

`--tls-classify` counts the personal data and secrets in a target's TLS
plaintext, by class and by destination. It never keeps or ships the text.
It runs #55's libssl probe in another mode (`TLSClassifyCollector`), and
`--tls` and `--tls-bytes` are refused beside it.

- **The text stops in ptop.**
  - Each call copies up to 4,095 bytes (`bpf.TLSClassifyBytes`) onto the
    ring. The collector reads a record in place (`ReadRaw`,
    `ParseTLSHeader`, no copy), classifies it, and zeroes it.
  - Only counts leave. `TLSClassification` has no byte field and two
    strings: the destination and the direction. Three tests hold it: the Go
    type by reflection, the wire schema by protoreflect, and an AST walk
    that fails if the classify path names the payload path's types
    (`TLSPayload`, `decodeTLS`, …).
  - Not erased: the ring's own pages, 8 MiB in the kernel and mapped into
    ptop, keep a record until a later one overwrites it.
- **The classifiers are a hand scanner, versioned** (`classifyPlaintext`,
  `TLSClassifiersVersion`). No regexp and no allocation: 457 MB/s on a
  4,095-byte record (arm64). Each class needs its own evidence:
  - CPF and CNPJ: the check digits (the alphanumeric CNPJ only in its
    formatted shape);
  - card: Luhn, and a network's prefix and length;
  - IBAN: mod 97, and the country's length;
  - phone_br: a valid DDD, and a marker (`+55`, a DDD in parentheses);
  - JWT: a header that decodes with `"alg"`;
  - by their prefixes: AWS AKIA/ASIA, GitHub, Slack, Stripe live, Google
    API, OpenAI and Anthropic keys;
  - also email, PEM private keys and a credential in a URL.
- **How often a class is a guess.** Over 16 MB of realistic background
  (`TestClassifyPrecision`): CPF 2.7 a MB, CNPJ 2.4, card 30, IBAN 0.12,
  every other class 0. Over random values in each shape
  (`TestClassifyShapedNoise`): CPF, CNPJ and IBAN 1%, a Visa-prefixed run of
  16 digits 10%. That is the chance a check digit passes, and a count is
  not proof.
- **The destination is the socket's, read in the program.**
  - `SSL_set_fd` maps the SSL to its fd (`tls_ssl_fd`), and `SSL_free`
    forgets it. A freed SSL's address is reused by the next one, which
    would otherwise inherit its socket. An SSL it was not seen for is found
    by its syscalls (#297, below).
  - Each call reads the fd's socket through the task's fd table, and its
    4-tuple, through CO-RE. So the tls probe now needs the kernel's BTF.
  - The kinds:
    - `remote`: ip:port;
    - `accepted`: a connection on one of the target's listeners, keyed by
      the listener's port. A caller's address is never kept. The listeners
      are read from `/proc/<pid>/net/tcp{,6}` (`listensOn`, #195's rule).
    - `no_fd`: a call that touched no socket, on an SSL with none known;
    - `not_inet`: a unix socket or another family;
    - `overflow`: past 512 rows, one row per direction.
  - `server_name` is not filled: `tlsmeta` (#215) has the names asked for, by
    the same remote.
- **The calls:** `SSL_write`, `SSL_read`, `SSL_write_ex` and `SSL_read_ex`.
  The `_ex` pair is what CPython 3.10+ calls. BoringSSL's `SSL_write_ex`
  calls `SSL_write`, which is skipped inside it, so a call counts once.
  Each is counted at its return, by what it moved. A non-blocking
  `SSL_write` that ended in WANT_WRITE used to count again at every retry.
- **The socket of an SSL opened before the capture (#297).** A service's
  pools are usually older than ptop, so most of its traffic read `no_fd`.
  - `tls_threads` keeps the SSL calls open on each thread, from entry to
    return. At `raw_syscalls/sys_enter`, the first stream socket the thread
    reads or writes inside a call is that call's. So the first call has its
    destination too.
  - Outside a call nothing is learned. A program that sends a memory BIO's
    ciphertext itself does it after `SSL_write` returned, and could be
    sending anything.
  - Only a stream socket counts: a callback can write a log file, or a
    datagram to syslog or statsd, inside the call.
  - `SSL_set_fd`'s fd is trusted over a syscall's. One learned is checked
    again at every call, since `SSL_set_bio` can change it unseen.
  - The calls nest, four deep: a connection through an HTTPS proxy is an SSL
    inside another. A call is matched to its return by the caller's stack
    pointer, and one whose return was missed is dropped when the stack passes
    it. A fifth is counted lost.
  - Without the tracepoint the probe runs `partial`, naming the gap
    (`tracepointGaps`, which `--caps` predicts from). A 32-bit target is
    refused, as io refuses one.
- **The reader is not woken per call.**
  - A record wakes it only past a quarter of the 8 MiB ring
    (`wake_bytes`), at most once a millisecond (`tls_woken`). Otherwise the
    reader reads every 50ms.
  - The payload probe's flag 0 woke a reader that kept up at every call, on
    the target's thread. That cost a 64-byte `SSL_write` +1.6 to +2.6µs.
  - cpuprof's rule (#221), every record past half forcing one, cost a
    4 KiB call +6 to +8µs where the reader could not keep up: it was awake
    already.
  - A record is 4,176 bytes whatever the call's length, so the ring holds
    ~2,000 calls.
- **Nothing is lost silently.** A call the ring has no room for counts in
  `tls_lost`, per CPU and by direction. It rides the reading
  (`lost_write_calls`, …) and the report, which differences it when the
  baseline carried it.
- **The report** differences each destination from its baseline to its
  highest reading. It ranks destinations by values found, then by bytes
  inspected, with the totals by class and `omitted_destinations`.
- **Where it runs:** pid mode, on the stream, the JSONL export, `--for`, the
  TUI's `?` overlay and its `--export` snapshot. `--mcp` and `-- <command>`
  refuse it.
- **What it cannot say:**
  - An SSL on a memory BIO has no destination: Node's, and curl's in some
    builds. Nor has the inner SSL of two.
  - An SSL older than the capture whose first call is served from data
    already read is `no_fd` for that call.
  - A stream socket a callback writes to first, inside the call of an SSL
    whose fd was not seen set, is taken for the connection's.
  - A socket driven by io_uring makes no read or write to learn from.
  - A value split across two calls is in neither. A compressed body, or
    headers HPACK-encoded, hide theirs.
  - Past 4,095 bytes a call is not read; its bytes are counted as skipped.
  - Go and static targets have no libssl.
- **The cost** (`bench/results/2026-12-23-aarch64-tls-classify-cost.txt`):
  - The target pays the uprobe's trap, as under `--tls`: a 64-byte call
    costs 3.2µs against main's 3.2–4.0µs, and 0.5µs bare.
  - The program costs 250–390ns a call against 100–240: the endpoint read
    and the copy.
  - ptop costs 12% of a core at ~310k 64-byte calls a second, where main's
    `--tls` reader costs 120%.
  - Since #297 a 64-byte `SSL_write` costs ~2µs more: a second trap, at its
    return. With tls the only probe, every host syscall pays ~70ns, most of
    it `raw_syscalls` being on at all. Beside the default probes, which have
    it on, nothing above the noise
    (`bench/results/2026-12-24-aarch64-tls-fd-from-syscalls-cost.txt`).
  - One reader classifies ~600 MB/s here. Past that, calls are lost, and
    counted: classified plus lost was the planted count at every size.

The selftest's `tlsclassify` case runs an OpenSSL program
(`testdata/tlsclassify.c`, linked with `-lssl -lcrypto`; no libssl headers
fails the case). It sends plaintext the case wrote to TLS servers in the
selftest, by each path:
- `SSL_set_fd` and `SSL_write`: CPFs and emails, beside decoys shaped like
  them (a CPF a check digit off, a millisecond timestamp, a card failing
  Luhn, a UUID);
- `SSL_write_ex` out and `SSL_read_ex` back: JWTs out, AWS keys in;
- a socket BIO the program made itself: cards, at its remote. Then the same
  SSL, cleared and given another socket: that one's row;
- two connections opened before the attach, one written to and one read from.
  Before each write a BIO callback writes a log file and a UDP socket;
- a memory BIO whose ciphertext the program sends itself after each call:
  `no_fd`, and no row for the socket;
- an SSL inside another: the inner calls `no_fd`, the outer ones exact
  against the program's own count;
- one non-blocking `SSL_write` of 16 MiB, made again until it is through: one
  call;
- one call of 10,000 bytes: emails in the first 4,095, CPFs past them;
- a caller from 127.0.0.25 on the program's listener: `accepted`, by port;
- an SSL freed with its socket open, then a new one at the same address
  writing through a BIO.

It grades every row's calls, bytes and counts exactly, no other row, nothing
lost, and no planted value (nor the caller's address) in the report or in
any reading on the bus. On the arm64 dev host (7.3, OpenSSL 4.1.1), 23 of 23.
Each rule undone fails its own check:
- no socket learned: every connection without a seen `SSL_set_fd` reads
  `no_fd`;
- a call left open past its return: the memory BIO's calls get its socket;
- any socket, or any fd, taken: the UDP socket or the log is the destination;
- a learned fd never checked again: the second socket's emails on the first's
  row;
- no nesting: the inner calls are lost;
- a write counted by what it was given: 6 calls for the one made again;
- no `SSL_free` hook: the successor's 5 phones land on the freed SSL's row;
- no `_ex` hooks: both of B's rows are missing;
- no listener rule: the caller is a `remote` row, and its address is in
  the report;
- skipped bytes not counted: the 5,905 past the cap read 0.


### How a target negotiates TLS (#215)

`tlsmeta` reads each TLS handshake the target makes or answers, and says what
was agreed or how it failed. On by default, in pid, cgroup and tree scope. This is
the first part: whether the target verifies the certificate, and from which call
site, needs the libraries' own functions and is left for later.

- **The wire, not the library.** A TLS connection begins in the clear, whatever
  wrote it: OpenSSL, Go, Java or rustls. The issue proposed uprobes on each
  library's accessors, one table a library and a version. The target's own calls
  on its TCP sockets (`raw_syscalls`) need none.
- **What is copied, and where it stops.** Handshake (22) and alert (21)
  records, and the header of a `change_cipher_spec` (20). A direction ends at the
  first `change_cipher_spec` or application data (23), whose bytes are never read
  past the header. Once both ended, the socket costs one lookup a call.
  - The issue asked for no read of a payload buffer. This reads the socket's
    buffer, and only those records of it.
  - A certificate gives its key's type and size. Its subject, a session id and a
    random are parsed over and never kept.
- **TLS that begins late counts too:** STARTTLS, and a tunnel through a proxy's
  CONNECT. The program looks at 16 calls of a socket before it gives up. One of
  under 5 bytes weighs a 64th: curl reads a proxy's answer a byte at a time.
- **When a handshake is over:**
  - TLS 1.3 at the ServerHello: what follows is encrypted. An alert after it
    is too, so a certificate refused in TLS 1.3 reads `negotiated`.
  - TLS 1.2 and before at the first `change_cipher_spec`. The server's with no
    ServerHelloDone before it is a resumed session.
  - A fatal alert, a close, or 10s with nothing (`unanswered`).
  - `unread`: the records could not be followed. Never a guess.
- **`handshakes` = the rows + `pending` + `untracked`.** A connection first met
  at an encrypted record is `not_seen`. The report's `suites` are over every row,
  before the list is cut, so an absent version was not negotiated.
- **A caller is a listener's port.** Its address is never kept.
- **HTTP in the clear:** nine bytes of a send are compared with the methods in
  the kernel, and none is copied. By remote where it is a public address, and
  one count for the private ones. CONNECT is left out: TLS usually follows it.
- **The names are IANA's registries**, committed as published
  (`internal/tlsparams`, `make tlsparams`), #139's rule. A value nobody assigned
  is its number.
- **A TLS 1.2 signature scheme fixes the hash alone.** A P-384 key signs under
  `ecdsa_secp256r1_sha256` there. `cert_bits` has the key.
- **A copy's length is masked in assembly.** Before 7 or so the verifier lost
  the bound when the compiler moved it to another register. The kernel matrix
  found it: 5.10 to 6.6 loaded nothing.
- **What it cannot say:** DTLS, QUIC, io_uring, and a handshake whose first
  record header is cut across two reads.
- **The cost** (`bench/results/2026-12-25-aarch64-tlsmeta-cost.txt`): 4-8µs a
  handshake, ~40ns a read or write beside the default probes.

The selftest's `tlsmeta` case runs an OpenSSL program (`testdata/tlsmeta.c`) and
a Go one against `crypto/tls` servers in the selftest. What each row must say is
what the server's own library says of the connection. It plants TLS 1.0, 1.2 and
1.3, RSA and ECDSA certificates, resumed sessions, an alert each way, a close, no
answer, STARTTLS, a proxy, each form of call, a peek, callers on the program's
listener, a connection older than the capture, and HTTP to a public and a private
address. A second tracer keeps what the kernel copied. No other row may be
there, and no secret, subject or caller's address in the reports.

On the arm64 dev host (7.3), 23 of 23. Each rule undone fails its own check:
- the filter's answer ignored: this process's side of every handshake;
- application data not told by its type, or a `change_cipher_spec` not the end:
  the second tracer holds it;
- a short look weighing a whole one: STARTTLS and the proxy are missing;
- a peek read as a read: `unread`; one buffer a call: 4 of 6 raw ones missing;
- a peer's close, a connection met late, or the ring's losses not said;
- a resumed session not told; an alert given to the wrong side; the name's case
  kept; a private address listed; a caller's address kept; a second request on
  one connection counted.

### Whether a client verifies the certificate (#215)

A client that takes any certificate sends what a careful one sends. `tlsverify`
reads it from the library, as each handshake begins, and names the function that
began the ones that take anything. Pid mode, beside `tlsmeta`.

- **At the handshake, not where it was set.** A service sets its context at its
  start, long before ptop attaches. So the site is where the connection is made,
  not where `SSL_CTX_set_verify` was called.
- **OpenSSL's field is found in its own code** (`internal/bpf/openssl.go`). The
  verify mode is at 0x560 of an SSL in 1.1.1, 0x968 in 3.0, 0x950 in 3.5 and
  0x9a0 in 4.1. `SSL_get_verify_mode` is a load of it, so its machine code says
  where. Ten builds are in the test, and BoringSSL's accessor is refused. An
  accessor that is not a load is a gap, never a guess.
- **Go's is in the Conn's Config,** at a place that moved in 1.21 with QUIC's
  field. An ENTRY uprobe on `clientHandshake` (#154).
- **`tlsmeta` finds the socket.** The library's call notes what it was told by its
  thread, or its goroutine, and the ClientHello's send takes it
  (`tlsverify.bpf.h`). A goroutine can wake on another thread before it writes.
  - A handshake through a memory BIO has no socket on its thread. It is reported
    at its end, with no remote, and its ClientHello is `not_read`.
- **`handshakes` = the rows with a remote + `not_read` + `pending` +
  `untracked`.** One made by a library nobody watches is in `not_read`, so
  "0 unchecked" can be read against what was seen.
- **They count from the attach** (`tlsVerifyAgg.from`). The ring still holds
  ClientHellos of before it, and a Python client that dialled 100 times a second
  read 1 to 5 of those as `not_read`.
- **A callback counts only with `SSL_VERIFY_PEER`.** Without it the library goes on
  whatever the callback answers. CPython 3.12 has one on every context, and
  `CERT_NONE` read as a program that checks by itself.
- **No verdict.** nginx sets `SSL_VERIFY_NONE`, asks `SSL_get_verify_result` and
  refuses by it. `curl -k` asks and goes on. `result_read` says it was asked.
- **What it cannot say:**
  - A handshake `SSL_write` or `SSL_read` begins by itself, after
    `SSL_set_connect_state`, does not go through `SSL_do_handshake`: Node's. An
    OpenSSL in a static binary, BoringSSL, rustls, Java. All `not_read`.
  - A libssl loaded after the attach.
  - Whether the host's name is compared, and
    `SSL_CTX_set_cert_verify_callback`.
  - `net/http` shakes hands on a goroutine of its own, which has no frame of the
    application's: such a site has a stack and no `call_site`.
- **The cost** (`bench/results/2026-12-25-aarch64-tlsverify-cost.txt`): ~4µs an
  OpenSSL handshake.

The selftest's `tlsverify` case runs an OpenSSL program (`testdata/tlsverify.c`)
and a Go one against TLS servers in the selftest. It plants, each a count of its
own: any certificate taken, from two functions and with the verdict asked, a
verified one, a refused one, a callback, a non-blocking handshake in turns, one
through memory, one that `SSL_write` begins, and callers of the program's own
listener by both ways. In Go: the same with `InsecureSkipVerify`,
`VerifyConnection` and `VerifyPeerCertificate`, and `net/http`.

On the arm64 dev host (7.3), 15 of 15. Each rule undone fails its own check:
- a server's handshakes taken: rows nobody made;
- the end of a call not noted: what `SSL_write` begins is given the last call's;
- a call made again taken for a new handshake: the one through memory has no
  site;
- a callback counted without `SSL_VERIFY_PEER`: a program that takes anything
  reads as checking by itself;
- the verdict asked twice counted twice;
- a freed SSL not forgotten: the next one at its address is not read;
- one through memory not reported, or one with a socket reported twice;
- the mode, `InsecureSkipVerify` or a callback ignored;
- a goroutine told by its thread: no Go handshake is read;
- the TLS library's own frames kept: `crypto/tls` is the site;
- one with no library never given up on: 12 pending.
