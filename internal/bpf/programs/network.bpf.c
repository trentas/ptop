// SPDX-License-Identifier: GPL-2.0
//
// network.bpf.c — the target's TCP connections: who it talks to, how much
// moves, how long the handshake took, and what went wrong.
//
//   tracepoint sock:inet_sock_set_state → every state transition
//   tracepoint sock:sock_send_length    → Tx bytes (6.4+)
//   tracepoint sock:sock_recv_length    → Rx bytes (6.4+)
//   kprobe     tcp_sendmsg              → Tx bytes, kernels without those tracepoints
//   kprobe     tcp_cleanup_rbuf         → Rx bytes, kernels without those tracepoints
//   tp_btf     tcp:tcp_retransmit_skb   → retransmit / timeout backoff (#56, #210)
//   tp_btf     tcp:tcp_send_reset       → a reset the target's socket sent, and why (#236)
//   tp_btf     tcp:tcp_retransmit_synack → a handshake the target's listener had to repeat (#236)
//   kprobe     tcp_conn_request, tcp_v{4,6}_syn_recv_sock → a full accept queue (#236)
//   kprobe     tcp_v{4,6}_send_reset    → a connect to a port nobody listens on (#236)
//
// OWNERSHIP IS DECIDED BY EVIDENCE, NEVER BY `current` IN SOFTIRQ (#135)
//
// Most TCP transitions do not run in the owner's context. The handshake
// completing, a FIN or an RST arriving, the final ACK: all of it is packet
// processing, in softirq, where `current` is whatever task the interrupt
// happened to land on. Filtering those on the target's pid was wrong in both
// directions, and both were measured:
//
//   - The target's own transitions were dropped. Against a peer that is not on
//     loopback, SYN_SENT → ESTABLISHED arrived in the target's context 0 times
//     out of 24, and CLOSE 5 times out of 24 — so a connection never reached
//     ESTABLISHED and almost never reached CLOSE, which is the only state
//     userspace prunes on (#133).
//   - Other processes' transitions were admitted. On loopback the softirq runs
//     in the SENDER's context, so the FIN of the target's own close() moved
//     the PEER's socket — another process's — to CLOSE_WAIT inside the
//     target's context; and a busy target is whoever the NIC interrupt lands
//     on. A target that owned no socket at all was credited with 1,582
//     connections in fifteen seconds.
//
// So a socket becomes the target's only on evidence that it is:
//
//   1. the target called connect() on it — SYN_SENT is set inside the syscall,
//      in the caller's context, so there `current` IS the evidence;
//   2. the target sent or received on it — the byte probes run in the context
//      of the task doing the I/O;
//   3. its 4-tuple names a row already proven to be the target's — which is
//      what the userspace seed is: it reads /proc/<pid>/fd (#142);
//   4. the target listen()ed on it or closed it — LISTEN, FIN_WAIT1 and
//      LAST_ACK are set only by the owner's own syscalls.
//
// Once a socket is owned (sock_to_key), every transition follows it, in any
// context. That is what brings back ESTABLISHED (the handshake RTT) and CLOSE
// (the prune).
//
// WHO OPENED IT (#195)
//
// A row says who opened its connection, when this program saw the open:
// NET_F_CONNECTED for an active open, a dependency of the target's, and
// NET_F_ACCEPTED for a passive one, a caller. Byte volume cannot answer that:
// a client downloading reads as inbound, and the ratio moves.
//
//   - Connected is evidence 1: the socket is in `connecting`.
//   - Accepted is the handshake of a passive open completing, SYN_RECV →
//     ESTABLISHED. That runs in softirq, so it proves no owner, and the program
//     notes it for every socket on the host (`passive_open`). The note becomes
//     the row's flag when the target owns the socket, which for an accepted
//     one is its first read, write or close. A simultaneous open also passes
//     through SYN_RECV, but its socket was connect()ed and is in `connecting`,
//     which is checked first.
//
// A row with neither flag is unknown, and the collector says so: a socket
// adopted by its bytes may be one the target connected before the capture, or
// one another process handed it.
//
// The first version hooked accept(2) instead, with a kretprobe on
// inet_csk_accept(), which returns the socket in the accepting task's own
// context. It fired for every accept on the host, and on arm64 a loopback
// accept loop fell from ~110k accepts a second to ~79k with it, against the
// same build without it, while the program's own run time was 166ns a hit.
// The tracepoint already runs for every transition, and the note is one map
// update per passive open.
//
// NO KEY AT SYN_SENT
//
// tcp_v4_connect() sets SYN_SENT BEFORE inet_hash_connect() picks the source
// port, so the tracepoint reports sport=0 there (measured, every connect).
// Keying on it made every connection to one peer share a key: one immortal
// SYN_SENT row absorbed all of their bytes, and the handshake RTT was never
// computed at all, because ESTABLISHED carries the real port and therefore a
// different key. SYN_SENT now only notes the socket in `connecting`; its row
// is keyed when it leaves SYN_SENT, by which time the port exists.
//
// The tracepoint keys from its own fields. The probes that are handed only a
// socket pointer read the same identity out of sk->__sk_common (CO-RE) — the
// fields /proc/net/tcp prints, so a seeded key and an adopted one match byte
// for byte. That read needs the kernel's BTF (/sys/kernel/btf/vmlinux); the
// loader says so by name when it is missing.
//
// BYTES
//
// The sock_{send,recv}_length tracepoints (6.4+) fire in sock_{send,recv}msg
// with the exact count. The kprobes before them hang on functions the compiler
// may inline: measured on a 7.2 kernel, tcp_recvmsg's final tcp_cleanup_rbuf()
// call is inlined and the kprobe saw copied <= 0 only, so Rx was zero for every
// connection. A tracepoint cannot be inlined away. The kprobes remain as the
// lane for kernels that predate it, and a probe that runs on them is reported
// `partial` (#210): nothing on a host without the kernel's DWARF can prove
// that no call site was inlined.
//
// NET ERRORS (#56, #236)
//
// A connection's failure is read where it ends: the transition to CLOSE, from
// inet_sock_set_state, the tracepoint every row already rides. The kernel
// writes why into sk->sk_err before tcp_done() moves the socket there
// (tcp_reset, tcp_write_err, tcp_v4_err, tcp_abort, on every kernel since
// 5.8), so the errno names the failure the way connect() or read() would:
//
//   ECONNREFUSED                          refused (an RST, or ICMP port unreachable)
//   ECONNRESET, EPIPE                     reset received
//   ETIMEDOUT                             timeout: the SYNs, the data or the keep-alives went unanswered
//   ENETUNREACH, EHOSTUNREACH, EHOSTDOWN,
//   ENONET                                unreachable (ICMP, or a soft error the timeout reported)
//   0, leaving SYN_SENT                   abandoned: the target closed it while it was connecting
//   0, from any other state               an orderly close, not a failure
//   anything else                         error, with the errno
//
// Refusals and resets were counted at tcp:tcp_receive_reset until #236. That
// event fires in the same call, just before, and only for an RST: a refusal by
// ICMP, a timeout and an abandoned connect never reached it, and a kernel
// without the event counted none of the four.
//
// A reset carries how long the connection had been quiet. A device in the path
// with an idle timeout shorter than a client's pool keep-alive forgets the flow
// and answers the next send with an RST, so the reset follows a send by about
// one round trip, and what matters is the silence BEFORE that send. Each row
// keeps when a byte last moved either way, and, for a send nothing has answered
// yet, the silence it ended. A reset within NET_AFTER_SEND_NS of such a send is
// "after send", and that silence goes into the peer's reset histogram. An idle
// send that a received byte answers goes into the peer's answered histogram,
// from one second up: without that denominator nobody can tell "connections
// idle for 60s die" from "most connections idle for 60s". Neither infers a
// timeout or names a device.
//
// A reset the target's socket SENT is tcp:tcp_send_reset, with the kernel's
// reason where the event carries it (6.10+). The reason describes the sender:
// a reset from the peer or a device in the path arrives without one. A socket
// closed with unread data sends its reset after it moved to CLOSE, when its
// local port is already released, so a closed socket's identity is kept in
// closed_sock for that call.
//
// A handshake the target's listener had to repeat is
// tcp:tcp_retransmit_synack, once per retransmitted SYN-ACK, with the
// request's own count. It is a slow or incomplete passive open, not proof of a
// failed one: the client's ACK may still arrive. The listener is the target's
// when the target listen()ed on it while watched, or when its endpoint, in its
// network namespace, is one the collector found in the target's fds.
//
// tcp_retransmit_skb fires per retransmitted skb, with the conn's running
// count. It and the two events above are BTF-typed (tp_btf): the arguments come
// from the event's own prototype (btf_trace_<event>), which the loader checks
// against what each program reads before it loads them (attachcheck.go), and an
// event the kernel does not have is left out of the load instead of failing
// the probe. Where tcp_retransmit_skb carries the retransmit's result as a third
// argument (`err`, in 7.3's), only a successful one is counted, which is what
// the event fired for before it had the argument: the loader sets
// retransmit_has_err from the prototype. send_reset_has_reason is set the same
// way.
//
// PEER HEALTH (#229)
//
// Each peer the target opens connections to has a record, counted where the
// connections open and close, so a connection that lived between two readings
// is in it like any other: how many opened and how long each took, how long
// each lived, what it carried and how many requests it sent (a request is a
// burst of sends, which a received byte ends), and the round trip on the path
// while they were in use. The round trip is the kernel's own estimate
// (tcp_sock.srtt_us), read at a send or a receive the byte lane already
// catches, at most once every NET_RTT_EVERY_NS per connection, and at the
// close: no probe on the packet path. A connection the target accepted is a
// caller, not a peer: it counts in accept_ports, by local port, and nowhere
// here. A connection older than the capture whose open nobody saw has its
// round trip counted in a record of its own (origin unknown), unless its local
// endpoint is one of the target's listeners, which makes it accepted, as the
// collector's rule for its row says (#195).
//
// WHAT NEVER REACHED ACCEPT (#236)
//
// Three ways a caller fails with no call of the target's to see it, counted by
// local port beside the connections it did accept (accept_ports, no_listener):
//
//   - its listener's accept queue was full, and the kernel dropped the SYN or
//     the handshake's last ACK. The kernel's own test (sk_acceptq_is_full) is
//     made again at the entry of the functions that make it, as node mode does;
//   - the handshake was late: its SYN-ACK was repeated. Counted at the first
//     repeat, so once an attempt, and again when it completes after all: what
//     is late and never completed is the incomplete ones;
//   - nobody listened on the port. No socket exists, so nothing says the
//     connect was for the target: it is counted for the network namespaces the
//     target is in, with whether the target has listened on that port.
//
// All of it is softirq or a timer, so the listener is the target's by the same
// evidence as a repeated SYN-ACK's.
//
// WHICH SIDE STOPPED READING (#229)
//
// A peer that stops reading fills its receive buffer and its window closes:
// the target's data waits. The kernel times that itself, per socket: the
// chronograph tcp_info reports as rwnd_limited (tcp_chrono_start() in
// tcp_write_xmit, whenever the peer's window is what holds a send back). Its
// closed intervals sit in tcp_sock.chrono_stat, the open one runs from
// chrono_start while chrono_type says so, all in jiffies. It is read with the
// round trip, at the same samples, and its growth goes into the connection's
// row and its peer's record. A connection whose open was seen counts from 0;
// an older one from its first sample, so a wait before the capture is not
// counted. Ticks, not time: CONFIG_HZ is no constant a program can read, and
// the collector converts with the tick it measures (each sample keeps the
// jiffies and the clock it was taken at).
//
// The target stopping reading is the other side's chronograph, which only the
// peer's kernel keeps. So net_sock, an iterator over the target's fds, reads
// each TCP socket's windows and queues when the collector reads the map: what
// the target's receive window still lets the peer send, the window the peer
// last offered, the bytes unread and unsent, and the stamps that date a full
// window (the last data received, which filled it) and the current wait on the
// peer's (chrono_start). Linked to the target (6.1+, pid mode); without that
// the fields are absent, never zero.

#include <linux/bpf.h>
#include <linux/ptrace.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include "target.bpf.h"
#include "refused.bpf.h"

char LICENSE[] SEC("license") = "GPL";

#define AF_INET  2
#define AF_INET6 10

#define IPPROTO_TCP 6

#define MSG_PEEK 2

#define TCP_ESTABLISHED 1
#define TCP_SYN_SENT    2
#define TCP_SYN_RECV    3
#define TCP_FIN_WAIT1   4
#define TCP_CLOSE       7
#define TCP_CLOSE_WAIT  8
#define TCP_LAST_ACK    9
#define TCP_LISTEN      10

// Histograms of peer_health. A time's bucket i counts [2^i, 2^(i+1)) µs,
// bucket 0 also those under 1 µs, and the last everything longer: the
// RunqLatency layout. A count's (bytes, requests) bucket 0 counts 0 and bucket
// b >= 1 counts [2^(b-1), 2^b), the last open-ended.
#define NET_HIST_BUCKETS 32
// A connection's round trip is sampled at most this often at its sends and
// receives, so a busy connection does not outweigh a quiet one.
#define NET_RTT_EVERY_NS 100000000ULL
// The record a peer's sample goes in: health_key.origin.
#define NET_PEER_UNKNOWN   0 // the open was not seen: older than the capture
#define NET_PEER_CONNECTED 1 // the target connect()ed it
#define NET_PEER_NONE      (-1) // accepted: a caller, in no peer's record

// The errnos sk_err holds at a close (asm-generic, so the same on x86_64 and
// arm64).
#define EPIPE        32
#define ENONET       64
#define ENETUNREACH  101
#define ECONNRESET   104
#define ETIMEDOUT    110
#define ECONNREFUSED 111
#define EHOSTDOWN    112
#define EHOSTUNREACH 113

// The slice of struct sock this program reads, relocated against the running
// kernel's BTF (CO-RE). Field names are what is matched, so the layout here is
// irrelevant; the ___ptop suffix keeps the names from clashing with any header.
struct in6_addr___ptop {
    __u8 b[16];
};

struct ns_common___ptop {
    unsigned int inum;
} __attribute__((preserve_access_index));

struct net___ptop {
    struct ns_common___ptop ns;
} __attribute__((preserve_access_index));

// possible_net_t is a typedef of an anonymous struct; CO-RE matches the member
// by name and the struct by kind.
struct possible_net_t___ptop {
    struct net___ptop *net;
} __attribute__((preserve_access_index));

struct sock_common___ptop {
    __be32 skc_daddr;
    __be32 skc_rcv_saddr;
    __be16 skc_dport;
    __u16 skc_num;
    unsigned short skc_family;
    volatile unsigned char skc_state;
    struct possible_net_t___ptop skc_net;
    struct in6_addr___ptop skc_v6_daddr;
    struct in6_addr___ptop skc_v6_rcv_saddr;
} __attribute__((preserve_access_index));

// sk_type and sk_protocol were bitfields before 5.6: read through the
// bitfield relocations, which take a plain field too.
struct sock___ptop {
    struct sock_common___ptop __sk_common;
    int sk_err;
    __u16 sk_type;
    __u16 sk_protocol;
    __u32 sk_ack_backlog;     // a listener's connections nobody accepted yet
    __u32 sk_max_ack_backlog; // and how many it takes
    int sk_wmem_queued;       // the memory of what is queued to send (#249)
} __attribute__((preserve_access_index));

// The tail of what the user has written into a TCP socket (#236), the kernel's
// smoothed round trip, in µs shifted left by 3, and the windows, queues and
// chronograph (#229). chrono_type was a 2-bit field before 6.11: read through
// the bitfield relocations, which take a plain field too.
struct tcp_sock___ptop {
    __u32 write_seq;
    __u32 srtt_us;
    __u8 chrono_type;
    __u32 chrono_start;
    __u32 chrono_stat[3];
    __u32 rcv_nxt;
    __u32 copied_seq;
    __u32 rcv_wup;
    __u32 rcv_wnd;
    __u32 snd_wnd;
    __u32 snd_nxt;
} __attribute__((preserve_access_index));

// icsk_ack is an anonymous struct: CO-RE matches it by the member's name.
struct inet_connection_sock___ptop {
    struct {
        __u32 lrcvtime;
    } icsk_ack;
} __attribute__((preserve_access_index));

static __always_inline __u32 write_seq_of(const void *sk)
{
    return BPF_CORE_READ((const struct tcp_sock___ptop *)sk, write_seq);
}

// A passive open's request: its __req_common holds the 4-tuple as a full
// socket's __sk_common does, from the listener's side.
struct request_sock___ptop {
    struct sock_common___ptop __req_common;
    __u8 num_retrans;
} __attribute__((preserve_access_index));

struct inet_request_sock___ptop {
    __u16 acked : 1; // the client's ACK came, and made no connection
} __attribute__((preserve_access_index));

struct sk_buff___proto {
    __u16 protocol;
} __attribute__((preserve_access_index));

// Layout of the sock:inet_sock_set_state tracepoint — stable since 4.16.
// kernel emits sport/dport already in host-order (ntohs), addrs in network order.
struct sock_set_state_args {
    unsigned long long _pad;
    const void *skaddr;
    int oldstate;
    int newstate;
    __u16 sport;
    __u16 dport;
    __u16 family;
    __u16 protocol;
    __u8  saddr[4];
    __u8  daddr[4];
    __u8  saddr_v6[16];
    __u8  daddr_v6[16];
};

// Layout of sock:sock_send_length / sock:sock_recv_length (6.4+, one event
// class, unchanged since it was added).
struct sock_length_args {
    unsigned long long _pad;
    const void *sk;
    __u16 family;
    __u16 protocol;
    int ret;
    int flags;
};

// net_key: 4-tuple + family, as the socket holds it: addresses in network
// order (the first 4 bytes for IPv4, the rest zero), ports in host order.
// Fixed layout (40 bytes) matching NetConnKey in internal/bpf/network.go.
struct net_key {
    __u8  daddr[16];
    __u8  saddr[16];
    __u16 dport;
    __u16 sport;
    __u16 family;
    __u16 _pad;
};

// Flags on a net_val — must match netFlag* in internal/bpf/network.go.
#define NET_F_RTT       1 // rtt_ns is a measurement: this program saw the handshake
#define NET_F_CONNECTED 2 // an active open: the target connect()ed it (evidence 1)
#define NET_F_ACCEPTED  4 // a passive open: it is a listener's child, see passive_open
#define NET_F_ORIGIN    (NET_F_CONNECTED | NET_F_ACCEPTED)
#define NET_F_SAMPLED   8  // #229: a sample was taken: rwnd_seen is a baseline
#define NET_F_SRTT      16 // #229: srtt_us holds a reading

// tcp_sock.chrono_type: the kernel's tcp_chrono, RWND_LIMITED while the peer's
// receive window holds a send back.
#define TCP_CHRONO_RWND_LIMITED 2

struct net_val {
    __u64 first_seen_ns;
    __u64 last_seen_ns;
    __u64 syn_sent_ns;
    __u64 established_ns; // when this program saw it established; 0 unknown
    __u64 rtt_ns;
    __u64 tx_bytes;
    __u64 rx_bytes;
    __u32 state;
    __u32 retransmits; // #56 — running retransmit count for this conn
    __u32 flags;       // NET_F_*
    // #236: the socket's write_seq after the last send this program recorded
    // (0: unknown). A reset that finds the socket past it came while a send
    // was in flight that the byte tracepoint, which fires when the send
    // returns, has not recorded yet: see closed().
    __u32 tx_seq;
    // #236: when a byte last moved, either way; 0 when none has since the
    // attach.
    __u64 last_io_ns;
    // The first send no received byte has answered yet, and the silence it
    // ended (NET_NS_UNKNOWN when the silence began before anything this
    // program saw). 0: no send is unanswered.
    __u64 unanswered_ns;
    __u64 send_gap_ns;
    __u64 last_tx_ns;
    // #229: when the socket was last sampled (the clock, and the jiffies,
    // whose pair the collector measures a tick by), the round trip it read
    // (µs, NET_F_SRTT), and the bursts of sends: a send nothing has answered
    // yet begins one.
    __u64 sample_ns;
    __u64 sample_j;
    __u32 srtt_us;
    __u32 bursts;
    // #229: the socket's rwnd chronograph at the last sample (jiffies), and
    // its growth since the capture: the time the target's data waited on the
    // peer's window.
    __u32 rwnd_seen;
    __u32 rwnd_j;
    // #217: the process that called connect(); 0 when this program did not see
    // the call.
    __u32 tgid;
    // #249: what the socket held back at the target's last send, or at a
    // retransmit since: the bytes written and not sent, tcp_info's
    // notsent_bytes, and the memory queued to send. backlog_ns: when it was
    // read; 0 never.
    __u32 notsent;
    __u64 backlog_ns;
    __u32 wmem_queued;
    __u32 _pad;
};

// Net error kinds — must match NetErr* in internal/bpf/network.go and
// netErrKind* in pkg/collector/network_error.go.
#define NET_ERR_REFUSED           0 // ECONNREFUSED: an RST or ICMP port unreachable to the SYN
#define NET_ERR_RESET             1 // ECONNRESET/EPIPE: an RST received after the handshake
#define NET_ERR_RETRANSMIT        2 // an skb was retransmitted
#define NET_ERR_TIMEOUT           3 // ETIMEDOUT: the kernel gave up retransmitting
#define NET_ERR_UNREACHABLE       4 // an ICMP net/host unreachable ended it
#define NET_ERR_ABANDONED         5 // the target closed it while it was connecting
#define NET_ERR_ERROR             6 // another errno ended it (err says which)
#define NET_ERR_RESET_SENT        7 // the target's socket sent an RST (reason says why)
#define NET_ERR_SYNACK_RETRANSMIT 8 // the target's listener repeated a SYN-ACK

// Flags on a net_error_event — must match NetEv* in internal/bpf/network.go.
#define NET_EV_HANDSHAKE  1 // the connection never established
#define NET_EV_AFTER_SEND 2 // within NET_AFTER_SEND_NS of a send nothing answered

// NET_NS_UNKNOWN: a duration this program has no start for.
#define NET_NS_UNKNOWN (~0ULL)
// NET_REASON_UNSUPPORTED: the kernel's tcp_send_reset carries no reason (< 6.10).
#define NET_REASON_UNSUPPORTED 0xffffffffU
// A reset within this of an unanswered send answered that send.
#define NET_AFTER_SEND_NS 1000000000ULL
// An answered send counts in the histogram from this much silence up.
#define NET_IDLE_FLOOR_NS 1000000000ULL
// Buckets of a peer's idle histograms: 0 is under 1s, b >= 1 is
// [2^(b-1), 2^b) seconds, and the last is open-ended.
#define NET_IDLE_BUCKETS 16

// net_error_event is published to user-space via the net_error_events ring
// buffer. Fixed layout (96 bytes), read with binary.LittleEndian on the Go
// side — keep in sync with NetErrorRecord in internal/bpf/network.go.
struct net_error_event {
    __u64 ts_ns;
    struct net_key key;   // 5-tuple, to correlate with a connection (40 bytes)
    __u32 kind;           // NET_ERR_*
    __u32 retransmits;    // running retransmit count
    __u64 detail_ns;      // since the SYN (handshake), or since established; 0 unknown
    __u64 idle_ns;        // since a byte last moved either way; NET_NS_UNKNOWN
    __u64 send_gap_ns;    // the silence an unanswered send ended; NET_NS_UNKNOWN
    __s32 err;            // sk_err at the close, a positive errno; 0 none
    __u32 reason;         // tcp_send_reset's reason; NET_REASON_UNSUPPORTED
    __u32 flags;          // NET_EV_*
    // #217: the process that called connect(), and when; 0 when this program
    // did not see the call.
    __u32 tgid;
    __u64 syn_ns;
};

// A peer, for its idle histograms: the remote address alone. A server's
// clients come from ephemeral ports, so a port would make every connection a
// peer of its own.
struct peer_key {
    __u8  addr[16];
    __u16 family;
    __u16 _pad;
};

// peer_idle: for each peer, the silence before each unanswered send that a
// reset answered, and before each send (from NET_IDLE_FLOOR_NS up) that a
// received byte answered. Cumulative; the collector differences readings.
struct peer_idle {
    __u64 reset[NET_IDLE_BUCKETS];
    __u64 ok[NET_IDLE_BUCKETS];
};

// A peer's health record (#229): the remote address, and whether the target
// was seen to open the connections it counts (NET_PEER_*).
struct health_key {
    __u8  addr[16];
    __u16 family;
    __u8  origin;
    __u8  _pad;
};

// peer_health: one peer's connections, cumulative since the attach (#229).
// connect: each handshake the target completed, by its length. lifetime,
// bytes and requests: each connection it opened, at its close. rtt: the
// kernel's smoothed round trip, sampled (see the header). An unknown-origin
// record has rtt alone: nothing saw those connections open.
struct peer_health {
    __u64 opened;
    __u64 connect_sum_ns;
    __u64 closed;
    __u64 rtt_samples;
    __u64 rtt_sum_us;
    // The time the target's data waited on the peer's window (jiffies), and
    // the connections it opened that waited at all, counted at their close.
    __u64 rwnd_j;
    __u64 rwnd_conns;
    __u64 connect[NET_HIST_BUCKETS];
    __u64 rtt[NET_HIST_BUCKETS];
    __u64 lifetime[NET_HIST_BUCKETS];
    __u64 bytes[NET_HIST_BUCKETS];
    __u64 requests[NET_HIST_BUCKETS];
};

// A listening endpoint, in its network namespace, as /proc/<pid>/net/tcp{,6}
// shows it: the address the listener is bound to (0 for a wildcard) and its
// port. The namespace keeps another pod's listener on the same port out.
struct listen_key {
    __u32 netns;
    __u16 family;
    __u16 port;
    __u8  addr[16];
};

// passive_open's note: the 4-tuple, and when the handshake completed.
struct passive_note {
    struct net_key key;
    __u64 established_ns;
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, struct target_filter);
    __uint(max_entries, 1);
} net_target_pid SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, struct net_key);
    __type(value, struct net_val);
    __uint(max_entries, 4096);
} net_conn_map SEC(".maps");

// sock_to_key: the sockets the target is proven to own, kernel sock pointer →
// 4-tuple. Membership IS ownership: every probe that cannot trust `current`
// filters on it. LRU so that an entry orphaned by a race (an adoption landing
// just after the socket's CLOSE) is eventually evicted instead of standing in
// for whatever socket reuses the address; a live entry evicted under pressure
// is re-adopted by tuple on its socket's next event.
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, __u64);
    __type(value, struct net_key);
    __uint(max_entries, 4096);
} sock_to_key SEC(".maps");

// connecting: sockets the target has called connect() on, sock pointer →
// SYN_SENT timestamp and the process that called it. Held until the socket has
// a source port and leaves SYN_SENT, which is when it gets a row; the
// timestamp becomes its handshake RTT.
struct connect_note {
    __u64 ts;
    __u32 tgid;
    __u32 _pad;
};
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, __u64);
    __type(value, struct connect_note);
    __uint(max_entries, 4096);
} connecting SEC(".maps");

// passive_open: sockets whose passive open was seen to complete (SYN_RECV →
// ESTABLISHED), sock pointer → the 4-tuple at that moment (#195). Written for
// every socket on the host, since the transition runs in softirq and proves
// no owner; read and deleted by own_sock when the target owns one. The tuple
// is checked there too, so a note left by a socket that died unowned cannot
// name a later socket at the same address.
//
// LRU: the notes of other processes' connections are never consumed and must
// age out. A note lives through about max_entries passive opens on the host.
// One the target owns later than that loses its origin: unknown, not wrong.
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, __u64);
    __type(value, struct passive_note);
    __uint(max_entries, 16384);
} passive_open SEC(".maps");

// closed_sock: a socket the target owned, from its CLOSE, sock pointer → its
// 4-tuple (#236). A socket closed with unread data, or with SO_LINGER 0, sends
// its reset after it moved to CLOSE, when sock_to_key has let it go and its
// local port is already released. The remote is checked against the socket's
// own, so a pointer reused by another socket does not inherit the entry. LRU:
// nothing deletes an entry but its age.
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, __u64);
    __type(value, struct net_key);
    __uint(max_entries, 1024);
} closed_sock SEC(".maps");

// listen_eps: the target's listening endpoints (#236). The kernel adds one
// when the target listen()s, and removes it when that listener closes. The
// collector adds the ones it finds in the target's fds, which were listening
// before the capture, and removes them when they are gone.
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, struct listen_key);
    __type(value, __u8);
    __uint(max_entries, 256);
} listen_eps SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, struct peer_key);
    __type(value, struct peer_idle);
    __uint(max_entries, 1024);
} peer_idle SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, struct health_key);
    __type(value, struct peer_health);
    __uint(max_entries, 1024);
} peer_health SEC(".maps");

// accept_ports: what came to each of the target's listening ports, cumulative.
// accepted: the connections it accepted (#229), counted when the program learns
// a socket was accepted, which is when the target first touches it. The rest is
// what it never got to accept (#236): packets the full queue dropped, by which
// one, and handshakes whose SYN-ACK was repeated, how many of those had the
// client's ACK by then, and how many completed after.
struct port_in {
    __u64 accepted;
    __u64 full_syn;
    __u64 full_ack;
    __u64 late;
    __u64 late_answered;
    __u64 late_completed;
};
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, __u32);
    __type(value, struct port_in);
    __uint(max_entries, 256);
} accept_ports SEC(".maps");

// no_listener: connects to a port nobody listened on, in the target's network
// namespaces, cumulative (#236). listened: the target had listened on it.
struct refused_key {
    __u16 port;
    __u8  client; // FROM_*
    __u8  listened;
};
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, struct refused_key);
    __type(value, __u64);
    __uint(max_entries, 1024);
} no_listener SEC(".maps");

// net_netns: the network namespaces the target is in, by inode. The collector
// adds its process's, and the program those of the sockets it connects or
// listens on: a cgroup has no one process to ask.
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, __u32);
    __type(value, __u8);
    __uint(max_entries, 64);
} net_netns SEC(".maps");

// listened: the ports the target has listened on since the capture began, those
// it no longer does included. LRU: a flag, not a count.
struct netns_port {
    __u32 netns;
    __u32 port;
};
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, struct netns_port);
    __type(value, __u8);
    __uint(max_entries, 1024);
} listened SEC(".maps");

// The machine's own addresses, for where a refused client is.
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16384);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct addr);
    __type(value, __u8);
} machine_addrs SEC(".maps");
volatile __u32 addrs_known;   // machine_addrs has all of them
volatile __u32 machine_netns; // the inode

// net_stats counts what this program could not record (#133).
//
// net_conn_map is a fixed-size HASH, and a full one refuses an insert with
// -E2BIG. The return used to be discarded, so a saturated map meant new
// connections silently ceased to exist: no row, and no bytes either, since
// add_bytes needs the entry. Measured, the map filled in twelve seconds under
// short-lived connections.
//
// Userspace now prunes closed entries so it should not fill at all. This
// counter is what makes that claim checkable rather than assumed — and if the
// pruning is ever outrun, an axis that says how much it missed beats one that
// goes quietly blind (#112).
struct net_stats {
    __u64 conn_insert_failed;
    __u64 peer_idle_full; // #236: idle samples of a peer peer_idle had no room for
    __u64 peer_health_full; // #229: samples of a peer peer_health had no room for
    __u64 accept_ports_full; // #229: accepts of a port accept_ports had no room for
    __u64 inbound_full;      // #236: the same, of what never reached accept
    __u64 no_listener_full;  // #236: refused connects no_listener had no room for
};

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, __u32);
    __type(value, struct net_stats);
    __uint(max_entries, 1);
} net_stats SEC(".maps");

static __always_inline void note_insert_failed(void)
{
    __u32 k = 0;
    struct net_stats *st = bpf_map_lookup_elem(&net_stats, &k);
    if (st)
        st->conn_insert_failed += 1;
}

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 18); // 256KB — net errors are low-rate
} net_error_events SEC(".maps");

static __always_inline int is_net_target(void)
{
    return pid_is_target(&net_target_pid);
}

// key_from_common reads an identity out of a struct sock_common: a full
// socket's __sk_common, or a request's __req_common. Returns 0 for anything
// that is not an IPv4/IPv6 socket with a peer: a listening or an unconnected
// socket has no connection to name.
static __always_inline int key_from_common(const struct sock_common___ptop *c, struct net_key *k)
{
    __builtin_memset(k, 0, sizeof(*k));
    k->family = BPF_CORE_READ(c, skc_family);
    k->sport  = BPF_CORE_READ(c, skc_num);
    k->dport  = bpf_ntohs(BPF_CORE_READ(c, skc_dport));
    if (k->family == AF_INET) {
        __be32 s = BPF_CORE_READ(c, skc_rcv_saddr);
        __be32 d = BPF_CORE_READ(c, skc_daddr);
        __builtin_memcpy(k->saddr, &s, 4);
        __builtin_memcpy(k->daddr, &d, 4);
    } else if (k->family == AF_INET6) {
        BPF_CORE_READ_INTO(&k->saddr, c, skc_v6_rcv_saddr);
        BPF_CORE_READ_INTO(&k->daddr, c, skc_v6_daddr);
    } else {
        return 0;
    }
    return k->dport != 0;
}

// key_from_sock reads a socket's identity out of the socket itself.
static __always_inline int key_from_sock(const void *skp, struct net_key *k)
{
    const struct sock___ptop *sk = skp;
    return key_from_common(&sk->__sk_common, k);
}

// listen_key_of names a listener's endpoint in its network namespace (#236).
static __always_inline void listen_key_of(const void *skp, struct listen_key *lk)
{
    const struct sock___ptop *sk = skp;

    __builtin_memset(lk, 0, sizeof(*lk));
    lk->netns  = BPF_CORE_READ(sk, __sk_common.skc_net.net, ns.inum);
    lk->family = BPF_CORE_READ(sk, __sk_common.skc_family);
    lk->port   = BPF_CORE_READ(sk, __sk_common.skc_num);
    if (lk->family == AF_INET) {
        __be32 a = BPF_CORE_READ(sk, __sk_common.skc_rcv_saddr);
        __builtin_memcpy(lk->addr, &a, 4);
    } else {
        BPF_CORE_READ_INTO(&lk->addr, sk, __sk_common.skc_v6_rcv_saddr);
    }
}

// listen_key_at names an endpoint in sk's network namespace, with the address
// and port of a connection's key (#229). Not the socket's own: at a CLOSE the
// kernel has released the port before the tracepoint fires. tcp_set_state()
// calls inet_put_port(), which zeroes inet_num, and only then
// inet_sk_state_store(), which runs the tracepoint, so skc_num reads 0 there
// unless the port was bound explicitly. The key's port is the tracepoint's
// sport (inet_sport, which the kernel leaves), or what the socket read when it
// was owned.
static __always_inline void listen_key_at(const void *skp, const struct net_key *k,
                                          struct listen_key *lk)
{
    const struct sock___ptop *sk = skp;

    __builtin_memset(lk, 0, sizeof(*lk));
    lk->netns  = BPF_CORE_READ(sk, __sk_common.skc_net.net, ns.inum);
    lk->family = k->family;
    lk->port   = k->sport;
    __builtin_memcpy(lk->addr, k->saddr, sizeof(lk->addr));
}

// key_from_ctx names the socket a state transition is about, from the
// tracepoint's own fields — no socket read. Never valid at SYN_SENT, where the
// source port is still 0 (see the file header).
static __always_inline int key_from_ctx(struct sock_set_state_args *ctx, struct net_key *k)
{
    __builtin_memset(k, 0, sizeof(*k));
    k->family = ctx->family;
    k->sport  = ctx->sport;
    k->dport  = ctx->dport;
    if (ctx->family == AF_INET) {
        __builtin_memcpy(k->saddr, ctx->saddr, 4);
        __builtin_memcpy(k->daddr, ctx->daddr, 4);
    } else if (ctx->family == AF_INET6) {
        __builtin_memcpy(k->saddr, ctx->saddr_v6, 16);
        __builtin_memcpy(k->daddr, ctx->daddr_v6, 16);
    } else {
        return 0;
    }
    return 1;
}

// net_key_eq compares two keys. Both were built zeroed (key_from_ctx,
// key_from_sock), so the padding compares equal. By halfwords, unrolled:
// memcmp is not a BPF instruction, and a key is only 2-aligned.
static __always_inline int net_key_eq(const struct net_key *a, const struct net_key *b)
{
    const __u16 *x = (const __u16 *)a, *y = (const __u16 *)b;
#pragma unroll
    for (int i = 0; i < (int)(sizeof(*a) / 2); i++)
        if (x[i] != y[i])
            return 0;
    return 1;
}

// ─── Peer health (#229) ─────────────────────────────────────────────────────

// log2_floor: the index of the highest bit set, 0 for 0 and 1.
static __always_inline __u32 log2_floor(__u64 v)
{
    __u32 r = 0;
    if (v >> 32) { v >>= 32; r += 32; }
    if (v >> 16) { v >>= 16; r += 16; }
    if (v >> 8)  { v >>= 8;  r += 8; }
    if (v >> 4)  { v >>= 4;  r += 4; }
    if (v >> 2)  { v >>= 2;  r += 2; }
    if (v >> 1)  r += 1;
    return r;
}

// time_bucket: a duration in µs in a time histogram's bucket. Bucket i counts
// [2^i, 2^(i+1)) µs, bucket 0 also under 1 µs, the last everything longer.
static __always_inline __u32 time_bucket(__u64 us)
{
    __u32 b = log2_floor(us);
    return b < NET_HIST_BUCKETS ? b : NET_HIST_BUCKETS - 1;
}

// count_bucket: a count in a count histogram's bucket. Bucket 0 counts 0,
// bucket b >= 1 counts [2^(b-1), 2^b), the last is open-ended.
static __always_inline __u32 count_bucket(__u64 n)
{
    if (!n)
        return 0;
    __u32 b = log2_floor(n) + 1;
    return b < NET_HIST_BUCKETS ? b : NET_HIST_BUCKETS - 1;
}

static __always_inline void note_health_full(void)
{
    __u32 z = 0;
    struct net_stats *st = bpf_map_lookup_elem(&net_stats, &z);
    if (st)
        st->peer_health_full += 1;
}

static const struct peer_health peer_health_zero;

// health_of is the peer's record of the given origin, created at zero and
// counted into (#251). Full, NULL, and the sample is counted lost.
static __always_inline struct peer_health *health_of(const struct net_key *k, int origin)
{
    struct health_key hk = {};
    __builtin_memcpy(hk.addr, k->daddr, sizeof(hk.addr));
    hk.family = k->family;
    hk.origin = (__u8)origin;
    struct peer_health *h = bpf_map_lookup_elem(&peer_health, &hk);
    if (h)
        return h;
    bpf_map_update_elem(&peer_health, &hk, &peer_health_zero, BPF_NOEXIST);
    h = bpf_map_lookup_elem(&peer_health, &hk);
    if (!h)
        note_health_full();
    return h;
}

static const struct port_in port_in_zero;

// port_of is a local port's record, created at zero and counted into (#251).
static __always_inline struct port_in *port_of(__u32 port)
{
    struct port_in *p = bpf_map_lookup_elem(&accept_ports, &port);
    if (p)
        return p;
    bpf_map_update_elem(&accept_ports, &port, &port_in_zero, BPF_NOEXIST);
    return bpf_map_lookup_elem(&accept_ports, &port);
}

// note_accept counts a connection the target accepted, at its local port.
static __always_inline void note_accept(const struct net_key *k)
{
    struct port_in *p = port_of(k->sport);
    if (p) {
        __sync_fetch_and_add(&p->accepted, 1);
        return;
    }
    __u32 z = 0;
    struct net_stats *st = bpf_map_lookup_elem(&net_stats, &z);
    if (st)
        st->accept_ports_full += 1;
}

// listening_on says whether a connection's local endpoint is one the target
// listens on: a listener's child, so a connection it accepted, whether or not
// the program saw the accept (the collector's listensOn, #195). The listener
// is bound to that address or to the wildcard.
static __always_inline int listening_on(const void *sk, const struct net_key *k)
{
    struct listen_key lk;
    listen_key_at(sk, k, &lk);
    if (bpf_map_lookup_elem(&listen_eps, &lk))
        return 1;
    __builtin_memset(lk.addr, 0, sizeof(lk.addr));
    return bpf_map_lookup_elem(&listen_eps, &lk) != 0;
}

// peer_origin is the record a connection's samples go in: NET_PEER_NONE for
// one the target accepted, which is a caller.
static __always_inline int peer_origin(const void *sk, const struct net_val *v,
                                       const struct net_key *k)
{
    if (v->flags & NET_F_CONNECTED)
        return NET_PEER_CONNECTED;
    if ((v->flags & NET_F_ACCEPTED) || listening_on(sk, k))
        return NET_PEER_NONE;
    return NET_PEER_UNKNOWN;
}

// rwnd_raw is the socket's rwnd chronograph in jiffies: its closed intervals,
// and the open one up to now_j. The kernel writes the three fields without a
// lock, so a read can tear; the caller keeps a high-water mark.
static __always_inline __u32 rwnd_raw(const void *sk, __u32 now_j)
{
    const struct tcp_sock___ptop *tp = sk;
    __u32 total = BPF_CORE_READ(tp, chrono_stat[TCP_CHRONO_RWND_LIMITED - 1]);
    if (BPF_CORE_READ_BITFIELD_PROBED(tp, chrono_type) == TCP_CHRONO_RWND_LIMITED)
        total += now_j - BPF_CORE_READ(tp, chrono_start);
    return total;
}

// conn_sample reads the socket's smoothed round trip and its rwnd
// chronograph into its row and its peer's record, and returns the record it
// counted in, if any.
static __always_inline struct peer_health *conn_sample(const void *sk, struct net_val *v,
                                                       const struct net_key *k, __u64 now)
{
    __u64 j = bpf_jiffies64();
    __u32 raw = rwnd_raw(sk, (__u32)j);
    __u32 grew = 0;
    if (!(v->flags & NET_F_SAMPLED) && !(v->flags & NET_F_ORIGIN))
        v->rwnd_seen = raw; // older than the capture: its waits before are not ours
    else if (raw > v->rwnd_seen) {
        grew = raw - v->rwnd_seen;
        v->rwnd_seen = raw;
        v->rwnd_j += grew;
    }
    v->flags |= NET_F_SAMPLED;
    v->sample_ns = now;
    v->sample_j = j;
    __u32 srtt = BPF_CORE_READ((const struct tcp_sock___ptop *)sk, srtt_us) >> 3;
    if (srtt) { // 0: no round trip measured yet
        v->srtt_us = srtt;
        v->flags |= NET_F_SRTT;
    }
    if (!srtt && !grew)
        return 0;
    int origin = peer_origin(sk, v, k);
    if (origin == NET_PEER_NONE)
        return 0;
    struct peer_health *h = health_of(k, origin);
    if (!h)
        return 0;
    if (grew)
        __sync_fetch_and_add(&h->rwnd_j, grew);
    __u32 b = time_bucket(srtt);
    if (srtt && b < NET_HIST_BUCKETS) {
        __sync_fetch_and_add(&h->rtt_samples, 1);
        __sync_fetch_and_add(&h->rtt_sum_us, srtt);
        __sync_fetch_and_add(&h->rtt[b], 1);
    }
    return h;
}

// peer_opened counts a handshake the target completed, and how long it took.
static __always_inline void peer_opened(const struct net_key *k, __u64 ns)
{
    __u32 b = time_bucket(ns / 1000);
    if (b >= NET_HIST_BUCKETS)
        return;
    struct peer_health *h = health_of(k, NET_PEER_CONNECTED);
    if (!h)
        return;
    __sync_fetch_and_add(&h->opened, 1);
    __sync_fetch_and_add(&h->connect_sum_ns, ns);
    __sync_fetch_and_add(&h->connect[b], 1);
}

// conn_closed counts an owned connection's close in its peer's record: its
// round trip a last time, and, for one the target was seen to open, how long it
// lived, what it carried and how many requests it sent. A connection that
// never established is a failed connect, which the errors count.
static __always_inline void conn_closed(const void *sk, struct net_val *v, const struct net_key *k,
                                        int oldstate, __u64 now)
{
    if (oldstate == TCP_SYN_SENT || oldstate == TCP_SYN_RECV)
        return;
    struct peer_health *h = conn_sample(sk, v, k, now);
    if (!(v->flags & NET_F_CONNECTED) || !v->established_ns || now < v->established_ns)
        return;
    // A connected row's samples go in its connected record: the same one.
    if (!h)
        h = health_of(k, NET_PEER_CONNECTED);
    if (!h)
        return;
    __sync_fetch_and_add(&h->closed, 1);
    if (v->rwnd_j)
        __sync_fetch_and_add(&h->rwnd_conns, 1);
    __u32 b = time_bucket((now - v->established_ns) / 1000);
    if (b < NET_HIST_BUCKETS)
        __sync_fetch_and_add(&h->lifetime[b], 1);
    b = count_bucket(v->tx_bytes + v->rx_bytes);
    if (b < NET_HIST_BUCKETS)
        __sync_fetch_and_add(&h->bytes[b], 1);
    b = count_bucket(v->bursts);
    if (b < NET_HIST_BUCKETS)
        __sync_fetch_and_add(&h->requests[b], 1);
}

// own_sock records that the target owns `sk`: it makes sure the socket's row
// exists and registers the socket, so that every later event on it — in any
// context — is attributed. A socket the target is connect()ing carries its
// SYN_SENT time over, which is what lets ESTABLISHED compute the handshake.
//
// It is also where a row learns who opened the connection (#195): a socket in
// `connecting` was connect()ed, one with a note in passive_open for this very
// tuple was accepted, and the note is consumed either way.
//
// Returns the row, or NULL when a map was full (counted).
static __always_inline struct net_val *own_sock(__u64 skaddr, struct net_key *k,
                                               __u32 state, __u64 now)
{
    __u32 origin = 0;
    __u64 established = 0;
    struct connect_note *syn = bpf_map_lookup_elem(&connecting, &skaddr);
    struct passive_note *pn = bpf_map_lookup_elem(&passive_open, &skaddr);
    if (pn) {
        if (!syn && net_key_eq(&pn->key, k)) {
            origin = NET_F_ACCEPTED;
            established = pn->established_ns;
        }
        bpf_map_delete_elem(&passive_open, &skaddr);
    }
    if (syn)
        origin = NET_F_CONNECTED;
    struct net_val *v = bpf_map_lookup_elem(&net_conn_map, k);
    if (!v) {
        struct net_val nv = {
            .first_seen_ns  = now,
            .last_seen_ns   = now,
            .established_ns = established,
            .state          = state,
            .flags          = origin,
        };
        if (syn) {
            nv.first_seen_ns = syn->ts;
            nv.syn_sent_ns   = syn->ts;
            nv.tgid          = syn->tgid;
        }
        nv.tx_seq = write_seq_of((const void *)skaddr);
        if (bpf_map_update_elem(&net_conn_map, k, &nv, BPF_NOEXIST) < 0) {
            // Lost a race to another CPU creating the same row, or full.
            v = bpf_map_lookup_elem(&net_conn_map, k);
            if (!v) {
                note_insert_failed();
                return 0;
            }
        } else {
            if (origin == NET_F_ACCEPTED)
                note_accept(k);
            v = bpf_map_lookup_elem(&net_conn_map, k);
            if (!v)
                return 0;
        }
    }
    // The row may predate the evidence: the userspace seed writes a row for
    // each socket in the target's fds, and its 5-second rescan can find one
    // still in SYN_SENT. The open is what the socket is, so it overrides the
    // row, and the SYN_SENT time the seed could not know gives the row its
    // handshake too.
    if (origin && (v->flags & NET_F_ORIGIN) != origin) {
        if (origin == NET_F_ACCEPTED)
            note_accept(k);
        v->flags = (v->flags & ~NET_F_ORIGIN) | origin;
        if (syn && !v->syn_sent_ns && !(v->flags & NET_F_RTT))
            v->syn_sent_ns = syn->ts;
        if (syn)
            v->tgid = syn->tgid;
        if (established && !v->established_ns)
            v->established_ns = established;
    }
    if (state != TCP_CLOSE &&
        bpf_map_update_elem(&sock_to_key, &skaddr, k, BPF_ANY) < 0)
        note_insert_failed();
    return v;
}

// owned_row returns the row of a socket the target owns, or NULL. A socket in
// sock_to_key whose row is gone — userspace pruned it after a CLOSE this map
// missed — is not owned any more.
static __always_inline struct net_val *owned_row(__u64 skaddr, struct net_key *k)
{
    struct net_key *kp = bpf_map_lookup_elem(&sock_to_key, &skaddr);
    if (!kp)
        return 0;
    // Copy to stack — the verifier prefers not passing pointers into map
    // memory as a key for another lookup in some versions.
    *k = *kp;
    struct net_val *v = bpf_map_lookup_elem(&net_conn_map, k);
    if (!v)
        bpf_map_delete_elem(&sock_to_key, &skaddr);
    return v;
}

// proven_row is evidence 3: a row that already exists for this 4-tuple —
// seeded from /proc/<pid>/fd, or created by one of the other kinds of
// evidence. A live 4-tuple names one socket, so the row's owner is the
// socket's owner. A row in CLOSE is a dead socket's, kept until the collector
// prunes it, and its tuple can be bound again meanwhile: a listener's key has
// remote 0.0.0.0:0, so another process listening next on the endpoint of one
// the target closed has its key (#229).
static __always_inline int proven_row(const struct net_key *k)
{
    struct net_val *v = bpf_map_lookup_elem(&net_conn_map, k);
    return v && v->state != TCP_CLOSE;
}

// adopt_by_tuple owns a socket nobody registered on evidence 3. Registers
// the socket on a hit.
static __always_inline struct net_val *adopt_by_tuple(__u64 skaddr, struct net_key *k,
                                                      __u32 state, __u64 now)
{
    if (!proven_row(k))
        return 0;
    return own_sock(skaddr, k, state, now);
}

static __always_inline void apply_state(struct net_val *v, const struct net_key *k, __u32 state,
                                        __u64 now)
{
    v->last_seen_ns = now;
    v->state = state;
    if (state == TCP_ESTABLISHED && v->syn_sent_ns != 0 && !(v->flags & NET_F_RTT)) {
        v->established_ns = now;
        v->rtt_ns = now - v->syn_sent_ns;
        v->flags |= NET_F_RTT;
        peer_opened(k, v->rtt_ns);
    }
}

// emit_net_error reserves a ring-buffer slot and publishes one error event.
// kp points at a stack copy of the 5-tuple (never into map memory).
static __always_inline void emit_net_error(const struct net_key *kp, __u32 kind, __u32 retransmits,
                                           __u64 detail_ns, __u64 idle_ns, __u64 send_gap_ns,
                                           __s32 err, __u32 reason, __u32 flags, const struct net_val *v)
{
    struct net_error_event *e = bpf_ringbuf_reserve(&net_error_events, sizeof(*e), 0);
    if (!e)
        return;
    e->ts_ns       = bpf_ktime_get_ns();
    e->key         = *kp;
    e->kind        = kind;
    e->retransmits = retransmits;
    e->detail_ns   = detail_ns;
    e->idle_ns     = idle_ns;
    e->send_gap_ns = send_gap_ns;
    e->err         = err;
    e->reason      = reason;
    e->flags       = flags;
    e->tgid        = v ? v->tgid : 0;
    e->syn_ns      = v ? v->syn_sent_ns : 0;
    bpf_ringbuf_submit(e, 0);
}

// idle_bucket: 0 under one second, b >= 1 for [2^(b-1), 2^b) seconds, the
// last bucket open-ended.
static __always_inline __u32 idle_bucket(__u64 ns)
{
    __u64 s = ns / 1000000000ULL;
    if (!s)
        return 0;
    __u32 b = 1;
#pragma unroll
    for (int i = 0; i < NET_IDLE_BUCKETS - 2; i++)
        if (s >= (2ULL << i))
            b++;
    return b;
}

static const struct peer_idle peer_idle_zero;

// peer_idle_add counts one silence in the peer's reset or answered histogram.
// Created at zero and counted into (#251). Full, the sample is counted lost.
static __always_inline void peer_idle_add(const struct net_key *k, __u64 gap_ns, int reset)
{
    struct peer_key pk = {};
    __builtin_memcpy(pk.addr, k->daddr, sizeof(pk.addr));
    pk.family = k->family;
    struct peer_idle *pi = bpf_map_lookup_elem(&peer_idle, &pk);
    if (!pi) {
        bpf_map_update_elem(&peer_idle, &pk, &peer_idle_zero, BPF_NOEXIST);
        pi = bpf_map_lookup_elem(&peer_idle, &pk);
        if (!pi) {
            __u32 z = 0;
            struct net_stats *st = bpf_map_lookup_elem(&net_stats, &z);
            if (st)
                st->peer_idle_full += 1;
            return;
        }
    }
    __u32 b = idle_bucket(gap_ns);
    if (b >= NET_IDLE_BUCKETS)
        return;
    if (reset)
        __sync_fetch_and_add(&pi->reset[b], 1);
    else
        __sync_fetch_and_add(&pi->ok[b], 1);
}

// note_io keeps a row's silence (#236): when a byte last moved, and for the
// first send nothing has answered yet, the silence it ended. A received byte
// answers it, and a silence of NET_IDLE_FLOOR_NS or more goes into the peer's
// answered histogram. A silence that began before anything this program saw
// has no start, and counts nowhere.
//
// Two threads of the target moving bytes on one socket at once can both see
// the send unanswered; the race can count one answered send twice. Two reads
// of one socket at once are rare, and the count is a denominator.
static __always_inline void note_io(struct net_val *v, const struct net_key *k, int is_tx, __u64 now)
{
    __u64 base = v->last_io_ns ? v->last_io_ns : v->established_ns;
    if (is_tx) {
        if (!v->unanswered_ns) {
            v->send_gap_ns = base ? (now > base ? now - base : 0) : NET_NS_UNKNOWN;
            v->unanswered_ns = now;
            v->bursts += 1; // #229: a request begins
        }
        v->last_tx_ns = now;
    } else if (v->unanswered_ns) {
        __u64 gap = v->send_gap_ns;
        v->unanswered_ns = 0;
        if (gap != NET_NS_UNKNOWN && gap >= NET_IDLE_FLOOR_NS)
            peer_idle_add(k, gap, 0);
    }
    v->last_io_ns = now;
}

// idle_of reads a row's silence at an event: since a byte last moved, and the
// silence an unanswered send ended. NET_EV_AFTER_SEND when that send was
// within NET_AFTER_SEND_NS.
static __always_inline void idle_of(const struct net_val *v, __u64 now, __u64 *idle,
                                    __u64 *gap, __u32 *flags)
{
    __u64 base = v->last_io_ns ? v->last_io_ns : v->established_ns;
    *idle = base ? (now > base ? now - base : 0) : NET_NS_UNKNOWN;
    *gap = NET_NS_UNKNOWN;
    if (v->unanswered_ns) {
        *gap = v->send_gap_ns;
        if (now - v->last_tx_ns < NET_AFTER_SEND_NS)
            *flags |= NET_EV_AFTER_SEND;
    }
}

// closed reads why an owned connection reached CLOSE (#236): sk_err, which the
// kernel wrote before tcp_done() moved it there (see the header). An orderly
// close is not an event. The socket's identity is kept in closed_sock for a
// reset it sends after this.
static __always_inline void closed(const void *sk, struct net_val *v, struct net_key *k,
                                   int oldstate, __u64 now)
{
    __u64 skaddr = (__u64)(unsigned long)sk;
    bpf_map_update_elem(&closed_sock, &skaddr, k, BPF_ANY);

    __s32 err = BPF_CORE_READ((const struct sock___ptop *)sk, sk_err);
    __u32 flags = 0, kind;
    if (oldstate == TCP_SYN_SENT || oldstate == TCP_SYN_RECV)
        flags |= NET_EV_HANDSHAKE;
    switch (err) {
    case 0:
        if (oldstate != TCP_SYN_SENT)
            return;
        kind = NET_ERR_ABANDONED;
        break;
    case ECONNREFUSED:
        kind = NET_ERR_REFUSED;
        break;
    case ECONNRESET:
    case EPIPE:
        kind = NET_ERR_RESET;
        break;
    case ETIMEDOUT:
        kind = NET_ERR_TIMEOUT;
        break;
    case ENETUNREACH:
    case EHOSTUNREACH:
    case EHOSTDOWN:
    case ENONET:
        kind = NET_ERR_UNREACHABLE;
        break;
    default:
        kind = NET_ERR_ERROR;
    }
    __u64 detail = 0;
    if (flags & NET_EV_HANDSHAKE) {
        if (v->syn_sent_ns)
            detail = now - v->syn_sent_ns;
    } else if (v->established_ns) {
        detail = now - v->established_ns;
    }
    // A send still in flight when the reset came: its record comes when it
    // returns, after this. On loopback the peer's reset is processed when the
    // sender releases the socket, inside its own sendmsg; and a write blocked
    // on a full buffer is in flight for as long as it blocks. The socket's
    // tail past the last send recorded is that send, unanswered, sent now.
    // A FIN moves the tail too, and carries no data: only a socket that could
    // still send is read so.
    if (kind == NET_ERR_RESET && !v->unanswered_ns && v->tx_seq &&
        (oldstate == TCP_ESTABLISHED || oldstate == TCP_CLOSE_WAIT) &&
        write_seq_of(sk) != v->tx_seq) {
        __u64 base = v->last_io_ns ? v->last_io_ns : v->established_ns;
        v->send_gap_ns = base ? (now > base ? now - base : 0) : NET_NS_UNKNOWN;
        v->unanswered_ns = now;
        v->last_tx_ns = now;
    }
    __u64 idle, gap;
    idle_of(v, now, &idle, &gap, &flags);
    if (kind == NET_ERR_RESET && (flags & NET_EV_AFTER_SEND) && gap != NET_NS_UNKNOWN)
        peer_idle_add(k, gap, 1);
    v->unanswered_ns = 0;
    emit_net_error(k, kind, v->retransmits, detail, idle, gap, err, 0, flags, v);
}

// note_netns keeps the network namespace of a socket the target connects or
// listens on (#236).
static __always_inline void note_netns(const void *sk)
{
    __u32 ns = BPF_CORE_READ((const struct sock___ptop *)sk, __sk_common.skc_net.net, ns.inum);
    __u8 one = 1;
    if (!bpf_map_lookup_elem(&net_netns, &ns))
        bpf_map_update_elem(&net_netns, &ns, &one, BPF_ANY);
}

// note_listener adds or removes a listener of the target's in listen_eps, by
// its key: its own port reads 0 at its CLOSE (listen_key_at), and the entry
// of a listener on an ephemeral port was never removed.
static __always_inline void note_listener(const void *sk, const struct net_key *k, int add)
{
    struct listen_key lk;
    listen_key_at(sk, k, &lk);
    if (add) {
        __u8 one = 1;
        bpf_map_update_elem(&listen_eps, &lk, &one, BPF_ANY);
        struct netns_port np = {.netns = lk.netns, .port = lk.port};
        bpf_map_update_elem(&listened, &np, &one, BPF_ANY);
        note_netns(sk);
    } else {
        bpf_map_delete_elem(&listen_eps, &lk);
    }
}

SEC("tracepoint/sock/inet_sock_set_state")
int handle_inet_set_state(struct sock_set_state_args *ctx)
{
    if (ctx->protocol != IPPROTO_TCP)
        return 0;
    if (ctx->family != AF_INET && ctx->family != AF_INET6)
        return 0;

    __u64 skaddr = (__u64)(unsigned long)ctx->skaddr;
    __u32 newstate = (__u32)ctx->newstate;
    __u64 now = bpf_ktime_get_ns();
    struct net_key k;

    // Already the target's: follow it, whatever context this runs in.
    struct net_val *v = owned_row(skaddr, &k);
    int owned = v != 0;
    if (!v) {
        if (newstate == TCP_SYN_SENT) {
            // Evidence 1, but no row yet: the source port is not chosen until
            // after this transition (sport=0 here), so there is no key to give.
            if (!is_net_target())
                return 0;
            struct connect_note cn = {.ts = now, .tgid = bpf_get_current_pid_tgid() >> 32};
            bpf_map_update_elem(&connecting, &skaddr, &cn, BPF_ANY);
            note_netns(ctx->skaddr);
            return 0;
        }
        if (!key_from_ctx(ctx, &k))
            return 0;
        // A connect() the target started, now leaving SYN_SENT (established in
        // softirq, or refused), is the target's: the port exists now.
        if (!bpf_map_lookup_elem(&connecting, &skaddr)) {
            // A passive open completing (#195). This runs in softirq, so
            // nothing here says whose listener it is: note it, and let
            // own_sock turn the note into the row's origin if the target turns
            // out to own the socket. Before evidence 3, so that a socket
            // adopted right here consumes its own note.
            if (newstate == TCP_ESTABLISHED && ctx->oldstate == TCP_SYN_RECV) {
                struct passive_note note = {.key = k, .established_ns = now};
                bpf_map_update_elem(&passive_open, &skaddr, &note, BPF_ANY);
            }
            // Evidence 3: a row already proven names this socket. Else
            // evidence 4: transitions only the owner's own syscalls make.
            // Everything else may be softirq, where `current` proves nothing.
            if (!proven_row(&k)) {
                if (newstate != TCP_LISTEN && newstate != TCP_FIN_WAIT1 &&
                    newstate != TCP_LAST_ACK)
                    return 0;
                if (!is_net_target())
                    return 0;
            }
        }
        // One call site, so that its stack is laid out once (#229).
        v = own_sock(skaddr, &k, newstate, now);
        if (!v) {
            bpf_map_delete_elem(&connecting, &skaddr);
            goto listener;
        }
    }

    apply_state(v, &k, newstate, now);
    // A passive open the target owned before it completed: a Fast Open child,
    // which accept() hands over in SYN_RECV and the target can read before the
    // handshake's last ACK. A simultaneous open passes SYN_RECV too, but it
    // was owned out of `connecting`, as connected.
    if (owned && newstate == TCP_ESTABLISHED && ctx->oldstate == TCP_SYN_RECV &&
        !(v->flags & NET_F_ORIGIN)) {
        v->flags |= NET_F_ACCEPTED;
        note_accept(&k);
        if (!v->established_ns)
            v->established_ns = now;
    }
    if (newstate == TCP_CLOSE) {
        if (owned)
            bpf_map_delete_elem(&sock_to_key, &skaddr);
        if (ctx->oldstate != TCP_LISTEN) {
            conn_closed(ctx->skaddr, v, &k, ctx->oldstate, now);
            closed(ctx->skaddr, v, &k, ctx->oldstate, now);
        }
    }
    if (newstate != TCP_SYN_SENT)
        bpf_map_delete_elem(&connecting, &skaddr);
listener:
    // The target's listener opened, or closed.
    if (newstate == TCP_LISTEN || (newstate == TCP_CLOSE && ctx->oldstate == TCP_LISTEN))
        note_listener(ctx->skaddr, &k, newstate == TCP_LISTEN);
    return 0;
}

// note_backlog keeps what the socket has not sent (#249). Read from the send
// itself, it is one thing on each byte lane: what the send left behind it at
// the tracepoint, which fires when the send returned; what it found before it
// at the kprobe, on its entry. The send can transmit while it runs, so neither
// is computed from the other.
static __always_inline void note_backlog(const void *sk, struct net_val *v, __u64 now)
{
    const struct tcp_sock___ptop *tp = sk;
    int wmem = BPF_CORE_READ((const struct sock___ptop *)sk, sk_wmem_queued);
    // snd_nxt never passes write_seq, so read first it cannot be ahead of it.
    __u32 nxt = BPF_CORE_READ(tp, snd_nxt);
    int notsent = (int)(BPF_CORE_READ(tp, write_seq) - nxt);

    v->notsent = notsent > 0 ? notsent : 0;
    v->wmem_queued = wmem > 0 ? wmem : 0;
    v->backlog_ns = now;
}

// add_bytes credits I/O the target did on `sk`. The caller has already checked
// is_net_target(), so an unknown socket is adopted here: the target reading or
// writing it is evidence 2 — which is how a server's accepted connections
// (#135) and connections older than the capture (#142) get their bytes.
static __always_inline void add_bytes(const void *sk, __u64 bytes, int is_tx, int returned)
{
    __u64 skaddr = (__u64)(unsigned long)sk;
    struct net_key k;
    __u64 now = bpf_ktime_get_ns();

    struct net_val *v = owned_row(skaddr, &k);
    if (!v) {
        if (!key_from_sock(sk, &k))
            return;
        __u32 state = BPF_CORE_READ((const struct sock___ptop *)sk, __sk_common.skc_state);
        v = own_sock(skaddr, &k, state, now);
        if (!v)
            return;
    }
    if (is_tx)
        __sync_fetch_and_add(&v->tx_bytes, bytes);
    else
        __sync_fetch_and_add(&v->rx_bytes, bytes);
    v->last_seen_ns = now;
    note_io(v, &k, is_tx, now);
    // #229: the path's round trip while the connection is in use.
    if (!v->sample_ns || now - v->sample_ns >= NET_RTT_EVERY_NS)
        conn_sample(sk, v, &k, now);
    // Where the send left the socket. At a kprobe on the send's entry it has
    // not happened yet, and the tail tells nothing: unknown.
    if (is_tx) {
        v->tx_seq = returned ? write_seq_of(sk) : 0;
        note_backlog(sk, v, now);
    }
}

// sock_send_length / sock_recv_length fire for every socket family, after the
// protocol's sendmsg/recvmsg returned; ret is what it returned.
SEC("tracepoint/sock/sock_send_length")
int handle_send_length(struct sock_length_args *ctx)
{
    if (ctx->protocol != IPPROTO_TCP || ctx->ret <= 0)
        return 0;
    if (ctx->family != AF_INET && ctx->family != AF_INET6)
        return 0;
    if (!is_net_target())
        return 0;
    add_bytes(ctx->sk, (__u64)ctx->ret, 1, 1);
    return 0;
}

SEC("tracepoint/sock/sock_recv_length")
int handle_recv_length(struct sock_length_args *ctx)
{
    if (ctx->protocol != IPPROTO_TCP || ctx->ret <= 0)
        return 0;
    if (ctx->family != AF_INET && ctx->family != AF_INET6)
        return 0;
    if (ctx->flags & MSG_PEEK) // the bytes stay queued; the real read counts them
        return 0;
    if (!is_net_target())
        return 0;
    add_bytes(ctx->sk, (__u64)ctx->ret, 0, 1);
    return 0;
}

// tcp_sendmsg(struct sock *sk, struct msghdr *msg, size_t size)
// PARM1 = sk, PARM3 = size (the request, not the return value — a short or
// failed send still counts its full size). The lane for kernels without
// sock:sock_send_length.
SEC("kprobe/tcp_sendmsg")
int BPF_KPROBE(handle_tcp_sendmsg, void *sk, void *msg, __u64 size)
{
    if (size == 0)
        return 0;
    if (!is_net_target())
        return 0;
    add_bytes(sk, size, 1, 0);
    return 0;
}

// tcp_cleanup_rbuf(struct sock *sk, int copied) runs when received bytes have
// been delivered to userspace. PARM1 = sk, PARM2 = copied. The lane for kernels
// without sock:sock_recv_length — and an inlining candidate (see the header).
SEC("kprobe/tcp_cleanup_rbuf")
int BPF_KPROBE(handle_tcp_cleanup_rbuf, void *sk, int copied)
{
    if (copied <= 0)
        return 0;
    if (!is_net_target())
        return 0;
    add_bytes(sk, (__u64)copied, 0, 1);
    return 0;
}

// error_row finds the target's row for a socket an error probe fired on. These
// run in softirq/timer context, so `current` proves nothing: the socket must be
// owned already, be one the target is connect()ing (a refused connect, a SYN
// retransmit — it gets its row here, with the port it now has), or name a
// proven row by tuple.
static __always_inline struct net_val *error_row(const void *sk, struct net_key *k, __u64 now)
{
    __u64 skaddr = (__u64)(unsigned long)sk;
    struct net_val *v = owned_row(skaddr, k);
    if (v)
        return v;
    if (!key_from_sock(sk, k))
        return 0;
    if (bpf_map_lookup_elem(&connecting, &skaddr))
        return own_sock(skaddr, k, TCP_SYN_SENT, now);
    __u32 state = BPF_CORE_READ((const struct sock___ptop *)sk, __sk_common.skc_state);
    return adopt_by_tuple(skaddr, k, state, now);
}

// retransmit_has_err: the tcp_retransmit_skb event carries the retransmit's
// result as its third argument (see the header). Set by the loader from the
// event's prototype. A load-time constant, so on a kernel without the
// argument the verifier never sees the read of ctx[2].
const volatile __u32 retransmit_has_err = 0;

// send_reset_has_reason: tcp_send_reset carries the kernel's reason as its
// third argument (6.10+). Set by the loader from the prototype, like the one
// above.
const volatile __u32 send_reset_has_reason = 0;

// tcp:tcp_retransmit_skb(const struct sock *sk, const struct sk_buff *skb
// [, int err]) fires once per retransmitted skb, SYNs included. Each
// successful one bumps the conn's running count and emits it
// (RTO backoff shows up as the count climbing).
SEC("tp_btf/tcp_retransmit_skb")
int handle_tcp_retransmit(__u64 *ctx)
{
    if (retransmit_has_err && (int)ctx[2] != 0)
        return 0;
    const void *sk = (const void *)ctx[0];
    struct net_key k;
    __u64 now = bpf_ktime_get_ns();
    struct net_val *v = error_row(sk, &k, now);
    if (!v)
        return 0;
    // A target that stopped writing has no send to read it at.
    note_backlog(sk, v, now);
    // Increment as a statement, then read the field back: the BPF target
    // rejects using the XADD return value as an rvalue ("Invalid usage of the
    // XADD return value") on the default cpu. The read may race a concurrent
    // bump, but a slightly-ahead retransmit counter is fine for display.
    __sync_fetch_and_add(&v->retransmits, 1);
    __u32 state = BPF_CORE_READ((const struct sock___ptop *)sk, __sk_common.skc_state);
    emit_net_error(&k, NET_ERR_RETRANSMIT, v->retransmits, 0, NET_NS_UNKNOWN, NET_NS_UNKNOWN, 0, 0,
                   state == TCP_SYN_SENT ? NET_EV_HANDSHAKE : 0, v);
    return 0;
}

// remote_eq: the same peer, address and port.
static __always_inline int remote_eq(const struct net_key *a, const struct net_key *b)
{
    if (a->family != b->family || a->dport != b->dport)
        return 0;
    const __u16 *x = (const __u16 *)a->daddr, *y = (const __u16 *)b->daddr;
#pragma unroll
    for (int i = 0; i < 8; i++)
        if (x[i] != y[i])
            return 0;
    return 1;
}

// tcp:tcp_send_reset(const struct sock *sk, const struct sk_buff *skb
// [, enum sk_rst_reason reason]) fires when this host sends an RST: for a
// socket (sk), or in reply to a segment no socket took (sk NULL, which is not
// the target's). Counted for a connection the target owns, or owned until the
// CLOSE this reset follows (closed_sock). A reset from a listener answers a
// segment of a connection that does not exist yet, and is not counted here.
SEC("tp_btf/tcp_send_reset")
int handle_send_reset(__u64 *ctx)
{
    const void *sk = (const void *)ctx[0];
    if (!sk)
        return 0;
    __u64 skaddr = (__u64)(unsigned long)sk;
    __u64 now = bpf_ktime_get_ns();
    struct net_key k;
    struct net_val *v = owned_row(skaddr, &k);
    if (!v) {
        struct net_key *ck = bpf_map_lookup_elem(&closed_sock, &skaddr);
        struct net_key cur;
        key_from_sock(sk, &cur);
        if (ck && remote_eq(ck, &cur)) {
            k = *ck;
            v = bpf_map_lookup_elem(&net_conn_map, &k);
        } else {
            v = error_row(sk, &k, now);
            if (!v)
                return 0;
        }
    }
    if (!k.dport)
        return 0;
    __u32 reason = send_reset_has_reason ? (__u32)ctx[2] : NET_REASON_UNSUPPORTED;
    __u32 state = BPF_CORE_READ((const struct sock___ptop *)sk, __sk_common.skc_state);
    __u32 flags = (state == TCP_SYN_SENT || state == TCP_SYN_RECV) ? NET_EV_HANDSHAKE : 0;
    __u64 idle = NET_NS_UNKNOWN, gap = NET_NS_UNKNOWN, detail = 0;
    __u32 retransmits = 0;
    if (v) {
        idle_of(v, now, &idle, &gap, &flags);
        flags &= ~NET_EV_AFTER_SEND; // the target's own reset answers nothing
        if (v->established_ns)
            detail = now - v->established_ns;
        retransmits = v->retransmits;
    }
    emit_net_error(&k, NET_ERR_RESET_SENT, retransmits, detail, idle, gap, 0, reason, flags, v);
    return 0;
}

// target_listener says whether a listener is the target's: it listen()ed while
// watched (sock_to_key), or its endpoint is in listen_eps.
static __always_inline int target_listener(const void *sk)
{
    __u64 skaddr = (__u64)(unsigned long)sk;
    if (bpf_map_lookup_elem(&sock_to_key, &skaddr))
        return 1;
    struct listen_key lk;
    listen_key_of(sk, &lk);
    return bpf_map_lookup_elem(&listen_eps, &lk) != 0;
}

// What never reached accept, for count_in_port.
#define IN_FULL_SYN       0
#define IN_FULL_ACK       1
#define IN_LATE           2
#define IN_LATE_ANSWERED  3
#define IN_LATE_COMPLETED 4

// count_in_port counts one at a listener's port (#236).
static __always_inline void count_in_port(const void *listener, int what)
{
    struct port_in *p = port_of(BPF_CORE_READ((const struct sock___ptop *)listener, __sk_common.skc_num));
    if (!p) {
        __u32 z = 0;
        struct net_stats *st = bpf_map_lookup_elem(&net_stats, &z);
        if (st)
            st->inbound_full += 1;
        return;
    }
    switch (what) {
    case IN_FULL_SYN:
        __sync_fetch_and_add(&p->full_syn, 1);
        break;
    case IN_FULL_ACK:
        __sync_fetch_and_add(&p->full_ack, 1);
        break;
    case IN_LATE_ANSWERED:
        __sync_fetch_and_add(&p->late_answered, 1);
        // fallthrough: an answered one is late too
    case IN_LATE:
        __sync_fetch_and_add(&p->late, 1);
        break;
    case IN_LATE_COMPLETED:
        __sync_fetch_and_add(&p->late_completed, 1);
        break;
    }
}

// queue_full is the kernel's own test (sk_acceptq_is_full), made again at the
// entry of the functions that make it: each then drops the packet. An accept()
// between the two makes one of them wrong.
static __always_inline int queue_full(const void *listener)
{
    const struct sock___ptop *sk = listener;
    return BPF_CORE_READ(sk, sk_ack_backlog) > BPF_CORE_READ(sk, sk_max_ack_backlog);
}

// Every SYN to a listener, IPv4 and IPv6. The queue is asked before the owner:
// on a healthy host it is never full, and the rest never runs.
SEC("kprobe/tcp_conn_request")
int BPF_KPROBE(handle_net_syn, const void *rsk_ops, const void *af_ops, const void *sk)
{
    if (queue_full(sk) && target_listener(sk))
        count_in_port(sk, IN_FULL_SYN);
    return 0;
}

// The handshake's last ACK, which makes the connection unless the queue is full.
// One whose SYN-ACK had been repeated was counted late, and completes here.
static __always_inline void last_ack(const void *sk, const struct request_sock___ptop *req)
{
    int full = queue_full(sk);
    if (!full && !BPF_CORE_READ(req, num_retrans))
        return;
    if (target_listener(sk))
        count_in_port(sk, full ? IN_FULL_ACK : IN_LATE_COMPLETED);
}

SEC("kprobe/tcp_v4_syn_recv_sock")
int BPF_KPROBE(handle_net_ack, const void *sk, const void *skb, const struct request_sock___ptop *req)
{
    last_ack(sk, req);
    return 0;
}

// An IPv4 client of an IPv6 listener goes through this one into the one above,
// and is counted there.
SEC("kprobe/tcp_v6_syn_recv_sock")
int BPF_KPROBE(handle_net_ack6, const void *sk, const struct sk_buff___proto *skb,
               const struct request_sock___ptop *req)
{
    if (BPF_CORE_READ(skb, protocol) != bpf_htons(0x0800)) // ETH_P_IP
        last_ack(sk, req);
    return 0;
}

// refused counts a connect to a port nobody listens on, in a network namespace of
// the target's (#236).
static __always_inline int refused(const void *sk, const struct sk_buff___in *skb, int v6)
{
    if (sk)
        return 0;
    struct netns_port np = {.netns = refused_netns(skb)};
    if (!bpf_map_lookup_elem(&net_netns, &np.netns))
        return 0;
    struct addr ends[2] = {}; // from, to
    if (!refused_syn(skb, v6, ends, &np.port))
        return 0;
    struct refused_key k = {.port = np.port};
    k.client = client_of(&ends[0], &ends[1], np.netns, &machine_addrs, addrs_known, machine_netns);
    k.listened = bpf_map_lookup_elem(&listened, &np) != 0;
    __u64 *n = bpf_map_lookup_elem(&no_listener, &k);
    if (!n) {
        __u64 zero = 0;
        bpf_map_update_elem(&no_listener, &k, &zero, BPF_NOEXIST);
        n = bpf_map_lookup_elem(&no_listener, &k);
    }
    if (n) {
        __sync_fetch_and_add(n, 1);
        return 0;
    }
    __u32 z = 0;
    struct net_stats *st = bpf_map_lookup_elem(&net_stats, &z);
    if (st)
        st->no_listener_full += 1;
    return 0;
}

SEC("kprobe/tcp_v4_send_reset")
int BPF_KPROBE(handle_net_refused, const void *sk, const struct sk_buff___in *skb)
{
    return refused(sk, skb, 0);
}

SEC("kprobe/tcp_v6_send_reset")
int BPF_KPROBE(handle_net_refused6, const void *sk, const struct sk_buff___in *skb)
{
    return refused(sk, skb, 1);
}

// tcp:tcp_retransmit_synack(const struct sock *sk, const struct request_sock
// *req) fires when a listener repeats its SYN-ACK to a client whose ACK has
// not arrived, in a timer: `current` proves nothing. sk is the listener, the
// target's when it listen()ed while watched (sock_to_key) or when its endpoint
// is in listen_eps. The request names the client. Its num_retrans is read
// before the kernel counts this retransmit, so the first reads 1.
SEC("tp_btf/tcp_retransmit_synack")
int handle_synack_retransmit(__u64 *ctx)
{
    const void *sk = (const void *)ctx[0];
    const struct request_sock___ptop *req = (const void *)ctx[1];
    if (!sk || !req)
        return 0;
    if (!target_listener(sk))
        return 0;
    __u32 n = BPF_CORE_READ(req, num_retrans);
    if (!n) // an attempt is late once, however often its SYN-ACK is repeated
        count_in_port(sk, BPF_CORE_READ_BITFIELD_PROBED((const struct inet_request_sock___ptop *)(const void *)req, acked)
                              ? IN_LATE_ANSWERED : IN_LATE);
    struct net_key k;
    if (!key_from_common(&req->__req_common, &k))
        return 0;
    emit_net_error(&k, NET_ERR_SYNACK_RETRANSMIT, n + 1, 0, NET_NS_UNKNOWN, NET_NS_UNKNOWN, 0, 0,
                   NET_EV_HANDSHAKE, 0);
    return 0;
}

// ─── The target's sockets: windows and queues (#229) ────────────────────────

struct seq_file;
struct bpf_iter_meta___net {
    struct seq_file *seq;
};
// struct bpf_iter__task_file: each pointer is 8 bytes on every architecture
// (__bpf_md_ptr), and fd sits between two of them.
struct bpf_iter__task_file___net {
    struct bpf_iter_meta___net *meta;
    void *task;
    __u32 fd;
    void *file;
};

struct inode___net {
    unsigned short i_mode;
    unsigned long i_ino;
} __attribute__((preserve_access_index));

struct file___net {
    struct inode___net *f_inode;
    void *private_data; // a socket's file: its struct socket
} __attribute__((preserve_access_index));

struct socket___net {
    void *sk;
} __attribute__((preserve_access_index));

#define NET_S_IFMT        0170000
#define NET_S_IFSOCK      0140000
#define NET_SOCK_STREAM   1
#define NET_IPPROTO_TCP   6

// net_sock is one of the target's TCP connections, as an fd of its holds it,
// when the collector reads (see the header). Must match bpf.NetSock.
struct net_sock {
    struct net_key key;
    __u64 ino;        // the socket's inode: one record a socket, however many fds
    __u64 jiffies;    // when read, with ktime: a pair the tick is measured by
    __u64 ktime;
    __u32 rcv_nxt;    // the next byte expected from the peer
    __u32 copied_seq; // the next byte the target reads
    __u32 rcv_wup;    // rcv_nxt when the target last offered a window...
    __u32 rcv_wnd;    // ...and the window it offered then
    __u32 snd_wnd;    // the window the peer last offered
    __u32 snd_nxt;    // the next byte to send
    __u32 write_seq;  // the next byte the target writes
    __u32 lrcvtime;   // jiffies: the last data received
    __u32 chrono_start; // jiffies: the open chronograph interval's start
    __u32 chrono_rwnd;  // jiffies: the rwnd chronograph's closed intervals
    __u8 state;
    __u8 chrono_type;
    __u16 _pad;
    __u32 _pad2;
};

// The layout bpf.NetSock reads (TestNetSockMatchesTheProgramsLayout pins the
// same offsets).
_Static_assert(sizeof(struct net_sock) == 112, "net_sock: bpf.NetSock is 112 bytes");
_Static_assert(__builtin_offsetof(struct net_sock, ino) == 40, "net_sock.ino");
_Static_assert(__builtin_offsetof(struct net_sock, jiffies) == 48, "net_sock.jiffies");
_Static_assert(__builtin_offsetof(struct net_sock, ktime) == 56, "net_sock.ktime");
_Static_assert(__builtin_offsetof(struct net_sock, rcv_nxt) == 64, "net_sock.rcv_nxt");
_Static_assert(__builtin_offsetof(struct net_sock, copied_seq) == 68, "net_sock.copied_seq");
_Static_assert(__builtin_offsetof(struct net_sock, rcv_wup) == 72, "net_sock.rcv_wup");
_Static_assert(__builtin_offsetof(struct net_sock, rcv_wnd) == 76, "net_sock.rcv_wnd");
_Static_assert(__builtin_offsetof(struct net_sock, snd_wnd) == 80, "net_sock.snd_wnd");
_Static_assert(__builtin_offsetof(struct net_sock, snd_nxt) == 84, "net_sock.snd_nxt");
_Static_assert(__builtin_offsetof(struct net_sock, write_seq) == 88, "net_sock.write_seq");
_Static_assert(__builtin_offsetof(struct net_sock, lrcvtime) == 92, "net_sock.lrcvtime");
_Static_assert(__builtin_offsetof(struct net_sock, chrono_start) == 96, "net_sock.chrono_start");
_Static_assert(__builtin_offsetof(struct net_sock, chrono_rwnd) == 100, "net_sock.chrono_rwnd");
_Static_assert(__builtin_offsetof(struct net_sock, state) == 104, "net_sock.state");
_Static_assert(__builtin_offsetof(struct net_sock, chrono_type) == 105, "net_sock.chrono_type");

// net_sock runs only when the collector reads it, linked to the target's
// process: it visits the target's files and no one else's, so it needs no
// filter. A listener has no peer (dport 0), and key_from_sock leaves it out.
SEC("iter/task_file")
int net_sock(struct bpf_iter__task_file___net *ctx)
{
    struct file___net *file = ctx->file;
    if (!ctx->task || !file)
        return 0;
    unsigned short mode = BPF_CORE_READ(file, f_inode, i_mode);
    if ((mode & NET_S_IFMT) != NET_S_IFSOCK)
        return 0;
    struct socket___net *sock = BPF_CORE_READ(file, private_data);
    const struct sock___ptop *sk = sock ? BPF_CORE_READ(sock, sk) : 0;
    if (!sk)
        return 0;
    struct net_sock rec = {};
    if (!key_from_sock(sk, &rec.key))
        return 0;
    if (BPF_CORE_READ_BITFIELD_PROBED(sk, sk_type) != NET_SOCK_STREAM ||
        BPF_CORE_READ_BITFIELD_PROBED(sk, sk_protocol) != NET_IPPROTO_TCP)
        return 0;
    const struct tcp_sock___ptop *tp = (const void *)sk;
    rec.ino = BPF_CORE_READ(file, f_inode, i_ino);
    rec.state = BPF_CORE_READ(sk, __sk_common.skc_state);
    rec.rcv_nxt = BPF_CORE_READ(tp, rcv_nxt);
    rec.copied_seq = BPF_CORE_READ(tp, copied_seq);
    rec.rcv_wup = BPF_CORE_READ(tp, rcv_wup);
    rec.rcv_wnd = BPF_CORE_READ(tp, rcv_wnd);
    rec.snd_wnd = BPF_CORE_READ(tp, snd_wnd);
    rec.snd_nxt = BPF_CORE_READ(tp, snd_nxt);
    rec.write_seq = BPF_CORE_READ(tp, write_seq);
    rec.lrcvtime = BPF_CORE_READ((const struct inet_connection_sock___ptop *)(const void *)sk,
                                 icsk_ack.lrcvtime);
    rec.chrono_type = BPF_CORE_READ_BITFIELD_PROBED(tp, chrono_type);
    rec.chrono_start = BPF_CORE_READ(tp, chrono_start);
    rec.chrono_rwnd = BPF_CORE_READ(tp, chrono_stat[TCP_CHRONO_RWND_LIMITED - 1]);
    rec.jiffies = bpf_jiffies64();
    rec.ktime = bpf_ktime_get_ns();
    bpf_seq_write(ctx->meta->seq, &rec, sizeof(rec));
    return 0;
}
