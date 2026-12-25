# Node-wide flows: where the bytes and the real destination come from (#222)

Measured with prototypes on arm64, 7.3.8, on 2026-12-25. Nothing of it is in ptop
yet.

## The destination after NAT

| Candidate | Result |
|---|---|
| `__nf_conntrack_confirm`, a kprobe | **Chosen.** Runs once a connection, when its NAT is decided, and has both tuples: the one the socket has and the one the reply comes from |
| the IP header after the NAT hook | not prototyped. It would run once a packet, and the join below is needed all the same |
| `cgroup_skb/egress` | not prototyped. It needs `CAP_NET_ADMIN`. By design it runs in the pod's namespace, before the host translates |

A pod's packet is translated in the host's network namespace, where it has no
socket left (`skb->sk` was NULL). So the join is by the original tuple, which is the
socket's own 4-tuple. In the prototype a client in a namespace of its own dialled
10.96.0.10:80, translated and masqueraded in another:

    nat 10.7.1.2:35646 to 10.96.0.10:80 is 10.7.2.2 port 8080, no socket
    established 10.7.1.2:35646 -> 10.96.0.10

The translation is recorded before the connection is established.

Not tried: IPVS, a client in the host's own namespace, IPv6, a conntrack module
loaded after ptop. A connection older than the attach has no record, and is
`unresolved`.

## The bytes

The issue proposed the points where the network collector counts, once a syscall.
The kernel keeps the totals already (`tcp_sock`), so nothing has to run there:

- at CLOSE, in the hook node mode has on `inet_sock_set_state`;
- for the connections still open, by a `task_file` iterator at each reading.

`bytes_sent - bytes_retrans` is the payload sent. `bytes_received` counts the
peer's FIN as one byte. For 100,000 bytes one way and 7,000 the other the two ends
read 100,000 and 7,000 sent, and 100,001 and 7,001 received.

A reading of every TCP socket of the host, on ptop's own CPU:

| Sockets | Fastest | Median |
|---|---:|---:|
| 23, in 3,004 fds of 717 threads | 0.55 ms | 0.55 ms |
| about 20,000 | 4.4 ms | 5.4 ms |

At one reading every 10 s the second is about 0.05% of a core.

UDP keeps no such totals. Its bytes need a hook on every datagram.
