// SPDX-License-Identifier: GPL-2.0
//
// tlsverify.bpf.h — what tlsverify.bpf.c, at the TLS libraries, leaves for
// tlsmeta.bpf.c, at the system calls, to join (#215). The library knows whether
// it verifies the server's certificate and not to whom it is about to speak; the
// ClientHello's send knows the socket. Both happen on one thread, or in Go on one
// goroutine.
//
// The maps are tlsmeta's: tlsverify's own declarations are replaced by them when
// it loads.

#ifndef PTOP_TLSVERIFY_BPF_H
#define PTOP_TLSVERIFY_BPF_H

#include <linux/bpf.h>
#include <linux/types.h>
#include <bpf/bpf_helpers.h>

#define TV_OPENSSL 1
#define TV_GO      2

// What the library was told, of one handshake. The data of a TM_VERIFY record.
struct tv_info {
    __u64 id;   // of the handshake, never 0
    __u64 copy; // of the stack it was begun from (stackcopy.bpf.h); 0: none
    __u8 lib;
    __u8 checks; // the library refuses a certificate it cannot verify
    __u8 custom; // the program gave it a check of its own
    __u8 _pad[5];
};

// A handshake under way on a thread, or a goroutine.
struct tv_call {
    struct tv_info info;
    __u64 ssl; // OpenSSL's
};

// What is remembered of an SSL between its calls.
struct tv_ssl {
    __u64 id;
    __u64 copy;
    __u8 linked; // its socket was found
    __u8 waited; // a call ended before the handshake did
    __u8 done;
    __u8 asked;  // SSL_get_verify_result was called
    __u8 _pad[4];
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, __u64); // pid_tgid
    __type(value, struct tv_call);
    __uint(max_entries, 8192);
} tv_threads SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, __u64); // the runtime.g: one process's
    __type(value, struct tv_call);
    __uint(max_entries, 8192);
} tv_goroutines SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, __u64); // the SSL: one process's
    __type(value, struct tv_ssl);
    __uint(max_entries, 16384);
} tv_ssls SEC(".maps");

#endif /* PTOP_TLSVERIFY_BPF_H */
