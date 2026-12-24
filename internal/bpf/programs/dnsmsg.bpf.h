// SPDX-License-Identifier: GPL-2.0
// dnsmsg.bpf.h — a DNS message's header and question as a record, for the
// programs that read them: dns.bpf.c, of a target (#237), and nodedns.bpf.c, of
// every process on the machine. Mirrored in internal/bpf/dns_spec.go.
#ifndef PTOP_DNSMSG_BPF_H
#define PTOP_DNSMSG_BPF_H

#define DNS_HEADER 12
// A name has 255 bytes at most, and the type and class follow it.
#define DNS_QUESTION 259
// An address in ip6.arpa has 34 labels, and a search list adds to that. A name
// of more is counted as not read.
#define DNS_LABELS 48

#define DNS_QUERY    0 // a query, as the call that sends it was entered
#define DNS_RESPONSE 1 // a response, as the call that read it returned
#define DNS_UNSENT   2 // the send of the queries with this ts and tid failed
#define DNS_BROKEN   3 // a read of this socket failed: no answer comes on it
#define DNS_OPAQUE   4 // an answer was read and not understood
#define DNS_ANSWERS  5 // what follows the question of an answer to A or AAAA,
                       // behind its DNS_RESPONSE (#217). dns.bpf.c alone

// How much of it. An A record is 16 bytes and an AAAA record 28, behind the
// aliases that lead to them. What is past it reads as not known.
#define DNS_ANSWER_BYTES 1024

struct dns_event {
    __u64 ts_ns; // the send's entry, the receive's return
    __u64 sock;  // the socket's inode number, for matching
    __u32 tgid;
    __u32 tid;
    __s32 ret;   // DNS_UNSENT: the errno negated, or how many messages went.
                 // DNS_BROKEN: the errno negated, or 0: the peer closed.
                 // DNS_OPAQUE: the answer's id, or -1: not known
    __u16 family;
    __u16 flags; // the header's, host order
    __u8  addr[16]; // the resolver's
    __u16 id;
    __u16 ancount;
    __u16 qlen; // bytes of question; 0: the message had none
    __u8  kind;
    __u8  tcp;
    __u8  index; // of a query, in its call
    __u8  question[DNS_QUESTION];
};

_Static_assert(sizeof(struct dns_event) == 320, "dns_event: bpf.dnsEventSize");
_Static_assert(__builtin_offsetof(struct dns_event, tgid) == 16, "dns_event.tgid");
_Static_assert(__builtin_offsetof(struct dns_event, tid) == 20, "dns_event.tid");
_Static_assert(__builtin_offsetof(struct dns_event, ret) == 24, "dns_event.ret");
_Static_assert(__builtin_offsetof(struct dns_event, family) == 28, "dns_event.family");
_Static_assert(__builtin_offsetof(struct dns_event, flags) == 30, "dns_event.flags");
_Static_assert(__builtin_offsetof(struct dns_event, addr) == 32, "dns_event.addr");
_Static_assert(__builtin_offsetof(struct dns_event, id) == 48, "dns_event.id");
_Static_assert(__builtin_offsetof(struct dns_event, ancount) == 50, "dns_event.ancount");
_Static_assert(__builtin_offsetof(struct dns_event, qlen) == 52, "dns_event.qlen");
_Static_assert(__builtin_offsetof(struct dns_event, kind) == 54, "dns_event.kind");
_Static_assert(__builtin_offsetof(struct dns_event, tcp) == 55, "dns_event.tcp");
_Static_assert(__builtin_offsetof(struct dns_event, index) == 56, "dns_event.index");
_Static_assert(__builtin_offsetof(struct dns_event, question) == 57, "dns_event.question");

// The same first fields as dns_event, so that one parser tells them apart by
// kind. qlen is how many bytes of answers follow.
struct dns_answers {
    __u64 ts_ns;
    __u64 sock;
    __u32 tgid;
    __u32 tid;
    __s32 ret;
    __u16 family;
    __u16 flags;
    __u8  addr[16];
    __u16 id;
    __u16 ancount;
    __u16 qlen;
    __u8  kind;
    __u8  tcp;
    __u8  index;
    __u8  answers[DNS_ANSWER_BYTES];
};

_Static_assert(sizeof(struct dns_answers) == 1088, "dns_answers: bpf.dnsAnswersSize");
_Static_assert(__builtin_offsetof(struct dns_answers, qlen) == 52, "dns_answers.qlen");
_Static_assert(__builtin_offsetof(struct dns_answers, kind) == 54, "dns_answers.kind");
_Static_assert(__builtin_offsetof(struct dns_answers, answers) == 57, "dns_answers.answers");

// question copies the question at src, a label at a time, and returns its
// length: 0 when it does not end within avail bytes, or is no question. Each
// read takes a label and the length of the next, which are in the question
// too.
static __always_inline __u32 question(struct dns_event *e, __u64 src, __u64 avail)
{
    __u32 off = 0;
    if (avail < 5 || bpf_probe_read_user(&e->question[0], 1, (void *)src) != 0)
        return 0;
    for (int i = 0; i < DNS_LABELS; i++) {
        __u32 at = off & 0xff;
        __u32 n = e->question[at];
        if (n == 0) {
            if (off + 5 > avail || bpf_probe_read_user(&e->question[at + 1 > 255 ? 255 : at + 1], 4, (void *)(src + off + 1)) != 0)
                return 0;
            return off + 5;
        }
        // 0xc0 is a pointer to an earlier name, and a question has none.
        if (n > 63 || off + n + 1 > 254 || off + n + 2 > avail)
            return 0;
        __u32 to = (off + 1) & 0xff;
        __u32 size = (n & 63) + 1;
        if (to > DNS_QUESTION - 64)
            return 0;
        if (bpf_probe_read_user(&e->question[to], size, (void *)(src + off + 1)) != 0)
            return 0;
        off += n + 1;
    }
    return 0;
}

#endif
