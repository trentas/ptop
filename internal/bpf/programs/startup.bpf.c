// SPDX-License-Identifier: GPL-2.0
//
// startup.bpf.c — one start of a program (#243): from its exec to the first
// connection a listener of its own takes, with where the time of its threads
// went between the milestones.
//
//   sched/sched_process_exec   → the window opens at the root's; its chain
//   sched/sched_process_fork   → a thread or a process of the tree is born
//   sched/sched_process_exit   → the root's last thread ends the window
//   sched/sched_switch, sched_wakeup → each thread's time, by what it was
//   sock/inet_sock_set_state   → connects and what became of each; listeners;
//                                the first connection one of them takes
//   raw_syscalls/sys_enter     → the first message sent to port 53; a file's open or read
//   raw_syscalls/sys_exit      → what became of it, by the class of the file's path
//
// The tree is su_threads: every thread, by its global tid, from the root's
// exec down each fork. So the scheduler's programs, which run for every task on
// the host, look a pid up and stop there. The root is the first exec the target
// filter matches: ptop attaches before it starts the command (#226).
//
// Time is divided at the milestones here, and not by reading the totals at
// each: a reading comes late, by as much as ptop takes to wake. An interval
// that spans a milestone is split at it when it ends (spread).
//
// Once the window has ended every program leaves the maps as they are. A
// thread's open interval is in su_threads, since when and in what state, and
// ptop adds it up to the end.
//
// Under --node there is no target: a window opens at the first exec in each new
// container, of SU_SLOTS at once at most (#243). A window has an id, and its slot is
// the id's low bits. What a window's programs leave in the maps has the id, and what
// is left of one that has ended has an id no window has: is_open is then false, and
// ptop removes it before the slot is another's. A command's is the first id.
//
//   tp_btf/cgroup_mkdir        → a container is made: its first exec opens a window
//
// Maps:
//   su_target_pid  ARRAY[1]     struct target_filter (written by the Go loader)
//   su_window      ARRAY[1]     the window: its milestones, its end, the counts
//   su_threads     HASH         global tid → what it does and since when
//   su_time        PERCPU[1]    on a CPU, and waiting for one, by phase
//   su_waits       HASH         class of a wait → its time by phase
//   su_peers       HASH         an address connected to or waited on
//   su_socks       LRU          a connect() of the tree's → its peer
//   su_listen      HASH         the tree's listening endpoints
//   su_self        LRU          the local ends of the connections it opened
//   su_once        HASH         what happens once: claimed with BPF_NOEXIST
//   su_files       HASH         opens and bytes read, by the path's class and errno
//   su_open        LRU          a file the tree opened → its path's class
//   su_paths       LPM_TRIE     path prefix → class, by slot; ptop writes it
//   su_new         HASH         a container with no exec yet → when it was made
//   su_slots       HASH         the slots taken: claimed with BPF_NOEXIST
//   su_counts      ARRAY[1]     the containers' starts that no window followed
//   su_made        RINGBUF      the containers made, so that ptop attaches the rest

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_tracing.h>
#include "compat.bpf.h"
#include "restart.bpf.h"
#include "target.bpf.h"
#include "waitclass.bpf.h"

char LICENSE[] SEC("license") = "GPL";

// The layouts below are mirrored in internal/bpf/startup_spec.go.

#define SU_MARKS 16 // milestones that divide the time
#define SU_EXECS 6  // of them, at most, the root's own execs

#define SU_SLOTS 32
#define SU_FIRST SU_SLOTS // the first window's id, in slot 0

#define SU_MARK_EXEC    1
#define SU_MARK_DNS     2
#define SU_MARK_CONNECT 3
#define SU_MARK_LISTEN  4

#define SU_END_ACCEPT 1
#define SU_END_EXIT   2

#define SU_ON_CPU   0
#define SU_RUNNABLE 1
#define SU_ASLEEP   2

// Two bits more of a wait's class (waitclass.bpf.h ends at 22 and 31): the one
// fd it waits on is an IPv4 or IPv6 socket, and that socket is a listener.
#define SU_F_INET      (1u << 23)
#define SU_F_LISTENING (1u << 24)

#define SU_AF_INET  2
#define SU_AF_INET6 10
#define SU_TCP      6

#define SU_ESTABLISHED 1
#define SU_SYN_SENT    2
#define SU_SYN_RECV    3
#define SU_CLOSE       7
#define SU_LISTEN      10

#define SU_EPIPE        32
#define SU_ENONET       64
#define SU_ENETUNREACH  101
#define SU_ECONNRESET   104
#define SU_ETIMEDOUT    110
#define SU_ECONNREFUSED 111
#define SU_EHOSTDOWN    112
#define SU_EHOSTUNREACH 113

#define SU_EXITED 0x30 // X, Z in sched_switch's prev_state: the last switch-out
#define SU_SLEPT  0xff // its state bits; 0 is a preemption or a yield

#define SU_DNS_PORT 53
#define SIGNAL_GROUP_EXIT 0x00000004

// How long the window stays open, set by the loader.
const volatile __u64 limit_ns = 120ULL * 1000000000ULL;
const volatile __u32 node_wide = 0;
// Under --node: the programs that follow a tree are attached.
volatile __u32 following;

struct su_mark {
    __u64 ts_ns;
    __u32 kind;
    __u32 tgid; // global
    __u16 port; // SU_MARK_LISTEN
    __u16 _pad;
    char comm[16];
    __u32 _pad2;
};

struct su_window {
    __u64 mark_ns[SU_MARKS]; // when each phase begins
    __u64 end_ns;            // 0: open
    __u32 marks;
    __u32 root;              // the root's global tgid
    __u32 end_why;
    __s32 exit_code;         // SU_END_EXIT: wait()'s encoding
    __u32 end_port;          // SU_END_ACCEPT: the listener's
    __u32 _pad;
    __u64 threads;           // born in the window, the root's first one included
    __u64 execs;
    __u64 listens;
    __u64 self_accepts;      // its listeners' connections from the tree itself
    __u64 lost_threads;      // no room: their time is in no category
    __u64 lost_peers;        // no room: connects, and waits, of a new address
    __u64 lost_marks;        // no room: the phase before goes on
    __u64 lost_listens;      // no room: a connection there does not end the window
    __u64 lost_files;        // no room: opens, and reads, of a new class or errno
    __u64 cgroup_id;         // under --node: the container's
    __u32 id;                // written by ptop as it frees the slot
    __u32 _pad2;
};

struct su_peer_key {
    __u8  addr[16]; // IPv4 as ::ffff:a.b.c.d
    __u16 port;     // 0: none
    __u16 proto;
};

struct su_thread {
    __u64 since;
    __u32 state;
    __u32 cls; // SU_ASLEEP: on what
    struct su_peer_key peer;
    __u32 win;
    __u64 arg;  // of the call it is in: a path's address, or the fd it reads
    __u32 call; // its number and 1; 0: none that is about a file
    __u32 _pad;
};

struct su_wait_key {
    __u32 win;
    __u32 cls;
};

struct su_win_peer {
    __u32 win;
    struct su_peer_key peer;
};

struct su_once_key {
    __u32 win;
    __u32 what;
};

struct su_file_key {
    __u32 win;
    __u16 err; // 0: it opened
    __u8  cls;
    __u8  _pad;
};

struct su_file_row {
    __u64 opens;
    __u64 bytes;
};

struct su_open {
    __u64 ino;
    __u32 win;
    __u32 cls;
};

#define SU_PATH_LEN 252 // with the slot before it, the largest key an LPM trie takes
struct su_path_key {
    __u32 prefixlen; // in bits, the slot's among them
    __u32 slot;
    __u8  path[SU_PATH_LEN];
};

struct su_counts {
    __u64 no_slot;   // starts with every window taken
    __u64 late;      // starts before the programs were attached
    __u64 no_room;   // containers su_new had no room for
    __u64 sandboxes; // a pod's pause: no start to follow
};

struct su_time {
    __u64 on_cpu[SU_MARKS];
    __u64 runnable[SU_MARKS];
    __u64 unclassified[SU_MARKS]; // asleep, and su_waits had no room for its class
};

struct su_wait {
    __u64 ns[SU_MARKS];
};

struct su_peer {
    __u64 ns[SU_MARKS]; // threads asleep on it, by phase
    __u64 connect_ns;   // the attempts' own time, whatever the thread did meanwhile
    __u64 first_ns;
    __u64 attempts;
    __u64 established;
    __u64 refused;
    __u64 timed_out;
    __u64 unreachable;
    __u64 abandoned;    // closed by the tree while connecting
    __u64 failed;       // any other error
    __u64 reset;        // of the established ones
    __u64 retries;      // attempts made after one that failed
    __u64 last_failed;
};

struct su_sock {
    __u64 start_ns;
    struct su_peer_key peer;
    __u32 established;
    __u32 win;
    __u32 _pad;
};

struct su_endpoint {
    __u8  addr[16];
    __u32 netns;
    __u16 port;
    __u16 _pad;
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, struct target_filter);
    __uint(max_entries, 1);
} su_target_pid SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, struct su_window);
    __uint(max_entries, SU_SLOTS); // a command's: 1
} su_window SEC(".maps");

// A milestone's slot, claimed with BPF_NOEXIST: two at once take one each.
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, struct su_once_key); // what: the milestone's number
    __type(value, struct su_mark);
    __uint(max_entries, SU_MARKS);
} su_marks SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, __u32);
    __type(value, struct su_thread);
    __uint(max_entries, 16384);
} su_threads SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, __u32);
    __type(value, struct su_time);
    __uint(max_entries, SU_SLOTS); // a command's: 1
} su_time SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, struct su_wait_key);
    __type(value, struct su_wait);
    __uint(max_entries, 512);
} su_waits SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, struct su_win_peer);
    __type(value, struct su_peer);
    __uint(max_entries, 1024);
} su_peers SEC(".maps");

// Zeroes to create an entry from: neither value fits a program's stack.
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, struct su_peer);
    __uint(max_entries, 1);
} su_zero SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, __u64); // the struct sock's address, until its CLOSE
    __type(value, struct su_sock);
    __uint(max_entries, 8192);
} su_socks SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, struct su_endpoint);
    __type(value, __u32); // the window
    __uint(max_entries, 256);
} su_listen SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, struct su_endpoint);
    __type(value, __u32); // the window
    __uint(max_entries, 4096);
} su_self SEC(".maps");

#define SU_ONCE_DNS     1
#define SU_ONCE_CONNECT 2
#define SU_ONCE_END     3
#define SU_ONCE_PORT    0x10000 // + the port

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, struct su_once_key);
    __type(value, __u8);
    __uint(max_entries, 512);
} su_once SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, struct su_file_key);
    __type(value, struct su_file_row);
    __uint(max_entries, 256);
} su_files SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, __u64); // the struct file's address
    __type(value, struct su_open);
    __uint(max_entries, 16384);
} su_open SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __type(key, struct su_path_key);
    __type(value, __u32);
    __uint(max_entries, 4096);
    __uint(map_flags, BPF_F_NO_PREALLOC);
} su_paths SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, __u32);
    __type(value, struct su_path_key);
    __uint(max_entries, 1);
} su_path SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, __u64); // the cgroup's id
    __type(value, __u64);
    __uint(max_entries, 4096);
} su_new SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, __u32);
    __type(value, __u32);
    __uint(max_entries, SU_SLOTS);
} su_slots SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, struct su_counts);
    __uint(max_entries, 1);
} su_counts SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 64 * 1024);
} su_made SEC(".maps");

#define SU_NAME 128 // of a cgroup's name, what is read
struct su_name { char b[SU_NAME]; };
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, __u32);
    __type(value, struct su_name);
    __uint(max_entries, 1);
} su_name SEC(".maps");

struct signal_struct___startup {
    struct { int counter; } live;
    int group_exit_code;
    unsigned int flags;
} __attribute__((preserve_access_index));

struct task_struct___startup {
    int exit_code;
    struct task_struct___startup *group_leader;
    struct signal_struct___startup *signal;
} __attribute__((preserve_access_index));

struct kernfs_node___startup { __u64 id; const char *name; } __attribute__((preserve_access_index));
struct cgroup_root___startup { int hierarchy_id; } __attribute__((preserve_access_index));
struct cgroup___startup {
    struct kernfs_node___startup *kn;
    struct cgroup_root___startup *root;
} __attribute__((preserve_access_index));

struct ns_common___startup {
    unsigned int inum;
} __attribute__((preserve_access_index));

struct net___startup {
    struct ns_common___startup ns;
} __attribute__((preserve_access_index));

struct possible_net_t___startup {
    struct net___startup *net;
} __attribute__((preserve_access_index));

struct in6_addr___startup {
    __u8 b[16];
};

struct sock_common___startup {
    __be32 skc_daddr;
    __be16 skc_dport;
    unsigned short skc_family;
    volatile unsigned char skc_state;
    struct possible_net_t___startup skc_net;
    struct in6_addr___startup skc_v6_daddr;
} __attribute__((preserve_access_index));

struct sock___startup {
    struct sock_common___startup __sk_common;
    int sk_err;
    __u16 sk_protocol;
} __attribute__((preserve_access_index));

struct socket___startup {
    struct sock___startup *sk;
} __attribute__((preserve_access_index));

struct file___startup {
    void *private_data;
} __attribute__((preserve_access_index));

#if defined(__TARGET_ARCH_arm64)
struct pt_regs___startup {
    __u64 regs[31];
} __attribute__((preserve_access_index));
#define SU_ARG1(r) BPF_CORE_READ(r, regs[1])
#else
struct pt_regs___startup {
    unsigned long si;
} __attribute__((preserve_access_index));
#define SU_ARG1(r) BPF_CORE_READ(r, si)
#endif

// The tracepoints' records, checked against the kernel's before the load
// (#210). A leading _ is a field that is not read.
struct su_exec_args {
    unsigned long long _pad;
    unsigned int _filename;
    int pid;
    int old_pid;
};

struct trace_event_raw_sched_process_fork___startup {
    int child_pid;
} __attribute__((preserve_access_index));

struct su_exit_args {
    unsigned long long _pad;
};

// 6.16 and later: before, the event is of another type.
struct trace_event_raw_sched_process_exit___startup {
    _Bool group_dead;
} __attribute__((preserve_access_index));

struct su_switch_args {
    unsigned long long _pad;
    char _prev_comm[16];
    int prev_pid;
    int _prev_prio;
    long prev_state;
    char _next_comm[16];
    int next_pid;
};

struct su_wakeup_args {
    unsigned long long _pad;
    char _comm[16];
    int pid;
};

struct su_sock_args {
    unsigned long long _pad;
    const void *skaddr;
    int oldstate;
    int newstate;
    __u16 sport;
    __u16 dport;
    __u16 _family;
    __u16 protocol;
    __u8  _saddr[4];
    __u8  _daddr[4];
    __u8  saddr_v6[16]; // an IPv4 address mapped, on an IPv4 socket
    __u8  daddr_v6[16];
};

struct su_sys_enter_args {
    unsigned long long _pad;
    long id;
    unsigned long args[6];
};

struct su_sys_exit_args {
    unsigned long long _pad;
    long id;
    long ret;
};

static __always_inline struct su_window *window_of(__u32 id)
{
    __u32 slot = id & (SU_SLOTS - 1);
    struct su_window *w = bpf_map_lookup_elem(&su_window, &slot);
    return w && w->id == id ? w : 0;
}

static __always_inline int is_open(struct su_window *w, __u64 now)
{
    return w->marks && !w->end_ns && now - w->mark_ns[0] < limit_ns;
}

// once claims what happens once in a window.
static __always_inline int once(struct su_window *w, __u32 what)
{
    struct su_once_key k = {.win = w->id, .what = what};
    __u8 one = 1;
    return bpf_map_update_elem(&su_once, &k, &one, BPF_NOEXIST) == 0;
}

// mark records a milestone, and begins the phase after it.
static __always_inline void mark(struct su_window *w, __u32 kind, __u16 port, __u64 now)
{
    struct su_mark m = {.ts_ns = now, .kind = kind, .port = port};
    m.tgid = bpf_get_current_pid_tgid() >> 32;
    bpf_get_current_comm(m.comm, sizeof(m.comm));
#pragma unroll
    for (__u32 i = 0; i < SU_MARKS; i++) {
        struct su_once_key k = {.win = w->id, .what = i};
        if (i < w->marks || bpf_map_update_elem(&su_marks, &k, &m, BPF_NOEXIST) != 0)
            continue;
        w->mark_ns[i] = now;
        w->marks = i + 1; // last: a reader of marks finds its time
        return;
    }
    ATOMIC_ADD(&w->lost_marks, 1);
}

static __always_inline void end(struct su_window *w, __u32 why, __u32 port, __s32 code, __u64 now)
{
    if (!once(w, SU_ONCE_END))
        return;
    w->end_why = why;
    w->end_port = port;
    w->exit_code = code;
    w->end_ns = now;
}

// spread adds [from, to) to ns, each part to the phase it lies in. From the
// last milestone back, so that what is added is to - from whatever order two
// milestones a few nanoseconds apart were written in.
static __always_inline void spread(struct su_window *w, __u64 *ns, __u64 from, __u64 to)
{
    if (to <= from)
        return;
    __u32 last = (w->marks - 1) & (SU_MARKS - 1);
    if (from >= w->mark_ns[last]) {
        ATOMIC_ADD(&ns[last], to - from);
        return;
    }
#pragma unroll
    for (int i = SU_MARKS - 1; i >= 0; i--) {
        __u64 at = w->mark_ns[i];
        if (!at || at >= to)
            continue;
        __u64 start = from > at ? from : at;
        ATOMIC_ADD(&ns[i], to - start);
        to = start;
        if (to <= from)
            return;
    }
}

static __always_inline struct su_peer *peer_of(struct su_window *w, const struct su_peer_key *peer, __u64 now)
{
    struct su_win_peer key = {.win = w->id, .peer = *peer}, *k = &key;
    struct su_peer *p = bpf_map_lookup_elem(&su_peers, k);
    if (p)
        return p;
    __u32 zero = 0;
    struct su_peer *z = bpf_map_lookup_elem(&su_zero, &zero);
    if (z)
        bpf_map_update_elem(&su_peers, k, z, BPF_NOEXIST);
    p = bpf_map_lookup_elem(&su_peers, k);
    if (!p)
        ATOMIC_ADD(&w->lost_peers, 1);
    else if (!p->first_ns)
        p->first_ns = now;
    return p;
}

// charge closes the interval t is in at now.
static __always_inline void charge(struct su_window *w, struct su_thread *t, __u64 now)
{
    __u32 zero = 0, slot = w->id & (SU_SLOTS - 1);
    struct su_time *time = bpf_map_lookup_elem(&su_time, &slot);
    if (!time)
        return;
    __u64 *ns = time->on_cpu;
    if (t->state == SU_RUNNABLE) {
        ns = time->runnable;
    } else if (t->state == SU_ASLEEP) {
        struct su_wait_key cls = {.win = w->id, .cls = t->cls};
        struct su_wait *v = bpf_map_lookup_elem(&su_waits, &cls);
        if (!v) {
            // su_peer begins with su_wait's member, and is longer.
            void *z = bpf_map_lookup_elem(&su_zero, &zero);
            if (z)
                bpf_map_update_elem(&su_waits, &cls, z, BPF_NOEXIST);
            v = bpf_map_lookup_elem(&su_waits, &cls);
        }
        ns = v ? v->ns : time->unclassified;
        if (t->peer.port) {
            struct su_peer *p = peer_of(w, &t->peer, t->since);
            if (p)
                spread(w, p->ns, t->since, now);
        }
    }
    spread(w, ns, t->since, now);
}

static __always_inline void map_v4(__u8 *addr, __be32 v4)
{
    __builtin_memset(addr, 0, 10);
    addr[10] = addr[11] = 0xff;
    __builtin_memcpy(addr + 12, &v4, 4);
}

// fd_inet is the IPv4 or IPv6 socket the current task holds at fd, or 0.
static __always_inline struct sock___startup *fd_inet(long fd)
{
    struct file___ptop *f = fd_file(fd);
    if (!f || file_class(f) != FD_CLASS_SOCKET)
        return 0;
    struct socket___startup *so = BPF_CORE_READ((struct file___startup *)f, private_data);
    struct sock___startup *sk = so ? BPF_CORE_READ(so, sk) : 0;
    if (!sk)
        return 0;
    __u16 family = BPF_CORE_READ(sk, __sk_common.skc_family);
    return family == SU_AF_INET || family == SU_AF_INET6 ? sk : 0;
}

// waits_on_fd is the calls that wait on the fd in their first argument, where
// that fd can be a socket. The read and write family is by its class.
static __always_inline int waits_on_fd(long nr, __u32 cls)
{
    switch (nr) {
    case __NR_connect:
    case __NR_accept:
    case __NR_accept4:
    case __NR_recvfrom:
    case __NR_recvmsg:
    case __NR_recvmmsg:
    case __NR_sendto:
    case __NR_sendmsg:
    case __NR_sendmmsg:
        return 1;
    default:
        return ((cls >> OFFCPU_FD_SHIFT) & OFFCPU_FD_MASK) == FD_CLASS_SOCKET;
    }
}

static __always_inline int is_poll(long nr)
{
#ifdef __NR_poll
    if (nr == __NR_poll)
        return 1;
#endif
    return nr == __NR_ppoll;
}

// classify says what the current task, a thread of the tree, goes to sleep on.
// A poll of one fd waits on that fd: glibc's resolver waits so, and so does a
// connect with a timeout.
static __always_inline void classify(struct su_thread *t, long state)
{
    long nr, arg0;
    __u32 cls = wait_class(state, &nr, &arg0);
    long fd = -1;
    __builtin_memset(&t->peer, 0, sizeof(t->peer));
    if (nr >= 0 && !(cls & OFFCPU_F_STOPPED)) {
        if (is_poll(nr)) {
            struct pt_regs___startup *regs = (void *)bpf_task_pt_regs(bpf_get_current_task_btf());
            int one = -1;
            if (regs && SU_ARG1(regs) == 1 && bpf_probe_read_user(&one, sizeof(one), (void *)arg0) == 0)
                fd = one;
        } else if (waits_on_fd(nr, cls)) {
            fd = arg0;
        }
    }
    struct sock___startup *sk = fd >= 0 ? fd_inet(fd) : 0;
    if (sk) {
        cls |= SU_F_INET;
        __u16 proto = BPF_CORE_READ(sk, sk_protocol);
        if (proto == SU_TCP && BPF_CORE_READ(sk, __sk_common.skc_state) == SU_LISTEN) {
            cls |= SU_F_LISTENING;
        } else {
            if (BPF_CORE_READ(sk, __sk_common.skc_family) == SU_AF_INET)
                map_v4(t->peer.addr, BPF_CORE_READ(sk, __sk_common.skc_daddr));
            else
                BPF_CORE_READ_INTO(&t->peer.addr, sk, __sk_common.skc_v6_daddr);
            t->peer.proto = proto;
            t->peer.port = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
        }
    }
    t->cls = cls;
}

static __always_inline void born(struct su_window *w, __u32 tid, __u32 state, __u64 now)
{
    struct su_thread t = {.since = now, .state = state, .win = w->id};
    if (bpf_map_update_elem(&su_threads, &tid, &t, BPF_ANY) != 0)
        ATOMIC_ADD(&w->lost_threads, 1);
    ATOMIC_ADD(&w->threads, 1);
}

static __always_inline void begin(struct su_window *w, __u32 pid, __u64 now)
{
    w->root = pid;
    mark(w, SU_MARK_EXEC, 0, now);
    ATOMIC_ADD(&w->execs, 1);
    born(w, pid, SU_ON_CPU, now);
}

// container_exec opens a window for the first exec in a container: in its cgroup, or in one
// a runtime made below it. The lookup's hit is what the guard on user reads follows: su_new
// is node mode's filter, and no program but startup_container writes it.
static __always_inline void container_exec(__u32 pid, __u64 now)
{
    __u32 zero = 0;
    __u64 cgroup;
#pragma unroll
    for (int level = 1; level <= 12; level++) {
        cgroup = bpf_get_current_ancestor_cgroup_id(level);
        if (!cgroup)
            return;
        if (bpf_map_lookup_elem(&su_new, &cgroup))
            goto made;
    }
    return;
made:
    if (bpf_map_delete_elem(&su_new, &cgroup) != 0)
        return; // two at once: the other is the first
    struct su_counts *c = bpf_map_lookup_elem(&su_counts, &zero);
    if (!c)
        return;
    char comm[16];
    bpf_get_current_comm(comm, sizeof(comm));
    if (comm[0] == 'p' && comm[1] == 'a' && comm[2] == 'u' && comm[3] == 's' && comm[4] == 'e' && !comm[5]) {
        ATOMIC_ADD(&c->sandboxes, 1);
        return;
    }
    if (!following) {
        ATOMIC_ADD(&c->late, 1);
        return;
    }
#pragma unroll
    for (__u32 i = 0; i < SU_SLOTS; i++) {
        __u32 slot = i;
        if (bpf_map_update_elem(&su_slots, &slot, &pid, BPF_NOEXIST) != 0)
            continue;
        struct su_window *w = bpf_map_lookup_elem(&su_window, &slot);
        if (!w)
            return;
        w->cgroup_id = cgroup;
        begin(w, pid, now);
        bpf_ringbuf_output(&su_made, &cgroup, sizeof(cgroup), 0); // its mounts are to be read
        return;
    }
    ATOMIC_ADD(&c->no_slot, 1);
}

SEC("tracepoint/sched/sched_process_exec")
int startup_exec(struct su_exec_args *ctx)
{
    __u32 pid = (__u32)ctx->pid, old = (__u32)ctx->old_pid;
    __u64 now = bpf_ktime_get_ns();
    // A thread that execs takes its leader's pid, and the leader gets its. The
    // leader's last switch-out can come after that: it then took the entry
    // under old, and this thread has gone on under the leader's.
    struct su_window *w;
    struct su_thread *t = bpf_map_lookup_elem(&su_threads, &old);
    if (!t) {
        t = bpf_map_lookup_elem(&su_threads, &pid);
        if (!t) {
            if (node_wide)
                container_exec(pid, now);
            else if ((w = window_of(SU_FIRST)) && !w->root && pid_is_target(&su_target_pid))
                begin(w, pid, now);
            return 0;
        }
    }
    w = window_of(t->win);
    if (!w)
        return 0;
    if (!is_open(w, now))
        return 0;
    if (!node_wide && !pid_is_target(&su_target_pid))
        return 0;
    ATOMIC_ADD(&w->execs, 1);
    if (old != pid) {
        charge(w, t, now);
        struct su_thread n = {.since = now, .state = SU_ON_CPU, .win = w->id};
        bpf_map_delete_elem(&su_threads, &old);
        if (bpf_map_update_elem(&su_threads, &pid, &n, BPF_ANY) != 0)
            ATOMIC_ADD(&w->lost_threads, 1);
    }
    // The chain of the root: a shell, and then what it became.
    if (pid == w->root) {
        if (w->marks < SU_EXECS)
            mark(w, SU_MARK_EXEC, 0, now);
        else
            ATOMIC_ADD(&w->lost_marks, 1);
    }
    return 0;
}

SEC("tracepoint/sched/sched_process_fork")
int startup_fork(struct trace_event_raw_sched_process_fork___startup *ctx)
{
    __u32 tid = (__u32)bpf_get_current_pid_tgid();
    struct su_thread *t = bpf_map_lookup_elem(&su_threads, &tid);
    if (!t)
        return 0;
    struct su_window *w = window_of(t->win);
    __u64 now = bpf_ktime_get_ns();
    if (!w || !is_open(w, now) || (!node_wide && !pid_is_target(&su_target_pid)))
        return 0;
    born(w, (__u32)ctx->child_pid, SU_RUNNABLE, now);
    return 0;
}

// The root's last thread is gone. Before 6.16 nothing in the event says so, and
// two that exit together can both read live as 0. Both read the group's code
// then.
SEC("tracepoint/sched/sched_process_exit")
int startup_exit(struct su_exit_args *ctx)
{
    struct trace_event_raw_sched_process_exit___startup *own = (void *)ctx;
    __u64 id = bpf_get_current_pid_tgid();
    __u32 tgid = id >> 32, tid = (__u32)id;
    struct su_thread *t = bpf_map_lookup_elem(&su_threads, &tid);
    if (!t && node_wide)
        return 0;
    struct su_window *w = window_of(t ? t->win : SU_FIRST);
    if (!w || !w->root || tgid != w->root)
        return 0;
    __u64 now = bpf_ktime_get_ns();
    if (!is_open(w, now))
        return 0;
    struct task_struct___startup *task = (void *)bpf_get_current_task();
    struct signal_struct___startup *sig = BPF_CORE_READ(task, signal);
    if (bpf_core_field_exists(own->group_dead) ? !own->group_dead : BPF_CORE_READ(sig, live.counter) != 0)
        return 0;
    __s32 code = BPF_CORE_READ(sig, flags) & SIGNAL_GROUP_EXIT
                     ? BPF_CORE_READ(sig, group_exit_code)
                     : BPF_CORE_READ(task, group_leader, exit_code);
    end(w, SU_END_EXIT, 0, code, now);
    return 0;
}

SEC("tracepoint/sched/sched_switch")
int startup_switch(struct su_switch_args *ctx)
{
    __u64 now = 0;
    struct su_window *w;
    __u32 prev = (__u32)ctx->prev_pid;
    struct su_thread *t = bpf_map_lookup_elem(&su_threads, &prev);
    if (t && (w = window_of(t->win)) && is_open(w, now = bpf_ktime_get_ns())) {
        long state = ctx->prev_state;
        charge(w, t, now);
        if (state & SU_EXITED) {
            bpf_map_delete_elem(&su_threads, &prev);
        } else {
            t->since = now;
            if (state & SU_SLEPT) {
                classify(t, state);
                t->state = SU_ASLEEP;
            } else {
                t->state = SU_RUNNABLE;
            }
        }
    }

    __u32 next = (__u32)ctx->next_pid;
    t = bpf_map_lookup_elem(&su_threads, &next);
    if (t && (w = window_of(t->win)) && is_open(w, now ? now : (now = bpf_ktime_get_ns()))) {
        charge(w, t, now);
        t->since = now;
        t->state = SU_ON_CPU;
    }
    return 0;
}

// A thread of the tree's stops waiting for what it slept on, and starts
// waiting for a CPU. Its runqueue is locked, so no switch-in races this.
SEC("tracepoint/sched/sched_wakeup")
int startup_wakeup(struct su_wakeup_args *ctx)
{
    __u32 pid = (__u32)ctx->pid;
    struct su_thread *t = bpf_map_lookup_elem(&su_threads, &pid);
    if (!t || t->state != SU_ASLEEP)
        return 0;
    struct su_window *w = window_of(t->win);
    __u64 now = bpf_ktime_get_ns();
    if (!w || !is_open(w, now))
        return 0;
    charge(w, t, now);
    t->since = now;
    t->state = SU_RUNNABLE;
    return 0;
}

static __always_inline void endpoint(struct su_endpoint *e, const void *sk, const __u8 *addr, __u16 port)
{
    __builtin_memset(e, 0, sizeof(*e));
    __builtin_memcpy(e->addr, addr, 16);
    e->netns = BPF_CORE_READ((const struct sock___startup *)sk, __sk_common.skc_net.net, ns.inum);
    e->port = port;
}

// on_listener is the window whose tree has a listener at e, at its address or at every
// address of either family, or 0.
static __always_inline __u32 on_listener(struct su_endpoint *e)
{
    __u32 *win = bpf_map_lookup_elem(&su_listen, e);
    if (win)
        return *win;
    map_v4(e->addr, 0);
    win = bpf_map_lookup_elem(&su_listen, e);
    if (win)
        return *win;
    __builtin_memset(e->addr, 0, 16);
    win = bpf_map_lookup_elem(&su_listen, e);
    return win ? *win : 0;
}

// connect_ended counts what became of a connect(): the errno the kernel left on
// the socket before it closed it (#236), or none, when the tree closed it.
static __always_inline void connect_ended(struct su_peer *p, int err)
{
    switch (err) {
    case 0:
        ATOMIC_ADD(&p->abandoned, 1);
        break;
    case SU_ECONNREFUSED:
        ATOMIC_ADD(&p->refused, 1);
        break;
    case SU_ETIMEDOUT:
        ATOMIC_ADD(&p->timed_out, 1);
        break;
    case SU_ENETUNREACH:
    case SU_EHOSTUNREACH:
    case SU_EHOSTDOWN:
    case SU_ENONET:
        ATOMIC_ADD(&p->unreachable, 1);
        break;
    default:
        ATOMIC_ADD(&p->failed, 1);
    }
    p->last_failed = 1;
}

SEC("tracepoint/sock/inet_sock_set_state")
int startup_sock(struct su_sock_args *ctx)
{
    if (ctx->protocol != SU_TCP)
        return 0;
    struct su_window *w;
    struct su_thread *t;
    __u64 now = bpf_ktime_get_ns();
    __u64 sk = (__u64)(unsigned long)ctx->skaddr;
    int state = ctx->newstate, was = ctx->oldstate;
    __u32 tid = (__u32)bpf_get_current_pid_tgid();
    struct su_endpoint e;

    // connect() and listen() run in their caller.
    if (state == SU_SYN_SENT) {
        t = bpf_map_lookup_elem(&su_threads, &tid);
        if (!t || !(w = window_of(t->win)) || !is_open(w, now))
            return 0;
        struct su_sock s = {.start_ns = now, .win = w->id};
        __builtin_memcpy(s.peer.addr, ctx->daddr_v6, 16);
        s.peer.port = ctx->dport;
        s.peer.proto = SU_TCP;
        struct su_peer *p = peer_of(w, &s.peer, now);
        if (p) {
            ATOMIC_ADD(&p->attempts, 1);
            if (p->last_failed) {
                p->last_failed = 0;
                ATOMIC_ADD(&p->retries, 1);
            }
        }
        // Without a row too: its local end tells a connection of the tree's to
        // itself.
        bpf_map_update_elem(&su_socks, &sk, &s, BPF_ANY);
        if (once(w, SU_ONCE_CONNECT))
            mark(w, SU_MARK_CONNECT, 0, now);
        return 0;
    }
    if (state == SU_LISTEN) {
        t = bpf_map_lookup_elem(&su_threads, &tid);
        if (!t || !(w = window_of(t->win)) || !is_open(w, now))
            return 0;
        __u32 win = w->id;
        endpoint(&e, ctx->skaddr, ctx->saddr_v6, ctx->sport);
        if (bpf_map_update_elem(&su_listen, &e, &win, BPF_ANY) != 0)
            ATOMIC_ADD(&w->lost_listens, 1);
        ATOMIC_ADD(&w->listens, 1);
        if (once(w, SU_ONCE_PORT + ctx->sport))
            mark(w, SU_MARK_LISTEN, ctx->sport, now);
        return 0;
    }
    if (state == SU_CLOSE && was == SU_LISTEN) {
        endpoint(&e, ctx->skaddr, ctx->saddr_v6, ctx->sport);
        bpf_map_delete_elem(&su_listen, &e);
        return 0;
    }
    // A handshake one of its listeners answered is through. In softirq: whose
    // it is comes from the endpoint alone (#135).
    if (state == SU_ESTABLISHED && was == SU_SYN_RECV) {
        endpoint(&e, ctx->skaddr, ctx->saddr_v6, ctx->sport);
        __u32 win = on_listener(&e);
        if (!win || !(w = window_of(win)) || !is_open(w, now))
            return 0;
        // From the tree itself, a health check of its own say: nobody outside
        // has reached it yet. Its client's end was established first.
        endpoint(&e, ctx->skaddr, ctx->daddr_v6, ctx->dport);
        __u32 *self = bpf_map_lookup_elem(&su_self, &e);
        if (self && *self == win)
            ATOMIC_ADD(&w->self_accepts, 1);
        else
            end(w, SU_END_ACCEPT, ctx->sport, 0, now);
        return 0;
    }

    struct su_sock *s = bpf_map_lookup_elem(&su_socks, &sk);
    if (!s)
        return 0;
    __u32 win = s->win;
    if (!(w = window_of(win)) || !is_open(w, now))
        return 0;
    struct su_win_peer k = {.win = win, .peer = s->peer};
    struct su_peer *p = bpf_map_lookup_elem(&su_peers, &k);
    if (state == SU_ESTABLISHED && was == SU_SYN_SENT) {
        endpoint(&e, ctx->skaddr, ctx->saddr_v6, ctx->sport);
        bpf_map_update_elem(&su_self, &e, &win, BPF_ANY);
        s->established = 1;
        if (p) {
            ATOMIC_ADD(&p->established, 1);
            ATOMIC_ADD(&p->connect_ns, now - s->start_ns);
        }
    } else if (state == SU_CLOSE) {
        const struct sock___startup *so = (void *)(unsigned long)sk;
        int err = BPF_CORE_READ(so, sk_err);
        if (p && !s->established) {
            ATOMIC_ADD(&p->connect_ns, now - s->start_ns);
            connect_ended(p, err);
        } else if (p && (err == SU_ECONNRESET || err == SU_EPIPE)) {
            ATOMIC_ADD(&p->reset, 1);
        }
        bpf_map_delete_elem(&su_socks, &sk);
    }
    return 0;
}

struct su_msghdr {
    __u64 name;
    __u32 namelen;
    __u32 _pad;
};

struct su_sockaddr {
    __u16 family;
    __be16 port;
};

// path_arg_of is the argument that has the path nr opens, or -1.
static __always_inline int path_arg_of(long nr)
{
    switch (nr) {
#ifdef __NR_open
    case __NR_open:
    case __NR_creat:
        return 0;
#endif
    case __NR_openat:
#ifdef __NR_openat2
    case __NR_openat2:
#endif
        return 1;
    }
    return -1;
}

static __always_inline int reads_fd(long nr)
{
    return nr == __NR_read || nr == __NR_pread64 || nr == __NR_readv || nr == __NR_preadv || nr == __NR_preadv2;
}

// The first message to port 53, by a socket connected there or by the address
// the call names. What it asks is the dns probe's (#237). And the open or the read of a
// file, for its exit, which has no arguments.
SEC("tracepoint/raw_syscalls/sys_enter")
int startup_sys_enter(struct su_sys_enter_args *ctx)
{
    long nr = ctx->id;
    int path = path_arg_of(nr);
    if (path >= 0 || reads_fd(nr)) {
        __u32 tid = (__u32)bpf_get_current_pid_tgid();
        struct su_thread *t = bpf_map_lookup_elem(&su_threads, &tid);
        if (!t || in_compat_call())
            return 0;
        // Two loads, or clang computes the field's address, which the verifier refuses up to
        // 6.12.
        __u64 first = ctx->args[0];
        barrier_var(first);
        __u64 second = ctx->args[1];
        barrier_var(second);
        t->arg = path == 1 ? second : first;
        t->call = (__u32)nr + 1;
        return 0;
    }
    switch (nr) {
    case __NR_sendto:
    case __NR_sendmsg:
    case __NR_sendmmsg:
    case __NR_write:
    case __NR_writev:
        break;
    default:
        return 0;
    }
    __u32 tid = (__u32)bpf_get_current_pid_tgid();
    struct su_thread *t = bpf_map_lookup_elem(&su_threads, &tid);
    if (!t)
        return 0;
    struct su_once_key dns = {.win = t->win, .what = SU_ONCE_DNS};
    if (bpf_map_lookup_elem(&su_once, &dns))
        return 0;
    struct su_window *w = window_of(t->win);
    __u64 now = bpf_ktime_get_ns();
    if (!w || !is_open(w, now))
        return 0;
    struct sock___startup *sk = fd_inet((long)ctx->args[0]);
    if (!sk)
        return 0;
    __u16 port = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
    __u64 name = 0;
    if (nr == __NR_sendto) {
        name = ctx->args[4];
    } else if (nr == __NR_sendmsg || nr == __NR_sendmmsg) {
        // An mmsghdr begins with its msghdr.
        struct su_msghdr h = {};
        if (bpf_probe_read_user(&h, sizeof(h), (void *)ctx->args[1]) == 0)
            name = h.name;
    }
    if (name) {
        struct su_sockaddr a = {};
        if (bpf_probe_read_user(&a, sizeof(a), (void *)name) == 0 &&
            (a.family == SU_AF_INET || a.family == SU_AF_INET6))
            port = bpf_ntohs(a.port);
    }
    if (port == SU_DNS_PORT && once(w, SU_ONCE_DNS))
        mark(w, SU_MARK_DNS, 0, now);
    return 0;
}

// path_class_of is the class of a path by the longest prefix of it that ptop gave the
// window (#242), as the call passed it. 0: a relative one, or one no prefix covers.
static __always_inline __u32 path_class_of(struct su_window *w, __u64 uptr)
{
    __u32 zero = 0;
    struct su_path_key *k = bpf_map_lookup_elem(&su_path, &zero);
    if (!k || !uptr)
        return 0;
    long n = bpf_probe_read_user_str(k->path, sizeof(k->path), (const void *)uptr);
    if (n <= 1)
        return 0;
    k->slot = w->id & (SU_SLOTS - 1);
    k->prefixlen = 32 + (__u32)(n - 1) * 8;
    __u32 *cls = bpf_map_lookup_elem(&su_paths, k);
    return cls ? *cls : 0;
}

// The files a start turns to: each open that ended, and the bytes read of a regular file.
// An open that a signal stopped is entered again, and is counted then.
SEC("tracepoint/raw_syscalls/sys_exit")
int startup_sys_exit(struct su_sys_exit_args *ctx)
{
    long nr = ctx->id, ret = ctx->ret;
    int opens = path_arg_of(nr) >= 0;
    if (!opens && !reads_fd(nr))
        return 0;
    __u32 tid = (__u32)bpf_get_current_pid_tgid();
    struct su_thread *t = bpf_map_lookup_elem(&su_threads, &tid);
    if (!t || t->call != (__u32)nr + 1 || ret_restarts(ret))
        return 0;
    t->call = 0;
    struct su_window *w = window_of(t->win);
    if (!w || !is_open(w, bpf_ktime_get_ns()))
        return 0;
    struct su_file_key k = {.win = w->id};
    if (opens)
        k.cls = path_class_of(w, t->arg);
    if (opens && ret < 0) {
        k.err = -ret;
    } else {
        if (!opens && ret <= 0)
            return 0;
        struct file___ptop *f = fd_file(opens ? ret : (int)t->arg);
        if (file_class(f) == FD_CLASS_FILE) {
            __u64 key = (__u64)(unsigned long)f, ino = BPF_CORE_READ(f, f_inode, i_ino);
            if (opens) {
                struct su_open o = {.ino = ino, .win = w->id, .cls = k.cls};
                bpf_map_update_elem(&su_open, &key, &o, BPF_ANY);
            } else {
                // One opened before the start, or by another tree, is of no class.
                struct su_open *o = bpf_map_lookup_elem(&su_open, &key);
                if (o && o->win == w->id && o->ino == ino)
                    k.cls = o->cls;
            }
        } else if (!opens) {
            return 0;
        }
    }
    struct su_file_row *row = bpf_map_lookup_elem(&su_files, &k);
    if (!row) {
        struct su_file_row none = {};
        bpf_map_update_elem(&su_files, &k, &none, BPF_NOEXIST);
        row = bpf_map_lookup_elem(&su_files, &k);
    }
    if (!row)
        ATOMIC_ADD(&w->lost_files, 1);
    else if (opens)
        ATOMIC_ADD(&row->opens, 1);
    else
        ATOMIC_ADD(&row->bytes, ret);
    return 0;
}

static __always_inline int is_hex(char c)
{
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
}

// name_at reads a byte of a name. The mask is on the register the load adds: up to 6.12 the
// verifier refuses an index that clang has turned into a negative offset.
static __always_inline char name_at(const char *b, __u32 i)
{
    i &= SU_NAME - 1;
    barrier_var(i);
    return b[i];
}

// names_container is a cgroup whose name ends in a container's id, with ".scope" after it
// or not. ptop looks at the whole path when it reads the window (ContainerOf).
static __always_inline int names_container(const char *b, long n)
{
    if (n <= 64 || n > SU_NAME)
        return 0;
    __u32 end = n - 1; // without the NUL
    if (name_at(b, end - 1) == 'e' && name_at(b, end - 6) == '.')
        end -= 6;
    if (end < 64)
        return 0;
#pragma unroll
    for (__u32 i = 1; i <= 64; i++) {
        if (!is_hex(name_at(b, end - i)))
            return 0;
    }
    return 1;
}

SEC("tp_btf/cgroup_mkdir")
int BPF_PROG(startup_container, struct cgroup___startup *cgrp)
{
    __u32 zero = 0;
    struct su_name *name = bpf_map_lookup_elem(&su_name, &zero);
    struct su_counts *c = bpf_map_lookup_elem(&su_counts, &zero);
    if (!name || !c || BPF_CORE_READ(cgrp, root, hierarchy_id) != 0)
        return 0;
    long n = bpf_probe_read_kernel_str(name->b, sizeof(name->b), BPF_CORE_READ(cgrp, kn, name));
    if (!names_container(name->b, n))
        return 0;
    __u64 id = BPF_CORE_READ(cgrp, kn, id), now = bpf_ktime_get_ns();
    if (bpf_map_update_elem(&su_new, &id, &now, BPF_ANY) != 0)
        ATOMIC_ADD(&c->no_room, 1);
    bpf_ringbuf_output(&su_made, &id, sizeof(id), 0);
    return 0;
}
