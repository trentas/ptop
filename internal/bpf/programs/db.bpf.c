// SPDX-License-Identifier: GPL-2.0
//
// db.bpf.c — the statements a database server runs: when each began and ended, its text,
// and what its thread waited on meanwhile (#213).
//
// The functions the issue names, exec_simple_query and exec_execute_message, are static:
// no packaged PostgreSQL has their symbols. These are exported, for extensions to call:
//
//   pgstat_report_activity(state, text)  "running" at each message of the client's that has
//                                        a statement: a query, or a parse, a bind, an
//                                        execute. Another state once the client is answered.
//   PortalRun                            the statement runs. A parse or a bind never gets here.
//
//   dispatch_command(thd, data, command)    of MySQL: a command, from here to its return
//   mysqld_stmt_prepare(thd, text, n, stmt) the text of a prepared statement
//   mysqld_stmt_execute(thd, stmt, …)       that statement runs
//
// The text goes to ptop's memory, and no further: it keeps a template with no literal.
//
// What the thread waits on is seen at sched_switch, by the server's own account of it where
// it keeps one (PostgreSQL's wait_event_info, in the backend's memory), and otherwise as
// the offcpu probe has it (waitclass.bpf.h). Those two programs can be detached alone.

#include <linux/bpf.h>
#include <linux/ptrace.h>
#include <linux/types.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include "target.bpf.h"
#include "waitclass.bpf.h"
#include "probecost.bpf.h"

char LICENSE[] SEC("license") = "GPL";

#define DB_WAITS 8       // the kinds of wait of one statement
#define DB_TEXT_SMALL 480
#define DB_TEXT_MOST 4096 // a power of two

#define DB_REC_TEXT 1     // the text of the statement a thread runs
#define DB_REC_PREPARED 2 // the text of a prepared statement, by its address
#define DB_REC_END 3

struct db_wait {
    __u32 key; // the server's class << 8 | which, of the client's; or the kernel's (bit 31)
    __u32 count;
    __u64 ns;
};

struct db_thread {
    __u64 start;
    __u64 text;
    __u64 stmt;
    __u64 event; // where the server says what it waits on; 0: it does not
    __u64 off_at;
    __u64 runq_ns;
    __u32 seq;
    __u32 text_len;
    __u32 off_key; // 0: it was preempted
    __u32 waits_lost;
    __u8 open;
    __u8 ran;
    __u8 pad[6];
    struct db_wait waits[DB_WAITS];
};

struct db_text_head {
    __u32 kind;
    __u32 tgid;
    __u32 tid;
    __u32 seq;
    __u64 stmt;
    __s32 len; // -1: it could not be read
    __u32 cut;
};

struct db_text_small {
    struct db_text_head h;
    char text[DB_TEXT_SMALL];
};

struct db_text_big {
    struct db_text_head h;
    char text[DB_TEXT_MOST];
};

struct db_end {
    __u32 kind;
    __u32 tgid;
    __u32 tid;
    __u32 seq;
    __u64 stmt;
    __u64 start;
    __u64 end;
    __u64 runq_ns;
    __u32 waits_lost; // more kinds of wait than there is room for: their time is in none
    __u32 pad;
    struct db_wait waits[DB_WAITS];
};

struct db_counters {
    __u64 ring_lost;
    __u64 threads_full; // statements of a thread there was no room for
    __u64 not_run;      // prepared or bound, or refused before they ran
    __u64 unfinished;   // the thread ended in the middle of one
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, struct target_filter);
    __uint(max_entries, 1);
} db_target_pid SEC(".maps");

// thread (the kernel's own pid) → its statement. An entry goes when the thread does.
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, __u32);
    __type(value, struct db_thread);
    __uint(max_entries, 16384);
} db_threads SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, struct db_thread);
    __uint(max_entries, 1);
} db_zero SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 22);
} db_events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, __u32);
    __type(value, struct db_counters);
    __uint(max_entries, 1);
} db_counters SEC(".maps");

// What the two programs of the switches cost, beside probe_cost for the uprobes.
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, __u32);
    __type(value, struct probe_cost);
    __uint(max_entries, 1);
} db_switch_cost SEC(".maps");

const volatile __u64 wake_bytes = 1 << 20;
// The target is a postmaster: its children run the statements.
const volatile __u32 of_children = 0;
// BackendState's STATE_RUNNING, which PostgreSQL 18 moved.
const volatile __u32 pg_running = 2;
// From where pgstat_report_activity is probed to the variable that points to the backend's wait event.
const volatile __s64 pg_event_from = 0;

#define COUNT(field)                                                          \
    do {                                                                      \
        __u32 __z = 0;                                                        \
        struct db_counters *__c = bpf_map_lookup_elem(&db_counters, &__z);    \
        if (__c)                                                              \
            __c->field++;                                                     \
    } while (0)

// ─── The target ─────────────────────────────────────────────────────────────

struct upid___db {
    int nr;
} __attribute__((preserve_access_index));
struct pid___db {
    unsigned int level;
    struct upid___db numbers[1];
} __attribute__((preserve_access_index));
struct task_struct___db {
    struct task_struct___db *real_parent;
    struct pid___db *thread_pid;
} __attribute__((preserve_access_index));

// A PostgreSQL server forks a process for each connection. With --pid naming the
// postmaster, they are what the target runs its statements in. They are in its pid
// namespace, where its own number is the filter's.
static __always_inline int child_of_target(void)
{
    __u32 zero = 0;
    struct target_filter *t = bpf_map_lookup_elem(&db_target_pid, &zero);
    struct bpf_pidns_info ns = {};
    if (!t || bpf_get_ns_current_pid_tgid(t->dev, t->ino, &ns, sizeof(ns)) != 0)
        return 0;
    struct task_struct___db *task = (void *)bpf_get_current_task();
    struct pid___db *pid = BPF_CORE_READ(task, real_parent, thread_pid);
    unsigned int level = BPF_CORE_READ(pid, level);
    if (!pid || level > 32)
        return 0;
    struct upid___db *u = __builtin_preserve_access_index(&pid->numbers[0]);
    u = (void *)u + level * bpf_core_type_size(struct upid___db);
    return BPF_CORE_READ(u, nr) == t->pid;
}

// Each its own branch: a path that joins another's would reach a read of the target's memory
// without the filter's answer, as the check of the bytecode sees it (#211).
#define ONLY_TARGET()                              \
    do {                                           \
        if (of_children) {                         \
            if (!child_of_target())                \
                return 0;                          \
        } else if (!pid_is_target(&db_target_pid)) \
            return 0;                              \
    } while (0)

static __always_inline struct db_thread *thread_of(__u32 tid)
{
    struct db_thread *t = bpf_map_lookup_elem(&db_threads, &tid);
    if (t)
        return t;
    __u32 zero = 0;
    struct db_thread *none = bpf_map_lookup_elem(&db_zero, &zero);
    if (!none)
        return 0;
    bpf_map_update_elem(&db_threads, &tid, none, BPF_NOEXIST);
    t = bpf_map_lookup_elem(&db_threads, &tid);
    if (!t)
        COUNT(threads_full);
    return t;
}

// ─── The records ────────────────────────────────────────────────────────────

static __always_inline void submit(void *r)
{
    __u64 held = bpf_ringbuf_query(&db_events, BPF_RB_AVAIL_DATA);
    bpf_ringbuf_submit(r, held >= wake_bytes ? BPF_RB_FORCE_WAKEUP : BPF_RB_NO_WAKEUP);
}

static __always_inline void text_head(struct db_text_head *h, __u32 kind, __u32 seq, __u64 stmt)
{
    __u64 id = bpf_get_current_pid_tgid();
    h->kind = kind;
    h->tgid = id >> 32;
    h->tid = (__u32)id;
    h->seq = seq;
    h->stmt = stmt;
    h->cut = 0;
}

// send_string sends a text that ends in a 0.
static __always_inline void send_string(__u32 seq, __u64 at)
{
    struct db_text_small *s = bpf_ringbuf_reserve(&db_events, sizeof(*s), 0);
    if (!s) {
        COUNT(ring_lost);
        return;
    }
    text_head(&s->h, DB_REC_TEXT, seq, 0);
    long n = bpf_probe_read_user_str(s->text, sizeof(s->text), (void *)at);
    if (n != sizeof(s->text)) {
        s->h.len = n > 0 ? n - 1 : -1;
        submit(s);
        return;
    }
    bpf_ringbuf_discard(s, BPF_RB_NO_WAKEUP);
    struct db_text_big *b = bpf_ringbuf_reserve(&db_events, sizeof(*b), 0);
    if (!b) {
        COUNT(ring_lost);
        return;
    }
    text_head(&b->h, DB_REC_TEXT, seq, 0);
    n = bpf_probe_read_user_str(b->text, sizeof(b->text), (void *)at);
    b->h.len = n > 0 ? n - 1 : -1;
    b->h.cut = n == sizeof(b->text);
    submit(b);
}

// send_bytes sends a text of a known length.
static __always_inline void send_bytes(__u32 kind, __u32 seq, __u64 stmt, __u64 at, __u32 len)
{
    if (len <= DB_TEXT_SMALL) {
        struct db_text_small *s = bpf_ringbuf_reserve(&db_events, sizeof(*s), 0);
        if (!s) {
            COUNT(ring_lost);
            return;
        }
        text_head(&s->h, kind, seq, stmt);
        asm volatile("" : "+r"(len)); // the verifier has to see the bound it is read by
        if (len > DB_TEXT_SMALL)
            len = DB_TEXT_SMALL;
        s->h.len = bpf_probe_read_user(s->text, len, (void *)at) == 0 ? (__s32)len : -1;
        submit(s);
        return;
    }
    struct db_text_big *b = bpf_ringbuf_reserve(&db_events, sizeof(*b), 0);
    if (!b) {
        COUNT(ring_lost);
        return;
    }
    text_head(&b->h, kind, seq, stmt);
    b->h.cut = len > DB_TEXT_MOST;
    asm volatile("" : "+r"(len));
    if (len > DB_TEXT_MOST)
        len = DB_TEXT_MOST;
    b->h.len = bpf_probe_read_user(b->text, len, (void *)at) == 0 ? (__s32)len : -1;
    submit(b);
}

static __always_inline void begin(struct db_thread *t, __u64 now)
{
    t->start = now;
    t->stmt = 0;
    t->text = 0;
    t->text_len = 0;
    t->off_at = 0;
    t->runq_ns = 0;
    t->waits_lost = 0;
    t->ran = 0;
    t->seq++;
    __builtin_memset(t->waits, 0, sizeof(t->waits));
    t->open = 1;
}

static __always_inline void end(struct db_thread *t, __u64 now)
{
    t->open = 0;
    struct db_end *e = bpf_ringbuf_reserve(&db_events, sizeof(*e), 0);
    if (!e) {
        COUNT(ring_lost);
        return;
    }
    __u64 id = bpf_get_current_pid_tgid();
    e->kind = DB_REC_END;
    e->tgid = id >> 32;
    e->tid = (__u32)id;
    e->seq = t->seq;
    e->stmt = t->stmt;
    e->start = t->start;
    e->end = now;
    e->runq_ns = t->runq_ns;
    e->waits_lost = t->waits_lost;
    e->pad = 0;
    __builtin_memcpy(e->waits, t->waits, sizeof(e->waits));
    submit(e);
}

// ─── PostgreSQL ─────────────────────────────────────────────────────────────

SEC("uprobe/pg_activity")
int uprobe_pg_activity(struct pt_regs *ctx)
{
    ONLY_TARGET();
    __u64 t0 = cost_begin(COST_ENTRY);
    __u64 now = bpf_ktime_get_ns();
    __u32 state = (__u32)PT_REGS_PARM1(ctx);
    __u64 text = PT_REGS_PARM2(ctx);
    struct db_thread *t = thread_of((__u32)bpf_get_current_pid_tgid());
    if (!t)
        goto out;
    if (t->open && t->ran)
        end(t, now);
    if (state != pg_running || !text) {
        if (t->open)
            COUNT(not_run);
        t->open = 0;
        goto out;
    }
    // A parse, a bind and an execute are one statement, from the first of them.
    if (!t->open) {
        begin(t, now);
        __u64 event = 0;
        if (pg_event_from)
            bpf_probe_read_user(&event, sizeof(event), (void *)(PT_REGS_IP(ctx) + pg_event_from));
        t->event = event;
    }
    t->text = text;
out:
    cost_end(t0);
    return 0;
}

SEC("uprobe/pg_portal_run")
int uprobe_pg_portal_run(struct pt_regs *ctx)
{
    __u32 tid = (__u32)bpf_get_current_pid_tgid();
    struct db_thread *t = bpf_map_lookup_elem(&db_threads, &tid);
    if (!t)
        return 0;
    __u64 t0 = cost_begin(COST_ENTRY);
    if (t->open && !t->ran) { // not the second of a query's statements, nor one inside another
        t->ran = 1;
        send_string(t->seq, t->text);
    }
    cost_end(t0);
    return 0;
}

// ─── MySQL ──────────────────────────────────────────────────────────────────

#define COM_QUERY 3
#define COM_STMT_EXECUTE 23

struct com_query {
    __u64 text;
    __u32 len;
};

SEC("uprobe/my_dispatch")
int uprobe_my_dispatch(struct pt_regs *ctx)
{
    ONLY_TARGET();
    __u64 t0 = cost_begin(COST_ENTRY);
    __u32 command = (__u32)PT_REGS_PARM3(ctx);
    if (command != COM_QUERY && command != COM_STMT_EXECUTE)
        goto out;
    struct db_thread *t = thread_of((__u32)bpf_get_current_pid_tgid());
    if (!t)
        goto out;
    begin(t, bpf_ktime_get_ns());
    if (command == COM_QUERY) {
        struct com_query q = {};
        t->ran = 1;
        if (bpf_probe_read_user(&q, sizeof(q), (void *)PT_REGS_PARM2(ctx)) == 0)
            send_bytes(DB_REC_TEXT, t->seq, 0, q.text, q.len);
    }
out:
    cost_end(t0);
    return 0;
}

SEC("uretprobe/my_dispatch")
int uretprobe_my_dispatch(struct pt_regs *ctx)
{
    __u32 tid = (__u32)bpf_get_current_pid_tgid();
    struct db_thread *t = bpf_map_lookup_elem(&db_threads, &tid);
    if (!t)
        return 0;
    __u64 t0 = cost_begin(COST_RETURN);
    if (t->open && t->ran)
        end(t, bpf_ktime_get_ns());
    else if (t->open)
        COUNT(not_run);
    t->open = 0;
    cost_end(t0);
    return 0;
}

SEC("uprobe/my_prepare")
int uprobe_my_prepare(struct pt_regs *ctx)
{
    ONLY_TARGET();
    __u64 t0 = cost_begin(COST_ENTRY);
    send_bytes(DB_REC_PREPARED, 0, PT_REGS_PARM4(ctx), PT_REGS_PARM2(ctx), (__u32)PT_REGS_PARM3(ctx));
    cost_end(t0);
    return 0;
}

SEC("uprobe/my_execute")
int uprobe_my_execute(struct pt_regs *ctx)
{
    __u32 tid = (__u32)bpf_get_current_pid_tgid();
    struct db_thread *t = bpf_map_lookup_elem(&db_threads, &tid);
    if (!t)
        return 0;
    __u64 t0 = cost_begin(COST_ENTRY);
    if (t->open && !t->ran) {
        t->ran = 1;
        t->stmt = PT_REGS_PARM2(ctx);
    }
    cost_end(t0);
    return 0;
}

// ─── What it waits on ───────────────────────────────────────────────────────

struct db_switch_args {
    unsigned long long _pad;     // common_type/flags/preempt_count/pid (8B)
    char _prev_comm[16];         // offset 8
    int prev_pid;                // offset 24
    int _prev_prio;              // offset 28
    long prev_state;             // offset 32
    char _next_comm[16];         // offset 40
    int next_pid;                // offset 56
};

#define PG_WAIT_CLIENT 0x06

static __always_inline void add_wait(struct db_thread *t, __u32 key, __u64 ns)
{
#pragma unroll
    for (int i = 0; i < DB_WAITS; i++) {
        struct db_wait *w = &t->waits[i];
        if (w->key && w->key != key)
            continue;
        w->key = key;
        w->count++;
        w->ns += ns;
        return;
    }
    t->waits_lost++;
}

SEC("tracepoint/sched/sched_switch")
int handle_db_switch(struct db_switch_args *ctx)
{
    __u32 prev = ctx->prev_pid, next = ctx->next_pid;
    __u64 now = 0;
    // An entry is a thread of the target's: only its own statements make one.
    struct db_thread *t = bpf_map_lookup_elem(&db_threads, &prev);
    if (t && t->open) {
        now = bpf_ktime_get_ns();
        __u32 key = 0;
        if (ctx->prev_state & 0xff) {
            __u32 event = 0;
            if (t->event)
                bpf_probe_read_user(&event, sizeof(event), (void *)t->event);
            __u32 class = event >> 24;
            if (class) {
                key = class << 8 | (class == PG_WAIT_CLIENT ? event & 0xff : 0);
            } else {
                long nr, arg0;
                key = wait_class(ctx->prev_state, &nr, &arg0);
            }
        }
        t->off_key = key;
        t->off_at = now;
    }
    struct db_thread *n = bpf_map_lookup_elem(&db_threads, &next);
    if (n && n->open && n->off_at) {
        if (!now)
            now = bpf_ktime_get_ns();
        __u64 ns = now - n->off_at;
        n->off_at = 0;
        if (n->off_key)
            add_wait(n, n->off_key, ns);
        else
            n->runq_ns += ns;
    }
    if (!now)
        return 0;
    __u32 zero = 0;
    struct probe_cost *c = bpf_map_lookup_elem(&db_switch_cost, &zero);
    if (c && !(++c->entries & (COST_TIME_EVERY - 1))) {
        c->timed++;
        c->timed_ns += bpf_ktime_get_ns() - now;
    }
    return 0;
}

struct db_exit_args {
    unsigned long long _pad;
    char _comm[16];
    int pid; // the thread's
};

SEC("tracepoint/sched/sched_process_exit")
int handle_db_exit(struct db_exit_args *ctx)
{
    __u32 tid = ctx->pid;
    struct db_thread *t = bpf_map_lookup_elem(&db_threads, &tid);
    if (!t)
        return 0;
    if (t->open && t->ran)
        COUNT(unfinished);
    bpf_map_delete_elem(&db_threads, &tid);
    return 0;
}
