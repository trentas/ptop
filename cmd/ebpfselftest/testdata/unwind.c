// unwind.c: stacks with no frame pointers, for the selftest's unwind case
// (#221). Built -O2 -fomit-frame-pointer, so a frame-pointer walk loses the
// callers and only .eh_frame finds them.
//
// usage: unwind <modes> <ms>, modes a comma list of:
//   chain   burn_chain <- level_d <- level_c <- level_b <- level_a <- chain_thread
//   libc    cmp_burn <- qsort's frames in libc <- through_libc <- libc_thread
//   deep    burn_deep <- recurse x DEEP <- deep_thread: deeper than any unwind
//   kernel  1 MiB reads of /dev/zero: samples in kernel mode
//
// It prints "ready", waits for a byte on stdin, runs every mode on a thread
// of its own for <ms>, prints "done", and exits at stdin's EOF: the selftest
// symbolizes the stacks while the process still exists.
#define _GNU_SOURCE
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#ifndef DEEP
#define DEEP 200
#endif

#define NOINLINE __attribute__((noinline))

static volatile int stop_burn;
static volatile unsigned long sink;

static unsigned long now_ns(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (unsigned long)t.tv_sec * 1000000000UL + (unsigned long)t.tv_nsec;
}

// Burn in the function that expands it, so the sample's leaf is that
// function. The clock is read every ~20000 steps, so a sample rarely lands in
// the vDSO, which this unwinder does not read.
#define BURN(ns, salt)                                                          \
    do {                                                                        \
        unsigned long end_ = now_ns() + (ns);                                   \
        unsigned long x_ = (salt);                                              \
        do {                                                                    \
            for (int i_ = 0; i_ < 20000; i_++)                                  \
                x_ = x_ * 6364136223846793005UL + 1442695040888963407UL;        \
            sink += x_;                                                         \
        } while (now_ns() < end_);                                              \
    } while (0)

// ─── chain ───────────────────────────────────────────────────────────────────
// Each level keeps a frame of its own size, and uses it after the call, so
// no call is a tail call and no two levels are the same code.

NOINLINE static void burn_chain(unsigned long ns)
{
    volatile char pad[64];
    pad[0] = 5;
    BURN(ns, 1);
    sink += pad[0];
}

NOINLINE static void level_d(unsigned long ns)
{
    volatile char pad[48];
    pad[1] = 4;
    burn_chain(ns);
    sink += pad[1];
}

NOINLINE static void level_c(unsigned long ns)
{
    volatile char pad[80];
    pad[2] = 3;
    level_d(ns);
    sink += pad[2] * 3;
}

NOINLINE static void level_b(unsigned long ns)
{
    volatile char pad[32];
    pad[3] = 2;
    level_c(ns);
    sink += pad[3] * 5;
}

NOINLINE static void level_a(unsigned long ns)
{
    volatile char pad[96];
    pad[4] = 1;
    level_b(ns);
    sink += pad[4] * 7;
}

static void *chain_thread(void *arg)
{
    unsigned seed = 1;
    (void)arg;
    while (!stop_burn)
        level_a(1000000UL + (unsigned long)(rand_r(&seed) % 4000000));
    return NULL;
}

// ─── libc ────────────────────────────────────────────────────────────────────

static unsigned cmp_seed = 7;

NOINLINE static int cmp_burn(const void *a, const void *b)
{
    unsigned long x = cmp_seed;
    int n = 1 + rand_r(&cmp_seed) % 4;
    for (int k = 0; k < n; k++)
        for (int i = 0; i < 20000; i++)
            x = x * 6364136223846793005UL + 1442695040888963407UL;
    sink += x;
    int l = *(const int *)a, r = *(const int *)b;
    return (l > r) - (l < r);
}

NOINLINE static void through_libc(unsigned seed)
{
    int v[64];
    for (int i = 0; i < 64; i++)
        v[i] = rand_r(&seed);
    qsort(v, 64, sizeof v[0], cmp_burn);
    sink += (unsigned long)v[0];
}

static void *libc_thread(void *arg)
{
    unsigned seed = 2;
    (void)arg;
    while (!stop_burn)
        through_libc(seed++);
    return NULL;
}

// ─── deep ────────────────────────────────────────────────────────────────────

NOINLINE static void burn_deep(unsigned long ns)
{
    BURN(ns, 9);
}

NOINLINE static void recurse(int n, unsigned long ns)
{
    volatile char pad[96];
    pad[n % 96] = (char)n;
    if (n == 0)
        burn_deep(ns);
    else
        recurse(n - 1, ns);
    sink += pad[n % 96];
}

static void *deep_thread(void *arg)
{
    unsigned seed = 3;
    (void)arg;
    while (!stop_burn)
        recurse(DEEP, 1000000UL + (unsigned long)(rand_r(&seed) % 4000000));
    return NULL;
}

// ─── kernel ──────────────────────────────────────────────────────────────────

NOINLINE static void read_zero(int fd, char *buf)
{
    if (read(fd, buf, 1 << 20) < 0)
        abort();
    sink += (unsigned char)buf[0];
}

static void *kernel_thread(void *arg)
{
    (void)arg;
    int fd = open("/dev/zero", O_RDONLY);
    char *buf = malloc(1 << 20);
    if (fd < 0 || !buf)
        abort();
    while (!stop_burn)
        read_zero(fd, buf);
    return NULL;
}

int main(int argc, char **argv)
{
    if (argc != 3) {
        fprintf(stderr, "usage: unwind <modes> <ms>\n");
        return 2;
    }
    struct {
        const char *name;
        void *(*fn)(void *);
    } modes[] = {
        {"chain", chain_thread},
        {"libc", libc_thread},
        {"deep", deep_thread},
        {"kernel", kernel_thread},
    };
    pthread_t th[4];
    int run[4] = {0}, n = 0;
    char *list = strdup(argv[1]);
    for (char *m = strtok(list, ","); m; m = strtok(NULL, ","))
        for (int i = 0; i < 4; i++)
            if (!strcmp(m, modes[i].name))
                run[i] = 1;

    printf("ready\n");
    fflush(stdout);
    char c;
    if (read(0, &c, 1) != 1)
        return 1;
    for (int i = 0; i < 4; i++)
        if (run[i] && pthread_create(&th[n++], NULL, modes[i].fn, NULL))
            return 1;
    usleep((useconds_t)atol(argv[2]) * 1000);
    stop_burn = 1;
    for (int i = 0; i < n; i++)
        pthread_join(th[i], NULL);
    printf("done\n");
    fflush(stdout);
    while (read(0, &c, 1) > 0) {
    }
    return 0;
}
