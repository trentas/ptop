// Threads that wait for a CPU, and know for how long (#238).
//
//   noderunq spin <cpu> <ms> <threads>    each runs for ms on the CPU, or waits for it
//   noderunq pass <cpu> <ms> <threads>    a byte goes round between them all the time, and
//                                         they go before any thread that is not real time
//   noderunq nap <ms> <threads> <nap ms>  each runs 2ms of CPU and naps, by turns, on any
//
// It prints the ns its threads were ready and did not run, from when each was made: the
// clock's time less their own CPU time, and less the naps they asked for.

#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

static long ms, nap;
static long long over;
static int pass, threads, ring[256][2];
static long long waited;

static long long now(clockid_t c)
{
    struct timespec t;
    clock_gettime(c, &t);
    return t.tv_sec * 1000000000LL + t.tv_nsec;
}

// Each reads a byte of its pipe and writes it to the next one's: a switch a byte.
static void *passes(void *arg)
{
    long i = (long)arg;
    char b;
    while (read(ring[i][0], &b, 1) == 1) {
        if (now(CLOCK_MONOTONIC) >= over) // one end for them all, or one waits for a byte for good
            b = 'q';
        if (write(ring[(i + 1) % threads][1], &b, 1) != 1 || b == 'q')
            break;
    }
    return 0;
}

static void *run(void *arg)
{
    long long from = *(long long *)arg, napped = 0;
    long long end = from + ms * 1000000LL;
    while (now(CLOCK_MONOTONIC) < end) {
        if (!nap)
            continue;
        long long until = now(CLOCK_THREAD_CPUTIME_ID) + 2000000;
        while (now(CLOCK_THREAD_CPUTIME_ID) < until)
            ;
        struct timespec t = {.tv_sec = nap / 1000, .tv_nsec = nap % 1000 * 1000000};
        while (nanosleep(&t, &t) != 0 && errno == EINTR)
            ;
        napped += nap * 1000000LL;
    }
    long long w = now(CLOCK_MONOTONIC) - from - now(CLOCK_THREAD_CPUTIME_ID) - napped;
    __atomic_fetch_add(&waited, w, __ATOMIC_RELAXED);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc != 5)
        return 98;
    if (strcmp(argv[1], "nap")) {
        cpu_set_t set;
        CPU_ZERO(&set);
        CPU_SET(atoi(argv[2]), &set);
        if (sched_setaffinity(0, sizeof(set), &set) != 0)
            return 97;
        ms = atol(argv[3]);
        threads = atoi(argv[4]);
        pass = !strcmp(argv[1], "pass");
        over = now(CLOCK_MONOTONIC) + ms * 1000000LL;
        struct sched_param first = {.sched_priority = 1};
        if (pass && syscall(SYS_sched_setscheduler, 0, SCHED_FIFO, &first) != 0 /* musl has none */)
            return 95;
    } else {
        ms = atol(argv[2]);
        threads = atoi(argv[3]);
        nap = atol(argv[4]);
    }
    pthread_t t[256];
    static long long made[256];
    for (int i = 0; pass && i < threads; i++)
        if (pipe(ring[i]) != 0)
            return 94;
    if (pass && write(ring[0][1], "x", 1) != 1)
        return 93;
    for (int i = 0; i < threads; i++) {
        made[i] = now(CLOCK_MONOTONIC);
        if (pthread_create(&t[i], 0, pass ? passes : run, pass ? (void *)(long)i : &made[i]) != 0)
            return 96;
    }
    for (int i = 0; i < threads; i++)
        pthread_join(t[i], 0);
    printf("%lld\n", waited);
    return 0;
}
