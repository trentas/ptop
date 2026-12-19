// mapcalls.c — the mapping calls the selftest's mapcalls case plants (#264).
//
// N_THREADS threads, released N_ROUNDS times together by one FUTEX_WAKE each,
// and each released thread makes exactly four calls:
//
//   mmap(PROT_READ|PROT_EXEC, anonymous)     memory: a map call; security: an exec mapping
//   mprotect(PROT_READ|PROT_WRITE|PROT_EXEC) security: an exec mapping
//   munmap                                   memory: an unmap call
//   brk(0)                                   memory: a brk call (asks, moves nothing)
//
// Threads woken together are what made the kernel skip a per-syscall event's
// program (#261): one preempted inside it holds the program's slot on its CPU.
// The counts reach this program as -D defines, so the grader and the workload
// share them.
//
// It starts its threads (their stacks are mmaps of their own), prints "ready"
// and waits for a byte on stdin, so nothing before the probes attach is in the
// reading. It then plants, prints "done", and waits for stdin to close, with
// every thread still alive: a thread's exit may unmap its stack.
#define _GNU_SOURCE
#include <errno.h>
#include <linux/futex.h>
#include <limits.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

static int round_word[N_ROUNDS];
static int finished;

static void die(const char *what)
{
    fprintf(stderr, "mapcalls: %s: %s\n", what, strerror(errno));
    exit(2);
}

static void *worker(void *arg)
{
    (void)arg;
    for (int r = 0; r < N_ROUNDS; r++) {
        while (__atomic_load_n(&round_word[r], __ATOMIC_ACQUIRE) == 0)
            syscall(SYS_futex, &round_word[r], FUTEX_WAIT_PRIVATE, 0, NULL, NULL, 0);
        long p = syscall(SYS_mmap, 0, 4096, PROT_READ | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p == -1)
            die("mmap");
        if (syscall(SYS_mprotect, p, 4096, PROT_READ | PROT_WRITE | PROT_EXEC))
            die("mprotect");
        if (syscall(SYS_munmap, p, 4096))
            die("munmap");
        syscall(SYS_brk, 0);
        __atomic_add_fetch(&finished, 1, __ATOMIC_RELEASE);
    }
    char c;
    while (read(0, &c, 1) > 0) // hold until stdin closes
        ;
    return NULL;
}

int main(void)
{
    pthread_t t[N_THREADS];
    for (int i = 0; i < N_THREADS; i++)
        if (pthread_create(&t[i], NULL, worker, NULL))
            die("pthread_create");
    printf("ready\n");
    fflush(stdout);
    char c;
    if (read(0, &c, 1) != 1)
        die("wait for the go");

    struct timespec settle = {0, 2 * 1000 * 1000}, nap = {0, 50 * 1000};
    for (int r = 0; r < N_ROUNDS; r++) {
        nanosleep(&settle, NULL); // long enough for every thread to block
        __atomic_store_n(&round_word[r], 1, __ATOMIC_RELEASE);
        syscall(SYS_futex, &round_word[r], FUTEX_WAKE_PRIVATE, INT_MAX, NULL, NULL, 0);
        while (__atomic_load_n(&finished, __ATOMIC_ACQUIRE) < (r + 1) * N_THREADS)
            nanosleep(&nap, NULL);
    }
    printf("done\n");
    fflush(stdout);
    while (read(0, &c, 1) > 0)
        ;
    return 0;
}
