// The workload of bench/stackcopy/run.sh (#221): one thread per lane whose
// events carry a copied stack, each pinned to a CPU of its own.
//
//   target <pause_us>    0: as fast as each goes
//
// Each thread times its calls by its own CPU clock, which holds the probes'
// traps and programs, and not the time it was preempted: a uprobe's program is
// preemptible, and on a busy host the kernel's run time of it is mostly that.
// Paced, each call is timed; flat out, 256 at a time. For every line it reads
// it prints, per lane in the order heap, offcpu, futex, security, the events
// and the median ns a call took since the last line.
//
//   cc -O2 -fomit-frame-pointer -fno-builtin -pthread -o target target.c

#define _GNU_SOURCE
#include <linux/futex.h>
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#define KEEP 65536

static long pause_us;
static int word;
void *volatile slot;

static struct {
    pthread_mutex_t mu;
    unsigned long events;
    unsigned n;
    unsigned ns[KEEP];
} lanes[4];

static unsigned long cpu_ns(void) {
    struct timespec t;
    clock_gettime(CLOCK_THREAD_CPUTIME_ID, &t);
    return t.tv_sec * 1000000000UL + t.tv_nsec;
}

static void *lane(void *arg) {
    long l = (long)arg;
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(l % sysconf(_SC_NPROCESSORS_ONLN), &set);
    pthread_setaffinity_np(pthread_self(), sizeof set, &set);
    void *page = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    struct timespec ns = {0, 20000}, gap = {0, pause_us * 1000};
    int batch = pause_us ? 1 : 256;
    for (;;) {
        unsigned long t0 = cpu_ns();
        for (int i = 0; i < batch; i++) {
            switch (l) {
            case 0:
                slot = malloc(64);
                break;
            case 1:
                syscall(SYS_nanosleep, &ns, NULL);
                break;
            case 2:
                // The word does not hold 1: the call returns at once, and is
                // still a wait the probe copies at its entry.
                syscall(SYS_futex, &word, FUTEX_WAIT_PRIVATE, 1, NULL, NULL, 0);
                break;
            case 3:
                mprotect(page, 4096, PROT_READ | PROT_EXEC);
                break;
            }
            if (l == 0)
                free(slot);
        }
        unsigned long took = cpu_ns() - t0;
        // Its waits are few: the reader takes it once in seconds.
        pthread_mutex_lock(&lanes[l].mu);
        lanes[l].ns[lanes[l].n++ % KEEP] = took / batch;
        lanes[l].events += batch;
        pthread_mutex_unlock(&lanes[l].mu);
        if (pause_us)
            nanosleep(&gap, NULL);
    }
    return NULL;
}

static int by_ns(const void *a, const void *b) {
    unsigned x = *(const unsigned *)a, y = *(const unsigned *)b;
    return (x > y) - (x < y);
}

static void report(void) {
    static unsigned ns[KEEP];
    for (int l = 0; l < 4; l++) {
        pthread_mutex_lock(&lanes[l].mu);
        unsigned n = lanes[l].n < KEEP ? lanes[l].n : KEEP;
        memcpy(ns, lanes[l].ns, n * sizeof *ns);
        unsigned long events = lanes[l].events;
        lanes[l].n = lanes[l].events = 0;
        pthread_mutex_unlock(&lanes[l].mu);
        qsort(ns, n, sizeof *ns, by_ns);
        printf("%lu %u ", events, n ? ns[n / 2] : 0);
    }
    printf("\n");
}

int main(int argc, char **argv) {
    char line[8];
    pause_us = argc > 1 ? atol(argv[1]) : 0;
    setvbuf(stdout, NULL, _IONBF, 0);
    for (long i = 0; i < 4; i++) {
        pthread_t t;
        pthread_create(&t, NULL, lane, (void *)i);
    }
    printf("ready\n");
    while (fgets(line, sizeof line, stdin))
        report();
    return 0;
}
