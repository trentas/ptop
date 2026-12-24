// The target of the unwindlanes case (#221): waits, sleeps, allocations and
// mappings made from known functions, in a program with no frame pointers.
//
// In every lane two functions reach the same primitive the same way, so the
// kernel's frame-pointer walk gives both the same stack, and only the unwound
// copies can tell them apart. Each function keeps a frame of its own: noinline,
// and work after the call so it is not a tail call.
//
// It waits for a line on stdin, plants what argv names, prints "done", and
// stays until stdin closes.

#include <linux/futex.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

// Unmangled, so the grader names them as they are written.
#define KEEP extern "C" __attribute__((noinline))
#define THREAD extern "C"

volatile int sink;
char *volatile slot;
char *kept[1024];
int nkept;

static uint64_t now_ns(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000000000ull + t.tv_nsec;
}

KEEP void nap(long ns) {
    struct timespec t = {ns / 1000000000L, ns % 1000000000L};
    syscall(SYS_nanosleep, &t, nullptr);
    sink++;
}

// ─── heap, through libstdc++'s operator new ─────────────────────────────────

KEEP void new_keeps(size_t n) {
    char *p = new char[n];
    kept[nkept++] = p;
    sink++;
}

KEEP void new_drops(size_t n) {
    char *p = new char[n];
    slot = p; // so the pair is not dropped
    delete[] slot;
    sink++;
}

// Paced under the copies' budget: every allocation is copied.
THREAD void *heap_paced(void *) {
    for (int i = 0; i < KEEPS; i++) {
        new_keeps(KEEP_BYTES);
        for (int j = 0; j < DROPS / KEEPS; j++) {
            new_drops(DROP_BYTES);
            nap(6000000);
        }
    }
    return nullptr;
}

// Flat out: far past the budget, so the copies are a sample. The kept blocks
// are one allocation in ten thousand, and all of the live bytes.
THREAD void *heap_burst(void *) {
    for (int i = 0; i < BURST_KEEPS; i++) {
        new_keeps(BURST_KEEP_BYTES);
        for (int j = 0; j < BURST_DROPS / BURST_KEEPS; j++)
            new_drops(DROP_BYTES);
    }
    return nullptr;
}

// ─── futex: one word, waited on from two places ─────────────────────────────

int word;

KEEP void waits_most(void) {
    struct timespec t = {0, 8000000}; // ~12 waits a budget window
    syscall(SYS_futex, &word, FUTEX_WAIT_PRIVATE, 0, &t, nullptr, 0);
    sink++;
}

KEEP void waits_less(void) {
    struct timespec t = {0, 8000000}; // ~12 waits a budget window
    syscall(SYS_futex, &word, FUTEX_WAIT_PRIVATE, 0, &t, nullptr, 0);
    sink++;
}

THREAD void *futex_thread(void *) {
    for (int i = 0; i < WAITS_LESS; i++) {
        waits_less();
        for (int j = 0; j < WAITS_MOST / WAITS_LESS; j++)
            waits_most();
    }
    return nullptr;
}

// ─── offcpu: many short sleeps and a few long ones ──────────────────────────

uint64_t short_ns, long_ns;     // by this thread's own clock
long short_sleeps, long_sleeps; // by its count of voluntary switches

// A nanosleep whose timer fires before the thread is off its CPU (a vCPU the
// host took away) returns without a sleep.
static long switches(void) {
    struct rusage r;
    getrusage(RUSAGE_THREAD, &r);
    return r.ru_nvcsw;
}

KEEP void naps_short(void) {
    struct timespec t = {0, SHORT_NS};
    syscall(SYS_nanosleep, &t, nullptr);
    sink++;
}

KEEP void naps_long(void) {
    struct timespec t = {0, LONG_NS};
    syscall(SYS_nanosleep, &t, nullptr);
    sink++;
}

THREAD void *offcpu_thread(void *) {
    for (int i = 0; i < NAPS_LONG; i++) {
        long s0 = switches();
        uint64_t t0 = now_ns();
        naps_long();
        long_ns += now_ns() - t0;
        long s1 = switches();
        long_sleeps += s1 - s0;
        for (int j = 0; j < NAPS_SHORT / NAPS_LONG; j++) {
            t0 = now_ns();
            naps_short();
            short_ns += now_ns() - t0;
        }
        short_sleeps += switches() - s1;
    }
    return nullptr;
}

// ─── security: executable mappings ──────────────────────────────────────────

KEEP void maps_exec(void) {
    void *p = mmap(nullptr, 4096, PROT_READ | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED)
        _exit(3);
    munmap(p, 4096);
    sink++;
}

THREAD void *security_thread(void *) {
    for (int i = 0; i < MAPS; i++) {
        maps_exec();
        nap(5000000);
    }
    return nullptr;
}

int main(int argc, char **argv) {
    char line[16];
    setvbuf(stdout, nullptr, _IONBF, 0);
    if (!fgets(line, sizeof line, stdin))
        return 2;
    pthread_t t[8];
    int n = 0;
    for (int i = 1; i < argc; i++) {
        // A sleep of this thread's, through a stack no plant has: the one that
        // takes the room in a table of one entry.
        if (!strcmp(argv[i], "first")) {
            nap(5000000);
            continue;
        }
        void *(*fn)(void *) = !strcmp(argv[i], "heap")     ? heap_paced
                              : !strcmp(argv[i], "burst")    ? heap_burst
                              : !strcmp(argv[i], "futex")    ? futex_thread
                              : !strcmp(argv[i], "offcpu")   ? offcpu_thread
                              : !strcmp(argv[i], "security") ? security_thread
                                                             : nullptr;
        if (!fn || pthread_create(&t[n++], nullptr, fn, nullptr))
            return 2;
    }
    for (int i = 0; i < n; i++)
        pthread_join(t[i], nullptr);
    printf("done %llu %llu %ld %ld\n", (unsigned long long)short_ns, (unsigned long long)long_ns, short_sleeps, long_sleeps);
    while (fgets(line, sizeof line, stdin))
        ;
    return 0;
}
