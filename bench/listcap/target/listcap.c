// A target with 256 call sites of everything ptop lists by site (#393): each site is
// a function that burns CPU, allocates and frees, and waits on a lock of its own,
// all of them equally often. THREADS threads go round them from different places.
//
//	cc -O1 -g -fno-omit-frame-pointer -pthread -o target bench/listcap/target/listcap.c
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#define THREADS 4
#define FUTEX_WAIT_PRIVATE 128 // <linux/futex.h>

static unsigned words[256];
static volatile unsigned long sink;

#define SITE(n) \
    __attribute__((noinline)) static void site_##n(void) \
    { \
        void *volatile p = malloc(64 + 0x##n); \
        for (int i = 0; i < 100000; i++) \
            sink += i; \
        struct timespec t = { .tv_nsec = 50000 }; \
        syscall(SYS_futex, &words[0x##n], FUTEX_WAIT_PRIVATE, 0, &t, NULL, 0); \
        free(p); \
    }
#define ROW(M, h) \
    M(h##0) M(h##1) M(h##2) M(h##3) M(h##4) M(h##5) M(h##6) M(h##7) \
    M(h##8) M(h##9) M(h##a) M(h##b) M(h##c) M(h##d) M(h##e) M(h##f)
#define ALL(M) \
    ROW(M, 0) ROW(M, 1) ROW(M, 2) ROW(M, 3) ROW(M, 4) ROW(M, 5) ROW(M, 6) ROW(M, 7) \
    ROW(M, 8) ROW(M, 9) ROW(M, a) ROW(M, b) ROW(M, c) ROW(M, d) ROW(M, e) ROW(M, f)
ALL(SITE)
#define NAME(n) site_##n,
static void (*const sites[])(void) = { ALL(NAME) };

static void *work(void *arg)
{
    for (unsigned i = (uintptr_t)arg * 256 / THREADS;; i++)
        sites[i % 256]();
    return NULL;
}

int main(void)
{
    pthread_t t;
    for (uintptr_t i = 1; i < THREADS; i++)
        pthread_create(&t, NULL, work, (void *)i);
    work(NULL);
}
