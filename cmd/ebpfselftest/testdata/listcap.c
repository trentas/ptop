// The target of the listcap case (#393): more locks, functions and blocked
// threads than a list of 8 has room for.
//
// LOCKS words, the i-th waited on i+1 times, by one thread, each wait ended by
// its timeout. FUNCS functions that burn the same CPU in turns. BLOCKED threads
// asleep in pause() from before the attach. It says "ready", plants the waits on
// one line of stdin and says "waited", then burns until it is killed.

#include <pthread.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#define FUTEX_WAIT_PRIVATE 128 // <linux/futex.h>, which a host with no kernel headers lacks

static unsigned words[LOCKS];
static volatile unsigned long sink;

#define BURN(n) \
    __attribute__((noinline)) static void burn_##n(void) \
    { \
        for (int i = 0; i < 2000000; i++) \
            sink += n + i; \
    }
BURN(0) BURN(1) BURN(2) BURN(3) BURN(4) BURN(5) BURN(6) BURN(7) BURN(8) BURN(9) BURN(10) BURN(11)

static void (*const burns[])(void) = { burn_0, burn_1, burn_2, burn_3, burn_4,  burn_5,
                                       burn_6, burn_7, burn_8, burn_9, burn_10, burn_11 };
_Static_assert(sizeof burns / sizeof *burns == FUNCS, "FUNCS");

static void *sleeper(void *arg)
{
    for (;;)
        pause();
    return arg;
}

int main(void)
{
    setvbuf(stdout, NULL, _IOLBF, 0);
    for (int i = 0; i < BLOCKED; i++) {
        pthread_t t;
        if (pthread_create(&t, NULL, sleeper, NULL)) {
            perror("pthread_create");
            return 1;
        }
    }
    puts("ready");
    if (getchar() == EOF)
        return 1;
    for (int i = 0; i < LOCKS; i++)
        for (int j = 0; j <= i; j++) {
            struct timespec ms = { .tv_nsec = 1000000 };
            syscall(SYS_futex, &words[i], FUTEX_WAIT_PRIVATE, 0, &ms, NULL, 0);
        }
    puts("waited");
    for (;;)
        for (int i = 0; i < FUNCS; i++)
            burns[i]();
}
