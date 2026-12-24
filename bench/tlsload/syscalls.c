// What a syscall of another process pays while the tls probe is attached
// (#297): thread CPU time per call, for a number the probe does not match and
// for one it does. Prints "getppid <ns> write <ns>".
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

static double cpu(void)
{
    struct timespec t;
    clock_gettime(CLOCK_THREAD_CPUTIME_ID, &t);
    return t.tv_sec * 1e9 + t.tv_nsec;
}

int main(void)
{
    enum { ROUNDS = 15, N = 100000 };
    int fd = open("/dev/null", O_WRONLY);
    double best[2] = {1e9, 1e9};
    for (int r = 0; r < ROUNDS; r++) {
        double a = cpu();
        for (int i = 0; i < N; i++)
            syscall(SYS_getppid);
        double b = cpu();
        for (int i = 0; i < N; i++)
            syscall(SYS_write, fd, "x", 1);
        double c = cpu();
        if ((b - a) / N < best[0])
            best[0] = (b - a) / N;
        if ((c - b) / N < best[1])
            best[1] = (c - b) / N;
    }
    printf("getppid %.0f write %.0f\n", best[0], best[1]);
}
