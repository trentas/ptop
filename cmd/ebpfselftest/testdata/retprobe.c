// retprobe.c: a program with a known number of returns from malloc and a known
// number of syscalls of its own, for the retprobe case (#336).
#include <stdlib.h>
#include <unistd.h>
#include <sys/syscall.h>

static void say(const char *s, size_t n)
{
    if (write(1, s, n) != (ssize_t)n)
        _exit(1);
}

static void await(void)
{
    char c;
    if (read(0, &c, 1) != 1)
        _exit(0);
}

// Probed by the case itself, as another tracer would. What it returns reads as
// an error (-2) or as a call the kernel will re-run (-512) if the return
// probe's syscall is taken for one with a result of its own.
__attribute__((noinline)) long planted(long v)
{
    __asm__ volatile("" : "+r"(v));
    return v;
}

int main(void)
{
    // The allocator's own brk happens before the capture.
    void *volatile p = malloc(64);
    free(p);
    say("ready\n", 6);
    await();
    for (int i = 0; i < N_MALLOC; i++) {
        p = malloc(64);
        free(p);
    }
    for (int i = 0; i < N_ERRNO; i++)
        planted(-2);
    for (int i = 0; i < N_RESTART; i++)
        planted(-512);
    for (int i = 0; i < N_GETPPID; i++)
        syscall(SYS_getppid);
    say("done\n", 5);
    await();
    return 0;
}
