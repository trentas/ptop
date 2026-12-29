// nodesyscalls.c: failed calls for the selftest's nodesyscalls case (#242), past
// what syserrors.c plants.
//
//   nodesyscalls kinds    more kinds of failure than node mode keeps of a cgroup
//   nodesyscalls compat   a call by the 32-bit entry of a 64-bit x86 program
//   nodesyscalls idle     nothing fails
//
// Each prints "ready", plants for every byte on stdin, and answers "done", or
// "none" where this kernel or machine has no 32-bit entry.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

// Of the i-th, i+1: each EBADF. They are in this order by count alone.
static const int bad_fd[] = {
    SYS_fchdir, SYS_fadvise64, SYS_fsync, SYS_fdatasync, SYS_ftruncate, SYS_fchmod, SYS_fchown,
    SYS_lseek, SYS_read, SYS_write, SYS_pread64, SYS_pwrite64, SYS_getdents64, SYS_fstat,
    SYS_dup, SYS_listen, SYS_shutdown, SYS_getsockname, SYS_getpeername,
};
_Static_assert(sizeof(bad_fd) / sizeof(bad_fd[0]) == N_BAD, "N_BAD");

static int plant(const char *what)
{
    if (!strcmp(what, "idle"))
        return 1;
    if (!strcmp(what, "compat")) {
#ifdef __x86_64__
        // 6 is close there, and lstat here.
        for (int i = 0; i < N_COMPAT; i++) {
            long ret = 6;
            __asm__ volatile("int $0x80" : "+a"(ret) : "b"(-1L) : "memory", "cc", "r8", "r9", "r10", "r11");
            if (ret != -EBADF)
                return 0;
        }
        return 1;
#else
        return 0;
#endif
    }
    static char buf[64];
    for (int i = 0; i < N_BAD; i++)
        for (int n = 0; n <= i; n++)
            if (syscall(bad_fd[i], -1, buf, 0, 0) != -1 || errno != EBADF) {
                fprintf(stderr, "nodesyscalls: call %d on fd -1: errno %d\n", bad_fd[i], errno);
                return -1;
            }
    // The most of all, and expected. And one alone of its errno, unexpected.
    int s[2];
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, s))
        return -1;
    for (int i = 0; i < N_WOULDBLOCK; i++)
        if (read(s[0], buf, 1) != -1 || errno != EAGAIN)
            return -1;
    if (listen(0, 1) != -1 || errno != ENOTSOCK)
        return -1;
    close(s[0]), close(s[1]);
    return 1;
}

static void no_entry(int sig)
{
    (void)sig;
    static const char none[] = "none\n";
    _exit(write(1, none, sizeof(none) - 1) < 0);
}

int main(int argc, char **argv)
{
    char c;
    if (argc != 2)
        return 2;
    signal(SIGSEGV, no_entry); // int 0x80 without IA32_EMULATION
    printf("ready\n");
    fflush(stdout);
    while (read(0, &c, 1) == 1) {
        int ok = plant(argv[1]);
        if (ok < 0)
            return 3;
        printf(ok ? "done\n" : "none\n");
        fflush(stdout);
    }
    return 0;
}
