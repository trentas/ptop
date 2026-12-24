// dnsload.c: what a DNS query costs its target, and what every other call does.
//
//   dnsload <ip> <queries> <others>
//
// It prints "ready <pid>", waits for a line, and prints the thread CPU time of
//   - a query to <ip>:53 and its answer read, on one connected socket;
//   - a 64-byte write and read on a UNIX socketpair: a call the probe matches
//     by number, on a socket that is not DNS;
//   - a getppid, which it does not match.
// Each figure is the fastest of 15 parts of the count.
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

static double cpu(void)
{
    struct timespec t;
    clock_gettime(CLOCK_THREAD_CPUTIME_ID, &t);
    return t.tv_sec * 1e9 + t.tv_nsec;
}

#define PARTS 15
#define FASTEST(n, body)                          \
    ({                                            \
        double best = 1e18;                       \
        for (int p = 0; p < PARTS; p++) {         \
            double t = cpu();                     \
            for (long i = 0; i < (n) / PARTS; i++) { body; } \
            t = (cpu() - t) / ((n) / PARTS);      \
            if (t < best) best = t;               \
        }                                         \
        best;                                     \
    })

int main(int argc, char **argv)
{
    if (argc != 4)
        return 2;
    long queries = atol(argv[2]), others = atol(argv[3]);
    struct sockaddr_in to = {.sin_family = AF_INET, .sin_port = htons(53)};
    inet_pton(AF_INET, argv[1], &to.sin_addr);
    int s = socket(AF_INET, SOCK_DGRAM, 0), sp[2];
    if (connect(s, (void *)&to, sizeof to) || socketpair(AF_UNIX, SOCK_STREAM, 0, sp)) {
        perror("sockets");
        return 1;
    }
    unsigned char q[64] = "\0\0\1\0\0\1\0\0\0\0\0\0\4name\6vendor\7example\0\0\1\0\1", r[512];
    int n = 12 + 5 + 7 + 8 + 1 + 4;
    printf("ready %d\n", getpid());
    fflush(stdout);
    getchar();
    unsigned short id = 0;
    double dns = FASTEST(queries, {
        id++;
        q[0] = id >> 8;
        q[1] = id;
        if (send(s, q, n, 0) != n || recv(s, r, sizeof r, 0) <= 0) {
            perror("query");
            return 1;
        }
    });
    double pair = FASTEST(others, { (void)!write(sp[0], q, 64); (void)!read(sp[1], r, 64); });
    double none = FASTEST(others * 4, syscall(SYS_getppid));
    printf("%.0f %.0f %.0f\n", dns, pair, none);
    return 0;
}
