// hookload.c: what one operation costs the thread that makes it, on its own CPU
// clock, the fastest of 15 parts. Everything is on loopback, so a packet is
// sent and received on this clock.
//
//   hookload <dns ip>:  "ready", waits for a line, then
//   dns    a query to <ip>:53 and its answer
//   udp    64 bytes to a UDP socket of its own, read there
//   tcp    64 bytes to a TCP socket of its own, read there
//   bulk   1 MiB through that TCP connection, in 64 KiB writes
//   getppid
#include <arpa/inet.h>
#include <netinet/tcp.h>
#include <stdio.h>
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

#define FASTEST(n, body) ({ double best = 1e18; \
    for (int p = 0; p < 15; p++) { double t = cpu(); \
        for (int i = 0; i < (n); i++) { body; } \
        t = (cpu() - t) / (n); if (t < best) best = t; } best; })

static int sock(int type, const char *ip, int port, int bound)
{
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(port)};
    inet_pton(AF_INET, ip, &a.sin_addr);
    int s = socket(AF_INET, type, 0);
    if ((bound ? bind : connect)(s, (void *)&a, sizeof a))
        perror(ip);
    return s;
}

static int port_of(int s)
{
    struct sockaddr_in a;
    socklen_t l = sizeof a;
    getsockname(s, (void *)&a, &l);
    return ntohs(a.sin_port);
}

int main(int argc, char **argv)
{
    static char b[65536];
    char q[] = "\0\0\1\0\0\1\0\0\0\0\0\0\4name\6vendor\7example\0\0\1\0\1";
    if (argc != 2)
        return 2;
    int d = sock(SOCK_DGRAM, argv[1], 53, 0);
    int ur = sock(SOCK_DGRAM, "127.0.0.1", 0, 1), us = sock(SOCK_DGRAM, "127.0.0.1", port_of(ur), 0);
    int l = sock(SOCK_STREAM, "127.0.0.1", 0, 1), one = 1;
    listen(l, 1);
    int ts = sock(SOCK_STREAM, "127.0.0.1", port_of(l), 0), tr = accept(l, 0, 0);
    setsockopt(ts, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    puts("ready");
    fflush(stdout);
    getchar();
    double dns = FASTEST(1500, { send(d, q, sizeof q - 1, 0); recv(d, b, 512, 0); });
    double udp = FASTEST(15000, { send(us, b, 64, 0); recv(ur, b, 512, 0); });
    double tcp = FASTEST(10000, { send(ts, b, 64, 0); recv(tr, b, 512, 0); });
    double bulk = FASTEST(150, { for (int k = 0; k < 16; k++) { send(ts, b, 65536, 0); recv(tr, b, 65536, MSG_WAITALL); } });
    double none = FASTEST(200000, syscall(SYS_getppid));
    printf("%.0f %.0f %.0f %.0f %.0f\n", dns, udp, tcp, bulk, none);
    return 0;
}
