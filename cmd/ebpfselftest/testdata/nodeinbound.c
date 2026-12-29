// nodeinbound.c: a pod's listeners for the selftest's nodeinbound case (#236).
// None of them accepts. It prints "ready", then the ports: an IPv4 one and one of
// both families, each with a queue of BACKLOG; one with TCP_DEFER_ACCEPT; and one
// whose queue does not fill.
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdio.h>
#include <sys/socket.h>
#include <unistd.h>

static int listener(int family, int backlog, int defer)
{
    struct sockaddr_in6 a6 = {.sin6_family = AF_INET6};
    struct sockaddr_in a4 = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    struct sockaddr *a = family == AF_INET ? (void *)&a4 : (void *)&a6;
    socklen_t len = family == AF_INET ? sizeof a4 : sizeof a6;
    int s = socket(family, SOCK_STREAM, 0), off = 0;
    if (s < 0 || (family == AF_INET6 && setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, &off, sizeof off)) ||
        (defer && setsockopt(s, IPPROTO_TCP, TCP_DEFER_ACCEPT, &defer, sizeof defer)) ||
        bind(s, a, len) || listen(s, backlog) || getsockname(s, a, &len)) {
        perror("nodeinbound: listen");
        _exit(1);
    }
    return ntohs(family == AF_INET ? a4.sin_port : a6.sin6_port);
}

int main(void)
{
    char c;
    int v4 = listener(AF_INET, BACKLOG, 0), v6 = listener(AF_INET6, BACKLOG, 0);
    int defer = listener(AF_INET, 128, 1), wide = listener(AF_INET, 128, 0);
    printf("ready\n%d %d %d %d\n", v4, v6, defer, wide);
    fflush(stdout);
    while (read(0, &c, 1) > 0)
        ;
    return 0;
}
