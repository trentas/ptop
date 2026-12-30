// The pod of the nodedrops case (#232). It reads a command a line, and says when it is
// done. What it sends is UDP, but for its connections, which all work.
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/udp.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static struct sockaddr_in at(const char *a, int port)
{
    struct sockaddr_in s = {.sin_family = AF_INET, .sin_port = htons(port)};
    inet_pton(AF_INET, a, &s.sin_addr);
    return s;
}

// n datagrams to each of ports ports. Returns those that sendto refused.
static int to(const char *a, int port, int ports, int n)
{
    int fd = socket(AF_INET, SOCK_DGRAM, 0), refused = 0;
    for (int p = 0; p < ports; p++)
        for (int i = 0; i < n; i++) {
            struct sockaddr_in s = at(a, port + p);
            if (sendto(fd, "drop", 4, 0, (void *)&s, sizeof(s)) < 0)
                refused++;
        }
    close(fd);
    return refused;
}

// n datagrams from an address that is not this pod's.
static int spoof(const char *from, const char *a, int port, int n)
{
    int fd = socket(AF_INET, SOCK_RAW, IPPROTO_RAW), refused = 0;
    struct sockaddr_in s = at(a, 0);
    struct { struct iphdr ip; struct udphdr udp; char data[4]; } p = {
        .ip = {.version = 4, .ihl = 5, .ttl = 64, .protocol = IPPROTO_UDP, .saddr = at(from, 0).sin_addr.s_addr, .daddr = s.sin_addr.s_addr},
        .udp = {.source = htons(5353), .dest = htons(port), .len = htons(12)},
    };
    for (int i = 0; i < n; i++)
        if (sendto(fd, &p, sizeof(p), 0, (void *)&s, sizeof(s)) < 0)
            refused++;
    close(fd);
    return refused;
}

// n datagrams to a reader that does not read, and then does. Returns those it missed.
static int full(int port, int n)
{
    int r = socket(AF_INET, SOCK_DGRAM, 0), small = 2048, got = 0;
    struct sockaddr_in s = at("127.0.0.1", port);
    char b[16];
    setsockopt(r, SOL_SOCKET, SO_RCVBUF, &small, sizeof(small));
    if (bind(r, (void *)&s, sizeof(s)))
        return -1;
    to("127.0.0.1", port, 1, n);
    while (recv(r, b, sizeof(b), MSG_DONTWAIT) > 0)
        got++;
    close(r);
    return n - got;
}

static int all(int fd, char *b, int n)
{
    for (int got = 0; got < n;) {
        int m = recv(fd, b, n - got, 0);
        if (m <= 0)
            return -1;
        got += m;
    }
    return 0;
}

static int connections(int port, int n)
{
    static char b[5000];
    int l = socket(AF_INET, SOCK_STREAM, 0), one = 1;
    struct sockaddr_in s = at("127.0.0.1", port);
    setsockopt(l, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    if (bind(l, (void *)&s, sizeof(s)) || listen(l, 16))
        return -1;
    for (int i = 0; i < n; i++) {
        int c = socket(AF_INET, SOCK_STREAM, 0);
        if (connect(c, (void *)&s, sizeof(s)))
            return -1;
        int p = accept(l, 0, 0);
        if (send(c, b, 200, 0) != 200 || all(p, b, 200) || send(p, b, 5000, 0) != 5000 || all(c, b, 5000))
            return -1;
        close(c);
        if (recv(p, b, 1, 0) != 0)
            return -1;
        close(p);
    }
    close(l);
    return 0;
}

int main(void)
{
    char line[256], a[64], b[64];
    int port, ports, n;
    setlinebuf(stdout);
    puts("ready");
    while (fgets(line, sizeof(line), stdin)) {
        int got = -1;
        if (sscanf(line, "to %63s %d %d %d", a, &port, &ports, &n) == 4)
            got = to(a, port, ports, n);
        else if (sscanf(line, "spoof %63s %63s %d %d", a, b, &port, &n) == 4)
            got = spoof(a, b, port, n);
        else if (sscanf(line, "full %d %d", &port, &n) == 2)
            got = full(port, n);
        else if (sscanf(line, "connections %d %d", &port, &n) == 2)
            got = connections(port, n);
        printf("%d %d\n", got, errno);
    }
    return 0;
}
