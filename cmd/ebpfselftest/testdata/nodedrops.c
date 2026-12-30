// The pod of the nodedrops case (#232). It reads a command a line, and says when it is
// done. What it sends is UDP, but for its connections, which all work.
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/udp.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/time.h>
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

// What is kept from one command to the next: a reader, a listener, connections.
static int reader = -1, listener = -1, held[64], holds;

static int bind_to(int type, int port, int small)
{
    int fd = socket(AF_INET, type, 0), one = 1;
    struct sockaddr_in s = at("0.0.0.0", port);
    if (type == SOCK_STREAM) // two UDP sockets with it share a port
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    if (small)
        setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &small, sizeof(small));
    return bind(fd, (void *)&s, sizeof(s)) ? -1 : fd;
}

// The number of datagrams the reader has, which it then has no more.
static int drain(void)
{
    int got = 0;
    char b[16];
    while (recv(reader, b, sizeof(b), MSG_DONTWAIT) > 0)
        got++;
    return got;
}

// n connections to a port, given up on after ms. Returns those that did not open.
static int tcp(const char *a, int port, int n, int ms)
{
    int refused = 0;
    for (int i = 0; i < n; i++) {
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in s = at(a, port);
        struct timeval t = {.tv_sec = ms / 1000, .tv_usec = ms % 1000 * 1000};
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &t, sizeof(t));
        if (connect(fd, (void *)&s, sizeof(s)))
            refused++;
        close(fd);
    }
    return refused;
}

// The same of ::1: n datagrams to a port, and n connections to it.
static int six(int port, int n)
{
    struct sockaddr_in6 s = {.sin6_family = AF_INET6, .sin6_port = htons(port), .sin6_addr = in6addr_loopback};
    int refused = 0, u = socket(AF_INET6, SOCK_DGRAM, 0);
    for (int i = 0; i < n; i++) {
        int t = socket(AF_INET6, SOCK_STREAM, 0);
        if (sendto(u, "drop", 4, 0, (void *)&s, sizeof(s)) < 0)
            refused++;
        if (!connect(t, (void *)&s, sizeof(s)))
            refused++;
        close(t);
    }
    close(u);
    return refused;
}

// A connection from a port of its own that nobody takes.
static int from(int port, int to)
{
    int fd = bind_to(SOCK_STREAM, port, 0);
    struct sockaddr_in s = at("127.0.0.1", to);
    if (fd < 0 || !connect(fd, (void *)&s, sizeof(s)) || errno != ECONNREFUSED)
        return -1;
    close(fd);
    return 0;
}

// A connection from a port of its own, kept.
static int hold(int from, int port)
{
    int fd = bind_to(SOCK_STREAM, from, 0);
    struct sockaddr_in s = at("127.0.0.1", port);
    if (fd < 0 || connect(fd, (void *)&s, sizeof(s)))
        return -1;
    held[holds++] = fd;
    return 0;
}

// The listener's next connection is this process's, and the one after a child's, which
// sends on it at once and again when told to, by a signal.
static int accept_one(void)
{
    int fd = accept(listener, 0, 0);
    if (fd < 0)
        return -1;
    held[holds++] = fd;
    return 0;
}

static pid_t child;
static int accept_child(void)
{
    int up[2];
    char c;
    if (pipe(up))
        return -1;
    child = fork();
    if (child == 0) {
        sigset_t s;
        int sig, fd;
        sigemptyset(&s);
        sigaddset(&s, SIGUSR1);
        sigprocmask(SIG_BLOCK, &s, 0);
        prctl(PR_SET_PDEATHSIG, SIGKILL);
        (void)!write(up[1], "", 1);
        fd = accept(listener, 0, 0);
        for (;;) {
            sigwait(&s, &sig);
            send(fd, "drop", 4, MSG_DONTWAIT);
        }
    }
    return read(up[0], &c, 1) == 1 ? 0 : -1;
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
        else if (sscanf(line, "tcp %63s %d %d %d", a, &port, &n, &ports) == 4)
            got = tcp(a, port, n, ports);
        else if (sscanf(line, "bind %d", &port) == 1)
            got = (reader = bind_to(SOCK_DGRAM, port, 2048)) < 0 ? -1 : 0;
        else if (sscanf(line, "six %d %d", &port, &n) == 2)
            got = six(port, n);
        else if (sscanf(line, "from %d %d", &n, &port) == 2)
            got = from(n, port);
        else if (!strncmp(line, "unbind", 6))
            got = close(reader);
        else if (!strncmp(line, "drain", 5))
            got = drain();
        else if (sscanf(line, "listen %d", &port) == 1)
            got = (listener = bind_to(SOCK_STREAM, port, 0)) < 0 ? -1 : listen(listener, 16);
        else if (sscanf(line, "hold %d %d", &n, &port) == 2)
            got = hold(n, port);
        else if (!strncmp(line, "accept child", 12))
            got = accept_child();
        else if (!strncmp(line, "accept", 6))
            got = accept_one();
        else if (!strncmp(line, "say child", 9))
            got = kill(child, SIGUSR1);
        else if (!strncmp(line, "say", 3))
            got = send(held[holds - 1], "drop", 4, MSG_DONTWAIT) == 4 ? 0 : -1;
        printf("%d %d\n", got, errno);
    }
    return 0;
}
