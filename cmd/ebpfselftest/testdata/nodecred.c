// A pod that fetches a cloud identity's credentials (#225). In a network namespace of its own
// the metadata addresses are its own, with a server on them.
//
//   nodecred <dir> <secret> [net]    then a command a line on stdin, and "done" for each:
//
//   ask <4|6|m> <address> <port> <times> <how> <method> <path>
//       over one connection. m: IPv4 on an IPv6 socket. how is how the message is laid out:
//       one: a buffer; vec: the request line in one and the headers in another; cut: the path in
//       two; apart: the headers and a body in sends of their own; split: the method alone first
//   open <r|w> <times> <path>
//   opencd <times> <directory> <name>
//
// The secret is in the first header of every request, and in the body.

#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <unistd.h>

static void die(const char *what)
{
    printf("error: %s: %s\n", what, strerror(errno));
    fflush(stdout);
    exit(1);
}

struct in6_req {
    struct in6_addr addr;
    unsigned int prefix;
    int ifindex;
};

static void own_net(void)
{
    static const char *const v4[] = {"127.0.0.1", "169.254.169.254", "169.254.169.253", "169.254.170.23"};
    struct ifreq r = {0};
    int s = socket(AF_INET, SOCK_DGRAM, 0), s6 = socket(AF_INET6, SOCK_DGRAM, 0);

    for (unsigned i = 0; i < sizeof(v4) / sizeof(v4[0]); i++) {
        struct sockaddr_in *a = (void *)&r.ifr_addr;
        snprintf(r.ifr_name, sizeof(r.ifr_name), i ? "lo:%u" : "lo", i);
        a->sin_family = AF_INET;
        inet_pton(AF_INET, v4[i], &a->sin_addr);
        if (ioctl(s, SIOCSIFADDR, &r) != 0)
            die("an address");
        r.ifr_flags = IFF_UP;
        if (ioctl(s, SIOCSIFFLAGS, &r) != 0)
            die("lo up");
    }
    struct in6_req r6 = {.prefix = 128, .ifindex = if_nametoindex("lo")};
    inet_pton(AF_INET6, "fd00:ec2::254", &r6.addr);
    if (s6 < 0 || ioctl(s6, SIOCSIFADDR, &r6) != 0)
        die("an IPv6 address");
    close(s);
    close(s6);
}

// answers each request it has seen the end of.
static void serve(int c)
{
    static const char answer[] = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    char b[4096];
    int at = 0;
    ssize_t n;
    while ((n = read(c, b, sizeof(b))) > 0)
        for (ssize_t i = 0; i < n; i++) {
            at = b[i] == "\r\n\r\n"[at] ? at + 1 : b[i] == '\r';
            if (at == 4) {
                at = 0;
                if (write(c, answer, sizeof(answer) - 1) < 0)
                    _exit(0);
            }
        }
    _exit(0);
}

static void server(int port)
{
    int s = socket(AF_INET6, SOCK_STREAM, 0), off = 0, on = 1;
    struct sockaddr_in6 a = {.sin6_family = AF_INET6, .sin6_port = htons(port)};
    setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, &off, sizeof(off));
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
    if (bind(s, (void *)&a, sizeof(a)) != 0 || listen(s, 64) != 0)
        die("listen");
    if (fork() != 0) {
        close(s);
        return;
    }
    prctl(PR_SET_PDEATHSIG, SIGKILL);
    for (;;) {
        int c = accept(s, NULL, NULL);
        if (c >= 0 && fork() == 0) {
            prctl(PR_SET_PDEATHSIG, SIGKILL);
            serve(c);
        }
        close(c);
    }
}

static const char *secret;

static void put(int fd, const void *b, size_t n)
{
    if (send(fd, b, n, MSG_NOSIGNAL) != (ssize_t)n)
        die("send");
}

static void ask(const char *family, const char *addr, int port, long times, const char *how, const char *method, const char *path)
{
    char line[2048], head[1024], got[256];
    struct sockaddr_storage to = {0};
    socklen_t len;
    int on = 1;
    if (family[0] == '4') {
        struct sockaddr_in *a = (void *)&to;
        a->sin_family = AF_INET;
        a->sin_port = htons(port);
        len = sizeof(*a);
        inet_pton(AF_INET, addr, &a->sin_addr);
    } else {
        struct sockaddr_in6 *a = (void *)&to;
        a->sin6_family = AF_INET6;
        a->sin6_port = htons(port);
        len = sizeof(*a);
        inet_pton(AF_INET6, addr, &a->sin6_addr);
    }
    int fd = socket(to.ss_family, SOCK_STREAM, 0);
    if (fd < 0 || connect(fd, (void *)&to, len) != 0)
        die("connect");
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &on, sizeof(on));
    size_t l = snprintf(line, sizeof(line), "%s %s HTTP/1.1\r\n", method, path);
    size_t h = snprintf(head, sizeof(head), "X-aws-ec2-metadata-token: %s\r\nHost: x\r\n\r\n", secret);
    for (long i = 0; i < times; i++) {
        if (!strcmp(how, "one")) {
            char all[3072];
            memcpy(all, line, l);
            memcpy(all + l, head, h);
            put(fd, all, l + h);
        } else if (!strcmp(how, "vec") || !strcmp(how, "cut")) {
            size_t first = how[0] == 'v' ? l : strlen(method) + 8;
            struct iovec v[3] = {{line, first}, {line + first, l - first}, {head, h}};
            if (writev(fd, v, 3) != (ssize_t)(l + h))
                die("writev");
        } else if (!strcmp(how, "apart")) {
            char body[1024];
            put(fd, line, l);
            put(fd, head, h);
            put(fd, body, snprintf(body, sizeof(body), "%s", secret));
        } else if (!strcmp(how, "split")) {
            put(fd, line, 4);
            put(fd, line + 4, l - 4);
            put(fd, head, h);
        }
        if (read(fd, got, sizeof(got)) <= 0)
            die("an answer");
    }
    close(fd);
}

int main(int argc, char **argv)
{
    char b[4096], w[8][2048], from[1024], at[1024];
    if (argc < 3)
        return 98;
    secret = argv[2];
    if (argc > 3) {
        own_net();
        server(80);
        server(8080);
        // As kubelet and the runtime do: the volume on its place, and a file on one.
        if (mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) != 0)
            die("private mounts");
        snprintf(from, sizeof(from), "%s/volume", argv[1]);
        snprintf(at, sizeof(at), "%s/run/secrets/kubernetes.io/serviceaccount", argv[1]);
        if (mount(from, at, NULL, MS_BIND, NULL) != 0)
            die("the volume");
        snprintf(from, sizeof(from), "%s/keys-of-a-secret", argv[1]);
        snprintf(at, sizeof(at), "%s/home/.aws/credentials", argv[1]);
        if (mount(from, at, NULL, MS_BIND, NULL) != 0)
            die("the file");
    }
    prctl(PR_SET_NAME, "fetcher");
    puts("ready");
    fflush(stdout);
    while (fgets(b, sizeof(b), stdin)) {
        int n = sscanf(b, "%2047s %2047s %2047s %2047s %2047s %2047s %2047s %2047s", w[0], w[1], w[2], w[3], w[4], w[5], w[6], w[7]);
        if (n == 8 && !strcmp(w[0], "ask")) {
            ask(w[1], w[2], atoi(w[3]), atol(w[4]), w[5], w[6], w[7]);
        } else if (n == 4 && !strcmp(w[0], "open")) {
            for (long i = atol(w[2]); i > 0; i--)
                close(open(w[3], w[1][0] == 'w' ? O_WRONLY : O_RDONLY));
        } else if (n == 4 && !strcmp(w[0], "opencd")) {
            if (chdir(w[2]) != 0)
                die("chdir");
            for (long i = atol(w[1]); i > 0; i--)
                close(open(w[3], O_RDONLY));
        } else {
            errno = EINVAL;
            die(b);
        }
        puts("done");
        fflush(stdout);
    }
    return 0;
}
