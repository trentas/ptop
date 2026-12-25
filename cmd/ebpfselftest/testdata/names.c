// The target of the selftest's names and resolver cases (#217): it resolves and
// connects as each line of stdin says, and answers "ok" or "err <why>".
//
//   names <resolv.conf> <nsswitch.conf> [<hosts> [<program> <args>]]
//
// The files are the ones it sees in /etc. A program named after them runs in its
// place, seeing them too.
//
//   lookup <4|6> <name>       getaddrinfo
//   forked <4|6> <name>       the same, in a child process
//   any <name>                the same, of any family and socket type
//   times <n> <name>          an IPv4 lookup, n times
//   fails <name>              a lookup that has to fail
//   raw <ip> <name>           one A query, its answer read
//   burst <ip> <name> <n>   n A queries, then their answers read at once
//   connect <4|6> <ip> <port> connects, and keeps it open
//   refused <ip> <port>       a connect that has to fail
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

static int lookup(int v, const char *name)
{
    struct addrinfo hint = {.ai_socktype = SOCK_STREAM, .ai_family = v == 4 ? AF_INET : AF_INET6}, *res;
    int rc = getaddrinfo(name, "80", v ? &hint : NULL, &res);
    if (rc == 0)
        freeaddrinfo(res);
    return rc;
}

static int dial(int v, const char *ip, int port)
{
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(port)};
    struct sockaddr_in6 b = {.sin6_family = AF_INET6, .sin6_port = htons(port)};
    int fd = socket(v == 4 ? AF_INET : AF_INET6, SOCK_STREAM, 0);
    if (inet_pton(v == 4 ? AF_INET : AF_INET6, ip, v == 4 ? (void *)&a.sin_addr : (void *)&b.sin6_addr) != 1)
        return -1;
    return v == 4 ? connect(fd, (void *)&a, sizeof a) : connect(fd, (void *)&b, sizeof b);
}

static int raw(const char *ip, const char *name, int burst)
{
    static int fd = -1;
    static unsigned short id;
    unsigned char q[512] = {0}, r[2048];
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(53)};
    if (fd < 0) {
        fd = socket(AF_INET, SOCK_DGRAM, 0);
        inet_pton(AF_INET, ip, &a.sin_addr);
        if (connect(fd, (void *)&a, sizeof a) != 0)
            return -1;
    }
    id++;
    q[0] = id >> 8;
    q[1] = id;
    q[2] = 1;
    q[5] = 1;
    int n = 12;
    for (const char *p = name; *p;) {
        int l = strcspn(p, ".");
        q[n++] = l;
        memcpy(q + n, p, l);
        n += l;
        p += l + (p[l] == '.');
    }
    n++;
    q[n + 1] = 1;
    q[n + 3] = 1;
    n += 4;
    for (int i = 0; i < burst; i++) {
        q[0] = (id + i) >> 8;
        q[1] = id + i;
        if (send(fd, q, n, 0) != n)
            return -1;
    }
    id += burst - 1;
    if (burst > 1)
        usleep(100000);
    for (int i = 0; i < burst; i++)
        if (recv(fd, r, sizeof r, 0) <= 0)
            return -1;
    return 0;
}

static int run(const char *line)
{
    char ip[64], name[512];
    int v, port;
    if (sscanf(line, "lookup %d %511s", &v, name) == 2)
        return lookup(v, name);
    if (sscanf(line, "forked %d %511s", &v, name) == 2) {
        pid_t p = fork();
        if (p == 0)
            _exit(lookup(v, name) != 0);
        int st;
        return waitpid(p, &st, 0) == p ? st : -1;
    }
    if (sscanf(line, "any %511s", name) == 1)
        return lookup(0, name);
    if (sscanf(line, "fails %511s", name) == 1)
        return lookup(4, name) == EAI_NONAME ? 0 : -1;
    if (sscanf(line, "times %d %511s", &v, name) == 2) {
        int rc = 0;
        while (v-- > 0 && rc == 0)
            rc = lookup(4, name);
        return rc;
    }
    if (sscanf(line, "raw %63s %511s", ip, name) == 2)
        return raw(ip, name, 1);
    if (sscanf(line, "burst %63s %511s %d", ip, name, &port) == 3)
        return raw(ip, name, port);
    if (sscanf(line, "connect %d %63s %d", &v, ip, &port) == 3)
        return dial(v, ip, port);
    if (sscanf(line, "refused %63s %d", ip, &port) == 2)
        return dial(4, ip, port) == -1 && errno == ECONNREFUSED ? 0 : -1;
    return -1;
}

int main(int argc, char **argv)
{
    if (argc < 3 || unshare(CLONE_NEWNS) != 0 || mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) != 0 ||
        mount(argv[1], "/etc/resolv.conf", NULL, MS_BIND, NULL) != 0 ||
        mount(argv[2], "/etc/nsswitch.conf", NULL, MS_BIND, NULL) != 0 ||
        (argc > 3 && mount(argv[3], "/etc/hosts", NULL, MS_BIND, NULL) != 0)) {
        perror("a mount namespace with its own resolv.conf");
        return 1;
    }
    if (argc > 4) {
        execv(argv[4], argv + 4);
        perror(argv[4]);
        return 1;
    }
    printf("ready\n");
    fflush(stdout);
    char line[1024];
    while (fgets(line, sizeof line, stdin)) {
        line[strcspn(line, "\n")] = 0;
        int rc = run(line);
        if (rc == 0)
            printf("ok\n");
        else
            printf("err %d %s\n", rc, strerror(errno));
        fflush(stdout);
    }
    return 0;
}
