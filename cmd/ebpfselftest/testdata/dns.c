// dns.c: the target of the selftest's dns case (#237).
//
// argv: a resolv.conf and an nsswitch.conf to bind over /etc's, in a mount
// namespace of its own. Then it prints "ready" and reads commands from stdin,
// each answered by "ok" or "err <why>":
//
//   lookup <4|6|0> <name> <n>        getaddrinfo, n times; 0 asks for both
//   reverse <ipv4>                   getnameinfo
//   send <form> <ip> <name> <n>      n A queries by one shape of call, each
//                                    answer read: udp (sendto, recvfrom),
//                                    msg (sendmsg, recvmsg), mmsg (sendmmsg of
//                                    2, recvmmsg), rw (connect, write, read),
//                                    vec (connect, writev of 2, readv of 2),
//                                    tcp (length and message in one write, the
//                                    length read alone), tcp2 (length written
//                                    alone, the answer read at once), cut (the
//                                    answer read 3 bytes at first, so its
//                                    header is in two reads)
//   many <ip> <name> <n>             the same A query again and again, one socket
//   closed <ip> <name>               a connected send to a port nobody has
//   late <ip> <name> <s>             waits s seconds for the answer
//   dot <ip> <n>                     n writes on a TCP connection to port 853
//   bg <command>, join               a command on a thread of its own
//   cache <ip> <upstream>            serve one question on ip:53: ask upstream,
//                                    and hand its answer back
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <unistd.h>

static char why[256];

static int fail(const char *what)
{
    snprintf(why, sizeof why, "%s: %s", what, strerror(errno));
    return -1;
}

static struct sockaddr_in at(const char *ip, int port)
{
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(port)};
    inet_pton(AF_INET, ip, &a.sin_addr);
    return a;
}

static unsigned short next_id = 1000;

// query writes an A question for name into b, and returns its length.
static int query(unsigned char *b, const char *name)
{
    unsigned short h[6] = {htons(++next_id), htons(0x0100), htons(1), 0, 0, 0};
    memcpy(b, h, 12);
    int n = 12;
    while (*name) {
        int l = strcspn(name, ".");
        b[n++] = l;
        memcpy(b + n, name, l);
        n += l;
        name += l + (name[l] == '.');
    }
    memcpy(b + n, "\0\0\1\0\1", 5);
    return n + 5;
}

static int sock(int type, const char *ip, int port, int conn, int seconds)
{
    int s = socket(AF_INET, type, 0);
    if (s < 0)
        return fail("socket");
    struct timeval tv = {seconds, 0};
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    struct sockaddr_in a = at(ip, port);
    if (conn && connect(s, (void *)&a, sizeof a) != 0) {
        close(s);
        return fail("connect");
    }
    return s;
}

static int by_form(const char *form, const char *ip, const char *name)
{
    unsigned char q[600], r[2048];
    struct sockaddr_in to = at(ip, 53), from;
    socklen_t fl = sizeof from;
    int n = query(q + 2, name), got = -1, s;
    q[0] = n >> 8;
    q[1] = n;
    if (!strcmp(form, "tcp") || !strcmp(form, "tcp2") || !strcmp(form, "cut")) {
        if ((s = sock(SOCK_STREAM, ip, 53, 1, 3)) < 0)
            return -1;
        int first = 2;
        if (!strcmp(form, "tcp")) {
            if (write(s, q, n + 2) != n + 2)
                return fail("write");
        } else {
            first = strcmp(form, "cut") ? n + 2 : 3; // all of it, as it has no records
            if (write(s, q, 2) != 2 || write(s, q + 2, n) != n)
                return fail("write");
        }
        if (recv(s, r, first, MSG_WAITALL) != first)
            return fail("the answer's length");
        int len = r[0] << 8 | r[1];
        for (got = first - 2; got < len;) {
            int k = read(s, r + 2 + got, len - got);
            if (k <= 0)
                return fail("the answer");
            got += k;
        }
        close(s);
        return 0;
    }
    int conn = !strcmp(form, "rw") || !strcmp(form, "vec");
    if ((s = sock(SOCK_DGRAM, ip, 53, conn, 3)) < 0)
        return -1;
    if (!strcmp(form, "udp")) {
        if (sendto(s, q + 2, n, 0, (void *)&to, sizeof to) != n)
            return fail("sendto");
        // A look at the answer first, which is not reading it.
        recvfrom(s, r, sizeof r, MSG_PEEK, (void *)&from, &fl);
        got = recvfrom(s, r, sizeof r, 0, (void *)&from, &fl);
    } else if (!strcmp(form, "msg")) {
        struct iovec v = {q + 2, n}, w = {r, sizeof r};
        struct msghdr m = {.msg_name = &to, .msg_namelen = sizeof to, .msg_iov = &v, .msg_iovlen = 1};
        if (sendmsg(s, &m, 0) != n)
            return fail("sendmsg");
        struct msghdr rm = {.msg_name = &from, .msg_namelen = sizeof from, .msg_iov = &w, .msg_iovlen = 1};
        got = recvmsg(s, &rm, 0);
    } else if (!strcmp(form, "mmsg")) {
        unsigned char q2[600];
        int n2 = query(q2, name);
        struct iovec v[2] = {{q + 2, n}, {q2, n2}}, w[2] = {{r, 1000}, {r + 1000, 1000}};
        struct mmsghdr m[2] = {0}, rm[2] = {0};
        for (int i = 0; i < 2; i++) {
            m[i].msg_hdr = (struct msghdr){.msg_name = &to, .msg_namelen = sizeof to, .msg_iov = &v[i], .msg_iovlen = 1};
            rm[i].msg_hdr = (struct msghdr){.msg_iov = &w[i], .msg_iovlen = 1};
        }
        if (sendmmsg(s, m, 2, 0) != 2)
            return fail("sendmmsg");
        for (got = 0; got < 2;) {
            int k = recvmmsg(s, rm + got, 2 - got, MSG_WAITFORONE, NULL);
            if (k <= 0)
                return fail("recvmmsg");
            got += k;
        }
    } else if (!strcmp(form, "rw")) {
        if (write(s, q + 2, n) != n)
            return fail("write");
        got = read(s, r, sizeof r);
    } else if (!strcmp(form, "vec")) {
        struct iovec v[2] = {{q + 2, n}, {q, 0}}, w[2] = {{r, 1200}, {r + 1200, 800}};
        if (writev(s, v, 2) != n)
            return fail("writev");
        got = readv(s, w, 2);
    } else {
        errno = EINVAL;
        return fail(form);
    }
    if (got <= 0)
        return fail("the answer");
    close(s);
    return 0;
}

static int cache(const char *ip, const char *upstream)
{
    unsigned char b[2048];
    struct sockaddr_in a = at(ip, 53), from;
    socklen_t fl = sizeof from;
    int s = sock(SOCK_DGRAM, ip, 53, 0, 5);
    if (s < 0 || bind(s, (void *)&a, sizeof a) != 0)
        return fail("bind");
    printf("ok\n");
    fflush(stdout);
    for (;;) {
        int n = recvfrom(s, b, sizeof b, 0, (void *)&from, &fl);
        if (n < 0)
            return 0;
        int u = sock(SOCK_DGRAM, upstream, 53, 1, 3);
        if (u < 0 || send(u, b, n, 0) != n || (n = recv(u, b, sizeof b, 0)) <= 0)
            return fail("upstream");
        close(u);
        sendto(s, b, n, 0, (void *)&from, fl);
    }
}

static int run(char *line)
{
    char form[16], ip[64], name[512];
    int n, fam;
    if (sscanf(line, "lookup %d %511s %d", &fam, name, &n) == 3) {
        while (n-- > 0) {
            struct addrinfo hint = {.ai_socktype = SOCK_STREAM, .ai_family = fam == 4 ? AF_INET : fam == 6 ? AF_INET6 : AF_UNSPEC}, *res;
            if (getaddrinfo(name, "80", &hint, &res) == 0)
                freeaddrinfo(res);
        }
        return 0;
    }
    if (sscanf(line, "reverse %63s", ip) == 1) {
        struct sockaddr_in a = at(ip, 0);
        getnameinfo((void *)&a, sizeof a, name, sizeof name, NULL, 0, NI_NAMEREQD);
        return 0;
    }
    if (sscanf(line, "send %15s %63s %511s %d", form, ip, name, &n) == 4) {
        while (n-- > 0)
            if (by_form(form, ip, name) != 0)
                return -1;
        return 0;
    }
    if (sscanf(line, "many %63s %511s %d", ip, name, &n) == 3) {
        unsigned char q[600];
        int s = sock(SOCK_DGRAM, ip, 53, 1, 1);
        while (s >= 0 && n-- > 0) {
            int l = query(q, name);
            if (send(s, q, l, 0) != l)
                return fail("send");
        }
        close(s);
        return 0;
    }
    if (sscanf(line, "closed %63s %511s", ip, name) == 2) {
        unsigned char q[600], r[600];
        int s = sock(SOCK_DGRAM, ip, 53, 1, 3), l = query(q, name);
        if (s < 0 || send(s, q, l, 0) != l)
            return fail("send");
        if (recv(s, r, sizeof r, 0) >= 0 || errno != ECONNREFUSED)
            return fail("a closed port answered");
        close(s);
        return 0;
    }
    if (sscanf(line, "late %63s %511s %d", ip, name, &n) == 3) {
        unsigned char q[600], r[600];
        int s = sock(SOCK_DGRAM, ip, 53, 1, n), l = query(q, name);
        if (s < 0 || send(s, q, l, 0) != l || recv(s, r, sizeof r, 0) <= 0)
            return fail("the late answer");
        close(s);
        return 0;
    }
    if (sscanf(line, "dot %63s %d", ip, &n) == 2) {
        int s = sock(SOCK_STREAM, ip, 853, 1, 1);
        while (s >= 0 && n-- > 0)
            if (write(s, "\x16\x03\x01 not a real record", 22) != 22)
                return fail("write");
        close(s);
        return s < 0 ? -1 : 0;
    }
    if (sscanf(line, "cache %63s %63s", ip, name) == 2)
        return cache(ip, name);
    errno = EINVAL;
    return fail(line);
}

// bg <command> runs it on a thread of its own, and join waits for them all.
static pthread_t threads[8];
static int nthreads;

static void *background(void *line)
{
    return run(line) == 0 ? NULL : line;
}

static int join(void)
{
    void *bad = NULL, *r;
    while (nthreads > 0) {
        pthread_join(threads[--nthreads], &r);
        if (r)
            bad = r;
    }
    return bad ? -1 : 0;
}

int main(int argc, char **argv)
{
    if (argc != 3 || unshare(CLONE_NEWNS) != 0 || mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) != 0 ||
        mount(argv[1], "/etc/resolv.conf", NULL, MS_BIND, NULL) != 0 ||
        mount(argv[2], "/etc/nsswitch.conf", NULL, MS_BIND, NULL) != 0) {
        perror("a mount namespace with its own resolv.conf");
        return 1;
    }
    printf("ready\n");
    fflush(stdout);
    char line[1024];
    while (fgets(line, sizeof line, stdin)) {
        line[strcspn(line, "\n")] = 0;
        int rc;
        if (strncmp(line, "bg ", 3) == 0)
            rc = pthread_create(&threads[nthreads++], NULL, background, strdup(line + 3));
        else
            rc = strcmp(line, "join") == 0 ? join() : run(line);
        if (rc == 0)
            printf("ok\n");
        else
            printf("err %s\n", why);
        fflush(stdout);
    }
    return 0;
}
