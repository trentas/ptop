// nodeflows.c: a pod that talks TCP, for the selftest's nodeflows case (#222).
//
// Says "ready", and then does what each line of stdin says, and says "done":
//
//   listen <port>                       from now on, answers whoever connects
//   ask <ip> <port> <n> <up> <down>     n connections, one after the other, of one request each
//   open <id> <ip> <port>               a connection that stays open
//   use <id> <up> <down>                a request on it
//   close <id>
//
// A request is 8 bytes that say how many come after them, and how many are to come back.
// Whoever asks has them all when it says "done".
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static void die(const char *what)
{
    printf("error: %s: %s\n", what, strerror(errno));
    exit(1);
}

static int put(int fd, size_t n)
{
    static char zero[1 << 16];
    while (n) {
        ssize_t did = write(fd, zero, n < sizeof zero ? n : sizeof zero);
        if (did <= 0)
            return -1;
        n -= did;
    }
    return 0;
}

static int get(int fd, void *to, size_t n)
{
    char skip[1 << 16];
    for (size_t at = 0; at < n;) {
        ssize_t did = to ? read(fd, (char *)to + at, n - at) : read(fd, skip, n - at < sizeof skip ? n - at : sizeof skip);
        if (did <= 0)
            return -1;
        at += did;
    }
    return 0;
}

static void *answer(void *arg)
{
    int fd = (intptr_t)arg;
    uint32_t want[2];
    while (!get(fd, want, sizeof want) && !get(fd, NULL, want[0]) && !put(fd, want[1]))
        ;
    close(fd);
    return NULL;
}

static void *serve(void *arg)
{
    int s = (intptr_t)arg, fd;
    pthread_attr_t small;
    pthread_attr_init(&small);
    pthread_attr_setstacksize(&small, 1 << 18);
    pthread_attr_setdetachstate(&small, PTHREAD_CREATE_DETACHED);
    while ((fd = accept(s, NULL, NULL)) >= 0) {
        pthread_t t;
        if (pthread_create(&t, &small, answer, (void *)(intptr_t)fd))
            die("thread");
    }
    return NULL;
}

static int dial(const char *ip, int port)
{
    struct sockaddr_in6 v6 = {.sin6_family = AF_INET6, .sin6_port = htons(port)};
    struct sockaddr_in v4 = {.sin_family = AF_INET, .sin_port = htons(port)};
    int is6 = inet_pton(AF_INET6, ip, &v6.sin6_addr) == 1;
    if (!is6 && inet_pton(AF_INET, ip, &v4.sin_addr) != 1)
        die(ip);
    int fd = socket(is6 ? AF_INET6 : AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0 || connect(fd, is6 ? (void *)&v6 : (void *)&v4, is6 ? sizeof v6 : sizeof v4))
        die("connect");
    return fd;
}

static void request(int fd, uint32_t up, uint32_t down)
{
    uint32_t want[2] = {up, down};
    if (write(fd, want, sizeof want) != sizeof want || put(fd, up) || get(fd, NULL, down))
        die("a request");
}

int main(void)
{
    char line[256], ip[64];
    int kept[16], id, port, n;
    uint32_t up, down;
    signal(SIGPIPE, SIG_IGN);
    setvbuf(stdout, NULL, _IOLBF, 0);
    puts("ready");
    while (fgets(line, sizeof line, stdin)) {
        if (sscanf(line, "listen %d", &port) == 1) {
            struct sockaddr_in6 any = {.sin6_family = AF_INET6, .sin6_port = htons(port)}; // and IPv4
            int s = socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0), one = 1;
            pthread_t t;
            setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
            if (s < 0 || bind(s, (void *)&any, sizeof any) || listen(s, 1024) || pthread_create(&t, NULL, serve, (void *)(intptr_t)s))
                die("listen");
        } else if (sscanf(line, "ask %63s %d %d %u %u", ip, &port, &n, &up, &down) == 5) {
            while (n--) {
                int fd = dial(ip, port);
                request(fd, up, down);
                close(fd);
            }
        } else if (sscanf(line, "open %d %63s %d", &id, ip, &port) == 3) {
            kept[id & 15] = dial(ip, port);
        } else if (sscanf(line, "use %d %u %u", &id, &up, &down) == 3) {
            request(kept[id & 15], up, down);
        } else if (sscanf(line, "close %d", &id) == 1) {
            close(kept[id & 15]);
        } else {
            errno = EINVAL;
            die(line);
        }
        puts("done");
    }
    return 0;
}
