// nodereached.c: a pod refused at its ceilings, for the selftest's nodereached case (#231).
//
//   nodereached <ports> <ports6> <fds> <forks> <given up>
//
// "ready", and at a line on stdin: connects to 127.0.0.1:82 until the kernel has no
// port left, and then until it has said so <ports> times; the same to [::1]:82; each way
// there is to be given a descriptor, <fds> times in all at a soft limit that is reached; a
// child until fork() is refused <forks> times; and <given up> connects to 198.18.0.1, which
// does not answer, closed. Of the first four 0 is not to try. A thread of another name does
// it all. It prints the times it had each errno, and stays.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <unistd.h>

static int n[5];

static void die(const char *what)
{
    printf("error: %s: %s\n", what, strerror(errno));
    exit(1);
}

static int no_port(int times, struct sockaddr *to, socklen_t len)
{
    int refused = 0;
    if (!times)
        return 0;
    int l = socket(to->sa_family, SOCK_STREAM, 0), on = 1;
    if (l < 0 || setsockopt(l, SOL_SOCKET, SO_REUSEADDR, &on, sizeof on) || bind(l, to, len) || listen(l, 128))
        die("listen");
    for (int i = 0; refused < times && i < times + 100; i++) {
        int s = socket(to->sa_family, SOCK_STREAM, 0);
        if (s < 0)
            die("socket");
        if (!connect(s, to, len))
            continue; // held
        if (errno != EADDRNOTAVAIL)
            die("connect");
        refused++;
        close(s);
    }
    return refused;
}

static int no_fd(int times)
{
    struct rlimit was, r;
    int refused = 0, held[128], kept = 0;
    if (!times)
        return 0;
    if (getrlimit(RLIMIT_NOFILE, &was))
        die("getrlimit");
    r = was;
    r.rlim_cur = 100;
    if (setrlimit(RLIMIT_NOFILE, &r))
        die("setrlimit");
    for (int i = 0; refused < times && i < times + 128; i++) {
        int fd = i % 4 == 0 ? open("/dev/null", O_RDONLY) : i % 4 == 1 ? dup(0) : i % 4 == 2 ? fcntl(0, F_DUPFD, 0) : socket(AF_UNIX, SOCK_STREAM, 0);
        if (fd >= 0)
            held[kept++] = fd;
        else if (errno == EMFILE)
            refused++;
        else
            die("a descriptor");
    }
    while (kept)
        close(held[--kept]);
    if (setrlimit(RLIMIT_NOFILE, &was))
        die("setrlimit");
    return refused;
}

static int no_child(int times)
{
    int refused = 0;
    for (int i = 0; refused < times && i < times + 100; i++) {
        pid_t pid = fork();
        if (!pid) {
            prctl(PR_SET_PDEATHSIG, SIGKILL);
            for (;;)
                pause();
        }
        if (pid < 0 && errno != EAGAIN)
            die("fork");
        refused += pid < 0;
    }
    return refused;
}

static void *work(void *arg)
{
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(82), .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    struct sockaddr_in6 a6 = {.sin6_family = AF_INET6, .sin6_port = htons(82), .sin6_addr = IN6ADDR_LOOPBACK_INIT};
    struct sockaddr_in far = {.sin_family = AF_INET, .sin_port = htons(82)};
    int ports = no_port(n[0], (void *)&a, sizeof a), ports6 = no_port(n[1], (void *)&a6, sizeof a6);
    int fds = no_fd(n[2]), forks = no_child(n[3]);
    inet_pton(AF_INET, "198.18.0.1", &far.sin_addr);
    for (int i = 0; i < n[4]; i++) {
        int s = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
        if (s < 0 || !connect(s, (void *)&far, sizeof far) || errno != EINPROGRESS)
            die("a connect to be given up");
        close(s);
    }
    printf("%d %d %d %d\n", ports, ports6, fds, forks);
    fflush(stdout);
    for (;;) // its end would make room for one more
        pause();
    return arg;
}

int main(int argc, char **argv)
{
    pthread_t t;
    char c;
    if (argc != 6)
        return 2;
    for (int i = 0; i < 5; i++)
        n[i] = atoi(argv[i + 1]);
    printf("ready\n");
    fflush(stdout);
    if (read(0, &c, 1) != 1)
        return 0;
    if (pthread_create(&t, NULL, work, NULL) || pthread_setname_np(t, "a thread"))
        die("a thread");
    while (read(0, &c, 1) > 0)
        ;
    return 0;
}
