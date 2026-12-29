// nodelimits.c: a pod near its ceilings, for the selftest's nodelimits case (#231).
//
//   nodelimits <backlog> <queued> <ports> <over> <soft> <fds> <children>
//
// A listener on 127.0.0.1:81 with a backlog, and that many connections in its queue.
// Another on :82, and that many connections to it, <over> of them then closed, by
// this side first. A soft limit on descriptors, and that many open. And children,
// made before any of it, so that they have none. Of the last three, 0 is as many as
// the kernel gives: the errno it stopped with is printed. "ready", then those.
// A '+' on stdin then has it open descriptors to 5 short of the limit, and a '-'
// close them again. Each is answered with "done".
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <unistd.h>

#define MEMORY (8 << 20)

static void die(const char *what)
{
    printf("error: %s: %s\n", what, strerror(errno));
    exit(1);
}

static struct sockaddr_in at(int port)
{
    return (struct sockaddr_in){.sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
}

static int listener(int port, int backlog)
{
    struct sockaddr_in a = at(port);
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0 || bind(s, (void *)&a, sizeof a) || listen(s, backlog))
        die("listen");
    return s;
}

int main(int argc, char **argv)
{
    int n[7], fds[256], held = 0, no_port = 0, no_fd = 0, no_child = 0, last = 0, children = 0;
    if (argc != 8)
        return 2;
    for (int i = 0; i < 7; i++)
        n[i] = atoi(argv[i + 1]);

    for (; !n[6] || children < n[6]; children++) {
        pid_t pid = fork();
        if (pid < 0) {
            no_child = errno;
            break;
        }
        if (!pid) {
            prctl(PR_SET_PDEATHSIG, SIGKILL);
            for (;;)
                pause();
        }
    }

    listener(81, n[0]);
    struct sockaddr_in a = at(81);
    for (int i = 0; i < n[1]; i++) {
        int s = socket(AF_INET, SOCK_STREAM, 0);
        if (s < 0 || connect(s, (void *)&a, sizeof a))
            die("connect to the first listener");
    }

    int l = listener(82, 128);
    a = at(82);
    while (held < 256 && (!n[2] || held < n[2])) {
        int s = socket(AF_INET, SOCK_STREAM, 0);
        if (s < 0)
            die("socket");
        if (connect(s, (void *)&a, sizeof a)) {
            no_port = errno;
            close(s);
            break;
        }
        fds[held++] = s;
    }
    for (int i = 0; i < n[3]; i++) {
        int s = accept(l, NULL, NULL);
        if (s < 0)
            die("accept");
        close(fds[i]); // first: the TIME_WAIT is this side's
        close(s);
    }

    // Shared memory: on the page cache's books, and nothing the kernel can drop.
    int m = memfd_create("planted", 0);
    if (m < 0 || ftruncate(m, MEMORY))
        die("memfd");
    char *p = mmap(NULL, MEMORY, PROT_WRITE, MAP_SHARED, m, 0);
    if (p == MAP_FAILED)
        die("mmap");
    memset(p, 1, MEMORY);

    struct rlimit r;
    if (getrlimit(RLIMIT_NOFILE, &r))
        die("getrlimit");
    r.rlim_cur = n[4];
    if (setrlimit(RLIMIT_NOFILE, &r))
        die("setrlimit");
    while (!n[5] || last + 1 < n[5]) { // the lowest free one each time: no holes are left
        int fd = open("/dev/null", O_RDONLY);
        if (fd < 0) {
            no_fd = errno;
            break;
        }
        if (fd > last)
            last = fd;
    }
    printf("ready\n%d %d %d %d\n", held, no_port, no_fd, no_child);
    fflush(stdout);
    char c;
    int first = last;
    while (read(0, &c, 1) > 0) {
        while (c == '+' && last + 1 < n[4] - 5)
            if ((last = open("/dev/null", O_RDONLY)) < 0)
                die("open");
        while (c == '-' && last > first)
            close(last--);
        printf("done\n");
        fflush(stdout);
    }
    return 0;
}
