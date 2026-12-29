// nodetracked.c: a pod in the machine's network namespace, for the selftest's
// nodetracked case (#231).
//
//   nodetracked <ip> <port> <ip> <port> <connections>
//
// Listens on the first address and says "ready". Then, for each line on stdin, makes
// that many connections to the second one and says "done". All of them stay open, and
// those made to it stay in its queue.
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

static void die(const char *what)
{
    printf("error: %s: %s\n", what, strerror(errno));
    exit(1);
}

static struct sockaddr_in at(const char *ip, const char *port)
{
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(atoi(port))};
    inet_pton(AF_INET, ip, &a.sin_addr);
    return a;
}

int main(int argc, char **argv)
{
    char line[64];
    if (argc != 6)
        return 2;
    setvbuf(stdout, NULL, _IOLBF, 0);
    struct sockaddr_in here = at(argv[1], argv[2]), there = at(argv[3], argv[4]);
    int s = socket(AF_INET, SOCK_STREAM, 0), one = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    if (s < 0 || bind(s, (void *)&here, sizeof here) || listen(s, 512))
        die("listen");
    puts("ready");
    while (fgets(line, sizeof line, stdin)) {
        for (int i = 0; i < atoi(argv[5]); i++) {
            int c = socket(AF_INET, SOCK_STREAM, 0);
            if (c < 0 || connect(c, (void *)&there, sizeof there))
                die("connect");
        }
        puts("done");
    }
    return 0;
}
