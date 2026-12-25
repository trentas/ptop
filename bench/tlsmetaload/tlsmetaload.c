// The tlsmeta probe's load (#215): see run.sh.
//
//   tlsmetaload <cert> <key> <handshakes> <pairs>
//
// Prints "ready", waits for a byte on stdin, and prints, in ns of this thread's
// CPU time, each the fastest of 15 parts of the count:
//   a TLS 1.3 handshake as the client, connect and close included;
//   64 bytes written and read back on a TCP connection that is not TLS;
//   the same on one that is not looked at yet: a new pair of ends every time;
//   a getppid.
#include <arpa/inet.h>
#include <openssl/ssl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define PARTS 15

static double cpu(void)
{
    struct timespec t;
    clock_gettime(CLOCK_THREAD_CPUTIME_ID, &t);
    return t.tv_sec * 1e9 + t.tv_nsec;
}

static void die(const char *m)
{
    perror(m);
    exit(1);
}

static int listener(struct sockaddr_in *a)
{
    socklen_t l = sizeof(*a);
    int s = socket(AF_INET, SOCK_STREAM, 0);
    *a = (struct sockaddr_in){.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    if (s < 0 || bind(s, (void *)a, sizeof(*a)) || listen(s, 128) || getsockname(s, (void *)a, &l))
        die("listen");
    return s;
}

static int dial(struct sockaddr_in *a)
{
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0 || connect(s, (void *)a, sizeof(*a)))
        die("connect");
    return s;
}

static void serve(int ls, const char *cert, const char *key)
{
    SSL_CTX *c = SSL_CTX_new(TLS_server_method());
    if (SSL_CTX_use_certificate_file(c, cert, SSL_FILETYPE_PEM) != 1 || SSL_CTX_use_PrivateKey_file(c, key, SSL_FILETYPE_PEM) != 1)
        die("certificate");
    SSL_CTX_set_num_tickets(c, 0);
    for (;;) {
        int fd = accept(ls, 0, 0);
        SSL *s = SSL_new(c);
        char b[64];
        SSL_set_fd(s, fd);
        if (SSL_accept(s) == 1)
            SSL_read(s, b, sizeof(b));
        SSL_free(s);
        close(fd);
    }
}

static void pair(int a, int b)
{
    char x[64] = {1};
    if (write(a, x, 64) != 64 || read(b, x, 64) != 64)
        die("pair");
}

int main(int argc, char **argv)
{
    if (argc != 5)
        return 2;
    long hs = atol(argv[3]) / PARTS, pairs = atol(argv[4]) / PARTS;
    signal(SIGPIPE, SIG_IGN);
    struct sockaddr_in ta, pa;
    int tl = listener(&ta), pl = listener(&pa);
    pid_t srv = fork();
    if (!srv)
        serve(tl, argv[1], argv[2]);
    int a = dial(&pa), b = accept(pl, 0, 0);
    SSL_CTX *c = SSL_CTX_new(TLS_client_method());
    puts("ready");
    fflush(stdout);
    if (getchar() == EOF)
        return 1;
    double best[4] = {1e18, 1e18, 1e18, 1e18};
    for (int p = 0; p < PARTS; p++) {
        double t[5];
        t[0] = cpu();
        for (long i = 0; i < hs; i++) {
            int fd = dial(&ta);
            SSL *s = SSL_new(c);
            SSL_set_fd(s, fd);
            if (SSL_connect(s) != 1)
                die("SSL_connect");
            SSL_free(s);
            close(fd);
        }
        t[1] = cpu();
        for (long i = 0; i < pairs; i++)
            pair(a, b);
        t[2] = cpu();
        for (long i = 0; i < pairs / 20; i++) {
            int x = dial(&pa), y = accept(pl, 0, 0);
            pair(x, y);
            close(x);
            close(y);
        }
        t[3] = cpu();
        for (long i = 0; i < pairs * 4; i++)
            syscall(SYS_getppid);
        t[4] = cpu();
        double n[4] = {hs, pairs, pairs / 20, pairs * 4};
        for (int k = 0; k < 4; k++)
            if ((t[k + 1] - t[k]) / n[k] < best[k])
                best[k] = (t[k + 1] - t[k]) / n[k];
    }
    printf("%.0f %.0f %.0f %.0f\n", best[0], best[1], best[2], best[3]);
    fflush(stdout);
    kill(srv, SIGKILL);
    waitpid(srv, 0, 0);
    return 0;
}
