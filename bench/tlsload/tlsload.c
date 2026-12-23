// tlsload: a fixed number of SSL_write calls of one size, for measuring what
// the tls probe costs the thread that makes them (#216).
//
//   tlsload <host:port> <calls> <size>
//
// It connects with SSL_set_fd (the path whose destination the probe reads),
// prints "ready", waits for a byte on stdin, makes the calls, and prints the
// thread's CPU time per call (CLOCK_THREAD_CPUTIME_ID: the uprobe's trap and
// program land there) and the calls a second. Then it waits for stdin to close.
//
//   cc -O2 -o tlsload tlsload.c -lssl -lcrypto
#include <arpa/inet.h>
#include <netinet/in.h>
#include <openssl/ssl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static double now(clockid_t c)
{
    struct timespec ts;
    clock_gettime(c, &ts);
    return ts.tv_sec + ts.tv_nsec / 1e9;
}

int main(int argc, char **argv)
{
    if (argc != 4)
        return fprintf(stderr, "usage: tlsload <host:port> <calls> <size>\n"), 2;
    char host[64];
    char *colon = strrchr(argv[1], ':');
    snprintf(host, sizeof(host), "%.*s", (int)(colon - argv[1]), argv[1]);
    struct sockaddr_in sa = {.sin_family = AF_INET, .sin_port = htons(atoi(colon + 1))};
    inet_pton(AF_INET, host, &sa.sin_addr);
    long calls = atol(argv[2]), size = atol(argv[3]);

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0)
        return perror("connect"), 1;
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
    SSL *ssl = SSL_new(ctx);
    SSL_set_fd(ssl, fd);
    if (SSL_connect(ssl) != 1)
        return fprintf(stderr, "SSL_connect\n"), 1;

    char *buf = malloc(size);
    // Text shaped like an API's, with a value of a class every 256 bytes, so
    // the classifier has something to count.
    for (long i = 0; i < size; i++)
        buf[i] = "abcdefghij klmnop,\":{}"[i % 22];
    for (long i = 0; i + 64 < size; i += 256)
        memcpy(buf + i, " jane.doe@example.com 529.982.247-25 ", 37);

    printf("ready\n");
    fflush(stdout);
    char go;
    if (read(0, &go, 1) != 1)
        return 1;
    double c0 = now(CLOCK_THREAD_CPUTIME_ID), w0 = now(CLOCK_MONOTONIC);
    for (long i = 0; i < calls; i++)
        if (SSL_write(ssl, buf, (int)size) != size)
            return fprintf(stderr, "SSL_write\n"), 1;
    double c1 = now(CLOCK_THREAD_CPUTIME_ID), w1 = now(CLOCK_MONOTONIC);
    printf("cpu_ns_per_call %.0f calls_per_s %.0f\n", (c1 - c0) * 1e9 / calls, calls / (w1 - w0));
    fflush(stdout);
    // Alive until stdin closes: a --for window ends when its target exits,
    // and the readings after the calls would be lost with it.
    while (read(0, &go, 1) > 0)
        ;
    return 0;
}
