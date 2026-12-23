// The tlsclassify case's target (#216): an OpenSSL client and server whose
// plaintext the case planted, each by one of the paths the probe has to
// follow.
//
//   tlsclassify <dir> <cert> <key> <A> <B> <C> <D> <E> <F>
//
// A to F are ip:port of TLS servers in the selftest's process. dir holds the
// plaintext, one file per plant, written by the selftest, which knows what is
// in each. The program prints "ready <port>" once its own listener is up and
// waits for a byte on stdin; then:
//
//   a.txt  to A, SSL_set_fd, one SSL_write per line
//   b.txt  to B, SSL_set_fd, one SSL_write_ex per line, then SSL_read_ex
//          until B's reply (its length is the first line of b.len) is in
//   c.txt  to C, a socket BIO the program made itself (SSL_set_bio): the
//          library is never given the fd, one SSL_write per line
//   d.bin  to D, SSL_set_fd, the whole file in one SSL_write: past the cap
//   e      accepts one client on its listener and SSL_reads until it closes
//   f1.txt to E, SSL_set_fd, one SSL_write per line, then SSL_free with the
//          socket left open; the next SSL_new is checked to land at the same
//          address, and
//   f2.txt to F through it, by a socket BIO, one SSL_write per line
//
// It prints "reuse yes" or "reuse no", then "done", and waits for stdin to
// close with every socket open, so the last reading finds them all.
#include <arpa/inet.h>
#include <netinet/in.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static void die(const char *what)
{
    fprintf(stderr, "tlsclassify: %s\n", what);
    ERR_print_errors_fp(stderr);
    exit(1);
}

static int dial(const char *hostport)
{
    char host[64];
    const char *colon = strrchr(hostport, ':');
    if (!colon || colon - hostport >= (long)sizeof(host))
        die("bad address");
    memcpy(host, hostport, colon - hostport);
    host[colon - hostport] = 0;
    struct sockaddr_in sa = {.sin_family = AF_INET, .sin_port = htons(atoi(colon + 1))};
    if (inet_pton(AF_INET, host, &sa.sin_addr) != 1)
        die("bad host");
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0 || connect(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0)
        die("connect");
    return fd;
}

static char *slurp(const char *dir, const char *name, size_t *len)
{
    char path[512];
    snprintf(path, sizeof(path), "%s/%s", dir, name);
    FILE *f = fopen(path, "rb");
    if (!f)
        die(path);
    fseek(f, 0, SEEK_END);
    long n = ftell(f);
    fseek(f, 0, SEEK_SET);
    char *b = malloc(n + 1);
    if (!b || fread(b, 1, n, f) != (size_t)n)
        die("read plan");
    fclose(f);
    b[n] = 0;
    *len = n;
    return b;
}

// each_line calls fn on each line of buf, its newline included.
static void each_line(char *buf, size_t len, SSL *ssl, int (*fn)(SSL *, const char *, size_t))
{
    size_t start = 0;
    for (size_t i = 0; i < len; i++) {
        if (buf[i] != '\n')
            continue;
        if (fn(ssl, buf + start, i + 1 - start) <= 0)
            die("write");
        start = i + 1;
    }
}

static int write_plain(SSL *ssl, const char *b, size_t n) { return SSL_write(ssl, b, (int)n); }

static int write_ex(SSL *ssl, const char *b, size_t n)
{
    size_t written = 0;
    if (SSL_write_ex(ssl, b, n, &written) != 1 || written != n)
        return -1;
    return 1;
}

static SSL *client(SSL_CTX *ctx, int fd, int by_bio)
{
    SSL *ssl = SSL_new(ctx);
    if (!ssl)
        die("SSL_new");
    if (by_bio) {
        BIO *bio = BIO_new_socket(fd, BIO_NOCLOSE);
        if (!bio)
            die("BIO_new_socket");
        SSL_set_bio(ssl, bio, bio);
    } else if (SSL_set_fd(ssl, fd) != 1) {
        die("SSL_set_fd");
    }
    if (SSL_connect(ssl) != 1)
        die("SSL_connect");
    return ssl;
}

int main(int argc, char **argv)
{
    if (argc != 10)
        die("usage: tlsclassify <dir> <cert> <key> <A> <B> <C> <D> <E> <F>");
    const char *dir = argv[1];

    SSL_CTX *cctx = SSL_CTX_new(TLS_client_method());
    SSL_CTX *sctx = SSL_CTX_new(TLS_server_method());
    if (!cctx || !sctx)
        die("SSL_CTX_new");
    SSL_CTX_set_verify(cctx, SSL_VERIFY_NONE, NULL);
    if (SSL_CTX_use_certificate_file(sctx, argv[2], SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_use_PrivateKey_file(sctx, argv[3], SSL_FILETYPE_PEM) != 1)
        die("server certificate");

    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in la = {.sin_family = AF_INET};
    inet_pton(AF_INET, "127.0.0.1", &la.sin_addr);
    socklen_t ll = sizeof(la);
    if (lfd < 0 || bind(lfd, (struct sockaddr *)&la, sizeof(la)) != 0 || listen(lfd, 4) != 0 ||
        getsockname(lfd, (struct sockaddr *)&la, &ll) != 0)
        die("listen");

    size_t alen, blen, clen, dlen, f1len, f2len, rlen;
    char *a = slurp(dir, "a.txt", &alen), *b = slurp(dir, "b.txt", &blen), *c = slurp(dir, "c.txt", &clen);
    char *d = slurp(dir, "d.bin", &dlen), *f1 = slurp(dir, "f1.txt", &f1len), *f2 = slurp(dir, "f2.txt", &f2len);
    char *blenline = slurp(dir, "b.len", &rlen);
    size_t reply = (size_t)atol(blenline);

    printf("ready %d\n", ntohs(la.sin_port));
    fflush(stdout);
    char go;
    if (read(0, &go, 1) != 1)
        die("no go");

    // a: SSL_set_fd, SSL_write.
    SSL *sa = client(cctx, dial(argv[4]), 0);
    each_line(a, alen, sa, write_plain);

    // b: the _ex calls, both ways.
    SSL *sb = client(cctx, dial(argv[5]), 0);
    each_line(b, blen, sb, write_ex);
    char rbuf[4096];
    for (size_t got = 0; got < reply;) {
        size_t n = 0;
        if (SSL_read_ex(sb, rbuf, sizeof(rbuf), &n) != 1)
            die("SSL_read_ex");
        got += n;
    }

    // c: a BIO the library was not given the fd for.
    SSL *sc = client(cctx, dial(argv[6]), 1);
    each_line(c, clen, sc, write_plain);

    // d: one call past the cap.
    SSL *sd = client(cctx, dial(argv[7]), 0);
    if (SSL_write(sd, d, (int)dlen) != (int)dlen)
        die("write d");

    // e: a caller on the program's listener.
    int afd = accept(lfd, NULL, NULL);
    if (afd < 0)
        die("accept");
    SSL *se = SSL_new(sctx);
    if (!se || SSL_set_fd(se, afd) != 1 || SSL_accept(se) != 1)
        die("SSL_accept");
    while (SSL_read(se, rbuf, sizeof(rbuf)) > 0)
        ;

    // f: an SSL freed with its socket open, and the next one at its address.
    int efd = dial(argv[8]);
    SSL *s1 = client(cctx, efd, 0);
    each_line(f1, f1len, s1, write_plain);
    void *freed = s1;
    SSL_free(s1);
    int ffd = dial(argv[9]);
    SSL *s2 = SSL_new(cctx);
    if (!s2)
        die("SSL_new");
    printf("reuse %s\n", (void *)s2 == freed ? "yes" : "no");
    BIO *bio = BIO_new_socket(ffd, BIO_NOCLOSE);
    SSL_set_bio(s2, bio, bio);
    if (SSL_connect(s2) != 1)
        die("SSL_connect f2");
    each_line(f2, f2len, s2, write_plain);

    printf("done\n");
    fflush(stdout);
    while (read(0, &go, 1) > 0)
        ;
    (void)efd;
    return 0;
}
