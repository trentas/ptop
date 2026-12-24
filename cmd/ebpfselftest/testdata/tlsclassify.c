// The tlsclassify case's target (#216): an OpenSSL client and server whose
// plaintext the case planted, each by one of the paths the probe has to
// follow.
//
//   tlsclassify <dir> <cert> <key> <A> <B> <C> <D> <E> <F> <G> <H> <I> <J> <K> <L>
//
// A to L are ip:port of TLS servers in the selftest's process. dir holds the
// plaintext, one file per plant, written by the selftest, which knows what is
// in each. The program connects to G and H, prints "ready <port>" once its own
// listener is up too, and waits for a byte on stdin; then:
//
//   a.txt  to A, SSL_set_fd, one SSL_write per line
//   b.txt  to B, SSL_set_fd, one SSL_write_ex per line, then SSL_read_ex
//          until B's reply (its length is the first line of b.len) is in
//   c.txt  to C, a socket BIO the program made itself (SSL_set_bio): no
//          SSL_set_fd says which socket, one SSL_write per line
//   l.txt  to L, C's SSL again: cleared, and given another socket's BIO
//   d.bin  to D, SSL_set_fd, the whole file in one SSL_write: past the cap
//   e      accepts one client on its listener and SSL_reads until it closes
//   f1.txt to E, SSL_set_fd, one SSL_write per line, then SSL_free with the
//          socket left open; the next SSL_new is checked to land at the same
//          address, and
//   f2.txt to F through it, by a socket BIO, one SSL_write per line
//
//   g.txt  to G, connected before "ready", one SSL_write per line. Inside
//          each, a callback writes a log file and a UDP socket first (#297)
//   h      from H, connected before "ready": SSL_read_ex until its reply (its
//          length is the first line of h.len) is in
//   i.txt  to I, a memory BIO: the program sends the ciphertext itself, after
//          each SSL_write returned
//   j.txt  to J, an SSL inside another: its BIO calls the outer SSL's
//          SSL_write and SSL_read
//   k.bin  to K, one SSL_write on a non-blocking socket whose peer does not
//          read yet: made again, with the same arguments, until it is through
//
// It prints "reuse yes" or "reuse no", "outer <writes> <bytes> <reads>
// <bytes>" (the outer SSL's calls that moved anything), "retries <n>" (the
// SSL_writes to K that moved nothing), then "done", and waits for stdin to
// close with every socket open, so the last reading finds them all.
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <poll.h>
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

// The callback G's BIO runs right before it writes: I/O of its own, inside the
// SSL call, that is not the connection's.
static int log_fd = -1, udp_fd = -1;

static long chatty(BIO *b, int oper, const char *p, size_t len, int argi, long argl, int ret, size_t *done)
{
    if (oper == BIO_CB_WRITE) {
        if (write(log_fd, "record\n", 7) != 7)
            die("log");
        (void)!send(udp_fd, "record\n", 7, 0); // nobody listens: refused, or not
    }
    return ret;
}

// The BIO of the SSL inside another: every byte goes through the outer one.
static unsigned long outer_writes, outer_wbytes, outer_reads, outer_rbytes;

static int over_write(BIO *b, const char *p, int n)
{
    int r = SSL_write(BIO_get_data(b), p, n);
    if (r > 0)
        outer_writes++, outer_wbytes += r;
    return r;
}

static int over_read(BIO *b, char *p, int n)
{
    int r = SSL_read(BIO_get_data(b), p, n);
    if (r > 0)
        outer_reads++, outer_rbytes += r;
    return r;
}

static long over_ctrl(BIO *b, int cmd, long n, void *p) { return cmd == BIO_CTRL_FLUSH; }

// pump moves the ciphertext between a memory-BIO SSL and its socket.
static void pump_out(SSL *ssl, int fd)
{
    char b[16384];
    int n;
    while ((n = BIO_read(SSL_get_wbio(ssl), b, sizeof(b))) > 0)
        if (send(fd, b, n, 0) != n)
            die("send");
}

static void pump_in(SSL *ssl, int fd)
{
    char b[16384];
    ssize_t n = recv(fd, b, sizeof(b), 0);
    if (n <= 0 || BIO_write(SSL_get_rbio(ssl), b, (int)n) != n)
        die("recv");
}

int main(int argc, char **argv)
{
    if (argc != 16)
        die("usage: tlsclassify <dir> <cert> <key> <A> .. <L>");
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

    size_t glen, ilen, jlen, klen, llen;
    char *lb = slurp(dir, "l.txt", &llen);
    char *gb = slurp(dir, "g.txt", &glen), *ib = slurp(dir, "i.txt", &ilen), *jb = slurp(dir, "j.txt", &jlen);
    char *kb = slurp(dir, "k.bin", &klen), *hlenline = slurp(dir, "h.len", &rlen);
    size_t hreply = (size_t)atol(hlenline);

    // g and h: connected before the capture.
    char logpath[512];
    snprintf(logpath, sizeof(logpath), "%s/app.log", dir);
    log_fd = open(logpath, O_CREAT | O_WRONLY | O_APPEND, 0600);
    udp_fd = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in ua = {.sin_family = AF_INET, .sin_port = htons(9)};
    inet_pton(AF_INET, "127.0.0.1", &ua.sin_addr);
    if (log_fd < 0 || udp_fd < 0 || connect(udp_fd, (struct sockaddr *)&ua, sizeof(ua)) != 0)
        die("log and udp");
    SSL *sg = client(cctx, dial(argv[10]), 0);
    SSL *sh = client(cctx, dial(argv[11]), 0);
    BIO_set_callback_ex(SSL_get_wbio(sg), chatty);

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

    // l: the same SSL on another socket.
    if (SSL_clear(sc) != 1)
        die("SSL_clear");
    BIO *lbio = BIO_new_socket(dial(argv[15]), BIO_NOCLOSE);
    SSL_set_bio(sc, lbio, lbio);
    if (SSL_connect(sc) != 1)
        die("SSL_connect l");
    each_line(lb, llen, sc, write_plain);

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
    int ffd = dial(argv[9]);
    SSL_free(s1);
    // The allocator may split another chunk first: ask until it is this one.
    SSL *s2 = NULL, *missed[256];
    int nmissed = 0;
    while ((s2 = SSL_new(cctx)) && (void *)s2 != freed && nmissed < 256)
        missed[nmissed++] = s2;
    if (!s2)
        die("SSL_new");
    while (nmissed > 0)
        if (missed[--nmissed] != s2)
            SSL_free(missed[nmissed]);
    printf("reuse %s\n", (void *)s2 == freed ? "yes" : "no");
    BIO *bio = BIO_new_socket(ffd, BIO_NOCLOSE);
    SSL_set_bio(s2, bio, bio);
    if (SSL_connect(s2) != 1)
        die("SSL_connect f2");
    each_line(f2, f2len, s2, write_plain);

    // g: a connection older than the capture, written to.
    each_line(gb, glen, sg, write_plain);

    // h: one older than the capture, read from.
    for (size_t got = 0; got < hreply;) {
        size_t n = 0;
        if (SSL_read_ex(sh, rbuf, sizeof(rbuf), &n) != 1)
            die("SSL_read_ex h");
        got += n;
    }

    // i: a memory BIO.
    int ifd = dial(argv[12]);
    SSL *si = SSL_new(cctx);
    SSL_set_bio(si, BIO_new(BIO_s_mem()), BIO_new(BIO_s_mem()));
    for (int r; (r = SSL_connect(si)) != 1;) {
        if (SSL_get_error(si, r) != SSL_ERROR_WANT_READ)
            die("SSL_connect i");
        pump_out(si, ifd);
        pump_in(si, ifd);
    }
    pump_out(si, ifd);
    for (size_t start = 0, k = 0; k < ilen; k++) {
        if (ib[k] != '\n')
            continue;
        if (SSL_write(si, ib + start, (int)(k + 1 - start)) <= 0)
            die("write i");
        pump_out(si, ifd);
        start = k + 1;
    }

    // j: TLS inside TLS.
    BIO_METHOD *over = BIO_meth_new(BIO_get_new_index() | BIO_TYPE_SOURCE_SINK, "over ssl");
    BIO_meth_set_write(over, over_write);
    BIO_meth_set_read(over, over_read);
    BIO_meth_set_ctrl(over, over_ctrl);
    BIO *ob = BIO_new(over);
    BIO_set_data(ob, client(cctx, dial(argv[13]), 0));
    BIO_set_init(ob, 1);
    SSL *sj = SSL_new(cctx);
    SSL_set_bio(sj, ob, ob);
    if (SSL_connect(sj) != 1)
        die("SSL_connect j");
    each_line(jb, jlen, sj, write_plain);

    // k: a non-blocking write, made again until it is through.
    int kfd = dial(argv[14]);
    SSL *sk = client(cctx, kfd, 0);
    fcntl(kfd, F_SETFL, fcntl(kfd, F_GETFL) | O_NONBLOCK);
    int retries = 0;
    for (int r; (r = SSL_write(sk, kb, (int)klen)) != (int)klen; retries++) {
        if (r > 0 || SSL_get_error(sk, r) != SSL_ERROR_WANT_WRITE)
            die("write k");
        struct pollfd p = {.fd = kfd, .events = POLLOUT};
        poll(&p, 1, 5000);
    }

    printf("outer %lu %lu %lu %lu\n", outer_writes, outer_wbytes, outer_reads, outer_rbytes);
    printf("retries %d\n", retries);
    printf("done\n");
    fflush(stdout);
    while (read(0, &go, 1) > 0)
        ;
    (void)efd;
    return 0;
}
