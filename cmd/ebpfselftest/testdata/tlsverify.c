// The tlsverify case's target (#215): an OpenSSL client, told on stdin what to do,
// one command a line. It answers each with "ok".
//
//   tlsverify <ca> <key>        prints "ready <port>", its own listener's
//
//   <how> <addr> <sni> <n>      n handshakes, each begun in the function of its
//                               name, which nothing else calls
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define PLANT __attribute__((noinline, noclone))

static void die(const char *what)
{
    fprintf(stderr, "tlsverify: %s\n", what);
    perror("tlsverify");
    ERR_print_errors_fp(stderr);
    exit(1);
}

static int dial(const char *addr)
{
    char host[64];
    const char *colon = strrchr(addr, ':');
    if (!colon || colon - addr >= (long)sizeof(host))
        die("bad address");
    memcpy(host, addr, colon - addr);
    host[colon - addr] = 0;
    struct sockaddr_in sa = {.sin_family = AF_INET, .sin_port = htons(atoi(colon + 1))};
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (inet_pton(AF_INET, host, &sa.sin_addr) != 1 || fd < 0 || connect(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0)
        die("connect");
    return fd;
}

static SSL_CTX *ctx, *srv;
static int ln;

static int any(int ok, X509_STORE_CTX *x)
{
    (void)ok;
    (void)x;
    return 1;
}

static SSL *fresh(int fd, const char *sni)
{
    SSL *s = SSL_new(ctx);
    if (!s || (fd >= 0 && !SSL_set_fd(s, fd)) || !SSL_set_tlsext_host_name(s, sni))
        die("SSL_new");
    return s;
}

static void end(SSL *s, int fd)
{
    ERR_clear_error();
    SSL_free(s);
    close(fd);
}

// Takes any certificate.
// With a callback, which nothing asks: CPython sets one whatever it verifies.
PLANT void take_any(const char *addr, const char *sni)
{
    int fd = dial(addr);
    SSL *s = fresh(fd, sni);
    SSL_set_verify(s, SSL_VERIFY_NONE, any);
    if (SSL_connect(s) != 1)
        die("SSL_connect");
    end(s, fd);
}

// The same, from a second place.
PLANT void take_any_too(const char *addr, const char *sni)
{
    int fd = dial(addr);
    SSL *s = fresh(fd, sni);
    if (SSL_connect(s) != 1)
        die("SSL_connect");
    end(s, fd);
}

// Takes any, and looks at the verdict itself: twice, which is one handshake's.
PLANT void ask_after(const char *addr, const char *sni)
{
    int fd = dial(addr);
    SSL *s = fresh(fd, sni);
    if (SSL_connect(s) != 1 || SSL_get_verify_result(s) != X509_V_OK || SSL_get_verify_result(s) != X509_V_OK)
        die("a verdict");
    end(s, fd);
}

PLANT void verify(const char *addr, const char *sni)
{
    int fd = dial(addr);
    SSL *s = fresh(fd, sni);
    SSL_set_verify(s, SSL_VERIFY_PEER, 0);
    if (SSL_connect(s) != 1)
        die("SSL_connect");
    end(s, fd);
}

// Told to verify by a name the certificate does not have: refused.
PLANT void refuse(const char *addr, const char *sni)
{
    int fd = dial(addr);
    SSL *s = fresh(fd, sni);
    SSL_set_verify(s, SSL_VERIFY_PEER, 0);
    if (!SSL_set1_host(s, "other.example") || SSL_connect(s) == 1)
        die("a certificate that should be refused");
    end(s, fd);
}

PLANT void by_callback(const char *addr, const char *sni)
{
    int fd = dial(addr);
    SSL *s = fresh(fd, sni);
    SSL_set_verify(s, SSL_VERIFY_PEER, any);
    if (SSL_connect(s) != 1)
        die("SSL_connect");
    end(s, fd);
}

// A socket that does not block: SSL_do_handshake is called again and again.
PLANT void in_turns(const char *addr, const char *sni)
{
    int fd = dial(addr), calls = 0, r;
    SSL *s = fresh(fd, sni);
    fcntl(fd, F_SETFL, O_NONBLOCK);
    SSL_set_connect_state(s);
    while ((r = SSL_do_handshake(s)) != 1) {
        struct pollfd p = {fd, SSL_get_error(s, r) == SSL_ERROR_WANT_READ ? POLLIN : POLLOUT, 0};
        if (++calls > 100 || poll(&p, 1, 5000) != 1)
            die("a handshake in turns");
    }
    if (!calls)
        die("a handshake in one turn");
    end(s, fd);
}

// Through memory, as Python's asyncio does: this program carries the bytes, and
// the thread is inside no call of the library's when it does.
PLANT void through_memory(const char *addr, const char *sni)
{
    int fd = dial(addr), r;
    SSL *s = fresh(-1, sni);
    BIO *in = BIO_new(BIO_s_mem()), *out = BIO_new(BIO_s_mem());
    SSL_set_bio(s, in, out);
    do {
        // Off the stack, whose copy it would fill.
        static char b[16384];
        r = SSL_connect(s);
        int n = BIO_read(out, b, sizeof(b));
        if (n > 0 && write(fd, b, n) != n)
            die("write");
        if (r != 1) {
            if (SSL_get_error(s, r) != SSL_ERROR_WANT_READ || (n = read(fd, b, sizeof(b))) <= 0)
                die("a handshake through memory");
            BIO_write(in, b, n);
        }
    } while (r != 1);
    end(s, fd);
}

// No call to connect: SSL_write makes the handshake.
PLANT void by_write(const char *addr, const char *sni)
{
    int fd = dial(addr);
    SSL *s = fresh(fd, sni);
    SSL_set_connect_state(s);
    if (SSL_write(s, "x", 1) != 1)
        die("SSL_write");
    end(s, fd);
}

// A caller of its own listener: this end is a server.
PLANT void serve(void)
{
    int fd = accept(ln, 0, 0);
    SSL *s = SSL_new(srv);
    char b[64];
    if (fd < 0 || !SSL_set_fd(s, fd) || SSL_accept(s) != 1)
        die("SSL_accept");
    while (SSL_read(s, b, sizeof(b)) > 0)
        ;
    end(s, fd);
}

// The same, through memory: a server with no socket is still no client.
PLANT void serve_memory(void)
{
    int fd = accept(ln, 0, 0), r;
    SSL *s = SSL_new(srv);
    BIO *in = BIO_new(BIO_s_mem()), *out = BIO_new(BIO_s_mem());
    if (fd < 0)
        die("accept");
    SSL_set_bio(s, in, out);
    do {
        static char b[16384];
        int n;
        r = SSL_accept(s);
        while ((n = BIO_read(out, b, sizeof(b))) > 0)
            if (write(fd, b, n) != n)
                die("write");
        if (r != 1) {
            if (SSL_get_error(s, r) != SSL_ERROR_WANT_READ || (n = read(fd, b, sizeof(b))) <= 0)
                die("a server's handshake through memory");
            BIO_write(in, b, n);
        }
    } while (r != 1);
    end(s, fd);
}

int main(int argc, char **argv)
{
    signal(SIGPIPE, SIG_IGN);
    if (argc != 3)
        die("usage");
    ctx = SSL_CTX_new(TLS_client_method());
    srv = SSL_CTX_new(TLS_server_method());
    if (!ctx || !srv || SSL_CTX_load_verify_locations(ctx, argv[1], 0) != 1 ||
        SSL_CTX_use_certificate_file(srv, argv[1], SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_use_PrivateKey_file(srv, argv[2], SSL_FILETYPE_PEM) != 1)
        die("contexts");
    ln = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in sa = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t salen = sizeof(sa);
    if (bind(ln, (struct sockaddr *)&sa, sizeof(sa)) || listen(ln, 64) || getsockname(ln, (struct sockaddr *)&sa, &salen))
        die("listen");
    printf("ready %d\n", ntohs(sa.sin_port));
    fflush(stdout);

    static const struct {
        const char *name;
        void (*f)(const char *, const char *);
    } plants[] = {{"take_any", take_any}, {"take_any_too", take_any_too}, {"ask_after", ask_after}, {"verify", verify},
        {"refuse", refuse}, {"by_callback", by_callback}, {"in_turns", in_turns}, {"through_memory", through_memory},
        {"by_write", by_write}};
    char cmd[1024], how[64], addr[256], sni[256];
    int n;
    while (fgets(cmd, sizeof(cmd), stdin)) {
        int done = 0;
        if (sscanf(cmd, "%63s %255s %255s %d", how, addr, sni, &n) != 4)
            die(cmd);
        for (unsigned i = 0; i < sizeof(plants) / sizeof(*plants); i++)
            if (!strcmp(plants[i].name, how))
                for (done = 1; n > 0; n--)
                    plants[i].f(addr, sni);
        if (!strcmp(how, "serve"))
            for (done = 1; n > 0; n--)
                serve();
        if (!strcmp(how, "serve_memory"))
            for (done = 1; n > 0; n--)
                serve_memory();
        if (!done)
            die(cmd);
        printf("ok\n");
        fflush(stdout);
    }
    return 0;
}
