// The tlsmeta case's target (#215): an OpenSSL client and server, told on stdin
// what to do, one command a line. It answers each with "ok".
//
//   tlsmeta <cert> <key>        prints "ready <port>", its own listener's
//
//   tls <addr> <sni|-> <max> <n> <flags>   n handshakes of at most TLS 1.<max>,
//        each writing the secret behind it. flags: r resumes each from the one
//        before, v verifies the peer (it has no CA, so it refuses), f expects
//        it to fail, d leaves out the change_cipher_spec TLS 1.3 sends for old
//        middleboxes
//   greet <addr> <sni> <what>   a line each way in the clear, and then TLS:
//        STARTTLS, or a proxy's CONNECT
//   http <addr> <n>             n connections, a request in the clear on each
//   hang <addr> <sni>           a ClientHello nobody answers; stays open
//   old <addr> / oldsend        a connection made now, and written to later
//   raw <addr> <n> <file>       the ClientHello in the file, by writev and
//        readv, by sendmsg and recvmsg, and by sendto and recvfrom, n of each
//   accept <n>                  n callers of its listener
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <unistd.h>

#define SECRET "PLANTED-SECRET-215"

static void die(const char *what)
{
    fprintf(stderr, "tlsmeta: %s\n", what);
    perror("tlsmeta");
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
    if (inet_pton(AF_INET, host, &sa.sin_addr) != 1)
        die("bad host");
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0 || connect(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0)
        die("connect");
    return fd;
}

static SSL_CTX *ctx;

static SSL *start(int fd, const char *sni, int max)
{
    SSL *s = SSL_new(ctx);
    if (!s || !SSL_set_max_proto_version(s, max == 3 ? TLS1_3_VERSION : TLS1_2_VERSION) || !SSL_set_fd(s, fd))
        die("SSL_new");
    if (strcmp(sni, "-") && !SSL_set_tlsext_host_name(s, sni))
        die("SNI");
    return s;
}

static void secret(SSL *s)
{
    if (SSL_write(s, SECRET "\n", sizeof(SECRET)) <= 0)
        die("SSL_write");
}

static void tls(const char *addr, const char *sni, int max, int n, const char *flags)
{
    SSL_SESSION *last = 0;
    for (int i = 0; i < n; i++) {
        int fd = dial(addr);
        SSL *s = start(fd, sni, max);
        if (last)
            SSL_set_session(s, last);
        if (strchr(flags, 'v'))
            SSL_set_verify(s, SSL_VERIFY_PEER, 0);
        if (strchr(flags, 'd'))
            SSL_clear_options(s, SSL_OP_ENABLE_MIDDLEBOX_COMPAT);
        int ok = SSL_connect(s) == 1;
        if (ok == !!strchr(flags, 'f'))
            die(ok ? "a handshake that should fail" : "SSL_connect");
        ERR_clear_error();
        if (ok) {
            secret(s);
            if (strchr(flags, 'r')) {
                SSL_SESSION_free(last);
                last = SSL_get1_session(s);
            }
            SSL_shutdown(s);
        }
        SSL_free(s);
        close(fd);
    }
    SSL_SESSION_free(last);
}

static void line(int fd)
{
    char c;
    while (read(fd, &c, 1) == 1)
        if (c == '\n')
            return;
    die("a line of the peer's");
}

static void send_all(int fd, const char *b)
{
    if (write(fd, b, strlen(b)) != (ssize_t)strlen(b))
        die("write");
}

static void greet(const char *addr, const char *sni, const char *what)
{
    int fd = dial(addr);
    if (!strcmp(what, "STARTTLS")) {
        line(fd);
        send_all(fd, "STARTTLS\r\n");
    } else {
        send_all(fd, "CONNECT there:443 HTTP/1.1\n");
    }
    line(fd);
    SSL *s = start(fd, sni, 3);
    if (SSL_connect(s) != 1)
        die("SSL_connect");
    secret(s);
    SSL_shutdown(s);
    SSL_free(s);
    close(fd);
}

static void raw(const char *addr, int n, const char *file)
{
    static char hello[8192], in[8192];
    FILE *f = fopen(file, "r");
    size_t len = f ? fread(hello, 1, sizeof(hello), f) : 0;
    if (!len)
        die("the hello");
    fclose(f);
    for (int i = 0; i < 3 * n; i++) {
        int fd = dial(addr);
        // The record is cut inside its header's reach and past it.
        struct iovec out[2] = {{hello, 100}, {hello + 100, len - 100}}, back[2] = {{in, 5}, {in + 5, sizeof(in) - 5}};
        struct msghdr mo = {.msg_iov = out, .msg_iovlen = 2}, mb = {.msg_iov = back, .msg_iovlen = 2};
        ssize_t w, r;
        switch (i % 3) {
        case 0:
            w = writev(fd, out, 2);
            r = readv(fd, back, 2);
            break;
        case 1:
            w = sendmsg(fd, &mo, 0);
            r = recvmsg(fd, &mb, 0);
            break;
        default:
            w = sendto(fd, hello, len, 0, 0, 0);
            // A peek is not a read: the header is read again.
            if (recvfrom(fd, in, 5, MSG_PEEK, 0, 0) != 5)
                die("peek");
            r = recvfrom(fd, in, sizeof(in), 0, 0, 0);
        }
        if (w != (ssize_t)len || r <= 5)
            die("a raw handshake");
        close(fd);
    }
}

int main(int argc, char **argv)
{
    signal(SIGPIPE, SIG_IGN);
    if (argc != 3)
        die("usage");
    ctx = SSL_CTX_new(TLS_client_method());
    SSL_CTX *srv = SSL_CTX_new(TLS_server_method());
    if (!ctx || !srv || SSL_CTX_use_certificate_file(srv, argv[1], SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_use_PrivateKey_file(srv, argv[2], SSL_FILETYPE_PEM) != 1)
        die("contexts");
    int ln = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in sa = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t salen = sizeof(sa);
    if (bind(ln, (struct sockaddr *)&sa, sizeof(sa)) || listen(ln, 64) || getsockname(ln, (struct sockaddr *)&sa, &salen))
        die("listen");
    printf("ready %d\n", ntohs(sa.sin_port));
    fflush(stdout);

    SSL *old = 0;
    char cmd[1024], a[512], b[256], c[256];
    int x, n;
    while (fgets(cmd, sizeof(cmd), stdin)) {
        c[0] = 0;
        if (sscanf(cmd, "tls %511s %255s %d %d %255s", a, b, &x, &n, c) >= 4) {
            tls(a, b, x, n, c);
        } else if (sscanf(cmd, "greet %511s %255s %255s", a, b, c) == 3) {
            greet(a, b, c);
        } else if (sscanf(cmd, "http %511s %d", a, &n) == 2) {
            for (int i = 0; i < n; i++) {
                int fd = dial(a);
                // Two requests: a connection counts once.
                for (int j = 0; j < 2; j++) {
                    send_all(fd, i % 2 ? "POST /p HTTP/1.1\r\nAuthorization: " SECRET "\r\n\r\n"
                                       : "GET /g HTTP/1.1\r\nAuthorization: " SECRET "\r\n\r\n");
                    line(fd);
                }
                close(fd);
            }
        } else if (sscanf(cmd, "hang %511s %255s", a, b) == 2) {
            int fd = dial(a);
            fcntl(fd, F_SETFL, O_NONBLOCK);
            if (SSL_connect(start(fd, b, 3)) == 1)
                die("a handshake nobody answered");
            ERR_clear_error();
        } else if (!strncmp(cmd, "oldsend", 7)) {
            secret(old);
            secret(old);
        } else if (sscanf(cmd, "old %511s", a) == 1) {
            old = start(dial(a), "old.example", 3);
            if (SSL_connect(old) != 1)
                die("SSL_connect");
        } else if (sscanf(cmd, "raw %511s %d %255s", a, &n, b) == 3) {
            raw(a, n, b);
        } else if (sscanf(cmd, "accept %d", &n) == 1) {
            for (int i = 0; i < n; i++) {
                int fd = accept(ln, 0, 0);
                SSL *s = SSL_new(srv);
                char in[64];
                if (fd < 0 || !SSL_set_fd(s, fd) || SSL_accept(s) != 1)
                    die("SSL_accept");
                while (SSL_read(s, in, sizeof(in)) > 0)
                    ;
                ERR_clear_error();
                SSL_free(s);
                close(fd);
            }
        } else {
            die(cmd);
        }
        printf("ok\n");
        fflush(stdout);
    }
    return 0;
}
