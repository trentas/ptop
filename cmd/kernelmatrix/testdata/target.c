// The matrix's C target (#219): what the libc heap, TLS and resolver probes have
// to see, over and over until stdin closes. Two threads speak TLS to each other
// over loopback. The anonymous cipher needs no certificate. A child of it runs
// statements, in functions with the names of PostgreSQL's (#213).
#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <openssl/ssl.h>
#include <poll.h>
#include <signal.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <sys/prctl.h>
#include <unistd.h>

static void *volatile kept[256];
static int pair[2];

static void die(const char *what)
{
    perror(what);
    exit(1);
}

static SSL *ssl_on(int fd, int server)
{
    SSL_CTX *ctx = SSL_CTX_new(TLS_method());
    SSL_CTX_set_max_proto_version(ctx, TLS1_2_VERSION);
    if (SSL_CTX_set_cipher_list(ctx, "aNULL:@SECLEVEL=0") != 1)
        die("cipher");
    SSL_CTX_set_dh_auto(ctx, 1);
    SSL *s = SSL_new(ctx);
    SSL_set_fd(s, fd);
    if ((server ? SSL_accept(s) : SSL_connect(s)) != 1)
        die("handshake");
    return s;
}

// A handshake begun, and left: its ClientHello is what tlsverify joins (#215).
__attribute__((noinline)) static void begin_tls(SSL_CTX *ctx, int ls, const struct sockaddr_in *a)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (connect(fd, (const void *)a, sizeof(*a)))
        die("loopback");
    int peer = accept(ls, 0, 0);
    fcntl(fd, F_SETFL, O_NONBLOCK);
    SSL *s = SSL_new(ctx);
    SSL_set_fd(s, fd);
    if (SSL_connect(s) == 1)
        die("a handshake nobody answered");
    SSL_free(s);
    close(peer);
    close(fd);
}

static void *serve(void *arg)
{
    SSL *s = ssl_on(pair[1], 1);
    char b[256];
    while (SSL_read(s, b, sizeof(b)) > 0)
        ;
    return 0;
}

const char banner[] __attribute__((used)) = "postgres (PostgreSQL) 17.99 (the matrix's)\n";
static uint32_t event;
uint32_t *volatile my_wait_event_info = &event;
__attribute__((noinline)) void pgstat_report_activity(int state, const char *text) { __asm__ volatile("" : : "r"(state), "r"(text)); }
__attribute__((noinline)) void PortalRun(void *portal) { __asm__ volatile("" : : "r"(portal)); }

static void statements(void)
{
    char text[] = "SELECT planted FROM matrix WHERE email = 'someone@example.com'";
    prctl(PR_SET_PDEATHSIG, SIGKILL);
    for (;;) {
        pgstat_report_activity(2, text); // STATE_RUNNING
        PortalRun(0);
        *my_wait_event_info = 0x03000000; // Lock
        usleep(5000);
        *my_wait_event_info = 0;
        pgstat_report_activity(1, 0);
        usleep(5000);
    }
}

int main(void)
{
    if (fork() == 0)
        statements();
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t l = sizeof(a);
    int ls = socket(AF_INET, SOCK_STREAM, 0);
    pair[0] = socket(AF_INET, SOCK_STREAM, 0);
    if (bind(ls, (void *)&a, l) || listen(ls, 1) || getsockname(ls, (void *)&a, &l) || connect(pair[0], (void *)&a, l))
        die("loopback");
    pair[1] = accept(ls, 0, 0);
    pthread_t t;
    pthread_create(&t, 0, serve, 0);
    SSL *s = ssl_on(pair[0], 0);
    puts("ready");
    fflush(stdout);
    SSL_CTX *ctx = SSL_CTX_new(TLS_method());
    struct pollfd in = {.fd = 0, .events = POLLIN};
    for (unsigned i = 0; poll(&in, 1, 20) == 0; i++) {
        for (int k = 0; k < 64; k++) {
            free(kept[(i + k) % 256]);
            kept[(i + k) % 256] = malloc(64 + k);
        }
        if (SSL_write(s, "to: someone@example.com\n", 24) != 24)
            die("SSL_write");
        struct addrinfo *res;
        if (i % 8 == 0 && getaddrinfo("localhost", "80", NULL, &res) == 0)
            freeaddrinfo(res);
        if (i % 8 == 0)
            begin_tls(ctx, ls, &a);
    }
    return 0;
}
