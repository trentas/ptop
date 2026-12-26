// A start with every step known (#243). It prints each step's name and when it
// began and ended, on CLOCK_MONOTONIC, which is the probe's clock too.
//
//   startup serve <dep port> <port>   a server: a query, a dependency that
//                                     refuses twice, a child, and a listener
//   startup stuck <port>              a dependency that never answers
//   startup busy 0                    a thread that wakes to a busy CPU
//   startup work <port>               no listener for anybody but itself; with
//                                     port 0, none at all
//   startup again <port>              work, by an exec from a second thread

#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define MS 1000000L

static long clk(clockid_t c)
{
    struct timespec ts;
    clock_gettime(c, &ts);
    return ts.tv_sec * 1000000000L + ts.tv_nsec;
}
static long now(void) { return clk(CLOCK_MONOTONIC); }

static void step(const char *name, long from) { printf("%s %ld %ld\n", name, from, now()); }

static void die(const char *what)
{
    printf("error %s: %s\n", what, strerror(errno));
    exit(99);
}

static void nap(long ns)
{
    struct timespec ts = {.tv_sec = 0, .tv_nsec = ns};
    while (nanosleep(&ts, &ts) != 0)
        ;
}

static struct sockaddr_in at(const char *ip, int port)
{
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(port)};
    inet_pton(AF_INET, ip, &a.sin_addr);
    return a;
}

// ask sends one question to the resolver on 127.0.0.41, and waits for its
// answer in a poll of that socket alone, as glibc does.
static void ask(const char *label, const char *name)
{
    static unsigned short id = 100;
    unsigned char q[64] = {0}, r[512];
    int fd = socket(AF_INET, SOCK_DGRAM, 0), n = strlen(name);
    struct sockaddr_in a = at("127.0.0.41", 53);
    if (fd < 0 || connect(fd, (void *)&a, sizeof(a)) != 0)
        die("resolver");
    id++;
    q[0] = id >> 8, q[1] = id, q[2] = 1, q[5] = 1;
    q[12] = n;
    memcpy(q + 13, name, n);
    memcpy(q + 13 + n, "\4test\0\0\1\0\1", 10);
    long t = now();
    if (send(fd, q, 13 + n + 10, 0) < 0)
        die("send a query");
    struct pollfd p = {.fd = fd, .events = POLLIN};
    if (poll(&p, 1, 5000) != 1 || recv(fd, r, sizeof(r), 0) < 0)
        die(name);
    step(label, t);
    close(fd);
}

static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cond = PTHREAD_COND_INITIALIZER;

// A pool's worker with nothing to do.
static void *parked(void *arg)
{
    pthread_mutex_lock(&mu);
    for (;;)
        pthread_cond_wait(&cond, &mu);
    return arg;
}

static void *burner(void *arg)
{
    while (clk(CLOCK_THREAD_CPUTIME_ID) < 150 * MS)
        ;
    printf("burned 0 %ld\n", clk(CLOCK_THREAD_CPUTIME_ID));
    return arg;
}

static int listener(int port)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0), one = 1;
    struct sockaddr_in a = at("0.0.0.0", port);
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    long t = now();
    if (bind(fd, (void *)&a, sizeof(a)) != 0 || listen(fd, 16) != 0)
        die("listen");
    step("listen", t);
    return fd;
}

// probe_self is a server's own health check.
static void probe_self(int lfd, int port)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = at("127.0.0.1", port);
    if (connect(fd, (void *)&a, sizeof(a)) != 0)
        die("connect to itself");
    close(accept(lfd, 0, 0));
    close(fd);
}

static void serve(int dep, int port)
{
    pthread_t t;
    long s = now();
    pthread_create(&t, 0, parked, 0);
    step("parked", s);
    s = now();
    pthread_create(&t, 0, burner, 0);
    step("burner", s);

    ask("dns", "name");

    // Refused twice, with a back-off, and then the resolver opens it.
    int fd = -1;
    for (int i = 0; i < 3; i++) {
        struct sockaddr_in a = at("127.0.0.42", dep);
        fd = socket(AF_INET, SOCK_STREAM, 0);
        s = now();
        int rc = connect(fd, (void *)&a, sizeof(a));
        step("connect", s);
        if ((rc == 0) != (i == 2))
            die("the dependency");
        if (i == 2)
            break;
        close(fd);
        s = now();
        nap(150 * MS);
        step("backoff", s);
        if (i == 1)
            ask("open", "open");
    }
    char b[16];
    s = now();
    if (write(fd, "hello", 5) != 5 || read(fd, b, sizeof(b)) <= 0)
        die("the dependency's answer");
    step("answer", s);

    fflush(stdout); // or the child prints it again
    pid_t child = fork();
    if (child == 0) {
        long c = now();
        nap(80 * MS);
        step("childnap", c);
        fflush(stdout);
        _exit(0);
    }
    s = now(); // the child may have been napping for a while
    if (waitpid(child, 0, 0) != child)
        die("wait");
    step("child", s);
    // Reaped, a process still has its last switch-out to make. The phase after
    // the listen is graded to the nanosecond, so let it be gone.
    s = now();
    nap(20 * MS);
    step("childnap", s);

    int lfd = listener(port);
    probe_self(lfd, port);
    ask("ready", "ready");
    s = now();
    if (accept(lfd, 0, 0) < 0)
        die("accept");
    step("accept", s);
}

// Never still, so that something happens just after the time is up.
static void *ticker(void *arg)
{
    for (;;)
        nap(MS / 5);
    return arg;
}

static int hogged; // the hog's work is done

static void *hog(void *arg)
{
    while (!__atomic_load_n(&hogged, __ATOMIC_RELAXED))
        ;
    return arg;
}

// The main thread, SCHED_IDLE, naps 1ms at a time on a CPU another one spins
// on: it wakes, and waits for the CPU. Each nap prints how long it took. How soon
// the scheduler lets it in is the scheduler's: under BORE a run of 200ms waited
// 15ms in all, or 89. So it naps until it has waited 80ms, 3s at most. The timer
// slack, which would be sleep past the 1ms asked for, is off.
static void busy(void)
{
    cpu_set_t all, one;
    CPU_ZERO(&one);
    sched_getaffinity(0, sizeof(all), &all);
    for (int c = 0; c < CPU_SETSIZE; c++)
        if (CPU_ISSET(c, &all)) {
            CPU_SET(c, &one);
            break;
        }
    if (sched_setaffinity(0, sizeof(one), &one) != 0)
        die("pin");
    pthread_t t;
    pthread_create(&t, 0, hog, 0);
    prctl(PR_SET_TIMERSLACK, 1);
    struct sched_param sp = {0};
    if (sched_setscheduler(0, SCHED_IDLE, &sp) != 0)
        die("SCHED_IDLE");
    long began = now(), late = 0;
    while (late < 80 * MS && now() < began + 3000 * MS) {
        long s = now();
        nap(MS);
        late += now() - s - MS;
        step("busynap", s);
    }
    __atomic_store_n(&hogged, 1, __ATOMIC_RELAXED);
    pthread_join(t, 0);
}

static void stuck(int port)
{
    alarm(6);
    pthread_t t;
    pthread_create(&t, 0, ticker, 0);
    struct sockaddr_in a = at("127.0.0.1", port);
    // An event loop with a connect timeout of its own, and then a thread that
    // has none.
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0), ep = epoll_create1(0);
    struct epoll_event e = {.events = EPOLLOUT};
    long s = now();
    if (connect(fd, (void *)&a, sizeof(a)) == 0 || errno != EINPROGRESS)
        die("connect in progress");
    epoll_ctl(ep, EPOLL_CTL_ADD, fd, &e);
    if (epoll_wait(ep, &e, 1, 200) != 0)
        die("the full backlog answered");
    close(fd);
    step("abandoned", s);
    fd = socket(AF_INET, SOCK_STREAM, 0);
    step("blocking", now());
    fflush(stdout);
    connect(fd, (void *)&a, sizeof(a));
}

static void work(int port)
{
    int pair[2], pipes[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair) != 0 || pipe(pipes) != 0)
        die("socketpair");
    long s = now();
    nap(100 * MS);
    step("nap", s);

    struct pollfd p[2] = {{.fd = pair[0], .events = POLLIN}, {.fd = pipes[0], .events = POLLIN}};
    s = now();
    poll(p, 2, 100);
    step("poll", s);

    char b;
    struct timeval tv = {.tv_usec = 100000};
    setsockopt(pair[0], SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    s = now();
    recv(pair[0], &b, 1, 0);
    step("local", s);

    if (port) {
        int fd = listener(port);
        probe_self(fd, port);
    }
}

static void *again(void *arg)
{
    execl("/proc/self/exe", "startup", "work", (char *)arg, (char *)0);
    die("exec");
    return arg;
}

int main(int argc, char **argv)
{
    step("main", now());
    if (argc < 3)
        return 98;
    if (!strcmp(argv[1], "serve"))
        serve(atoi(argv[2]), atoi(argv[3]));
    else if (!strcmp(argv[1], "stuck"))
        stuck(atoi(argv[2]));
    else if (!strcmp(argv[1], "again")) {
        pthread_t t;
        fflush(stdout);
        pthread_create(&t, 0, again, argv[2]);
        for (;;)
            pause();
    } else if (!strcmp(argv[1], "busy"))
        busy();
    else
        work(atoi(argv[2]));
    printf("cpu 0 %ld\n", clk(CLOCK_PROCESS_CPUTIME_ID));
    fflush(stdout);
    _exit(3);
}
