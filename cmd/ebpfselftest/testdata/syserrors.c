// syserrors.c — the failed calls the selftest's errors case plants (#242).
//
// Each count reaches this program as a -D define, so the grader and the
// workload share them. Every count is distinct, so a failure credited to the
// wrong key reads as a wrong number rather than a right one.
//
//   syserrors <full-tmpfs-dir> <clone|noclone> <kubelet-volume-dir>
//
// It first binds the volume directory at /dev/shm in a mount namespace of its
// own: a kubelet volume mounted under a system directory. It then prints
// "ready" and waits for a byte on stdin, so nothing it does before the probe
// attaches is in the reading. It then plants, prints "done", and
// waits for stdin to close. Nothing between the two may fail but the plants:
// the grader checks that no other key appears.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sched.h>
#include <sys/mount.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

static void die(const char *what)
{
    fprintf(stderr, "syserrors: %s: %s\n", what, strerror(errno));
    exit(2);
}

// expect fails the program when a plant did not fail as planted: the grader
// would otherwise grade a count the program never made.
static void expect(long ret, int err, const char *what)
{
    if (ret != -1 || errno != err) {
        fprintf(stderr, "syserrors: %s: got %ld errno %d, want -1 errno %d\n", what, ret, errno, err);
        exit(3);
    }
}

// openat ENOENT, one count per class of path (#242). Under a system directory
// it is a search moving on (expected); in a volume, a finding (unexpected),
// and the volume is under /dev, so the longest prefix has to win. Anywhere
// else, and for a relative path, nothing says (undetermined).
static void plant_enoent(void)
{
    for (int i = 0; i < N_ENOENT; i++)
        expect(open("/ptop-selftest-no-such-dir/file", O_RDONLY), ENOENT, "open a missing file");
    for (int i = 0; i < N_ENOENT_SYSTEM; i++)
        expect(open("/usr/lib/ptop-selftest-no-such-file", O_RDONLY), ENOENT, "open a missing file in /usr/lib");
    for (int i = 0; i < N_ENOENT_VOLUME; i++)
        expect(open("/dev/shm/ptop-selftest-no-such-file", O_RDONLY), ENOENT, "open a missing file in the volume");
    for (int i = 0; i < N_ENOENT_RELATIVE; i++)
        expect(open("ptop-selftest-no-such-file", O_RDONLY), ENOENT, "open a missing relative path");
}

// connect ECONNREFUSED on a blocking socket, to a port just closed.
static void plant_refused(void)
{
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t len = sizeof(a);
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0 || bind(s, (struct sockaddr *)&a, sizeof(a)) || getsockname(s, (struct sockaddr *)&a, &len))
        die("find a closed port");
    close(s);
    for (int i = 0; i < N_REFUSED; i++) {
        s = socket(AF_INET, SOCK_STREAM, 0);
        if (s < 0)
            die("socket");
        expect(connect(s, (struct sockaddr *)&a, sizeof(a)), ECONNREFUSED, "connect to a closed port");
        close(s);
    }
}

// openat EMFILE: out of descriptors under a lowered RLIMIT_NOFILE.
static void plant_emfile(void)
{
    struct rlimit orig, low;
    if (getrlimit(RLIMIT_NOFILE, &orig))
        die("getrlimit");
    low = orig;
    low.rlim_cur = 32;
    if (setrlimit(RLIMIT_NOFILE, &low))
        die("setrlimit");
    int fds[32], n = 0;
    for (;;) {
        int fd = open("/dev/null", O_RDONLY);
        if (fd < 0)
            break;
        if (n == 32)
            die("RLIMIT_NOFILE did not hold");
        fds[n++] = fd;
    }
    if (errno != EMFILE)
        die("fill the fd table");
    for (int i = 1; i < N_EMFILE; i++)
        expect(open("/dev/null", O_RDONLY), EMFILE, "open past RLIMIT_NOFILE");
    while (n > 0)
        close(fds[--n]);
    if (setrlimit(RLIMIT_NOFILE, &orig))
        die("restore RLIMIT_NOFILE");
}

// write ENOSPC on a full tmpfs.
static void plant_enospc(const char *dir)
{
    char path[4096], buf[4096];
    snprintf(path, sizeof(path), "%s/fill", dir);
    memset(buf, 'x', sizeof(buf));
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0)
        die("open the tmpfs file");
    while (write(fd, buf, sizeof(buf)) > 0)
        ;
    if (errno != ENOSPC)
        die("fill the tmpfs");
    for (int i = 1; i < N_ENOSPC; i++)
        expect(write(fd, buf, sizeof(buf)), ENOSPC, "write to a full tmpfs");
    close(fd);
}

// clone EAGAIN at pids.max: the cgroup holds this process alone.
static void plant_clone(void)
{
    for (int i = 0; i < N_CLONE; i++) {
        long pid = syscall(SYS_clone, SIGCHLD, 0, 0, 0, 0);
        if (pid == 0)
            _exit(0);
        if (pid > 0)
            waitpid(pid, 0, 0);
        expect(pid, EAGAIN, "clone at pids.max");
    }
}

// read EAGAIN on a socket, twice: non-blocking (a readiness loop, expected),
// and blocking with SO_RCVTIMEO (a timeout, unexpected). Same syscall, errno
// and class: only the fd's O_NONBLOCK tells them apart.
static void plant_eagain(void)
{
    int nb[2], to[2];
    char c;
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, nb) || socketpair(AF_UNIX, SOCK_STREAM, 0, to))
        die("socketpair");
    if (fcntl(nb[0], F_SETFL, O_NONBLOCK))
        die("O_NONBLOCK");
    struct timeval tv = {.tv_usec = 1000};
    if (setsockopt(to[0], SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)))
        die("SO_RCVTIMEO");
    for (int i = 0; i < N_EAGAIN_NONBLOCK; i++)
        expect(read(nb[0], &c, 1), EAGAIN, "read a non-blocking empty socket");
    for (int i = 0; i < N_EAGAIN_TIMEOUT; i++)
        expect(read(to[0], &c, 1), EAGAIN, "read a socket past SO_RCVTIMEO");
    close(nb[0]), close(nb[1]), close(to[0]), close(to[1]);
}

// A blocking read on a pipe, interrupted by SIGALRM. The handler writes the
// byte the read waits for. With SA_RESTART the kernel re-runs the read, which
// then returns it: one call, no failure. Without, the read fails with EINTR
// and the program reads again: one failure.
static int alarm_pipe[2];

static void on_alarm(int sig)
{
    (void)sig;
    char c = 'x';
    if (write(alarm_pipe[1], &c, 1) != 1)
        _exit(4);
}

static void interrupted_reads(int n, int flags, int want_eintr)
{
    struct sigaction sa = {.sa_handler = on_alarm, .sa_flags = flags};
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGALRM, &sa, 0))
        die("sigaction");
    for (int i = 0; i < n; i++) {
        struct itimerval it = {.it_value = {.tv_usec = 20000}};
        if (setitimer(ITIMER_REAL, &it, 0))
            die("setitimer");
        char c;
        long r = read(alarm_pipe[0], &c, 1);
        if (want_eintr) {
            expect(r, EINTR, "read interrupted without SA_RESTART");
            if (read(alarm_pipe[0], &c, 1) != 1)
                die("read the handler's byte");
        } else if (r != 1) {
            die("read re-run with SA_RESTART");
        }
    }
}

static void plant_interrupted(void)
{
    if (pipe(alarm_pipe))
        die("pipe");
    interrupted_reads(N_RERUN, SA_RESTART, 0);
    interrupted_reads(N_EINTR, 0, 1);
    close(alarm_pipe[0]), close(alarm_pipe[1]);
}

int main(int argc, char **argv)
{
    if (argc != 4)
        return 2;
    if (unshare(CLONE_NEWNS))
        die("unshare the mount namespace");
    if (mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL))
        die("make the mounts private");
    if (mount(argv[3], "/dev/shm", NULL, MS_BIND, NULL))
        die("bind the volume at /dev/shm");
    char c;
    printf("ready\n");
    fflush(stdout);
    if (read(0, &c, 1) != 1)
        return 2;

    plant_enoent();
    plant_refused();
    plant_emfile();
    plant_enospc(argv[1]);
    if (strcmp(argv[2], "clone") == 0)
        plant_clone();
    plant_eagain();
    plant_interrupted();

    printf("done\n");
    fflush(stdout);
    while (read(0, &c, 1) > 0)
        ;
    return 0;
}
