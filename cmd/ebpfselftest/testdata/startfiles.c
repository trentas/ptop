// A start that opens and reads files, so many in each class of path (#243).
//
//   startfiles <volume> <other>   directories: a kubelet volume's mount point, with key and
//                                 its 1000 bytes, and one that is no volume, with app of
//                                 4096 bytes and a FIFO, queue. It runs in the second.

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static void die(const char *what)
{
    printf("error %s: %d\n", what, errno);
    fflush(stdout);
    _exit(99);
}

static void nap(int ms)
{
    struct timespec ts = {.tv_nsec = ms * 1000000L};
    while (nanosleep(&ts, &ts) != 0)
        ;
}

static int opened(const char *dir, const char *name)
{
    char p[512];
    snprintf(p, sizeof(p), "%s/%s", dir, name);
    int fd = open(p, O_RDONLY);
    if (fd < 0)
        die(p);
    return fd;
}

static void fails(int n, const char *dir, const char *name, int want)
{
    char p[512];
    snprintf(p, sizeof(p), "%s%s", dir, name);
    while (n--)
        if (open(p, O_RDONLY) >= 0 || errno != want)
            die(p);
}

static void took(ssize_t n, ssize_t want)
{
    if (n != want)
        die("read");
}

static void tick(int sig) { (void)sig; }

int main(int argc, char **argv)
{
    static char b[8192];
    if (argc != 3 || chdir(argv[2]) != 0)
        return 98;
    const char *vol = argv[1], *app = argv[2];
    nap(400); // a container's mounts are read after its exec

    // system: four of an error no loader meets.
    fails(4, "/etc/passwd", "/x", ENOTDIR);
    int fd = opened("/etc", "passwd");
    took(read(fd, b, 16), 16);
    close(fd);

    // volume: seven that open, one of them the directory, and two that do not.
    for (int i = 0; i < 5; i++) {
        fd = opened(vol, "key");
        took(read(fd, b, sizeof(b)), 1000);
        took(read(fd, b, sizeof(b)), 0);
        close(fd);
    }
    close(opened(vol, "."));
    fails(2, vol, "/missing", ENOENT);
    fd = opened(vol, "key");
    struct iovec v[2] = {{b, 100}, {b + 100, 200}};
    took(pread(fd, b, 500, 0), 500);
    took(readv(fd, v, 2), 300);
    // A copy of the fd, and a child that has it.
    int copy = dup(fd);
    close(fd);
    if (fork() == 0) {
        took(read(copy, b, 100), 100);
        _exit(0);
    }
    int st;
    if (wait(&st) < 0 || st != 0)
        die("the child");
    close(copy);

    // other: two of the program's own, six that are missing, and the two ends of a FIFO,
    // whose first is stopped by a signal and entered again.
    for (int i = 0; i < 2; i++) {
        fd = opened(app, "app");
        took(read(fd, b, sizeof(b)), 4096);
        close(fd);
    }
    fails(6, app, "/missing", ENOENT);
    pid_t c = fork();
    if (c == 0) {
        char p[512];
        snprintf(p, sizeof(p), "%s/queue", app);
        nap(150);
        fd = open(p, O_WRONLY);
        _exit(fd < 0 || write(fd, b, 64) != 64);
    }
    struct sigaction sa = {.sa_handler = tick, .sa_flags = SA_RESTART};
    sigaction(SIGALRM, &sa, 0);
    struct itimerval it = {.it_value = {.tv_usec = 50000}};
    setitimer(ITIMER_REAL, &it, 0);
    fd = opened(app, "queue");
    took(read(fd, b, sizeof(b)), 64); // of no file
    waitpid(c, &st, 0);
    if (st != 0)
        die("the writer");

    // By a relative path.
    fd = open("app", O_RDONLY);
    took(read(fd, b, 700), 700);
    fails(3, "missing", "", ENOENT);
    return 0;
}
