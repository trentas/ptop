// nodeinotify.c: a pod with inotify instances and watches, for the selftest's
// nodeinotify case (#231).
//
//   nodeinotify <uid> <instances> <watches> <dir>
//
// As that user, or for uid 0 as root of a user namespace of its own, whose ceilings
// it sets to those two numbers. Makes that many instances (0, or the namespace's: as
// many as the kernel gives), and puts that many watches in the first (the namespace's:
// one more is tried), on the files 0, 1, 2... of dir. A child has them all too. Says
// "ready", then what it got and the two errnos it stopped with.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <unistd.h>

static void die(const char *what)
{
    printf("error: %s: %s\n", what, strerror(errno));
    exit(1);
}

static void put(const char *path, const char *text)
{
    int fd = open(path, O_WRONLY);
    if (fd < 0 || write(fd, text, strlen(text)) < 0)
        die(path);
    close(fd);
}

int main(int argc, char **argv)
{
    if (argc != 5)
        return 2;
    int uid = atoi(argv[1]), instances = atoi(argv[2]), watches = atoi(argv[3]);
    int first = -1, made = 0, watched = 0, no_instance = 0, no_watch = 0;
    struct rlimit files = {65536, 65536};
    if (setrlimit(RLIMIT_NOFILE, &files))
        die("setrlimit");
    if (uid) {
        if (setresgid(uid, uid, uid) || setresuid(uid, uid, uid))
            die("setresuid");
    } else {
        if (unshare(CLONE_NEWUSER))
            die("unshare");
        put("/proc/self/uid_map", "0 0 1");
        put("/proc/sys/user/max_inotify_instances", argv[2]);
        put("/proc/sys/user/max_inotify_watches", argv[3]);
        instances = 0;
    }
    for (; !instances || made < instances; made++) {
        int fd = inotify_init1(IN_CLOEXEC);
        if (fd < 0) {
            no_instance = errno;
            break;
        }
        if (first < 0)
            first = fd;
    }
    for (; watched < watches + !uid; watched++) {
        char path[512];
        snprintf(path, sizeof path, "%s/%d", argv[4], watched);
        if (inotify_add_watch(first, path, IN_ATTRIB) < 0) {
            no_watch = errno;
            break;
        }
    }
    if (!fork()) {
        prctl(PR_SET_PDEATHSIG, SIGKILL);
        pause();
    }
    printf("ready\n%d %d %d %d\n", made, watched, no_instance, no_watch);
    fflush(stdout);
    pause();
    return 0;
}
