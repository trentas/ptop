// configread.c: the target of the selftest's configread case (#245).
//
// argv: <source> <target> pairs to bind, then "--detach" and the paths to
// unmount. It enters a mount namespace of its own, binds each source at its
// target, and detaches the kubelet's own mounts there, so its mount table has
// the binds a container would have and not the kubelet's tree. Then it prints
// "ready" and reads commands from stdin:
//
//   o <path> <n>   open path, read it to the end and close it, n times; "ok"
//
// It reads what it opens because a process reading its config does: the
// selftest's ptop never reads a file's content.
#define _GNU_SOURCE
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <unistd.h>

static int openn(const char *path, int n)
{
    char buf[256];
    for (int k = 0; k < n; k++) {
        int fd = open(path, O_RDONLY);
        if (fd < 0)
            return -1;
        while (read(fd, buf, sizeof buf) > 0)
            ;
        close(fd);
    }
    return 0;
}

int main(int argc, char **argv)
{
    if (unshare(CLONE_NEWNS) != 0) {
        perror("unshare");
        return 1;
    }
    if (mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) != 0) {
        perror("make private");
        return 1;
    }
    int i = 1;
    for (; i + 1 < argc && strcmp(argv[i], "--detach") != 0; i += 2) {
        if (mount(argv[i], argv[i + 1], NULL, MS_BIND, NULL) != 0) {
            fprintf(stderr, "bind %s at %s: ", argv[i], argv[i + 1]);
            perror("");
            return 1;
        }
    }
    if (i < argc && strcmp(argv[i], "--detach") == 0) {
        for (i++; i < argc; i++) {
            if (umount2(argv[i], MNT_DETACH) != 0) {
                fprintf(stderr, "detach %s: ", argv[i]);
                perror("");
                return 1;
            }
        }
    }
    printf("ready\n");
    fflush(stdout);

    char line[4096], path[4000];
    int n;
    while (fgets(line, sizeof line, stdin)) {
        if (sscanf(line, "o %3999s %d", path, &n) != 2)
            continue;
        if (openn(path, n) != 0) {
            fprintf(stderr, "open %s: ", path);
            perror("");
            printf("err\n");
        } else {
            printf("ok\n");
        }
        fflush(stdout);
    }
    return 0;
}
