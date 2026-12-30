// The nodefull case's pods (#240): programs that write where there is no room.
//
// It prints "ready", and for each line on stdin, "<what> <path> <n>", tries until it was
// refused n times, and answers "done <n>". "flood" is n small writes that work. Any errno but ENOSPC and EDQUOT ends it.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/sendfile.h>
#include <sys/uio.h>
#include <unistd.h>

static void fail(const char *what)
{
    printf("error: %s: %s\n", what, strerror(errno));
    fflush(stdout);
    exit(1);
}

int main(int argc, char **argv)
{
    static char b[65536];
    if (argc > 1 && setuid(atoi(argv[1])))
        fail("setuid");
    int src = memfd_create("src", 0);
    if (src < 0 || write(src, b, 4096) != 4096)
        fail("memfd");
    printf("ready\n");
    fflush(stdout);
    char line[1024], what[16], path[768], at[800];
    while (fgets(line, sizeof(line), stdin)) {
        long n = 0, refused = 0, made = 0;
        if (sscanf(line, "%15s %767s %ld", what, path, &n) != 3)
            fail("a line");
        if (!strcmp(what, "flood")) { // n writes of a byte, and none refused
            int to = open(path, O_WRONLY);
            for (long i = 0; i < n; i++)
                if (write(to, b, 1) != 1)
                    fail(path);
            close(to);
            printf("done %ld\n", n);
            fflush(stdout);
            continue;
        }
        int fd = -1, opens = !strcmp(what, "open");
        if (!opens) {
            int flags = !strcmp(what, "attribute") || !strcmp(what, "device") ? O_WRONLY : O_WRONLY | O_CREAT;
            if ((fd = open(path, flags, 0644)) < 0)
                fail(path);
            if (flags & O_CREAT)
                lseek(fd, 0, SEEK_END);
        }
        while (refused < n) {
            long r = -1;
            errno = 0;
            if (!strcmp(what, "write") || !strcmp(what, "device")) {
                r = write(fd, b, sizeof(b));
            } else if (!strcmp(what, "writev")) {
                struct iovec v[2] = {{b, 4096}, {b, 4096}};
                r = writev(fd, v, 2);
            } else if (!strcmp(what, "send")) {
                off_t from = 0;
                r = sendfile(fd, src, &from, 4096);
            } else if (!strcmp(what, "allocate")) {
                r = fallocate(fd, 0, lseek(fd, 0, SEEK_END), 1 << 20);
            } else if (!strcmp(what, "sync")) {
                if (pwrite(fd, b, sizeof(b), 0) != sizeof(b)) // the disk refuses it later
                    fail("pwrite");
                r = fsync(fd);
            } else if (!strcmp(what, "attribute")) { // of a cgroup's: move there
                r = write(fd, "0\n", 2);
            } else if (opens) {
                snprintf(at, sizeof(at), "%s/%ld", path, made++);
                if ((r = open(at, O_WRONLY | O_CREAT, 0644)) >= 0)
                    close(r);
            } else {
                fail(what);
            }
            if (r >= 0)
                continue;
            if (errno != ENOSPC && errno != EDQUOT)
                fail(what);
            refused++;
        }
        if (fd >= 0)
            close(fd);
        printf("done %ld\n", refused);
        fflush(stdout);
    }
    return 0;
}
