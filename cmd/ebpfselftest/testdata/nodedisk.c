// nodedisk.c: writes of a known size, for the selftest's nodedisk case (#240).
//
//   nodedisk
//
// It prints "ready", and for each line on stdin does what it says and answers
// "done <n>": how much the kernel says the process wrote since the line before, of
// /proc/self/io's write_bytes.
//
//   write <path> <bytes> <chunk>   a new file, a chunk at a time
//   map <path> <bytes>             a new file, through a shared mapping
//   direct <path> <bytes>          a new file, past the page cache
//   again <path> <times>           the first byte of one, over and over
//   hold <path> <bytes>            a new file, deleted and left open
//   release - 0                    closes those
//   many <dir> <files> <per dir>   files of a page, in directories of so many
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

static void fail(const char *what)
{
    printf("error: %s: %s\n", what, strerror(errno));
    fflush(stdout);
    exit(1);
}

static long long written(void)
{
    char b[512];
    int fd = open("/proc/self/io", O_RDONLY);
    if (fd < 0)
        return 0; // a kernel without the accounting
    ssize_t n = read(fd, b, sizeof(b) - 1);
    close(fd);
    b[n > 0 ? n : 0] = 0;
    char *at = strstr(b, "\nwrite_bytes: ");
    return at ? atoll(at + 14) : 0;
}

static int made(const char *path, int flags)
{
    int fd = open(path, O_CREAT | O_TRUNC | O_RDWR | flags, 0644);
    if (fd < 0)
        fail(path);
    return fd;
}

static void put(int fd, const char *b, size_t n)
{
    if (write(fd, b, n) != (ssize_t)n)
        fail("write");
}

int main(void)
{
    static char *b;
    if (posix_memalign((void **)&b, 4096, 1 << 20))
        fail("memory");
    memset(b, 'x', 1 << 20);
    printf("ready\n");
    fflush(stdout);
    char line[1024], what[16], path[768];
    long long before = written();
    int held[8], nheld = 0;
    while (fgets(line, sizeof(line), stdin)) {
        long n = 0, m = 0;
        if (sscanf(line, "%15s %767s %ld %ld", what, path, &n, &m) < 3)
            fail("a line");
        if (!strcmp(what, "write")) {
            int fd = made(path, 0);
            for (long at = 0; at < n; at += m)
                put(fd, b, m);
            close(fd);
        } else if (!strcmp(what, "map")) {
            int fd = made(path, 0);
            if (ftruncate(fd, n))
                fail("ftruncate");
            char *p = mmap(NULL, n, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
            if (p == MAP_FAILED)
                fail("mmap");
            for (long at = 0; at < n; at += 4096)
                p[at] = 1;
            munmap(p, n);
            close(fd);
        } else if (!strcmp(what, "direct")) {
            int fd = made(path, O_DIRECT);
            for (long at = 0; at < n; at += 1 << 20)
                put(fd, b, 1 << 20);
            close(fd);
        } else if (!strcmp(what, "again")) {
            int fd = made(path, 0);
            for (long i = 0; i < n; i++)
                if (pwrite(fd, b, 1, 0) != 1)
                    fail("pwrite");
            close(fd);
        } else if (!strcmp(what, "hold")) {
            int fd = made(path, 0);
            for (long at = 0; at < n; at += 1 << 20)
                put(fd, b, 1 << 20);
            if (unlink(path) || nheld == 8)
                fail("unlink");
            held[nheld++] = fd;
        } else if (!strcmp(what, "release")) {
            while (nheld > 0)
                close(held[--nheld]);
        } else if (!strcmp(what, "many")) {
            char at[900];
            if (mkdir(path, 0755) && errno != EEXIST)
                fail(path);
            for (long i = 0; i < n; i++) {
                snprintf(at, sizeof(at), "%s/%ld", path, i / m);
                if (i % m == 0 && mkdir(at, 0755) && errno != EEXIST)
                    fail(at);
                snprintf(at, sizeof(at), "%s/%ld/%ld", path, i / m, i);
                int fd = made(at, 0);
                put(fd, b, 4096);
                close(fd);
            }
        } else {
            fail(what);
        }
        long long now = written();
        printf("done %lld\n", now - before);
        fflush(stdout);
        before = now;
    }
    return 0;
}
