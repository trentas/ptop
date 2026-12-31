// Requests of a disk (#238).
//
//   nodeblock read <device> <bytes> <times>   so many reads of so much, one after the other and over
//                                             the same 16 MiB, with no page of the kernel's
//                                             between
//   nodeblock write <file> <MiB>              into pages alone: the kernel writes them later

#define _GNU_SOURCE
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int main(int argc, char **argv)
{
    void *b;
    if (posix_memalign(&b, 4096, 1 << 20) != 0)
        return 91;
    memset(b, 7, 1 << 20);
    if (argc == 5 && !strcmp(argv[1], "read")) {
        long size = atol(argv[3]), times = atol(argv[4]);
        int fd = open(argv[2], O_RDONLY | O_DIRECT);
        if (fd < 0)
            return 92;
        for (long i = 0; i < times; i++)
            if (pread(fd, b, size, i * size % (16 << 20)) != size)
                return 93;
        return 0;
    }
    if (argc != 4 || strcmp(argv[1], "write"))
        return 98;
    int fd = open(argv[2], O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0)
        return 94;
    for (long i = atol(argv[3]); i > 0; i--)
        if (write(fd, b, 1 << 20) != 1 << 20)
            return 95;
    return 0;
}
