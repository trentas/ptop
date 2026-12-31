// What holds a thread up beside the queue for a CPU (#238).
//
//   nodestall read <cpu> <file> <times> <MiB> reads the file through, times over, there; and each
//                                             time takes so much memory at once, and gives it back.
//                                             It goes before the kernel's own thread that frees
//                                             memory, which would have it ready
//   nodestall hold <MiB left> <ms>            takes the machine's memory but for that, and holds it
//   nodestall spin <cpu> <ms>                 runs there, and asks the kernel for nothing
//   nodestall flood <cpu> <to cpu> <ms>       sends itself packets on a network of its own, whose
//                                             receiving is another CPU's to do

#define _GNU_SOURCE
#include <arpa/inet.h>
#include <fcntl.h>
#include <net/if.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#define NO_RPS 90 // the kernel cannot give the receiving to another CPU

static long long now(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000LL + t.tv_nsec / 1000000;
}

static int pin(int cpu)
{
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(cpu, &set);
    return sched_setaffinity(0, sizeof(set), &set);
}

static int reads(const char *file, int times, size_t take)
{
    static char b[1 << 20];
    int fd = open(file, O_RDONLY);
    if (fd < 0)
        return 91;
    struct sched_param first = {.sched_priority = 1};
    if (take && syscall(SYS_sched_setscheduler, 0, SCHED_FIFO, &first) != 0) // musl has none
        return 95;
    // What another program read is that one's memory: it has to be this one that brings it in.
    fsync(fd);
    posix_fadvise(fd, 0, 0, POSIX_FADV_DONTNEED);
    for (int i = 0; i < times; i++) {
        ssize_t n;
        if (lseek(fd, 0, SEEK_SET) != 0)
            return 92;
        while ((n = read(fd, b, sizeof(b))) > 0)
            ;
        if (n < 0)
            return 93;
        if (!take)
            continue;
        char *p = mmap(0, take, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p == MAP_FAILED)
            return 94;
        for (size_t at = 0; at < take; at += 4096)
            p[at] = 1;
        munmap(p, take);
    }
    return 0;
}

static long available(void)
{
    char l[128];
    long kb = -1;
    FILE *f = fopen("/proc/meminfo", "r");
    while (f && fgets(l, sizeof(l), f))
        if (sscanf(l, "MemAvailable: %ld", &kb) == 1)
            break;
    if (f)
        fclose(f);
    return kb < 0 ? -1 : kb >> 10;
}

static int hold(long left, long ms)
{
    const size_t step = 4 << 20;
    while (available() > left) {
        char *p = mmap(0, step, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p == MAP_FAILED)
            return 94;
        for (size_t i = 0; i < step; i += 4096)
            p[i] = 1;
    }
    puts("held");
    fflush(stdout);
    usleep(ms * 1000);
    return 0;
}

static int flood(int cpu, int to, long ms)
{
    if (unshare(CLONE_NEWNET | CLONE_NEWNS) != 0 || mount(0, "/", 0, MS_REC | MS_PRIVATE, 0) != 0)
        return 95;
    if (mount("sysfs", "/sys", "sysfs", 0, 0) != 0)
        return 96;
    FILE *f = fopen("/sys/class/net/lo/queues/rx-0/rps_cpus", "w");
    if (!f)
        return NO_RPS;
    // Words of 32 CPUs, the last ones first.
    fprintf(f, "%x", 1u << (to % 32));
    for (int i = 0; i < to / 32; i++)
        fprintf(f, ",00000000");
    if (fclose(f) != 0)
        return NO_RPS;
    int r = socket(AF_INET, SOCK_DGRAM, 0), s = socket(AF_INET, SOCK_DGRAM, 0);
    struct ifreq up = {.ifr_name = "lo", .ifr_flags = IFF_UP | IFF_RUNNING};
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(9), .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    if (ioctl(s, SIOCSIFFLAGS, &up) != 0 || bind(r, (void *)&a, sizeof(a)) != 0 || pin(cpu) != 0)
        return 97;
    static char b[64];
    for (long long end = now() + ms; now() < end;)
        for (int i = 0; i < 64; i++) // nobody reads: past the buffer they are dropped, received all the same
            sendto(s, b, sizeof(b), 0, (void *)&a, sizeof(a));
    return 0;
}

int main(int argc, char **argv)
{
    if (argc == 6 && !strcmp(argv[1], "read"))
        return pin(atoi(argv[2])) != 0 ? 97 : reads(argv[3], atoi(argv[4]), (size_t)atol(argv[5]) << 20);
    if (argc == 4 && !strcmp(argv[1], "hold"))
        return hold(atol(argv[2]), atol(argv[3]));
    if (argc == 5 && !strcmp(argv[1], "flood"))
        return flood(atoi(argv[2]), atoi(argv[3]), atol(argv[4]));
    if (argc != 4 || strcmp(argv[1], "spin") || pin(atoi(argv[2])) != 0)
        return 98;
    for (long long end = now() + atol(argv[3]); now() < end;)
        ;
    return 0;
}
