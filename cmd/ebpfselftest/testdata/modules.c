// modules.c: the target of the selftest's modules case (#290).
//
// Linked against libssl, which it never calls. argv: a directory to bind over
// /var/lib in a mount namespace of its own, so the package database it sees is
// the planted one, then the libraries to load before it prints "ready". Then it
// reads commands from stdin:
//
//   l <path>   dlopen it; prints CLOCK_REALTIME, in ns, before and after
//   u          dlclose the last one; the same
#define _GNU_SOURCE
#include <dlfcn.h>
#include <openssl/ssl.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <time.h>

// Never called: a use of libssl the linker cannot drop.
void *volatile keep;

static long long now(void)
{
    struct timespec t;
    clock_gettime(CLOCK_REALTIME, &t);
    return t.tv_sec * 1000000000LL + t.tv_nsec;
}

int main(int argc, char **argv)
{
    keep = (void *)SSL_new;
    if (unshare(CLONE_NEWNS) != 0 || mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) != 0 ||
        mount(argv[1], "/var/lib", NULL, MS_BIND, NULL) != 0) {
        perror("bind over /var/lib");
        return 1;
    }
    for (int i = 2; i < argc; i++) {
        if (!dlopen(argv[i], RTLD_NOW)) {
            fprintf(stderr, "%s\n", dlerror());
            return 1;
        }
    }
    printf("ready\n");
    fflush(stdout);

    char line[4096];
    void *last = NULL;
    while (fgets(line, sizeof line, stdin)) {
        line[strcspn(line, "\n")] = 0;
        long long from = now();
        if (line[0] == 'l')
            last = dlopen(line + 2, RTLD_NOW);
        else if (last && dlclose(last) != 0)
            last = NULL;
        if (!last) {
            printf("err %s\n", dlerror());
            fflush(stdout);
            continue;
        }
        printf("%lld %lld\n", from, now());
        fflush(stdout);
    }
    return 0;
}
