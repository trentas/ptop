// What the resolver probe costs a program that calls getaddrinfo (#217).
//
//   resolverload <hosts name> <seconds>
//
// It looks the name up without a pause and prints, for each half second, the
// calls made and the thread's CPU time in each. The hosts file answers, so a
// call is as short as one is: the probe's share of it is the largest there is.
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

static double now(clockid_t c)
{
    struct timespec t;
    clock_gettime(c, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}

int main(int argc, char **argv)
{
    if (argc != 3)
        return 2;
    struct addrinfo hint = {.ai_socktype = SOCK_STREAM, .ai_family = AF_INET};
    double end = now(CLOCK_MONOTONIC) + atof(argv[2]);
    while (now(CLOCK_MONOTONIC) < end) {
        double half = now(CLOCK_MONOTONIC) + 0.5, cpu = now(CLOCK_THREAD_CPUTIME_ID);
        long n = 0;
        while (now(CLOCK_MONOTONIC) < half) {
            struct addrinfo *res;
            if (getaddrinfo(argv[1], NULL, &hint, &res) != 0)
                return 1;
            freeaddrinfo(res);
            n++;
        }
        printf("%ld %.0f\n", n, (now(CLOCK_THREAD_CPUTIME_ID) - cpu) * 1e9 / n);
        fflush(stdout);
    }
    return 0;
}
