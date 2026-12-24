// cpuburn: a target of one thread that burns a known share of a CPU (#108).
//
// Each line on stdin is "<busy µs> <rounds>": so many rounds of a burst and a
// 10ms sleep's rest. It answers with the ns the bursts took, by its thread's
// own CPU clock.
#include <stdio.h>
#include <time.h>

static long now(clockid_t c) {
	struct timespec t;
	clock_gettime(c, &t);
	return t.tv_sec * 1000000000L + t.tv_nsec;
}

int main(void) {
	long busy, rounds;
	while (scanf("%ld %ld", &busy, &rounds) == 2) {
		long burned = 0;
		struct timespec rest = {0, 10000000 - busy * 1000};
		while (rounds--) {
			long cpu = now(CLOCK_THREAD_CPUTIME_ID), until = now(CLOCK_MONOTONIC) + busy * 1000;
			while (now(CLOCK_MONOTONIC) < until)
				for (volatile int i = 0; i < 1000; i++)
					;
			burned += now(CLOCK_THREAD_CPUTIME_ID) - cpu;
			nanosleep(&rest, 0);
		}
		printf("%ld\n", burned);
		fflush(stdout);
	}
	return 0;
}
