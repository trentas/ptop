// cpuburn: a target of one thread that burns a known share of a CPU (#108).
//
// Each line on stdin is "<busy µs> <rounds>": so many rounds of a burst and a
// 10ms sleep's rest. It answers with the ns the bursts took by its thread's own
// CPU clock, and the ns it held the CPU in them and was not charged for: the
// wall's time, less the thread's, less its waits for a CPU.
#include <fcntl.h>
#include <stdio.h>
#include <time.h>
#include <unistd.h>

static long now(clockid_t c) {
	struct timespec t;
	clock_gettime(c, &t);
	return t.tv_sec * 1000000000L + t.tv_nsec;
}

// waited is how long this thread, the only one, has waited for a CPU.
static long waited(int fd) {
	char b[96];
	long ran, wait;
	ssize_t n = pread(fd, b, sizeof b - 1, 0);
	b[n > 0 ? n : 0] = 0;
	return sscanf(b, "%ld %ld", &ran, &wait) == 2 ? wait : -1;
}

int main(void) {
	int fd = open("/proc/self/schedstat", O_RDONLY);
	if (waited(fd) < 0)
		return 1;
	long busy, rounds;
	while (scanf("%ld %ld", &busy, &rounds) == 2) {
		long burned = 0, uncharged = 0;
		struct timespec rest = {0, 10000000 - busy * 1000};
		while (rounds--) {
			long wait = waited(fd), began = now(CLOCK_MONOTONIC), cpu = now(CLOCK_THREAD_CPUTIME_ID);
			while (now(CLOCK_MONOTONIC) < began + busy * 1000)
				for (volatile int i = 0; i < 1000; i++)
					;
			cpu = now(CLOCK_THREAD_CPUTIME_ID) - cpu;
			uncharged += now(CLOCK_MONOTONIC) - began - cpu - (waited(fd) - wait);
			burned += cpu;
			nanosleep(&rest, 0);
		}
		printf("%ld %ld\n", burned, uncharged);
		fflush(stdout);
	}
	return 0;
}
