// The planted workload for `uprobemulti` (#218). One binary, three kinds:
//
//   libc  malloc(64) then free() it, n times a round
//   ssl   SSL_write then SSL_read on an SSL object with no connection, n times
//         a round: each call fails at once, and its entry and return still run
//   usdt  n checks of a USDT-style semaphore, calling the probe site whenever
//         it is non-zero: the site runs only while the kernel holds the
//         semaphore up, which is what a ref_ctr_offset is for. The kernel sees
//         what it sees for a real one: an offset and a semaphore's offset.
//
// A round starts when <dir>/go.<kind>.<r> exists and ends with
// <dir>/done.<kind>.<pid>.<r>, written whole (renamed into place):
// "ns=<round time> calls=<calls made> sema=<semaphore at round start>".
// <dir>/stop ends the program.
//
// Built with -fno-builtin: GCC removes a malloc whose block is freed unread.

#define _GNU_SOURCE
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

// A semaphore lives in a writable, file-backed section, as sys/sdt.h puts
// one: the kernel finds it by its offset in the file.
__attribute__((used, section(".probes"))) volatile unsigned short ptop_sema;

// The site is a nop inside a function, as a USDT site is, not the function's
// entry: the label makes its address a symbol.
volatile long ptop_site_hits;

__attribute__((noinline)) void ptop_probe_site(void) {
	ptop_site_hits++;
	__asm__ volatile(".globl ptop_usdt_nop\nptop_usdt_nop: nop" ::: "memory");
	ptop_site_hits++;
}

static long long now(void) {
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC, &t);
	return (long long)t.tv_sec * 1000000000LL + t.tv_nsec;
}

int main(int argc, char **argv) {
	if (argc != 4) {
		fprintf(stderr, "usage: %s libc|ssl|usdt <dir> <calls per round>\n", argv[0]);
		return 2;
	}
	const char *kind = argv[1], *dir = argv[2];
	long n = atol(argv[3]);
	SSL *s = NULL;
	if (!strcmp(kind, "ssl")) {
		SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
		s = ctx ? SSL_new(ctx) : NULL;
		if (!s) {
			fprintf(stderr, "no SSL object\n");
			return 1;
		}
	}
	char gopath[4096], stop[4096], tmp[4096], done[4096], buf[16] = {0};
	snprintf(stop, sizeof stop, "%s/stop", dir);
	for (int r = 0;; r++) {
		snprintf(gopath, sizeof gopath, "%s/go.%s.%d", dir, kind, r);
		while (access(gopath, F_OK) != 0) {
			if (access(stop, F_OK) == 0)
				return 0;
			usleep(1000);
		}
		unsigned sema = ptop_sema;
		long calls = 0;
		long long t0 = now();
		if (!strcmp(kind, "libc")) {
			for (long i = 0; i < n; i++) {
				void *volatile p = malloc(64);
				free(p);
				calls++;
			}
		} else if (!strcmp(kind, "ssl")) {
			for (long i = 0; i < n; i++) {
				SSL_write(s, buf, 1);
				SSL_read(s, buf, 1);
				ERR_clear_error();
				calls++;
			}
		} else {
			for (long i = 0; i < n; i++) {
				if (ptop_sema) {
					ptop_probe_site();
					calls++;
				}
			}
		}
		long long ns = now() - t0;
		snprintf(tmp, sizeof tmp, "%s/.done.%s.%d.%d", dir, kind, getpid(), r);
		snprintf(done, sizeof done, "%s/done.%s.%d.%d", dir, kind, getpid(), r);
		FILE *f = fopen(tmp, "w");
		if (!f)
			return 1;
		fprintf(f, "ns=%lld calls=%ld sema=%u\n", ns, calls, sema);
		fclose(f);
		rename(tmp, done);
	}
}
