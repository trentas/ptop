// The gracewaits case's target (#241). SIGTERM is ignored, so the process
// lives until the selftest kills it, and each thread stays in one wait:
//
//   early  a read on a socket nobody writes to, begun before the attach
//   main   after the line below, a read on stdin, which nobody writes to again
//   net    a read on a socket nobody writes to
//   sleep  a nanosleep of an hour
//   lock   a mutex main holds
//
// It prints "ready" once early is started, then waits for a line on stdin.
// That line comes after the attach: it starts the other three, and main says
// "go" before its own read.

#define _GNU_SOURCE
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static int early_fd, net_fd;
static pthread_mutex_t held = PTHREAD_MUTEX_INITIALIZER;

static void *read_forever(void *arg) {
	char b;
	(void)read(*(int *)arg, &b, 1);
	return NULL;
}

static void *sleep_forever(void *arg) {
	struct timespec ts = {3600, 0};
	(void)arg;
	nanosleep(&ts, NULL);
	return NULL;
}

static void *lock_forever(void *arg) {
	(void)arg;
	pthread_mutex_lock(&held);
	return NULL;
}

int main(void) {
	int early[2], net[2];
	pthread_t t;
	char line[8];

	signal(SIGTERM, SIG_IGN);
	if (socketpair(AF_UNIX, SOCK_STREAM, 0, early) || socketpair(AF_UNIX, SOCK_STREAM, 0, net))
		return 1;
	early_fd = early[0];
	net_fd = net[0];
	pthread_mutex_lock(&held);

	if (pthread_create(&t, NULL, read_forever, &early_fd))
		return 1;
	puts("ready");
	fflush(stdout);
	if (read(0, line, sizeof line) <= 0)
		return 1;

	if (pthread_create(&t, NULL, read_forever, &net_fd) ||
	    pthread_create(&t, NULL, sleep_forever, NULL) ||
	    pthread_create(&t, NULL, lock_forever, NULL))
		return 1;
	puts("go");
	fflush(stdout);
	(void)read(0, line, sizeof line);
	return 0;
}
