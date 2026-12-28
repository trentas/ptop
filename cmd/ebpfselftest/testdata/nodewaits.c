// nodewaits.c — a pod's program for the selftest's nodewaits case (#235). It
// plants what its first argument says, prints "ready", and waits:
//
//	lock             N_LOCKERS threads behind a mutex the main thread holds. An
//	                 'a' from stdin hands it to each, and then they wait anew.
//	read <port>      a request nothing answers, and a thread blocked in its read
//	rest <port>      the same, with half a reply taken: the thread waits for more
//	pending <port>   the same request, with every thread in epoll
//	disk <device>    a write to a disk that does not answer
//	idle             what has the shape of a hang and is none
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <linux/futex.h>
#include <fcntl.h>
#include <pthread.h>
#include <semaphore.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#ifndef N_LOCKERS
#define N_LOCKERS 3
#endif

static void die(const char *what) {
	perror(what);
	exit(1);
}

static void start(void *(*fn)(void *), void *arg, const char *name) {
	pthread_t t;
	if (pthread_create(&t, NULL, fn, arg) != 0)
		die("pthread_create");
	pthread_setname_np(t, name);
}

static void ready(void) {
	puts("ready");
	fflush(stdout);
}

static void forever(void) {
	for (;;)
		pause();
}

static struct sockaddr_in loopback(int port) {
	struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(port)};
	a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	return a;
}

static int dial(int port) {
	int fd = socket(AF_INET, SOCK_STREAM, 0);
	struct sockaddr_in a = loopback(port);
	if (fd < 0 || connect(fd, (struct sockaddr *)&a, sizeof(a)) != 0)
		die("connect");
	return fd;
}

static int bound(int type, int *port) {
	int fd = socket(AF_INET, type, 0);
	struct sockaddr_in a = loopback(0);
	socklen_t n = sizeof(a);
	if (fd < 0 || bind(fd, (struct sockaddr *)&a, sizeof(a)) != 0 || getsockname(fd, (struct sockaddr *)&a, &n) != 0)
		die("bind");
	if (type == SOCK_STREAM && listen(fd, 4) != 0)
		die("listen");
	*port = ntohs(a.sin_port);
	return fd;
}

static void epoll_forever(void) {
	int ep = epoll_create1(0);
	struct epoll_event e;
	for (;;)
		epoll_wait(ep, &e, 1, -1);
}

// ─── lock ───────────────────────────────────────────────────────────────────

static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
static sem_t had, again;

static void *locker(void *arg) {
	for (;;) {
		pthread_mutex_lock(&mu);
		pthread_mutex_unlock(&mu);
		sem_post(&had);
		while (sem_wait(&again) != 0)
			;
	}
	return arg;
}

static void lock_forever(void) {
	pthread_mutex_lock(&mu);
	for (int i = 0; i < N_LOCKERS; i++)
		start(locker, NULL, "locker");
	usleep(200000); // each is behind it
	ready();
	int c;
	while ((c = getchar()) != EOF) {
		if (c != 'a')
			continue;
		pthread_mutex_unlock(&mu);
		for (int i = 0; i < N_LOCKERS; i++)
			while (sem_wait(&had) != 0)
				;
		pthread_mutex_lock(&mu);
		for (int i = 0; i < N_LOCKERS; i++)
			sem_post(&again);
		usleep(200000);
		ready();
	}
	forever();
}

// ─── a request with no reply ────────────────────────────────────────────────

static void *read_forever(void *arg) {
	char b[64];
	while (read((int)(intptr_t)arg, b, sizeof(b)) != 0)
		;
	forever();
	return NULL;
}

static int ask(int port) {
	int fd = dial(port);
	if (write(fd, "ask", 3) != 3)
		die("write");
	return fd;
}

// ─── idle ───────────────────────────────────────────────────────────────────

static pthread_mutex_t pool_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t pool_cv = PTHREAD_COND_INITIALIZER;
static uint32_t word;

static void *pool(void *arg) {
	pthread_mutex_lock(&pool_mu);
	for (;;)
		pthread_cond_wait(&pool_cv, &pool_mu);
	return arg;
}

static void *sleeper(void *arg) {
	for (;;)
		sleep(1000);
	return arg;
}

static void *poller(void *arg) {
	epoll_forever();
	return arg;
}

static void *acceptor(void *arg) {
	accept((int)(intptr_t)arg, NULL, NULL);
	forever();
	return NULL;
}

// A lock waited for over and over, never for long.
static void *timed(void *arg) {
	for (;;) {
		struct timespec ts;
		clock_gettime(CLOCK_REALTIME, &ts);
		ts.tv_sec += 1;
		pthread_mutex_timedlock(&mu, &ts);
	}
	return arg;
}

static void *raw_futex(void *arg) {
	for (;;)
		syscall(SYS_futex, &word, FUTEX_WAIT_PRIVATE, 0, NULL, NULL, 0);
	return arg;
}

static void *datagrams(void *arg) {
	char b[64];
	for (;;)
		recv((int)(intptr_t)arg, b, sizeof(b), 0);
	return NULL;
}

static void idle(void) {
	int port, unused;
	pthread_mutex_lock(&mu);
	for (int i = 0; i < 3; i++)
		start(pool, NULL, "pool");
	start(sleeper, NULL, "sleeper");
	start(poller, NULL, "poller");
	start(timed, NULL, "timed");
	start(raw_futex, NULL, "raw");                                         // undetermined
	start(datagrams, (void *)(intptr_t)bound(SOCK_DGRAM, &unused), "udp"); // undetermined
	start(acceptor, (void *)(intptr_t)bound(SOCK_STREAM, &unused), "accept");
	// A server that has answered, and waits for its client's next request.
	int ln = bound(SOCK_STREAM, &port);
	int client = dial(port), server = accept(ln, NULL, NULL);
	char b[8];
	if (write(client, "ask", 3) != 3 || read(server, b, 3) != 3)
		die("ask");
	usleep(20000); // a tick apart: who spoke last is told by the clock
	if (write(server, "answer", 6) != 6 || read(client, b, 6) != 6)
		die("answer");
	start(read_forever, (void *)(intptr_t)server, "server");
	usleep(200000);
	ready();
	forever();
}

int main(int argc, char **argv) {
	const char *what = argc > 1 ? argv[1] : "";
	const char *arg = argc > 2 ? argv[2] : "";
	sem_init(&had, 0, 0);
	sem_init(&again, 0, 0);
	if (strcmp(what, "lock") == 0)
		lock_forever();
	if (strcmp(what, "idle") == 0)
		idle();
	if (strcmp(what, "read") == 0 || strcmp(what, "rest") == 0) {
		int fd = ask(atoi(arg));
		char half[4];
		if (strcmp(what, "rest") == 0 && recv(fd, half, sizeof(half), MSG_WAITALL) != sizeof(half))
			die("half a reply");
		start(read_forever, (void *)(intptr_t)fd, "reader");
		usleep(200000);
		ready();
		forever();
	}
	if (strcmp(what, "pending") == 0) {
		ask(atoi(arg));
		ready();
		epoll_forever();
	}
	if (strcmp(what, "disk") == 0) {
		static char block[4096] __attribute__((aligned(4096)));
		int fd = open(arg, O_WRONLY | O_DIRECT);
		if (fd < 0)
			die(arg);
		ready();
		if (write(fd, block, sizeof(block)) < 0)
			die("write");
		forever();
	}
	fprintf(stderr, "usage: nodewaits lock|read|rest|pending|disk|idle [port or device]\n");
	return 1;
}
