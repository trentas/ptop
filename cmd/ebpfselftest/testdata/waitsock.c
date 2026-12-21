// waitsock.c — TCP connections planted for the selftest's waits case (#244):
// a request nothing answers, acknowledged and not, a request the program
// holds, one after a greeting, and one of each answered.
//
// Usage: waitsock <ack_port> <drop_port> <answered_port>
//
// Every peer is the selftest, another process. The program prints the ports
// it listens on ("lhold <port>", "lserve <port>", "lgreet <port>"), then "<role> <tid>" for
// each planted thread once its socket is in the state the case grades, and
// "ready" once the clients that need nothing more are. On a 'd' from stdin
// the drop client sends its request. REQ_LEN and RESP_LEN come as -D
// defines, so the grader and the program share them.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#ifndef REQ_LEN
#define REQ_LEN 100
#endif
#ifndef RESP_LEN
#define RESP_LEN 50
#endif

static pthread_mutex_t out_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t out_cv = PTHREAD_COND_INITIALIZER;
static int said;

static void die(const char *what) {
	perror(what);
	exit(1);
}

// say prints the calling thread's role and tid, and counts it.
static void say(const char *role) {
	pthread_mutex_lock(&out_mu);
	printf("%s %ld\n", role, (long)syscall(SYS_gettid));
	fflush(stdout);
	said++;
	pthread_cond_broadcast(&out_cv);
	pthread_mutex_unlock(&out_mu);
}

static int dial(int port) {
	int fd = socket(AF_INET, SOCK_STREAM, 0);
	if (fd < 0)
		die("socket");
	struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(port)};
	a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	if (connect(fd, (struct sockaddr *)&a, sizeof(a)) != 0)
		die("connect");
	return fd;
}

static int listen_any(int *port) {
	int fd = socket(AF_INET, SOCK_STREAM, 0);
	if (fd < 0)
		die("socket");
	struct sockaddr_in a = {.sin_family = AF_INET};
	a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	socklen_t n = sizeof(a);
	if (bind(fd, (struct sockaddr *)&a, sizeof(a)) != 0 || listen(fd, 4) != 0 ||
	    getsockname(fd, (struct sockaddr *)&a, &n) != 0)
		die("listen");
	*port = ntohs(a.sin_port);
	return fd;
}

static void full(ssize_t (*op)(int, void *, size_t), int fd, char *b, size_t n) {
	while (n > 0) {
		ssize_t r = op(fd, b, n);
		if (r < 0 && errno == EINTR)
			continue;
		if (r <= 0)
			die("socket i/o");
		b += r;
		n -= (size_t)r;
	}
}

static ssize_t rd(int fd, void *b, size_t n) { return read(fd, b, n); }
static ssize_t wr(int fd, void *b, size_t n) { return write(fd, b, n); }

// wait_read blocks in a read of the socket for good: the wait the case
// grades. A peer that closes ends it, and then the thread sleeps.
static void wait_read(int fd) {
	char c;
	for (;;) {
		if (read(fd, &c, 1) == 0)
			for (;;)
				sleep(1000);
	}
}

static int ack_port, drop_port, answered_port;
static int hold_fd, serve_fd, greet_fd;
static int drop_go[2];

// awaitack: the peer sends one byte, the client sends its request, and the
// peer's kernel acknowledges it and its application never answers.
static void *awaitack(void *arg) {
	(void)arg;
	int fd = dial(ack_port);
	char b[REQ_LEN];
	full(rd, fd, b, 1);
	memset(b, 'a', sizeof(b));
	full(wr, fd, b, sizeof(b));
	say("awaitack");
	wait_read(fd);
	return NULL;
}

// awaitdrop: the peer drops every segment that reaches its socket, so the
// request is never acknowledged and is retransmitted.
static void *awaitdrop(void *arg) {
	(void)arg;
	int fd = dial(drop_port);
	say("dropconn");
	char c;
	if (read(drop_go[0], &c, 1) != 1)
		die("drop go");
	char b[REQ_LEN];
	memset(b, 'd', sizeof(b));
	full(wr, fd, b, sizeof(b));
	say("awaitdrop");
	wait_read(fd);
	return NULL;
}

// answered: a request the peer answers, then a wait for the next answer. It
// received last: answered, not pending.
static void *answered(void *arg) {
	(void)arg;
	int fd = dial(answered_port);
	char b[REQ_LEN];
	memset(b, 'q', sizeof(b));
	full(wr, fd, b, sizeof(b));
	char r[RESP_LEN];
	full(rd, fd, r, sizeof(r));
	say("answered");
	wait_read(fd);
	return NULL;
}

// holding: accepts a connection and never reads its request. It sleeps.
static void *holding(void *arg) {
	(void)arg;
	int fd = accept(hold_fd, NULL, NULL);
	if (fd < 0)
		die("accept hold");
	for (;;) {
		int n = 0;
		if (ioctl(fd, FIONREAD, &n) == 0 && n >= REQ_LEN)
			break;
		struct timespec ts = {0, 1000000};
		nanosleep(&ts, NULL);
	}
	say("holding");
	for (;;)
		sleep(1000);
	return NULL;
}

// greeted: accepts a connection, greets the client with one byte, and never
// answers the request that follows. The client sends it as soon as it reads
// the greeting, so the two usually land in one tick.
static void *greeted(void *arg) {
	(void)arg;
	int fd = accept(greet_fd, NULL, NULL);
	if (fd < 0)
		die("accept greet");
	char g = 'h';
	full(wr, fd, &g, 1);
	for (;;) {
		int n = 0;
		if (ioctl(fd, FIONREAD, &n) == 0 && n >= REQ_LEN)
			break;
		struct timespec ts = {0, 1000000};
		nanosleep(&ts, NULL);
	}
	say("greeted");
	for (;;)
		sleep(1000);
	return NULL;
}

// served: reads a request and answers it, then waits for the next one. It
// sent last: answered, not pending.
static void *served(void *arg) {
	(void)arg;
	int fd = accept(serve_fd, NULL, NULL);
	if (fd < 0)
		die("accept serve");
	char b[REQ_LEN];
	full(rd, fd, b, sizeof(b));
	char r[RESP_LEN];
	memset(r, 'r', sizeof(r));
	full(wr, fd, r, sizeof(r));
	say("served");
	wait_read(fd);
	return NULL;
}

int main(int argc, char **argv) {
	if (argc != 4)
		die("usage: waitsock <ack_port> <drop_port> <answered_port>");
	ack_port = atoi(argv[1]);
	drop_port = atoi(argv[2]);
	answered_port = atoi(argv[3]);
	if (pipe(drop_go) != 0)
		die("pipe");
	int hp, sp, gp;
	hold_fd = listen_any(&hp);
	serve_fd = listen_any(&sp);
	greet_fd = listen_any(&gp);
	printf("lhold %d\nlserve %d\nlgreet %d\n", hp, sp, gp);
	fflush(stdout);

	void *(*fns[])(void *) = {awaitack, awaitdrop, answered, holding, served, greeted};
	for (size_t i = 0; i < sizeof(fns) / sizeof(fns[0]); i++) {
		pthread_t t;
		if (pthread_create(&t, NULL, fns[i], NULL) != 0)
			die("pthread_create");
	}
	// awaitack, dropconn and answered need nothing more from the selftest.
	pthread_mutex_lock(&out_mu);
	while (said < 3)
		pthread_cond_wait(&out_cv, &out_mu);
	puts("ready");
	fflush(stdout);
	pthread_mutex_unlock(&out_mu);

	int c;
	while ((c = getchar()) != EOF) {
		if (c == 'd' && write(drop_go[1], "d", 1) != 1)
			die("drop go");
	}
	for (;;)
		sleep(1000);
}
