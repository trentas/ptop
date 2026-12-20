// The waits case's target (#244): every wait the waits snapshot names, each on
// a thread of its own, planted before ptop attaches. Built at run time by
// cmd/ebpfselftest (waits.go), once as is and once static and stripped.
//
// It prints "<role> <tid>" for every planted thread, then "ready", and blocks
// for good. On a "g" from stdin it starts one more thread ("exact"), which
// sleeps from then on: the one wait that begins after the attach. Every other
// thread waits forever; the selftest kills the process.
//
// "mini" plants only a mutex holder and one waiter, for the stripped build:
// a lock wait whose stack names nothing.

#define _GNU_SOURCE
#include <errno.h>
#include <linux/futex.h>
#include <pthread.h>
#include <semaphore.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#ifndef N_CONVOY
#define N_CONVOY 8
#endif
#ifndef N_POOL
#define N_POOL 3
#endif

#define NOINLINE __attribute__((noinline))

static pthread_mutex_t out_mu = PTHREAD_MUTEX_INITIALIZER;

// Every thread started says its tid before main says "ready".
static sem_t said;
static int started;

static void say(const char *role) {
	pthread_mutex_lock(&out_mu);
	printf("%s %ld\n", role, (long)syscall(SYS_gettid));
	fflush(stdout);
	pthread_mutex_unlock(&out_mu);
	sem_post(&said);
}

static pthread_t start(void *(*fn)(void *), void *arg) {
	pthread_t t;
	if (pthread_create(&t, NULL, fn, arg) != 0) {
		perror("pthread_create");
		exit(1);
	}
	started++;
	return t;
}

static void ready(void) {
	for (int i = 0; i < started; i++)
		while (sem_wait(&said) != 0 && errno == EINTR)
			;
	say("main");
	puts("ready");
}

// Blocks for good on the read end of a pipe nobody writes.
static int idle_pipe[2];

static void block_forever(void) {
	char c;
	for (;;)
		if (read(idle_pipe[0], &c, 1) < 0 && errno != EINTR)
			pause();
}

// ─── a deadlock: A then B against B then A ───────────────────────────────────

static pthread_mutex_t abba_a = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t abba_b = PTHREAD_MUTEX_INITIALIZER;
static sem_t abba_has_a, abba_has_b;

static NOINLINE void abba_take(pthread_mutex_t *m) { pthread_mutex_lock(m); }

static void *abba_one(void *arg) {
	(void)arg;
	pthread_mutex_lock(&abba_a);
	say("abba1");
	sem_post(&abba_has_a);
	sem_wait(&abba_has_b);
	abba_take(&abba_b);
	return NULL;
}

static void *abba_two(void *arg) {
	(void)arg;
	pthread_mutex_lock(&abba_b);
	say("abba2");
	sem_post(&abba_has_b);
	sem_wait(&abba_has_a);
	abba_take(&abba_a);
	return NULL;
}

// ─── a convoy behind a holder blocked on a socket ───────────────────────────

static pthread_mutex_t convoy_mu = PTHREAD_MUTEX_INITIALIZER;
static sem_t convoy_held;
static int convoy_sock[2];

static void *convoy_holder(void *arg) {
	(void)arg;
	pthread_mutex_lock(&convoy_mu);
	say("holder");
	sem_post(&convoy_held);
	char c;
	while (read(convoy_sock[0], &c, 1) < 0 && errno == EINTR)
		;
	block_forever();
	return NULL;
}

static NOINLINE void convoy_wait(void) { pthread_mutex_lock(&convoy_mu); }

static void *convoy_waiter(void *arg) {
	(void)arg;
	say("convoy");
	convoy_wait();
	return NULL;
}

// ─── idle: a pool on a condition variable, a semaphore ──────────────────────

static pthread_mutex_t pool_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t pool_cv = PTHREAD_COND_INITIALIZER;
static int pool_go;
static sem_t never;

static void *pool_worker(void *arg) {
	(void)arg;
	say("pool");
	pthread_mutex_lock(&pool_mu);
	while (!pool_go)
		pthread_cond_wait(&pool_cv, &pool_mu);
	pthread_mutex_unlock(&pool_mu);
	return NULL;
}

static NOINLINE void sem_waiter_wait(void) {
	while (sem_wait(&never) != 0 && errno == EINTR)
		;
}

static void *sem_waiter(void *arg) {
	(void)arg;
	say("sem");
	sem_waiter_wait();
	return NULL;
}

// ─── a priority-inheritance mutex: its word holds the owner ─────────────────

static pthread_mutex_t pi_mu;
static sem_t pi_held;

static void *pi_holder(void *arg) {
	(void)arg;
	pthread_mutex_lock(&pi_mu);
	say("piholder");
	sem_post(&pi_held);
	block_forever();
	return NULL;
}

static void *pi_waiter(void *arg) {
	(void)arg;
	say("piwaiter");
	pthread_mutex_lock(&pi_mu);
	return NULL;
}

// ─── an rwlock a reader holds: no owner recorded ────────────────────────────

static pthread_rwlock_t rw = PTHREAD_RWLOCK_INITIALIZER;
static sem_t rw_held;

static void *rw_reader(void *arg) {
	(void)arg;
	pthread_rwlock_rdlock(&rw);
	say("reader");
	sem_post(&rw_held);
	block_forever();
	return NULL;
}

static void *rw_writer(void *arg) {
	(void)arg;
	say("writer");
	pthread_rwlock_wrlock(&rw);
	return NULL;
}

// ─── a libc-internal lock: a stdio stream's ─────────────────────────────────

static FILE *shared_fp;
static sem_t file_held;

static void *file_holder(void *arg) {
	(void)arg;
	flockfile(shared_fp);
	say("fileholder");
	sem_post(&file_held);
	block_forever();
	return NULL;
}

static void *file_waiter(void *arg) {
	(void)arg;
	say("filewaiter");
	flockfile(shared_fp);
	return NULL;
}

// ─── a mutex whose owner exited holding it ──────────────────────────────────

static pthread_mutex_t stale_mu = PTHREAD_MUTEX_INITIALIZER;

static void *stale_owner(void *arg) {
	(void)arg;
	pthread_mutex_lock(&stale_mu);
	say("staleowner");
	return NULL; // exits holding it
}

static void *stale_waiter(void *arg) {
	(void)arg;
	say("stale");
	pthread_mutex_lock(&stale_mu);
	return NULL;
}

// ─── a normal mutex taken twice by one thread ───────────────────────────────

static pthread_mutex_t self_mu = PTHREAD_MUTEX_INITIALIZER;

static void *self_locker(void *arg) {
	(void)arg;
	say("self");
	pthread_mutex_lock(&self_mu);
	pthread_mutex_lock(&self_mu);
	return NULL;
}

// ─── a raw futex no primitive owns ──────────────────────────────────────────

static uint32_t raw_word;

static void *raw_waiter(void *arg) {
	(void)arg;
	say("raw");
	for (;;)
		syscall(SYS_futex, &raw_word, FUTEX_WAIT_PRIVATE, 0, NULL, NULL, 0);
	return NULL;
}

// ─── the one wait that begins after the attach ──────────────────────────────

static void *exact_sleeper(void *arg) {
	(void)arg;
	say("exact");
	struct timespec ts = {.tv_sec = 3600};
	while (clock_nanosleep(CLOCK_MONOTONIC, 0, &ts, &ts) == EINTR)
		;
	return NULL;
}

static void wait_go(void) {
	char c;
	for (;;) {
		ssize_t n = read(0, &c, 1);
		if (n == 1 && c == 'g')
			return;
		if (n == 0)
			exit(0);
	}
}

static void mini(void) {
	start(convoy_holder, NULL);
	sem_wait(&convoy_held);
	start(convoy_waiter, NULL);
}

int main(int argc, char **argv) {
	setvbuf(stdout, NULL, _IOLBF, 0);
	if (pipe(idle_pipe) != 0 || socketpair(AF_UNIX, SOCK_STREAM, 0, convoy_sock) != 0) {
		perror("pipe");
		return 1;
	}
	sem_init(&convoy_held, 0, 0);
	sem_init(&said, 0, 0);
	if (argc > 1 && strcmp(argv[1], "mini") == 0) {
		mini();
		ready();
		for (;;)
			pause();
	}

	sem_init(&abba_has_a, 0, 0);
	sem_init(&abba_has_b, 0, 0);
	sem_init(&never, 0, 0);
	sem_init(&pi_held, 0, 0);
	sem_init(&rw_held, 0, 0);
	sem_init(&file_held, 0, 0);
	shared_fp = fopen("/dev/null", "w");
	if (shared_fp == NULL) {
		perror("/dev/null");
		return 1;
	}
	pthread_mutexattr_t pia;
	pthread_mutexattr_init(&pia);
	if (pthread_mutexattr_setprotocol(&pia, PTHREAD_PRIO_INHERIT) != 0 || pthread_mutex_init(&pi_mu, &pia) != 0) {
		perror("pi mutex");
		return 1;
	}

	start(abba_one, NULL);
	start(abba_two, NULL);

	start(convoy_holder, NULL);
	sem_wait(&convoy_held);
	for (int i = 0; i < N_CONVOY; i++)
		start(convoy_waiter, NULL);

	for (int i = 0; i < N_POOL; i++)
		start(pool_worker, NULL);
	start(sem_waiter, NULL);

	start(pi_holder, NULL);
	sem_wait(&pi_held);
	start(pi_waiter, NULL);

	start(rw_reader, NULL);
	sem_wait(&rw_held);
	start(rw_writer, NULL);

	start(file_holder, NULL);
	sem_wait(&file_held);
	start(file_waiter, NULL);

	pthread_join(start(stale_owner, NULL), NULL);
	start(stale_waiter, NULL);

	start(self_locker, NULL);
	start(raw_waiter, NULL);

	ready();
	wait_go();
	start(exact_sleeper, NULL);
	for (;;)
		pause();
}
