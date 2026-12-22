// waitsmusl.c — lock waits planted under musl for the selftest's waitsmusl
// case (#244). The case runs it under a pinned Alpine release's loader, the
// libc most musl containers run.
//
// musl keeps a mutex's owner in its word only for the kinds that need one:
// errorcheck, recursive and robust. A normal mutex stores EBUSY there. Each
// waiter waits in a function of its own, so its stack names it. The program
// prints "<role> <tid>" for every planted thread, then "ready" once each
// waiter is about to block.
#define _GNU_SOURCE
#include <pthread.h>
#include <semaphore.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <unistd.h>

static pthread_mutex_t ec, nm = PTHREAD_MUTEX_INITIALIZER, rc, rb, pi, gm;
static pthread_rwlock_t rw = PTHREAD_RWLOCK_INITIALIZER;
static pthread_mutex_t cmu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
static sem_t sem;
static pthread_t sleeper;

static pthread_mutex_t out_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t out_cv = PTHREAD_COND_INITIALIZER;
static int said;

static void die(const char *what) {
	perror(what);
	exit(1);
}

static void say(const char *role) {
	pthread_mutex_lock(&out_mu);
	printf("%s %ld\n", role, (long)syscall(SYS_gettid));
	fflush(stdout);
	said++;
	pthread_cond_broadcast(&out_cv);
	pthread_mutex_unlock(&out_mu);
}

static void await_said(int n) {
	pthread_mutex_lock(&out_mu);
	while (said < n)
		pthread_cond_wait(&out_cv, &out_mu);
	pthread_mutex_unlock(&out_mu);
}

static void init_mutex(pthread_mutex_t *m, int type, int robust, int protocol) {
	pthread_mutexattr_t a;
	pthread_mutexattr_init(&a);
	pthread_mutexattr_settype(&a, type);
	if (robust)
		pthread_mutexattr_setrobust(&a, PTHREAD_MUTEX_ROBUST);
	if (protocol)
		pthread_mutexattr_setprotocol(&a, protocol);
	if (pthread_mutex_init(m, &a) != 0)
		die("pthread_mutex_init");
	pthread_mutexattr_destroy(&a);
}

static void forever(void) {
	for (;;)
		sleep(1000);
}

// The holders: each takes its lock and keeps it.
static void *hold_rc(void *arg) {
	(void)arg;
	pthread_mutex_lock(&rc);
	pthread_mutex_lock(&rc);
	say("rc_holder");
	forever();
	return NULL;
}

static void *hold_pi(void *arg) {
	(void)arg;
	pthread_mutex_lock(&pi);
	say("pi_holder");
	forever();
	return NULL;
}

static void *hold_rw(void *arg) {
	(void)arg;
	pthread_rwlock_wrlock(&rw);
	say("rw_holder");
	forever();
	return NULL;
}

// ghost takes an errorcheck mutex and exits holding it: the word keeps a tid
// no thread has.
static void *ghost(void *arg) {
	(void)arg;
	pthread_mutex_lock(&gm);
	say("ghost");
	return NULL;
}

static void *sleep_forever(void *arg) {
	(void)arg;
	say("sleeper");
	forever();
	return NULL;
}

// The waiters, each in a function of its own.
__attribute__((noinline)) static void wait_ec(void) { pthread_mutex_lock(&ec); }
__attribute__((noinline)) static void wait_nm(void) { pthread_mutex_lock(&nm); }
__attribute__((noinline)) static void wait_rc(void) { pthread_mutex_lock(&rc); }
__attribute__((noinline)) static void wait_rb(void) { pthread_mutex_lock(&rb); }
__attribute__((noinline)) static void wait_pi(void) { pthread_mutex_lock(&pi); }
__attribute__((noinline)) static void wait_stale(void) { pthread_mutex_lock(&gm); }
__attribute__((noinline)) static void wait_rw(void) { pthread_rwlock_rdlock(&rw); }
__attribute__((noinline)) static void wait_cond(void) {
	pthread_mutex_lock(&cmu);
	for (;;)
		pthread_cond_wait(&cv, &cmu);
}
__attribute__((noinline)) static void wait_sem(void) { sem_wait(&sem); }
__attribute__((noinline)) static void wait_join(void) { pthread_join(sleeper, NULL); }

#define WAITER(name, fn)                  \
	static void *name(void *arg) {    \
		(void)arg;                \
		say(#name);               \
		fn();                     \
		forever();                \
		return NULL;              \
	}
WAITER(ec_wait, wait_ec)
WAITER(nm_wait, wait_nm)
WAITER(rc_wait, wait_rc)
WAITER(rb_wait, wait_rb)
WAITER(pi_wait, wait_pi)
WAITER(stale_wait, wait_stale)
WAITER(rw_wait, wait_rw)
WAITER(cond_wait, wait_cond)
WAITER(sem_waiter, wait_sem)
WAITER(join_wait, wait_join)

static void spawn(void *(*fn)(void *)) {
	pthread_t t;
	if (pthread_create(&t, NULL, fn, NULL) != 0)
		die("pthread_create");
}

int main(void) {
	init_mutex(&ec, PTHREAD_MUTEX_ERRORCHECK, 0, 0);
	init_mutex(&rc, PTHREAD_MUTEX_RECURSIVE, 0, 0);
	init_mutex(&rb, PTHREAD_MUTEX_NORMAL, 1, 0);
	init_mutex(&pi, PTHREAD_MUTEX_NORMAL, 0, PTHREAD_PRIO_INHERIT);
	init_mutex(&gm, PTHREAD_MUTEX_ERRORCHECK, 0, 0);
	if (sem_init(&sem, 0, 0) != 0)
		die("sem_init");

	// main holds the errorcheck, normal and robust mutexes.
	pthread_mutex_lock(&ec);
	pthread_mutex_lock(&nm);
	pthread_mutex_lock(&rb);
	say("main");

	spawn(hold_rc);
	spawn(hold_pi);
	spawn(hold_rw);
	pthread_t g;
	if (pthread_create(&g, NULL, ghost, NULL) != 0)
		die("pthread_create");
	pthread_join(g, NULL);
	if (pthread_create(&sleeper, NULL, sleep_forever, NULL) != 0)
		die("pthread_create");
	await_said(6);

	void *(*waiters[])(void *) = {ec_wait, nm_wait, rc_wait, rb_wait, pi_wait,
	                              stale_wait, rw_wait, cond_wait, sem_waiter, join_wait};
	int n = sizeof(waiters) / sizeof(waiters[0]);
	for (int i = 0; i < n; i++)
		spawn(waiters[i]);
	await_said(6 + n);
	puts("ready");
	fflush(stdout);
	forever();
}
