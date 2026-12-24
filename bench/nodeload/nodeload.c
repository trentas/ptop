// What node mode (#214) is paid by: a fixed number of program starts, or of
// TCP connections opened to a listener of its own on loopback and closed. It
// prints the wall time and its own CPU time per operation, children included.
//
//   nodeload exec|conn <count>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

extern char **environ;

static double wall(void)
{
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC, &t);
	return t.tv_sec * 1e9 + t.tv_nsec;
}

static double cpu(int who)
{
	struct rusage r;
	getrusage(who, &r);
	return (r.ru_utime.tv_sec + r.ru_stime.tv_sec) * 1e9 + (r.ru_utime.tv_usec + r.ru_stime.tv_usec) * 1e3;
}

static void die(const char *what)
{
	perror(what);
	exit(1);
}

int main(int argc, char **argv)
{
	if (argc == 2 && !strcmp(argv[1], "noop"))
		_exit(0);
	if (argc != 3)
		return 2;
	long n = atol(argv[2]);
	int ls = -1;
	struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
	socklen_t len = sizeof a;
	if ((ls = socket(AF_INET, SOCK_STREAM, 0)) < 0 || bind(ls, (void *)&a, len) || listen(ls, 128) ||
	    getsockname(ls, (void *)&a, &len))
		die("listen");
	int exec = !strcmp(argv[1], "exec");
	double w = wall(), c = cpu(RUSAGE_SELF) + cpu(RUSAGE_CHILDREN);
	for (long i = 0; i < n; i++) {
		if (exec) {
			char *args[] = {argv[0], "noop", NULL};
			pid_t p;
			int st;
			if (posix_spawn(&p, "/proc/self/exe", NULL, NULL, args, environ) || waitpid(p, &st, 0) != p || st)
				die("spawn");
			continue;
		}
		int s = socket(AF_INET, SOCK_STREAM, 0), peer;
		struct linger now = {1, 0}; // no TIME_WAIT: the ports would run out
		if (s < 0 || connect(s, (void *)&a, sizeof a) || (peer = accept(ls, NULL, NULL)) < 0)
			die("connect");
		setsockopt(s, SOL_SOCKET, SO_LINGER, &now, sizeof now);
		close(s);
		close(peer);
	}
	w = wall() - w;
	c = cpu(RUSAGE_SELF) + cpu(RUSAGE_CHILDREN) - c;
	printf("%.0f %.0f %.0f\n", c / n, w / n, n * 1e9 / w);
	return 0;
}
