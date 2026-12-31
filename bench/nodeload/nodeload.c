// What node mode (#214, #234) is paid by, a fixed number of times:
//
//   exec     a program start
//   conn     a TCP connection to a listener of its own on loopback, closed
//   send     100 bytes sent and read on a connection that stays open: a packet each (#222)
//   fail     a program start that exits 1
//   refused  a TCP connect to a port nobody listens on
//   signal   a SIGTERM to a child that handles it
//   rename   a file renamed, back and forth, in the working directory (#245)
//   call     a syscall that does nothing, and works (#242)
//   callfail a syscall on an fd that is not open
//   fd       a descriptor made and closed (#231)
//   dirty    a new page of a file, in the working directory (#240): 64 MiB, cut to
//            nothing, and again. On a tmpfs it is none
//   files    a file of a page made there, and removed
//   write    a byte to /dev/null: the cheapest write there is (#240)
//   drop     a datagram to a port of loopback that nobody has open (#232)
//   open     a file that is there, opened and closed, in the working directory
//
// It prints its own CPU time and the wall time per operation, children
// included, and the operations a second.
//
//   nodeload <load> <count>
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/syscall.h>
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

static void handle(int sig) { (void)sig; }

static pid_t sleeper(void)
{
	pid_t parent = getpid(), p = fork();
	if (p)
		return p;
	signal(SIGTERM, handle);
	while (getppid() == parent)
		usleep(100000);
	_exit(0);
}

int main(int argc, char **argv)
{
	if (argc == 2 && !strcmp(argv[1], "fails"))
		_exit(1);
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
	int fail = !strcmp(argv[1], "fail"), exec = fail || !strcmp(argv[1], "exec");
	int refused = !strcmp(argv[1], "refused");
	pid_t child = 0;
	if (!strcmp(argv[1], "signal")) {
		if ((child = sleeper()) < 0)
			die("fork");
		usleep(100000);
	}
	int moves = !strcmp(argv[1], "rename");
	if (moves)
		fclose(fopen("a", "w"));
	if (refused)
		close(ls);
	int fds = !strcmp(argv[1], "fd");
	int files = !strcmp(argv[1], "files"), dirty = !strcmp(argv[1], "dirty"), into = -1;
	int writes = !strcmp(argv[1], "write"), opens = !strcmp(argv[1], "open");
	static char page[4096];
	char name[32];
	snprintf(name, sizeof name, "w%d", getpid());
	if (dirty && (into = open(name, O_CREAT | O_RDWR, 0600)) < 0)
		die("a file");
	if (writes && (into = open("/dev/null", O_WRONLY)) < 0)
		die("/dev/null");
	if (opens && close(open(name, O_CREAT | O_RDWR, 0600)))
		die("a file to open");
	int drops = !strcmp(argv[1], "drop"), udp = drops ? socket(AF_INET, SOCK_DGRAM, 0) : -1;
	int calls = !strncmp(argv[1], "call", 4), bad = !strcmp(argv[1], "callfail");
	int sends = !strcmp(argv[1], "send"), end[2] = {-1, -1}, nodelay = 1;
	if (sends && ((end[0] = socket(AF_INET, SOCK_STREAM, 0)) < 0 || connect(end[0], (void *)&a, sizeof a) ||
		      (end[1] = accept(ls, NULL, NULL)) < 0 || setsockopt(end[0], IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof nodelay)))
		die("a connection");
	double w = wall(), c = cpu(RUSAGE_SELF) + cpu(RUSAGE_CHILDREN);
	for (long i = 0; i < n; i++) {
		if (exec) {
			char *args[] = {argv[0], fail ? "fails" : "noop", NULL};
			pid_t p;
			int st;
			if (posix_spawn(&p, "/proc/self/exe", NULL, NULL, args, environ) || waitpid(p, &st, 0) != p || WEXITSTATUS(st) != fail)
				die("spawn");
			continue;
		}
		if (calls) {
			if (((bad ? syscall(SYS_fchdir, -1) : syscall(SYS_getppid)) < 0) != bad)
				die("a call");
			continue;
		}
		if (fds) {
			int fd = dup(0);
			if (fd < 0 || close(fd))
				die("a descriptor");
			continue;
		}
		if (dirty) {
			if ((i % 16384 == 0 && (ftruncate(into, 0) || lseek(into, 0, SEEK_SET))) || write(into, page, sizeof page) != sizeof page)
				die("a page");
			continue;
		}
		if (sends) {
			if (write(end[0], page, 100) != 100 || read(end[1], page, 100) != 100)
				die("a message");
			continue;
		}
		if (writes) {
			if (write(into, page, 1) != 1)
				die("a byte");
			continue;
		}
		if (drops) {
			if (sendto(udp, page, 32, 0, (void *)&a, sizeof a) != 32)
				die("a datagram");
			continue;
		}
		if (opens) {
			int fd = open(name, O_RDONLY);
			if (fd < 0 || close(fd))
				die("an open");
			continue;
		}
		if (files) {
			int fd = open(name, O_CREAT | O_WRONLY, 0600);
			if (fd < 0 || write(fd, page, sizeof page) != sizeof page || close(fd) || unlink(name))
				die("a small file");
			continue;
		}
		if (moves) {
			if (rename(i % 2 ? "b" : "a", i % 2 ? "a" : "b"))
				die("rename");
			continue;
		}
		if (child) {
			if (kill(child, SIGTERM))
				die("kill");
			continue;
		}
		int s = socket(AF_INET, SOCK_STREAM, 0), peer;
		if (refused) {
			if (s < 0 || !connect(s, (void *)&a, sizeof a))
				die("a refused connect");
			close(s);
			continue;
		}
		struct linger now = {1, 0}; // no TIME_WAIT: the ports would run out
		if (s < 0 || connect(s, (void *)&a, sizeof a) || (peer = accept(ls, NULL, NULL)) < 0)
			die("connect");
		setsockopt(s, SOL_SOCKET, SO_LINGER, &now, sizeof now);
		close(s);
		close(peer);
	}
	if (child) {
		kill(child, SIGKILL);
		waitpid(child, NULL, 0);
	}
	w = wall() - w;
	c = cpu(RUSAGE_SELF) + cpu(RUSAGE_CHILDREN) - c;
	printf("%.0f %.0f %.0f\n", c / n, w / n, n * 1e9 / w);
	return 0;
}
