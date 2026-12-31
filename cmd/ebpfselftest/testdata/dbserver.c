// A database server's stand-in for the dbstatements case (#213): the functions a server
// exports, by their names, and statements of a known length in them. Built as either.
#define _GNU_SOURCE
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define EXPORTED __attribute__((noinline, visibility("default")))
static volatile long sink;

static void nap(int us)
{
    struct timespec t = {us / 1000000, us % 1000000 * 1000L};
    syscall(SYS_nanosleep, &t, 0);
}

static void burn(int us)
{
    struct timespec a, b;
    clock_gettime(CLOCK_THREAD_CPUTIME_ID, &a);
    do {
        for (int i = 0; i < 1000; i++)
            sink += i;
        clock_gettime(CLOCK_THREAD_CPUTIME_ID, &b);
    } while ((b.tv_sec - a.tv_sec) * 1000000L + (b.tv_nsec - a.tv_nsec) / 1000 < us);
}

static char *longest(void) // a statement of 6,000 bytes: past what is read of one
{
    char *s = malloc(6001);
    strcpy(s, "select long_one from t where x in (");
    while (strlen(s) < 5900)
        strcat(s, "'ana.souza@example.com', ");
    return strcat(s, "'x')");
}

static void waitline(void) // for the case's word
{
    char c;
    while (read(0, &c, 1) == 1 && c != '\n')
        ;
}

#ifdef MYSQL
struct query { const char *text; unsigned int len; };
char server_version[60];
EXPORTED void prepare(void *thd, const char *text, unsigned int n, void *stmt) __asm__("_Z19mysqld_stmt_prepareP3THDPKcjP18Prepared_statement");
EXPORTED void prepare(void *thd, const char *text, unsigned int n, void *stmt) { sink += n; }
EXPORTED void execute(void *thd, void *stmt, int cursor, unsigned long n, void *params) __asm__("_Z19mysqld_stmt_executeP3THDP18Prepared_statementbmP8PS_PARAM");
EXPORTED void execute(void *thd, void *stmt, int cursor, unsigned long n, void *params)
{
    burn(1000);
    nap(4000);
}
EXPORTED int dispatch(void *thd, const void *data, int command) __asm__("_Z16dispatch_commandP3THDPK8COM_DATA19enum_server_command");
EXPORTED int dispatch(void *thd, const void *data, int command)
{
    const struct query *q = data;
    if (command == 22)
        prepare(thd, q->text, q->len, thd);
    else if (command == 23 && data)
        execute(thd, (void *)data, 0, 0, 0);
    else if (command == 3) {
        burn(3000);
        nap(5000);
    }
    return sink & 1;
}

static struct query of(const char *s) { return (struct query){strdup(s), strlen(s)}; }

static void *connection(void *arg)
{
    char stmt[2]; // two prepared statements, by their addresses
    struct query q = of("SELECT a FROM planted WHERE email = 'ana.souza@example.com' AND cpf = \"123.456.789-09\"");
    struct query early = of("select early_one"), p = of("SELECT b FROM prepared WHERE id = ? AND name = 'Oliveira'"), l = of(longest());
    dispatch(&stmt[0], &early, 22);
    if (arg) {
        puts("ready");
        fflush(stdout);
    }
    waitline();
    for (int i = 0; i < 25; i++) {
        dispatch(0, &q, 3);
        dispatch(0, 0, 14); // a ping: no statement
    }
    dispatch(&stmt[1], &p, 22);
    for (int i = 0; i < 10; i++)
        dispatch(0, &stmt[1], 23);
    for (int i = 0; i < 5; i++)
        dispatch(0, &stmt[0], 23);
    dispatch(0, 0, 23); // of a statement there is not: refused
    dispatch(0, &l, 3);
    return 0;
}

int main(int argc, char **argv)
{
    prctl(PR_SET_PDEATHSIG, SIGKILL);
    strcpy(server_version, argc > 1 ? argv[1] : "8.0.99-planted");
    pthread_t t;
    connection((void *)1);
    pthread_create(&t, 0, connection, 0);
    pthread_join(t, 0);
    puts("done");
    fflush(stdout);
    waitline();
    waitline();
}
#else
const char banner[] __attribute__((used)) = "postgres (PostgreSQL) " VERSION " (planted)\n";
static uint32_t event;
EXPORTED uint32_t *my_wait_event_info = &event;
EXPORTED void pgstat_report_activity(int state, const char *text) { sink += state; }
EXPORTED void PortalRun(void *portal, long count) { sink += count; }

enum { IDLE = 1, RUNNING = 2 };

// running is as a server has it: the text is in a buffer it has just written.
static void running(const char *text)
{
    static char buffer[8192];
    strcpy(buffer, text);
    pgstat_report_activity(RUNNING, buffer);
}

static void waits(uint32_t what, int us)
{
    *(volatile uint32_t *)my_wait_event_info = what;
    nap(us);
    *(volatile uint32_t *)my_wait_event_info = 0;
}

static void backend(int n)
{
    static const char *simple = "SELECT a FROM planted WHERE email = 'ana.souza@example.com' AND cpf = '123.456.789-09'";
    static const char *bound = "SELECT b FROM prepared WHERE id = $1 AND name = 'Oliveira'";
    prctl(PR_SET_PDEATHSIG, SIGKILL);
    for (int i = 0; i < 25; i++) {
        running(simple);
        PortalRun(0, 0);
        PortalRun(0, 0); // two statements in one message, or one in another
        burn(3000);
        waits(0x03000001, 5000); // Lock
        pgstat_report_activity(IDLE, 0);
        nap(1000); // between two: no statement's
    }
    for (int i = 0; i < 5; i++) { // two executions to an answer, the second sent late
        for (int k = 0; k < 2; k++) {
            running(bound); // parse
            burn(1000);
            running(bound); // bind
            running(bound); // execute
            PortalRun(0, 0);
            nap(4000); // the server does not say what for
            waits(0x06000000, 10000); // ClientRead
        }
        pgstat_report_activity(IDLE, 0);
    }
    for (int i = 0; i < 3; i++) { // prepared, and no more
        running("select never_ran");
        pgstat_report_activity(IDLE, 0);
    }
    running(longest());
    PortalRun(0, 0);
    pgstat_report_activity(IDLE, 0);
    if (n == 0) {
        running("select killed_in_it");
        PortalRun(0, 0);
        nap(2000);
        _exit(0);
    }
    _exit(0);
}

// busy is a server that does nothing but short statements.
static void busy(void)
{
    prctl(PR_SET_PDEATHSIG, SIGKILL);
    for (;;) {
        running("select 1");
        PortalRun(0, 0);
        burn(2);
        pgstat_report_activity(IDLE, 0);
    }
}

int main(int argc, char **argv)
{
    prctl(PR_SET_PDEATHSIG, SIGKILL);
    if (argc > 1 && fork() == 0)
        busy();
    puts("ready");
    fflush(stdout);
    waitline();
    for (int n = 0; n < 2; n++)
        if (fork() == 0)
            backend(n);
    while (wait(0) > 0)
        ;
    puts("done");
    fflush(stdout);
    waitline();
}
#endif
