#!/bin/bash
# What a storm in the kernel's log costs node mode (#239). As root:
#
#   sudo bench/nodeload/kmsg.sh <ptop> [--fill-journal]
#
# IT PUSHES OLD LOGS OUT. It writes some 11 million lines: the kernel's log keeps
# only the last of them, and a systemd-journald that runs stores what it can,
# which rotates every older system entry out of a journal of 100 MB. So it wants
# --fill-journal where journald runs. Use a machine whose logs nobody needs.
#
# ptop is a -tags=ebpf build. Lines are written to /dev/kmsg at a rate, with
# and without a ptop --node: ptop's CPU, and what a line costs its writer.
# kernel.printk_devkmsg is "on" meanwhile: a program's lines are limited
# otherwise. The lines are at debug level, and reach no console.
set -eu
if pidof systemd-journald >/dev/null && [ "${2:-}" != --fill-journal ]; then
	echo "systemd-journald runs here: this would push the system's older logs out of its journal. --fill-journal to do it" >&2
	exit 1
fi
PTOP=$(realpath "$1") D=$(mktemp -d)
WAS=$(cat /proc/sys/kernel/printk_devkmsg)
trap 'echo "$WAS" >/proc/sys/kernel/printk_devkmsg 2>/dev/null || true; kill $(jobs -p) 2>/dev/null || true; rm -rf "$D"' EXIT
echo on >/proc/sys/kernel/printk_devkmsg
cat >"$D/storm.c" <<'C'
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
static double now(int c) { struct timespec t; clock_gettime(c, &t); return t.tv_sec + t.tv_nsec / 1e9; }
int main(int argc, char **argv) { /* storm <lines a second, 0: all it can> <seconds> */
	double rate = atof(argv[1]), secs = atof(argv[2]), t0 = now(CLOCK_MONOTONIC), c0 = now(CLOCK_PROCESS_CPUTIME_ID);
	int fd = open("/dev/kmsg", O_WRONLY);
	char l[200]; long n = 0;
	for (double t; (t = now(CLOCK_MONOTONIC) - t0) < secs;) {
		if (rate && n >= rate * t) { usleep(1000); continue; }
		int len = snprintf(l, sizeof l, "<7>ptop bench: usb 1-1: device descriptor read/64, error -71, line %ld", n);
		if (write(fd, l, len) != len) { perror("write"); return 1; }
		n++;
	}
	printf("%ld %.0f\n", n, (now(CLOCK_PROCESS_CPUTIME_ID) - c0) / n * 1e9);
}
C
cc -O2 -o "$D/storm" "$D/storm.c"
oncpu() { cat /proc/$1/task/*/schedstat | awk '{s += $1} END {print s + 0}'; }
printf '%8s %-5s %9s %14s %12s\n' "lines/s" arm lines "writer ns/line" "ptop % core"
for rate in 0 1 100 1000 10000 max; do
	for arm in none node; do
		[ $rate = 0 ] && [ $arm = none ] && continue
		if [ $arm = node ]; then
			"$PTOP" --node --serve "unix://$D/s.sock" 2>"$D/err" & P=$!
			for _ in $(seq 100); do grep -q "serving dumps" "$D/err" && break; sleep 0.1; done
			sleep 1
			c0=$(oncpu $P)
		fi
		t0=$(date +%s%N) out="0 -"
		if [ $rate = 0 ]; then sleep 5; else out=$("$D/storm" ${rate/max/0} 5); fi
		t1=$(date +%s%N) pct=
		if [ $arm = node ]; then
			pct=$(awk -v c=$(($(oncpu $P) - c0)) -v t=$((t1 - t0)) 'BEGIN {printf "%.2f%%", 100 * c / t}')
			kill -INT $P; wait $P || true
		fi
		printf '%8s %-5s %9s %14s %12s\n' $rate $arm $out "$pct"
	done
done
