#!/bin/bash
# Whether node mode stays within its budget under loads made to break it
# (#220). As root:
#
#   sudo bench/nodeload/budget.sh <ptop> [seconds] [load...]
#
# ptop is a -tags=ebpf build. Each load runs for the whole time against `ptop
# --node` with its default budget. What it cost is read from outside ptop: its
# process's on-CPU time, and the kernel's own statistics of the programs' run
# time. Memory is its peak resident memory and its maps.
set -eu
PTOP=$(realpath "$1") SECS=${2:-60} HERE=$(dirname "$(realpath "$0")")
shift; [ $# -gt 0 ] && shift
[ $# -gt 0 ] || set -- idle conn exec both swing fail refused signal
D=$(mktemp -d)
STATS=$(cat /proc/sys/kernel/bpf_stats_enabled)
stop() { [ -z "${L:-}" ] || kill $L 2>/dev/null || true; [ -z "${P:-}" ] || kill -INT $P 2>/dev/null || true; }
trap 'stop; echo $STATS >/proc/sys/kernel/bpf_stats_enabled; wait; rm -rf "$D"' EXIT
echo 1 >/proc/sys/kernel/bpf_stats_enabled
cc -O2 -static -o "$D/nodeload" "$HERE/nodeload.c"
oncpu() { cat /proc/$P/task/*/schedstat | awk '{s += $1} END {print s + 0}'; }
progs() { cat /proc/$P/fdinfo/* 2>/dev/null | awk '/^prog_type/ {p = 1} /^run_time_ns/ {s += $2} END {print s + 0}'; }
maps() { cat /proc/$P/fdinfo/* 2>/dev/null | awk '/^map_type/ {m = 1} /^memlock/ {if (m) s += $2; m = 0} END {print s + 0}'; }
for load in "$@"; do
	"$PTOP" --node --serve "unix://$D/s.sock" 2>"$D/err" & P=$!
	for _ in $(seq 100); do grep -q "serving dumps" "$D/err" && break; sleep 0.1; done
	c0=$(oncpu) p0=$(progs) t0=$(date +%s%N) L=""
	case $load in
	idle) ;; # what the machine does on its own
	conn | exec | fail | refused | signal) "$D/nodeload" $load 1000000000 >/dev/null 2>&1 & L=$! ;;
	both) "$D/nodeload" conn 1000000000 >/dev/null 2>&1 & L=$!
		"$D/nodeload" exec 1000000000 >/dev/null 2>&1 & L="$L $!" ;;
	swing) (trap 'kill $(jobs -p) 2>/dev/null; exit' TERM # 3s on, 3s off
		while :; do timeout 3 "$D/nodeload" conn 1000000000 >/dev/null 2>&1 & wait $! || true; sleep 3 & wait $!; done) & L=$! ;;
	esac
	sleep "$SECS"
	c1=$(oncpu) p1=$(progs) t1=$(date +%s%N) m=$(maps)
	rss=$(awk '/^VmHWM/ {print $2}' /proc/$P/status)
	[ -z "$L" ] || kill $L 2>/dev/null || true
	awk -v l=$load -v c=$((c1 - c0)) -v p=$((p1 - p0)) -v t=$((t1 - t0)) -v r=$rss -v m=$m \
		'BEGIN {printf "%-6s %3.0fs  ptop %5.2f%%  programs %5.2f%%  total %5.2f%% of a core   peak RSS %d MiB  maps %.1f MiB\n", l, t/1e9, 100*c/t, 100*p/t, 100*(c+p)/t, r/1024, m/1048576}'
	grep -E "watching" "$D/err" | sed 's/^\[ptop\] node: /         /' || true
	kill -INT $P; wait $P 2>/dev/null || true
	P="" L=""
done
