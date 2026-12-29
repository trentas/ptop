#!/bin/bash
# What the kernel's ceilings cost node mode under a connection storm (#231). As root,
# with nft:
#
#   sudo bench/nodeload/storm.sh <ptop> <trigcli> [seconds within the budget] [seconds past it]
#
# ptop is a -tags=ebpf build; trigcli is bench/trigcli, built. Two of nodeload's conn
# make the storm, in a cgroup with a limit of tasks and of memory, and the machine
# tracks each connection. ptop runs with a limit_near trigger armed on every ceiling
# that binds that cgroup, and with none: first with the default budget, then with one
# that sheds nothing. The cost is read from outside ptop. Its CPU is the process's and
# not the sum of its threads': the look into a network namespace ends its thread, and
# what that one had used would be gone from the sum.
set -eu
PTOP=$(realpath "$1") CLI=$(realpath "$2") LONG=${3:-60} SHORT=${4:-10} HERE=$(dirname "$(realpath "$0")")
D=$(mktemp -d) CG=/sys/fs/cgroup/ptop-storm P="" L=""
STATS=$(cat /proc/sys/kernel/bpf_stats_enabled)
stop() { [ -z "$L" ] || kill $L 2>/dev/null || true; [ -z "$P" ] || kill -INT $P 2>/dev/null || true; wait; L="" P=""; }
trap 'stop; nft delete table ip ptopstorm 2>/dev/null; rmdir $CG 2>/dev/null; echo $STATS >/proc/sys/kernel/bpf_stats_enabled; rm -rf "$D"' EXIT
nft 'table ip ptopstorm { chain c { type filter hook output priority 0; ct state new accept; }; }'
# The two loads have a port range each to track, and a full table would stop them.
echo 262144 >/proc/sys/net/netfilter/nf_conntrack_max
mkdir $CG; echo 100 >$CG/pids.max; echo 256M >$CG/memory.max
echo 1 >/proc/sys/kernel/bpf_stats_enabled
cc -O2 -static -o "$D/nodeload" "$HERE/nodeload.c"
TICK=$((1000000000 / $(getconf CLK_TCK)))
oncpu() { sed 's/.*) //' /proc/$P/stat | awk -v t=$TICK '{printf "%.0f\n", ($12 + $13) * t}'; }
progs() { cat /proc/$P/fdinfo/* 2>/dev/null | awk '/^prog_type/ {p = 1} /^run_time_ns/ {s += $2} END {print s + 0}'; }
opened() { awk '/^Tcp: [0-9]/ {print $6}' /proc/net/snmp; }
run() { # <armed|none> <seconds> <ptop's flags...>
	local arm=$1 secs=$2 n=0 c0 c1 p0 p1 t0 t1 o0 o1 rss tracked; shift 2
	"$PTOP" --node "$@" --serve "unix://$D/s.sock" 2>"$D/err" & P=$!
	for _ in $(seq 100); do grep -q "serving dumps" "$D/err" && break; sleep 0.1; done
	# The storm is counted from its first connection, so the triggers are armed before
	# it. They need a process there, to know its namespace.
	sh -c 'echo $$ >'$CG'/cgroup.procs; exec sleep 1000' & L=$!
	sleep 1
	if [ $arm = armed ]; then
		for r in CONNTRACK PORTS ACCEPT_QUEUE NEIGHBOURS PROCESS_FDS NODE_FILES CGROUP_PIDS NODE_THREADS CGROUP_MEMORY INOTIFY_INSTANCES INOTIFY_WATCHES; do
			"$CLI" "unix://$D/s.sock" arm 1 '{"kind":"NODE_TRIGGER_KIND_LIMIT_NEAR","limit":"NODE_LIMIT_RESOURCE_'$r'","limitPercent":100,"cgroupId":"'$(stat -c %i $CG)'","ttlSeconds":600}' >"$D/arm"
			if grep -q '^trigger_id' "$D/arm"; then n=$((n + 1)); else echo "         $r: $(cut -c1-160 "$D/arm")"; fi
		done
	fi
	c0=$(oncpu) p0=$(progs) t0=$(date +%s%N) o0=$(opened)
	for _ in 1 2; do sh -c 'echo $$ >'$CG'/cgroup.procs; exec "$0" conn 1000000000' "$D/nodeload" >"$D/load" 2>&1 & L="$L $!"; done
	sleep "$secs"
	c1=$(oncpu) p1=$(progs) t1=$(date +%s%N) o1=$(opened) tracked=$(cat /proc/sys/net/netfilter/nf_conntrack_count)
	rss=$(awk '/^VmHWM/ {print $2}' /proc/$P/status)
	for l in $L; do kill -0 $l || { echo "a load stopped: $(cat "$D/load")"; exit 1; }; done
	awk -v a=$n -v c=$((c1 - c0)) -v p=$((p1 - p0)) -v t=$((t1 - t0)) -v o=$((o1 - o0)) -v r=$rss -v k=$tracked \
		'BEGIN {printf "%2d armed %3.0fs  %6.0f connections/s, %6d tracked  ptop %5.2f%%  programs %5.2f%%  total %5.2f%% of a core  peak RSS %d MiB\n", a, t/1e9, o*1e9/t, k, 100*c/t, 100*p/t, 100*(c+p)/t, r/1024}'
	if [ $arm = armed ]; then # how far each trigger's next look is
		"$CLI" "unix://$D/s.sock" list | tr -d ' \n' | grep -oE '"intervalNs":"[0-9]*"' | tr -dc '0-9\n' | sort -n |
			awk '{v[NR] = $1 / 1e9} END {printf "         %d triggers, the next look %.1f to %.1fs after the last\n", NR, v[1], v[NR]}'
	fi
	grep -E "watching" "$D/err" | sed 's/^\[ptop\] node: /         /' || true
	stop
}
echo "## the default budget"
run none "$LONG"; run armed "$LONG"
echo "## a budget that sheds nothing"
for a in none armed armed none none armed; do run $a "$SHORT" --node-max-cpu 1000 --node-max-memory 1024; done
