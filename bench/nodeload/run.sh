#!/bin/bash
# What node mode costs the machine (#214). As root:
#
#   sudo bench/nodeload/run.sh <ptop> <probecost> [load...]
#
# ptop is a -tags=ebpf build; probecost is bench/probecost, built. Five rounds
# of each load of nodeload.c (exec and conn, or those named), each with and without `ptop --node`, in
# alternating order: the CPU time an operation takes, its rate, the programs'
# own run time (probecost), and ptop's CPU and memory. NODE_FLAGS go to ptop: a
# load of calls alone is over the default budget, and would be shed. The loads that write do it
# under TMPDIR, which must be on a disk.
set -eu
LOADS=${*:3}; LOADS=${LOADS:-exec conn}
PTOP=$(realpath "$1") PROBECOST=$(realpath "$2") HERE=$(dirname "$(realpath "$0")")
D=$(mktemp -d)
trap 'kill $(jobs -p) 2>/dev/null || true; rm -rf "$D"' EXIT
cc -O2 -static -o "$D/nodeload" "$HERE/nodeload.c"
cd "$D"
oncpu() { cat /proc/$1/task/*/schedstat | awk '{s += $1} END {print s + 0}'; }
declare -A N=([exec]=30000 [conn]=400000 [send]=1000000 [fail]=30000 [refused]=400000 [signal]=2000000 [rename]=3000000 [call]=20000000 [callfail]=20000000 [fd]=8000000 [dirty]=5000000 [files]=300000 [write]=60000000 [open]=10000000)
printf '%-8s %-3s %-7s %9s %9s %12s %10s\n' load "" arm "cpu ns/op" ops/s "ptop % core" "ptop RSS"
for load in $LOADS; do
	for round in 1 2 3 4 5; do
		arms="none node"
		[ $((round % 2)) = 0 ] && arms="node none"
		for arm in $arms; do
			pct="" rss=""
			if [ $arm = node ]; then
				"$PTOP" --node ${NODE_FLAGS:-} --serve "unix://$D/s.sock" 2>"$D/err" &
				P=$!
				for _ in $(seq 100); do grep -q "serving dumps" "$D/err" && break; sleep 0.1; done
				sleep 0.5
				if [ $round = 1 ]; then (sleep 0.5; "$PROBECOST" -window 2s >"$D/pc.$load" 2>/dev/null) & PC=$!; fi
				c0=$(oncpu $P)
			fi
			t0=$(date +%s%N)
			read -r cpu _ rate < <("$D/nodeload" $load "${N[$load]}")
			t1=$(date +%s%N)
			if [ $arm = node ]; then
				pct=$(awk -v c=$(($(oncpu $P) - c0)) -v t=$((t1 - t0)) 'BEGIN {printf "%.1f%%", 100 * c / t}')
				rss=$(awk '/^VmRSS/ {printf "%d MiB", $2 / 1024}' /proc/$P/status)
				if [ $round = 1 ]; then wait $PC; fi
				kill -INT $P; wait $P || true
			fi
			printf '%-8s r%-2s %-7s %9s %9s %12s %10s\n' $load $round $arm "$cpu" "$rate" "$pct" "$rss"
		done
	done
done
for load in $LOADS; do echo; echo "programs, under $load:"; grep -E '^(PROG|prog|handle_node)' "$D/pc.$load" || cat "$D/pc.$load"; done
