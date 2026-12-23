#!/bin/bash
# What --tls-classify costs the target, and how much it can read (#216).
# bench/results/2026-12-23-aarch64-tls-classify-cost.txt is its output. As
# root:
#
#   sudo env PATH="$PATH" bench/tlsload/run.sh <ptop-main> <ptop-branch> <probecost>
#
# Each ptop is a -tags=ebpf build; probecost is bench/probecost, built. The
# script builds the workload (tlsload.c, needs libssl-dev) and the sink in a
# scratch directory, and reads the reports with jq.
#
# 1. The cost: for each size, three rounds of four arms in rotated order (no
#    probe, main --tls, main --tls-bytes 4096, branch --tls-classify). Each
#    run reports the target's CPU per call, its rate, the write program's run
#    time (probecost) and ptop's CPU over the calls (its threads' schedstat).
# 2. The capacity: a --for window per size, 30s, long enough for the calls on
#    a busy host; every call planted must be classified or counted lost.
#
# SECTIONS=capacity runs the second alone.
set -eu
SECTIONS=${SECTIONS:-cost,capacity}
MAIN=$(realpath "$1") BRANCH=$(realpath "$2") PROBECOST=$(realpath "$3")
HERE=$(dirname "$(realpath "$0")")
D=$(mktemp -d)
trap 'kill $SINK 2>/dev/null; rm -rf "$D"' EXIT
cc -O2 -o "$D/tlsload" "$HERE/tlsload.c" -lssl -lcrypto
(cd "$HERE/sink" && go build -o "$D/sink" .)
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
	-keyout "$D/key.pem" -out "$D/cert.pem" -days 1 -subj /CN=bench 2>/dev/null
ADDR=127.0.0.1:44340
"$D/sink" $ADDR "$D/cert.pem" "$D/key.pem" &
SINK=$!
sleep 0.5
OTHERS=cpu,cpuprof,fd,futex,gopause,heap,io,jvmpause,lifecycle,memory,network,offcpu,security,signals,syscalls,threads,waits

oncpu() { # a process's on-CPU nanoseconds, summed over its threads
	cat /proc/$1/task/*/schedstat 2>/dev/null | awk '{s += $1} END {print s + 0}'
}

# start_load <calls> <size>: the workload, its stdin a fifo on fd 7 and its
# stdout read on fd 8, once it said ready.
start_load() {
	rm -f "$D/in" "$D/out"
	mkfifo "$D/in" "$D/out"
	"$D/tlsload" $ADDR "$1" "$2" <"$D/in" >"$D/out" &
	LOAD=$!
	exec 7>"$D/in" 8<"$D/out"
	read -r ready <&8
	[ "$ready" = ready ]
}
stop_load() { exec 7>&- 8<&-; wait $LOAD; }

# wait_for <file> <text>: until a line of the file holds the text, 30s at most.
wait_for() {
	for _ in $(seq 300); do grep -q "$2" "$1" && return; sleep 0.1; done
	echo "no \"$2\" in $1" >&2; cat "$1" >&2; exit 1
}

declare -A ARMS=(
	[none]=""
	[main --tls]="$MAIN --tls"
	[main --tls-bytes 4096]="$MAIN --tls --tls-bytes 4096"
	[branch --tls-classify]="$BRANCH --tls-classify"
)
NAMES=("none" "main --tls" "main --tls-bytes 4096" "branch --tls-classify")
declare -A CALLS=([4096]=350000 [64]=1300000)

[[ $SECTIONS == *cost* ]] && printf '%5s %5s %-24s %11s %9s %11s %11s\n' size round arm "cpu ns/call" calls/s "prog ns/run" "ptop % core"
for size in 4096 64; do
	[[ $SECTIONS == *cost* ]] || break
	for round in 0 1 2; do
		for i in 0 1 2 3; do
			name=${NAMES[$(((i + round) % 4))]}
			start_load "${CALLS[$size]}" $size
			PTOP="" prog="" pct=""
			if [ -n "${ARMS[$name]}" ]; then
				set -- ${ARMS[$name]}
				bin=$1
				shift
				"$bin" --pid $LOAD --serve "unix://$D/s.sock" --disable $OTHERS "$@" \
					2>"$D/ptop.err" >/dev/null &
				PTOP=$!
				wait_for "$D/ptop.err" "probes:"
				sleep 1.5
			fi
			c0=0
			[ -n "$PTOP" ] && c0=$(oncpu $PTOP)
			t0=$(date +%s%N)
			printf g >&7
			if [ -n "$PTOP" ]; then
				(sleep 0.5; "$PROBECOST" -window 3s 2>/dev/null >"$D/pc.out") &
				PC=$!
			fi
			read -r _ cpu _ rate <&8
			t1=$(date +%s%N)
			if [ -n "$PTOP" ]; then
				c1=$(oncpu $PTOP)
				wait $PC
				prog=$(awk '$1 ~ /^uprobe_ssl_wri/ {print $4}' "$D/pc.out")
				pct=$(awk -v c=$((c1 - c0)) -v t=$((t1 - t0)) 'BEGIN {printf "%.1f%%", 100 * c / t}')
				kill -INT $PTOP
				wait $PTOP || true
			fi
			stop_load
			printf '%5s %5s %-24s %11s %9s %11s %11s\n' $size r$((round + 1)) "$name" "$cpu" "$rate" "$prog" "$pct"
		done
	done
done

[[ $SECTIONS == *capacity* ]] || exit 0
echo
for spec in 4096:400000 1024:1000000 64:1500000; do
	size=${spec%:*} calls=${spec#*:}
	start_load $calls $size
	"$BRANCH" --pid $LOAD --for 30s --probes tls --tls-classify 2>"$D/ptop.err" >"$D/report.json" &
	PTOP=$!
	wait_for "$D/ptop.err" capturing
	sleep 1.5
	printf g >&7
	read -r _ _ _ rate <&8
	wait $PTOP || true
	stop_load
	jq -r --argjson n $calls --arg size $size --arg rate "$rate" '.tlsClassify |
		([.destinations[].calls | tonumber] | add // 0) as $seen |
		((.lostWriteCalls // "0") | tonumber) as $lost |
		"size \($size): \($rate) calls/s, \($n) planted: \($seen) classified + \($lost) lost = \($seen + $lost) (\($lost * 1000 / $n | round / 10)% lost)"' "$D/report.json"
done
