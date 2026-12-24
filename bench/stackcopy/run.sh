#!/bin/bash
# What the sampled stack copies cost the target and ptop (#221).
# bench/results/2026-12-24-aarch64-lane-stack-copy-cost.txt is its output. As
# root:
#
#   sudo env PATH="$PATH" bench/stackcopy/run.sh <ptop-main> <ptop-branch>
#
# Each ptop is a -tags=ebpf build. Rounds of three arms in rotated order (no
# probe, main, branch), at two paces: 100 events a second in each lane, where
# every one is copied, and flat out, where the copies are a sample. The target
# (target.c) reports the median CPU time of a call in each lane; ptop's CPU is
# its threads' schedstat.
set -eu
MAIN=$(realpath "$1") BRANCH=$(realpath "$2")
HERE=$(dirname "$(realpath "$0")")
ROUNDS=${ROUNDS:-3}
D=$(mktemp -d)
TARGET="" PTOP=""
trap 'kill $TARGET $PTOP 2>/dev/null || true; rm -rf "$D"' EXIT
cc -O2 -fomit-frame-pointer -fno-builtin -pthread -o "$D/target" "$HERE/target.c"
OTHERS=cpu,cpuprof,fd,gopause,io,jvmpause,lifecycle,memory,network,signals,syscalls,threads,waits
declare -A ARMS=([none]="" [main]="$MAIN" [branch]="$BRANCH")
NAMES=(none main branch)

oncpu() { cat /proc/$1/task/*/schedstat 2>/dev/null | awk '{s += $1} END {print s + 0}'; }

printf '%-9s %5s %-7s %16s %16s %16s %16s %8s\n' pace round arm "heap ns (ev/s)" "offcpu ns" "futex ns" "security ns" "ptop"
for pause in 10000 0; do
	[ $pause = 0 ] && pace="flat out" || pace="100/s"
	for round in $(seq "$ROUNDS"); do
		for i in 0 1 2; do
			arm=${NAMES[$(((i + round) % 3))]}
			rm -f "$D/in" "$D/out"
			mkfifo "$D/in" "$D/out"
			"$D/target" $pause <"$D/in" >"$D/out" &
			TARGET=$!
			exec 7>"$D/in" 8<"$D/out"
			read -r _ <&8
			PTOP=""
			if [ -n "${ARMS[$arm]}" ]; then
				"${ARMS[$arm]}" --pid $TARGET --serve "unix://$D/s.sock" --disable $OTHERS 2>"$D/err" >/dev/null &
				PTOP=$!
				for _ in $(seq 300); do grep -q "probes:" "$D/err" && break; sleep 0.1; done
				sleep 1
			fi
			echo >&7; read -r _ <&8
			c0=0; [ -n "$PTOP" ] && c0=$(oncpu $PTOP)
			t0=$(date +%s%N)
			sleep 2.5
			c1=0; [ -n "$PTOP" ] && c1=$(oncpu $PTOP)
			t1=$(date +%s%N)
			echo >&7; read -r e0 n0 e1 n1 e2 n2 e3 n3 <&8
			awk -v p="$pace" -v r=r$round -v a=$arm -v c=$((c1 - c0)) -v t=$((t1 - t0)) \
				-v v="$e0 $n0 $e1 $n1 $e2 $n2 $e3 $n3" 'BEGIN {
				split(v, x, " ")
				printf "%-9s %5s %-7s", p, r, a
				for (i = 1; i <= 7; i += 2) printf " %6d (%7d)", x[i + 1], x[i] * 1e9 / t
				printf " %7s\n", a == "none" ? "" : sprintf("%.1f%%", 100 * c / t)
			}'
			if [ -n "$PTOP" ]; then kill -INT $PTOP; wait $PTOP || true; PTOP=""; fi
			exec 7>&- 8<&-
			kill $TARGET 2>/dev/null || true
			wait $TARGET 2>/dev/null || true
			TARGET=""
		done
	done
done
