#!/bin/bash
# What the dns probe costs (#237): a query, a write and read on a socket that is
# not DNS, and a syscall it does not match, each on the target's own CPU clock.
# Then the probe beside syscalls, io and futex, which are on raw_syscalls
# already and in the default set. And what ptop pays. As root:
#
#   sudo env PATH="$PATH" bench/dnsload/run.sh <ptop>
#
# ANSWERS=n has each query answered with n A records, which the probe copies
# (#217). ARMS picks some of none, dns, three and three+dns.
#
# The target and its resolver have a CPU each. Arms rotate within a round. The kernel's own count of the programs' run time
# is `make probe-cost`'s.
set -eu
PTOP=$(realpath "$1") ROUNDS=${ROUNDS:-4}
HERE=$(dirname "$(realpath "$0")")
IP=127.0.0.98
D=$(mktemp -d)
trap 'kill $RESP 2>/dev/null; rm -rf "$D"' EXIT
cc -O2 -o "$D/dnsload" "$HERE/dnsload.c"
taskset -c 1 python3 "$HERE/responder.py" $IP &
RESP=$!
for _ in $(seq 50); do ss -Hlun "src $IP:53" | grep -q . && break; sleep 0.1; done
ALL=cpu,cpuprof,fd,gopause,heap,jvmpause,lifecycle,memory,modules,network,offcpu,security,signals,threads,waits
declare -A OFF=([none]="" [dns]="$ALL,syscalls,io,futex" [three]="$ALL,dns" [three+dns]="$ALL")
NAMES=(${ARMS:-none dns three three+dns})
printf '%5s %-10s %10s %14s %11s %14s\n' round arm "query ns" "write+read ns" "getppid ns" "ptop cpu ms"
for ((round = 0; round < ROUNDS; round++)); do
	for i in "${!NAMES[@]}"; do
		name=${NAMES[$(((i + round) % ${#NAMES[@]}))]}
		rm -f "$D/in" "$D/out"; mkfifo "$D/in" "$D/out"
		taskset -c 0 "$D/dnsload" $IP 45000 900000 <"$D/in" >"$D/out" &
		LOAD=$!
		exec 7>"$D/in" 8<"$D/out"
		read -r _ <&8
		P=""
		if [ "$name" != none ]; then
			"$PTOP" --pid $LOAD --serve "unix://$D/s.sock" --disable "${OFF[$name]}" 2>"$D/err" >/dev/null &
			P=$!
			for _ in $(seq 100); do grep -q probes: "$D/err" && break; sleep 0.1; done
			sleep 0.5
			c0=$(awk '{print $14+$15}' /proc/$P/stat)
		fi
		echo g >&7
		read -r q w n <&8
		cpu=-
		if [ -n "$P" ]; then
			cpu=$((($(awk '{print $14+$15}' /proc/$P/stat) - c0) * 10))
			kill -INT $P; wait $P || true
		fi
		exec 7>&- 8<&-
		wait $LOAD
		printf '%5s %-10s %10s %14s %11s %14s\n' r$((round + 1)) "$name" "$q" "$w" "$n" "$cpu"
	done
done
