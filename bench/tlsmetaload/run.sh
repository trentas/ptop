#!/bin/bash
# What the tlsmeta probe costs (#215): a TLS handshake, a write and read on a TCP
# connection that is not TLS, a connection with one of each, and a syscall it
# does not match, each on the target's own CPU clock. Then the probe beside
# syscalls, io and futex, which are on raw_syscalls already and in the default
# set. And what ptop pays. As root:
#
#   sudo env PATH="$PATH" bench/tlsmetaload/run.sh <ptop>
#   sudo env PATH="$PATH" ARMS="none tlsmeta tlsmeta+verify" ROUNDS=12 PAIRS=3000 bench/tlsmetaload/run.sh <ptop>
#
# The second is what tlsverify adds to a handshake.
#
# The target and its TLS server have a CPU each. Arms rotate within a round.
set -eu
PTOP=$(realpath "$1") ROUNDS=${ROUNDS:-4}
HERE=$(dirname "$(realpath "$0")")
D=$(mktemp -d)
trap 'rm -rf "$D"' EXIT
cc -O2 -o "$D/load" "$HERE/tlsmetaload.c" -lssl -lcrypto
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout "$D/key" -out "$D/cert" -subj /CN=bench -days 2 2>/dev/null
ALL=cpu,cpuprof,dns,fd,gopause,heap,jvmpause,lifecycle,memory,modules,network,offcpu,security,signals,threads,waits
declare -A OFF=([none]="" [tlsmeta]="$ALL,tlsverify,syscalls,io,futex" [three]="$ALL,tlsverify,tlsmeta" [three+tlsmeta]="$ALL,tlsverify" [tlsmeta+verify]="$ALL,syscalls,io,futex")
read -ra NAMES <<<"${ARMS:-none tlsmeta three three+tlsmeta}"
N=${#NAMES[@]}
printf '%5s %-14s %13s %14s %15s %11s %12s\n' round arm "handshake ns" "write+read ns" "connection ns" "getppid ns" "ptop cpu ms"
for ((round = 0; round < ROUNDS; round++)); do
	for ((i = 0; i < N; i++)); do
		name=${NAMES[$(((i + round) % N))]}
		rm -f "$D/in" "$D/out"; mkfifo "$D/in" "$D/out"
		taskset -c 0 "$D/load" "$D/cert" "$D/key" "${HANDSHAKES:-3000}" "${PAIRS:-300000}" <"$D/in" >"$D/out" &
		LOAD=$!
		exec 7>"$D/in" 8<"$D/out"
		read -r _ <&8
		taskset -pc 1 "$(pgrep -P $LOAD)" >/dev/null
		P=""
		if [ "$name" != none ]; then
			taskset -c 2,3 "$PTOP" --pid $LOAD --serve "unix://$D/s.sock" --disable "${OFF[$name]}" 2>"$D/err" >/dev/null &
			P=$!
			for _ in $(seq 100); do grep -q probes: "$D/err" && break; sleep 0.1; done
			sleep 0.5
			c0=$(awk '{print $14+$15}' /proc/$P/stat)
		fi
		echo g >&7
		read -r h w c n <&8
		cpu=-
		if [ -n "$P" ]; then
			cpu=$((($(awk '{print $14+$15}' /proc/$P/stat) - c0) * 10))
			kill -INT $P; wait $P || true
		fi
		exec 7>&- 8<&-
		wait $LOAD
		printf '%5s %-14s %13s %14s %15s %11s %12s\n' r$((round + 1)) "$name" "$h" "$w" "$c" "$n" "$cpu"
	done
done
