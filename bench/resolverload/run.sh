#!/bin/bash
# What the resolver probe costs (#217): resolverload alone, then with ptop
# watching it, by turns. Needs root and a built bin/ptop. About a minute.
#
#   sudo bench/resolverload/run.sh [rounds]
set -eu
cd "$(dirname "$0")/../.."
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
OTHERS=cpu,cpuprof,dns,fd,futex,gopause,heap,io,jvmpause,lifecycle,memory,modules,network,offcpu,security,signals,syscalls,threads,waits
cc -O2 -o "$T/load" bench/resolverload/resolverload.c
for i in $(seq 40); do echo "127.0.1.$i many.bench"; done > "$T/hosts"
echo "127.0.0.1 one.bench" >> "$T/hosts"
echo "hosts: files" > "$T/nss"
for round in $(seq "${1:-4}"); do
	for name in one.bench many.bench; do
		for arm in off on; do
			unshare -m sh -c "mount --bind $T/hosts /etc/hosts && mount --bind $T/nss /etc/nsswitch.conf && exec taskset -c 0 $T/load $name 5" > "$T/out" &
			pid=$! # each of them execs the next
			sleep 0.7
			cpu=-
			if [ $arm = on ]; then
				taskset -c 1-3 bin/ptop --pid "$pid" --serve "unix://$T/s" --disable $OTHERS > /dev/null 2>&1 & p=$!
				sleep 1.8
				a=$(awk '{print $14+$15}' /proc/$p/stat); sleep 2; b=$(awk '{print $14+$15}' /proc/$p/stat)
				cpu="$(((b - a) / 2))%"
			fi
			wait "$pid"
			[ $arm = on ] && { kill -INT $p; wait $p 2>/dev/null || true; }
			# the halves in the middle, attached or not
			echo "round $round $name $arm: $(sed -n '5,9p' "$T/out" | awk '{print $2, $1*2}' | sort -n | sed -n 3p | awk '{print $1" ns a call, "$2" a second"}'), ptop $cpu of a core"
		done
	done
done
