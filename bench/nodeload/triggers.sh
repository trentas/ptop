#!/bin/bash
# What armed triggers cost (#235). As root:
#
#   sudo bench/nodeload/triggers.sh <ptop> <trigcli> [rounds]
#
# ptop is a -tags=ebpf build; trigcli is bench/trigcli, built. The same number
# of failures goes through `ptop --node` with 16 triggers armed and with none,
# in alternating order. The triggers are for the cgroup the load runs in, and
# for what it never does, so that each event is held against every one of them.
# The CPU budget is out of the way: what it sheds would cost nothing.
set -eu
PTOP=$(realpath "$1") CLI=$(realpath "$2") ROUNDS=${3:-4} HERE=$(dirname "$(realpath "$0")")
D=$(mktemp -d)
P=""
trap '[ -z "$P" ] || kill -INT $P 2>/dev/null; wait; rm -rf "$D"' EXIT
cc -O2 -static -o "$D/nodeload" "$HERE/nodeload.c"
oncpu() { cat /proc/$1/task/*/schedstat | awk '{s += $1} END {print s + 0}'; }
declare -A N=([fail]=20000 [refused]=300000 [signal]=2000000)
CG=$(stat -c %i "/sys/fs/cgroup$(sed -n 's/^0:://p' /proc/self/cgroup)")
printf '%-8s %-3s %8s %14s %12s\n' load "" triggers "ptop ns/op" "ptop % core"
for load in fail refused signal; do
	for round in $(seq "$ROUNDS"); do
		arms="0 16"
		[ $((round % 2)) = 0 ] && arms="16 0"
		for n in $arms; do
			"$PTOP" --node --node-max-cpu 1000 --serve "unix://$D/s.sock" 2>"$D/err" &
			P=$!
			for _ in $(seq 100); do grep -q "serving dumps" "$D/err" && break; sleep 0.1; done
			if [ "$n" != 0 ]; then
				"$CLI" "unix://$D/s.sock" arm 4 '{"kind":"NODE_TRIGGER_KIND_EXIT","exitCause":"NODE_EXIT_CAUSE_SIGNAL","signal":"SIGXFSZ","cgroupId":"'$CG'","ttlSeconds":600}' >"$D/arm"
				"$CLI" "unix://$D/s.sock" arm 4 '{"kind":"NODE_TRIGGER_KIND_SIGNAL_RECEIVED","signal":"SIGXFSZ","cgroupId":"'$CG'","ttlSeconds":600}' >>"$D/arm"
				"$CLI" "unix://$D/s.sock" arm 8 '{"kind":"NODE_TRIGGER_KIND_CONNECT_FAILURE","connectFailure":"NODE_CONNECT_FAILURE_KIND_TIMEOUT","cgroupId":"'$CG'","ttlSeconds":600}' >>"$D/arm"
				[ "$(grep -c '^trigger_id' "$D/arm")" = 16 ] || { cat "$D/arm"; exit 1; }
			fi
			sleep 0.5
			c0=$(oncpu $P) t0=$(date +%s%N)
			"$D/nodeload" $load "${N[$load]}" >/dev/null
			sleep 0.3 # the reader's last poll
			c1=$(oncpu $P) t1=$(date +%s%N)
			awk -v l=$load -v r=$round -v a=$n -v c=$((c1 - c0)) -v t=$((t1 - t0)) -v n="${N[$load]}" \
				'BEGIN {printf "%-8s r%-2s %8d %14.0f %11.1f%%\n", l, r, a, c / n, 100 * c / t}'
			kill -INT $P; wait $P || true; P=""
		done
	done
done
