#!/bin/bash
# What node mode's DNS lane costs (#237). As root:
#
#   sudo bench/nodeload/dns.sh <ptop> <ptop without the lane> <probecost>
#
# The load is bench/dnshook/hookload.c, on a CPU of its own: a query and its
# answer, a datagram that is not DNS, TCP, and a call that is neither. Its
# queries are far past the 1,000 a second that are all followed. Then 500 a
# second, which are, for ptop's CPU and the programs' own time: of names that
# exist, and of as many names that do not, each asked once.
set -eu
HERE=$(dirname "$(realpath "$0")") IP=127.0.0.98 ROUNDS=${ROUNDS:-4}
declare -A BIN=([lane]=$(realpath "$1") [without]=$(realpath "$2")); PROBECOST=$(realpath "$3")
D=$(mktemp -d)
trap 'kill $(jobs -p) 2>/dev/null || true; rm -rf "${D:?}"' EXIT
cc -O2 -o "$D/load" "$HERE/../dnshook/hookload.c"
taskset -c 1 python3 "$HERE/../dnsload/responder.py" $IP &
python3 -c '
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((sys.argv[1], 53))
while True:
    q, a = s.recvfrom(512); s.sendto(q[:2] + b"\x81\x80" + q[4:], a)' 127.0.0.99 &
for _ in $(seq 50); do ss -Hlun "src $IP:53" | grep -q . && break; sleep 0.1; done
oncpu() { cat /proc/$1/task/*/schedstat | awk '{s += $1} END {print s + 0}'; }
start() {
	"${BIN[$1]}" --node --node-max-cpu 100 --serve "unix://$D/s.sock" 2>"$D/err" &
	P=$!
	for _ in $(seq 100); do grep -q "serving dumps" "$D/err" && break; sleep 0.1; done
}
stop() { kill -INT $P; wait $P || true; }
printf '%5s %-8s %8s %8s %8s %10s %8s\n' round arm "dns ns" "udp ns" "tcp ns" "1MiB ns" getppid
ARMS=(none without lane)
for ((r = 0; r < ROUNDS; r++)); do
	for i in 0 1 2; do
		arm=${ARMS[$(((i + r) % 3))]}
		[ $arm = none ] || start $arm
		read -r a b c d e < <(echo g | taskset -c 0 "$D/load" $IP | tail -1)
		[ $arm = none ] || stop
		printf '%5s %-8s %8s %8s %8s %10s %8s\n' r$((r + 1)) $arm "$a" "$b" "$c" "$d" "$e"
	done
done
echo
for at in "without $IP" "lane 127.0.0.99" "lane $IP"; do
	arm=${at% *} to=${at#* }
	start $arm
	sleep 1
	c0=$(oncpu $P) t0=$(date +%s%N)
	[ $arm = without ] || "$PROBECOST" -window 5s >"$D/pc" 2>/dev/null &
	python3 - $to <<'PY'
import socket, sys, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.connect((sys.argv[1], 53))
t = time.monotonic()
for i in range(3500):
    n = b"n%05d" % i
    s.send(i.to_bytes(2, "big") + b"\1\0\0\1\0\0\0\0\0\0\6" + n + b"\4test\0\0\1\0\1"); s.recv(512)
    t += 0.002; time.sleep(max(0, t - time.monotonic()))
PY
	c1=$(oncpu $P) t1=$(date +%s%N)
	[ $to = $IP ] && what="none exists" || what="all exist"
	[ $arm = lane ] || what="no lane"
	awk -v a="$what" -v c=$((c1 - c0)) -v t=$((t1 - t0)) 'BEGIN {printf "500 queries a second, %-12s ptop %.2f%% of a core\n", a, 100 * c / t}'
	awk '/^VmRSS/ {printf "  resident %d MiB\n", $2 / 1024}' /proc/$P/status
	stop
done
echo; grep -E 'PROG|prog|node_dns' "$D/pc" || cat "$D/pc"
