#!/bin/bash
# What finding an SSL's socket in its syscalls costs (#297), and counting a
# write at its return. As root:
#
#   sudo env PATH="$PATH" bench/tlsload/fd.sh <ptop-main> <ptop-branch>
#
# Both ptops run --tls-classify on tlsload.c, whose connection is older than
# the attach: main has no destination for it, the branch looks for its socket at
# every call. Three rounds in rotated order. Beside each arm, once the load
# is done, syscalls.c times two syscalls of a process that is not the target.
# Then the same two beside syscalls, io and futex, which are on raw_syscalls
# already and in the default set, with the branch's tls probe and without.
# SECTIONS=host runs that second part alone.
set -eu
MAIN=$(realpath "$1") BRANCH=$(realpath "$2")
HERE=$(dirname "$(realpath "$0")")
D=$(mktemp -d)
trap 'kill $SINK 2>/dev/null; rm -rf "$D"' EXIT
cc -O2 -o "$D/tlsload" "$HERE/tlsload.c" -lssl -lcrypto
cc -O2 -o "$D/syscalls" "$HERE/syscalls.c"
(cd "$HERE/sink" && go build -o "$D/sink" .)
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
	-keyout "$D/key.pem" -out "$D/cert.pem" -days 1 -subj /CN=bench 2>/dev/null
ADDR=127.0.0.1:44340
"$D/sink" $ADDR "$D/cert.pem" "$D/key.pem" &
SINK=$!
sleep 0.5
OTHERS=cpu,cpuprof,fd,futex,gopause,heap,io,jvmpause,lifecycle,memory,network,offcpu,security,signals,syscalls,threads,waits
NAMES=(none main branch)
SECTIONS=${SECTIONS:-call,host}
if [[ $SECTIONS == *call* ]]; then
printf '%5s %5s %-7s %11s %9s %11s %9s\n' size round arm "cpu ns/call" calls/s "getppid ns" "write ns"
for spec in 64:500000 4096:150000; do
	size=${spec%:*} calls=${spec#*:}
	for round in 0 1 2; do
		for i in 0 1 2; do
			name=${NAMES[$(((i + round) % 3))]}
			rm -f "$D/in" "$D/out"
			mkfifo "$D/in" "$D/out"
			"$D/tlsload" $ADDR "$calls" "$size" <"$D/in" >"$D/out" &
			LOAD=$!
			exec 7>"$D/in" 8<"$D/out"
			read -r _ <&8
			PTOP=""
			if [ "$name" != none ]; then
				bin=$MAIN
				[ "$name" = branch ] && bin=$BRANCH
				"$bin" --pid $LOAD --serve "unix://$D/s.sock" --disable $OTHERS --tls-classify 2>"$D/ptop.err" >/dev/null &
				PTOP=$!
				for _ in $(seq 100); do grep -q probes: "$D/ptop.err" && break; sleep 0.1; done
				grep -q "probes: 1 active" "$D/ptop.err" || { cat "$D/ptop.err" >&2; exit 1; }
				sleep 0.5
			fi
			printf g >&7
			read -r _ cpu _ rate <&8
			read -r _ g _ w < <("$D/syscalls")
			if [ -n "$PTOP" ]; then kill -INT $PTOP; wait $PTOP || true; fi
			exec 7>&- 8<&-
			wait $LOAD
			printf '%5s %5s %-7s %11s %9s %11s %9s\n' "$size" r$((round + 1)) "$name" "$cpu" "$rate" "$g" "$w"
		done
	done
done
fi

[[ $SECTIONS == *host* ]] || exit 0
echo
rm -f "$D/in" "$D/out"
mkfifo "$D/in" "$D/out"
"$D/tlsload" $ADDR 1 64 <"$D/in" >"$D/out" &
LOAD=$!
exec 7>"$D/in" 8<"$D/out"
read -r _ <&8
REST=cpu,cpuprof,fd,gopause,heap,jvmpause,lifecycle,memory,network,offcpu,security,signals,threads,waits
printf '%5s %-24s %11s %9s\n' round arm "getppid ns" "write ns"
for round in 1 2 3 4 5; do
	order="with without"
	[ $((round % 2)) = 0 ] && order="without with"
	for arm in $order; do
		tls=""
		[ $arm = with ] && tls=--tls-classify
		"$BRANCH" --pid $LOAD --serve "unix://$D/s.sock" --disable $REST $tls 2>"$D/ptop.err" >/dev/null &
		PTOP=$!
		for _ in $(seq 100); do grep -q probes: "$D/ptop.err" && break; sleep 0.1; done
		sleep 0.5
		read -r _ g _ w < <("$D/syscalls")
		kill -INT $PTOP; wait $PTOP || true
		printf '%5s %-24s %11s %9s\n' r$round "3 probes, $arm tls" "$g" "$w"
	done
done
printf g >&7
read -r _ <&8
exec 7>&- 8<&-
wait $LOAD
