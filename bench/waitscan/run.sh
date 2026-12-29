#!/bin/bash
# What a blocked_wait trigger's look costs, by the size of the workload:
#   go build -tags=ebpf -o waitscan ./bench/waitscan
#   sudo bench/waitscan/run.sh ./waitscan [looks]
set -eu
SCAN=$(realpath "$1") LOOKS=${2:-100}
SRC=$(dirname "$(realpath "$0")")/../../cmd/ebpfselftest/testdata/nodewaits.c
DIR=$(mktemp -d); trap 'kill $(jobs -p) 2>/dev/null || true; rm -rf "$DIR"' EXIT
for n in 3 100 2000; do cc -O1 -pthread -fno-omit-frame-pointer -DN_LOCKERS=$n -o "$DIR/lock$n" "$SRC"; done
printf '%-34s %5s %7s %9s %9s %9s %7s   %s\n' workload procs threads "ms/look" p90 first "+MiB" "the last look"
row() { # name, copies, program, argument
	local pids=()
	for _ in $(seq "$2"); do
		"$DIR/$3" "$4" </dev/null >/dev/null &
		pids+=($!)
	done
	sleep 1.5
	"$SCAN" "$1" "$LOOKS" "${pids[@]}"
	kill "${pids[@]}"
	wait 2>/dev/null || true
}
row "an idle program" 1 lock3 idle
row "a few threads behind a lock" 1 lock3 lock
row "a hundred" 1 lock100 lock
row "two thousand" 1 lock2000 lock
row "50 idle programs" 50 lock3 idle
row "256 idle programs, the most read" 256 lock3 idle
