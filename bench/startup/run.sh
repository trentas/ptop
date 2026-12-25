#!/bin/bash
# What the startup probe costs while a start's window is open (#243): each of
# its programs a run, and the round trips of two processes on one CPU.
#
#   sudo bench/startup/run.sh bin/ptop
set -eu
PTOP=$(realpath "${1:?the ptop binary}")
D=$(mktemp -d); trap 'rm -rf "$D"; sysctl -qw kernel.bpf_stats_enabled=0' EXIT
gcc -O2 -o "$D/pp" "$(dirname "$0")/pingpong.c"

programs() { # label
	bpftool prog show -j | python3 -c "
import json,sys
for p in json.load(sys.stdin):
    if p.get('name','').startswith('startup_') and p.get('run_cnt',0) > 1000:
        print('$1', p['name'], p['run_cnt'], round(p['run_time_ns']/p['run_cnt'],1), 'ns')"
}
inside() { # label probes
	"$PTOP" --report "$D/r.json" --probes "$2" -- "$D/pp" 4 2 >"$D/o" 2>/dev/null </dev/null &
	sleep 4; programs "$1"; wait; echo "$1 round trips/s $(cat "$D/o")"
}
sysctl -qw kernel.bpf_stats_enabled=1
for _ in 1 2 3; do inside "in the tree" startup,cpu; done
for _ in 1 2; do
	"$PTOP" --report "$D/r.json" --probes startup,cpu -- sleep 6 >/dev/null 2>&1 </dev/null &
	sleep 3; "$D/pp" 3 2 >/dev/null & sleep 2.5; programs "outside it"; wait
done
sysctl -qw kernel.bpf_stats_enabled=0
for _ in 1 2 3; do inside "cpu" cpu; inside "cpu+startup" startup,cpu; done
