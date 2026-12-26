#!/bin/bash
# Runs the #218 matrix on this kernel. As root, on a filesystem that honours
# file capabilities (not nosuid):
#
#   make uprobe-multi && sudo bench/uprobemulti/run.sh bin/uprobemulti [calls per round]
#
# The directory holds the built `uprobemulti` and `target`. For each
# capability set, the targets start as root, two of each kind (the target and
# its twin), and the measuring binary gets the set as file capabilities and
# runs as the user who ran sudo ($RUN_UID, else 1000). setpriv drops root's
# capabilities, and `timeout` is a plain binary between it and the measuring
# one: exec'd straight from a parent that already holds the capabilities, the
# binary gains none, stays dumpable, and does not meet the reads a real
# deployment meets (docs/design/security.md, "Five capabilities, not two").
set -eu
D=$(realpath "$1")
N=${2:-100000}
RUN_UID=${RUN_UID:-${SUDO_UID:-1000}}
RUN_GID=${RUN_GID:-${SUDO_GID:-$RUN_UID}}
cd "$D"

declare -A CAPS=(
	[A]=cap_bpf,cap_perfmon,cap_sys_ptrace,cap_dac_read_search,cap_sys_admin+ep
	[B]=cap_bpf,cap_perfmon,cap_sys_ptrace,cap_dac_read_search+ep
)
for set in A B; do
	rm -f go.* done.* .done.* stop
	cp uprobemulti "tool-$set"
	setcap "${CAPS[$set]}" "tool-$set"
	pids=()
	for kind in libc ssl usdt; do
		./target "$kind" "$D" "$N" & a=$!
		./target "$kind" "$D" "$N" & b=$!
		pids+=("-$kind" "$a,$b")
	done
	./uprobemulti target-go "$D" "$N" & a=$!
	./uprobemulti target-go "$D" "$N" & b=$!
	pids+=(-go "$a,$b")
	sleep 0.5
	echo "## set $set: $(getcap "tool-$set")"
	setpriv --reuid="$RUN_UID" --regid="$RUN_GID" --clear-groups --inh-caps=-all \
		timeout 600 "./tool-$set" -dir "$D" -set "$set" -n "$N" "${pids[@]}" || echo "## set $set: exit $?"
	touch stop
	wait
done
rm -f go.* done.* .done.* stop
