#!/bin/bash
# Where node mode could see DNS from, and what each place costs the host (#237).
# As root:
#
#   sudo env PATH="$PATH" bench/dnshook/run.sh
#
# The arms rotate within a round. The load and its resolver have a CPU each.
set -eu
HERE=$(dirname "$(realpath "$0")") IP=127.0.0.98 ROUNDS=${ROUNDS:-5}
D=$(mktemp -d)
trap 'kill $RESP 2>/dev/null; rm -rf "${D:?}"' EXIT
case $(uname -m) in x86_64) A=x86 ;; *) A=arm64 ;; esac
clang -O2 -g -target bpf -mcpu=v2 -D__TARGET_ARCH_$A -I/usr/include -I/usr/include/"$(uname -m)"-linux-gnu -c "$HERE/hook.bpf.c" -o "$D/hook.o"
(cd "$HERE/attach" && CGO_ENABLED=0 go build -o "$D/dnshook" .)
cc -O2 -o "$D/load" "$HERE/hookload.c"
taskset -c 1 python3 "$HERE/../dnsload/responder.py" $IP &
RESP=$!
for _ in $(seq 50); do ss -Hlun "src $IP:53" | grep -q . && break; sleep 0.1; done
ARMS=(${ARMS:-none cgroup_skb kprobe fentry raw_syscalls})
N=${#ARMS[@]}
printf '%5s %-13s %8s %8s %8s %10s %8s\n' round arm "dns ns" "udp ns" "tcp ns" "1MiB ns" getppid
for ((r = 0; r < ROUNDS; r++)); do
	for ((i = 0; i < N; i++)); do
		arm=${ARMS[$(((i + r) % N))]}
		T="$D/$r-$i"
		mkdir "$T"
		mkfifo "$T/li" "$T/lo" "$T/hi" "$T/ho"
		H=""
		if [ $arm != none ]; then
			"$D/dnshook" "$D/hook.o" $arm <"$T/hi" >"$T/ho" &
			H=$!
			exec 5>"$T/hi" 6<"$T/ho"
			read -r _ <&6
		fi
		taskset -c 0 "$D/load" $IP <"$T/li" >"$T/lo" 5>&- &
		L=$!
		exec 7>"$T/li" 8<"$T/lo"
		read -r _ <&8
		echo g >&7
		read -r a b c d e <&8
		exec 7>&- 8<&-
		wait $L
		saw=""
		if [ -n "$H" ]; then
			exec 5>&-
			read -r saw <&6
			exec 6<&-
			wait $H
		fi
		printf '%5s %-13s %8s %8s %8s %10s %8s  %s\n' r$((r + 1)) $arm "$a" "$b" "$c" "$d" "$e" "$saw"
	done
done
