#!/bin/bash
# Boots pinned kernels in QEMU and measures a cell of the kernel matrix on
# each (#219). From the repository's root, after `make kernelmatrix`:
#
#   cmd/kernelmatrix/run.sh <out-dir> <series>...
#
# Needs docker (to fetch the images; or KM_KERNELS=<dir> holding
# <series>/vmlinuz), qemu-system for this architecture, cc, libssl-dev, and a
# JDK (JAVA_HOME). The guest's root is this host's file system, read-only, over
# 9p, and bin/kernelmatrix is its init. With no usable /dev/kvm the kernel
# runs emulated, on this architecture all the same. KM_ONLY measures one
# collector; a series that is not pinned (mainline) is taken as the image's tag.
set -eu
OUT=$(realpath -m "$1"); shift
BIN=$(realpath bin/kernelmatrix)
HERE=$(dirname "$(realpath "$0")")
JOBS=${KM_JOBS:-1}
WORK=$OUT/work
mkdir -p "$WORK"
cc -O1 -g -fno-omit-frame-pointer -o "$WORK/target" "$HERE/testdata/target.c" -lssl -lcrypto -lpthread
JAVA=$(realpath "${JAVA_HOME:?a JDK, for the jvmpause row}/bin/java")
"$(dirname "$JAVA")/javac" -d "$WORK" "$HERE/testdata/Gc.java"

case $(uname -m) in
x86_64) QEMU=(qemu-system-x86_64 -M q35) CONSOLE=ttyS0 CPU=max ;;
aarch64) QEMU=(qemu-system-aarch64 -M "virt,gic-version=3") CONSOLE=ttyAMA0 CPU=neoverse-n1 ;;
*) echo "no kernels for $(uname -m)" >&2; exit 1 ;;
esac
ACCEL=tcg
if [ -w /dev/kvm ]; then ACCEL=kvm CPU=host; fi

boot() {
	local series=$1 dir=$OUT/$1 img=${KM_KERNELS:-$WORK/kernels}/$1/vmlinuz
	mkdir -p "$dir"
	rm -f "$dir/cell.json"
	if [ ! -e "$img" ]; then
		local ref c
		ref=ghcr.io/cilium/ci-kernels:$("$BIN" -image "$series")
		docker pull -q "$ref" >/dev/null
		c=$(docker create "$ref" none)
		mkdir -p "$(dirname "$img")"
		docker cp -q "$c:/boot/vmlinuz" "$img"
		docker rm "$c" >/dev/null
	fi
	timeout "${KM_TIMEOUT:-1500}" "${QEMU[@]}" -accel $ACCEL -cpu $CPU -smp 2 -m 2G \
		-nographic -no-reboot -net none -kernel "$img" \
		-fsdev local,id=root,path=/,security_model=none,readonly=on,multidevs=remap \
		-device virtio-9p-pci,fsdev=root,mount_tag=/dev/root \
		-fsdev "local,id=out,path=$dir,security_model=none" \
		-device virtio-9p-pci,fsdev=out,mount_tag=out \
		-append "console=$CONSOLE rootfstype=9p rootflags=trans=virtio,version=9p2000.L,cache=loose,msize=512000 ro init=$BIN panic=-1 quiet delayacct KERNELMATRIX_INIT=1 km.kernel=$series km.ctarget=$WORK/target km.java=$JAVA km.classes=$WORK km.wait=${KM_WAIT:-60s} km.only=${KM_ONLY:-}" \
		</dev/null >"$dir/console.log" 2>&1 || true
	if [ -e "$dir/cell.json" ]; then
		echo "$series: measured"
	else
		echo "$series: no cell; the end of its console:"
		tail -40 "$dir/console.log"
		return 1
	fi
}
export -f boot
fail=0 running=0
for s in "$@"; do
	boot "$s" &
	running=$((running + 1))
	if [ $running -ge "$JOBS" ]; then wait -n || fail=1; running=$((running - 1)); fi
done
while [ $running -gt 0 ]; do wait -n || fail=1; running=$((running - 1)); done
exit $fail
