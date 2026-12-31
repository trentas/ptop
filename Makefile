.PHONY: all build build-ebpf run gen proto proto-lint syscalls tlsparams depsurf clean dev test test-all vet lint install install-bare install-ebpf uninstall ebpf-selftest alpine-musl check-helpers bench probe-cost uprobe-multi

.DEFAULT_GOAL := all

BINARY := ptop
PKG    := ./cmd/ptop

# Go toolchain. Override when `go` isn't on the invoking user's PATH — notably
# under `sudo`, which resets PATH to a secure_path that omits /usr/local/go/bin:
#   sudo make install GO=$(which go)
# (or just `sudo env "PATH=$PATH" make install` to carry your PATH through).
GO     ?= go

# Install location — override via `make install PREFIX=~/.local` for a
# no-sudo user install, or `make install PREFIX=/opt/local` etc. DESTDIR
# is the standard packager-staging variable (kept empty in regular use).
PREFIX  ?= /usr/local
BINDIR  ?= $(PREFIX)/bin
DESTDIR ?=

# `make install` picks the most capable build for the host OS:
#   - Linux: eBPF-embedded (full F2/F3/F5/F7 + rich CPU/threads/mem).
#   - other: the bare libproc-based build (macOS Tier 1; see #22).
# Override with `make install-ebpf` / `make install-bare` for explicit control.
UNAME_S := $(shell uname -s)
ifeq ($(UNAME_S),Linux)
  INSTALL_DEFAULT := install-ebpf
else
  INSTALL_DEFAULT := install-bare
endif

# ─── all ─────────────────────────────────────────────────────────────────────

# Full developer/CI verification. Compiles the eBPF programs, vets and tests
# both lanes (default + -tags=ebpf), then produces the eBPF-embedded binary.
# Requires Linux + clang + libbpf-dev to compile the .bpf.c programs.
all: gen vet test-all build-ebpf

# ─── eBPF compilation ────────────────────────────────────────────────────────

# Which architecture the eBPF objects are FOR. BPF bytecode is portable, but
# the pt_regs offsets baked into it by bpf_tracing.h's PT_REGS_PARM*/PT_REGS_RC
# are not — an object built with __TARGET_ARCH_x86 and run on arm64 reads every
# uprobe argument and return value from the wrong place, and does it silently:
# the program still loads, verifies and attaches (#123).
#
# GOARCH is the parameter, because that is what the resulting object has to
# match: `make gen GOARCH=arm64`. It defaults to the host, which is what a
# local build wants; the release sets it per target and compiles on a runner of
# that architecture, since the asm/ headers have to match the macro (they are
# what makes a MISmatch a compile error rather than a silent wrong answer).
#
# Read through $(GO), once. Under `sudo` there is often no `go` on PATH, and an
# empty GOARCH points BPF_OBJS at `obj//`, so `sudo make install` — meant only
# to copy the binary `make` already built — tried to recompile every object
# with `-D__TARGET_ARCH_` and failed. Without a toolchain, the host's machine
# name stands in: that is what `go env GOARCH` defaults to, and with no `go`
# nothing can be compiled anyway, so the value only has to find the objects
# already in the tree.
ifeq ($(origin GOARCH),undefined)
  GOARCH := $(shell $(GO) env GOARCH 2>/dev/null)
endif
ifeq ($(GOARCH),)
  GOARCH := $(patsubst x86_64,amd64,$(patsubst aarch64,arm64,$(shell uname -m)))
endif

ifeq ($(GOARCH),amd64)
  BPF_ARCH   := x86
  GNU_TRIPLE := x86_64-linux-gnu
else ifeq ($(GOARCH),arm64)
  BPF_ARCH   := arm64
  GNU_TRIPLE := aarch64-linux-gnu
else
  # Unknown arch: pass it through and let clang say so, rather than guessing.
  BPF_ARCH   := $(GOARCH)
  GNU_TRIPLE := $(shell gcc -print-multiarch 2>/dev/null)
endif

# Objects live under their GOARCH so both sets can sit in the tree at once and
# the embed picks by build tag (internal/bpf/objects_*.go). Without that, the
# release would have to swap files between two builds of one goreleaser run.
BPF_OBJ_DIR := internal/bpf/programs/obj/$(GOARCH)

# List of eBPF programs to compile. Add new .bpf.c files here.
BPF_SRCS := \
	internal/bpf/programs/node.bpf.c \
	internal/bpf/programs/nodedns.bpf.c \
	internal/bpf/programs/nodesyscall.bpf.c \
	internal/bpf/programs/nodedisk.bpf.c \
	internal/bpf/programs/nodedrop.bpf.c \
	internal/bpf/programs/noderunq.bpf.c \
	internal/bpf/programs/nodestall.bpf.c \
	internal/bpf/programs/nodeblock.bpf.c \
	internal/bpf/programs/nodecred.bpf.c \
	internal/bpf/programs/syscalls.bpf.c \
	internal/bpf/programs/gopause.bpf.c \
	internal/bpf/programs/jvmpause.bpf.c \
	internal/bpf/programs/cpu.bpf.c \
	internal/bpf/programs/cpuprof.bpf.c \
	internal/bpf/programs/io.bpf.c \
	internal/bpf/programs/network.bpf.c \
	internal/bpf/programs/threads.bpf.c \
	internal/bpf/programs/offcpu.bpf.c \
	internal/bpf/programs/drops.bpf.c \
	internal/bpf/programs/dbclient.bpf.c \
	internal/bpf/programs/dns.bpf.c \
	internal/bpf/programs/resolver.bpf.c \
	internal/bpf/programs/startup.bpf.c \
	internal/bpf/programs/tlsmeta.bpf.c \
	internal/bpf/programs/tlsverify.bpf.c \
	internal/bpf/programs/waits.bpf.c \
	internal/bpf/programs/inotify.bpf.c \
	internal/bpf/programs/unlinked.bpf.c \
	internal/bpf/programs/memory.bpf.c \
	internal/bpf/programs/heap.bpf.c \
	internal/bpf/programs/goalloc.bpf.c \
	internal/bpf/programs/futex.bpf.c \
	internal/bpf/programs/signal.bpf.c \
	internal/bpf/programs/tls.bpf.c \
	internal/bpf/programs/proc.bpf.c \
	internal/bpf/programs/security.bpf.c \
	internal/bpf/programs/calib.bpf.c

BPF_OBJS := $(patsubst internal/bpf/programs/%.bpf.c,$(BPF_OBJ_DIR)/%.bpf.o,$(BPF_SRCS))

# Every BPF object includes the shared filter header — editing it must
# trigger a rebuild (the rule below only tracks the .c file).
$(BPF_OBJS): internal/bpf/programs/target.bpf.h | $(BPF_OBJ_DIR)

$(BPF_OBJ_DIR):
	mkdir -p $@

CLANG  ?= clang

# Default rule: .bpf.c → .bpf.o via clang -target bpf.
# `-target bpf`: emit BPF bytecode instead of native
# `-O2 -g`: optimization + dwarf info (BPF verifier uses the DWARF)
# `-D__TARGET_ARCH_*`: define used by bpf_tracing.h for pt_regs offsets
# `-I/usr/include/$GNU_TRIPLE`: required to find `asm/types.h` etc.
# `-mcpu=v2`: the instruction set, which clang otherwise picks by its own
#            version: v3 from LLVM 20. v3 turns __sync_fetch_and_add into
#            atomic_fetch_add, which no kernel before 5.12 takes ("BPF_STX uses
#            reserved fields"), so what ptop ran on depended on who built it.
#            The kernel matrix's 5.10 found it (#219).
# Every object depends on the shared headers too: a header changed on its own
# (target.bpf.h, restart.bpf.h) must rebuild the programs that include it, or
# the embedded objects keep the old code.
BPF_HEADERS := $(wildcard internal/bpf/programs/*.bpf.h)
$(BPF_OBJ_DIR)/%.bpf.o: internal/bpf/programs/%.bpf.c $(BPF_HEADERS) | $(BPF_OBJ_DIR)
	$(CLANG) -O2 -g -target bpf -mcpu=v2 \
		-D__TARGET_ARCH_$(BPF_ARCH) \
		-I/usr/include \
		$(if $(GNU_TRIPLE),-I/usr/include/$(GNU_TRIPLE),) \
		-c $< -o $@

# `make gen` produces all .o files for GOARCH. Requires libbpf-dev.
gen: $(BPF_OBJS)

# ─── benchmark ───────────────────────────────────────────────────────────────

# Measure what ptop costs the process it observes (bench/README.md).
#
# eBPF needs privileges, and the answer must come from a real kernel, so this
# runs in a privileged container rather than mocking anything. Override BENCH_ARGS
# to change the sweep, e.g.
#   make bench BENCH_ARGS="-repeats 7 -compute-sweep 64,6400"
BENCH_IMAGE ?= ubuntu:26.04
BENCH_DIR   ?= $(CURDIR)/bin/bench
BENCH_ARGS  ?= -repeats 3

bench: gen
	@mkdir -p $(BENCH_DIR)
	CGO_ENABLED=0 $(GO) build -o $(BENCH_DIR)/workload ./bench/workload
	CGO_ENABLED=0 $(GO) build -o $(BENCH_DIR)/runner   ./bench/runner
	CGO_ENABLED=0 $(GO) build -tags=ebpf -o $(BENCH_DIR)/ptop ./cmd/ptop
	docker run --rm --privileged -v $(BENCH_DIR):/b $(BENCH_IMAGE) sh -c '\
		mount -t debugfs nodev /sys/kernel/debug 2>/dev/null; \
		mount -t tracefs nodev /sys/kernel/tracing 2>/dev/null; \
		cd /b && ./runner $(BENCH_ARGS)'

# Whether a uprobe attaches without CAP_SYS_ADMIN through a uprobe multi link
# (#218, docs/uprobe-multi-caps.md). This builds the measuring binary and its
# planted targets; the matrix runs as root:
#   sudo bench/uprobemulti/run.sh bin/uprobemulti
UPROBE_MULTI_DIR ?= $(CURDIR)/bin/uprobemulti
uprobe-multi:
	@mkdir -p $(UPROBE_MULTI_DIR)
	CGO_ENABLED=0 $(GO) build -o $(UPROBE_MULTI_DIR)/uprobemulti ./bench/uprobemulti
	$(CC) -O2 -fno-builtin -Wall -o $(UPROBE_MULTI_DIR)/target bench/uprobemulti/testdata/target.c -lssl -lcrypto

# What each probe costs the MACHINE, read from the kernel's own per-program
# accounting instead of inferred from a benchmark delta (bench/README.md).
#
# Use this, not `make bench`, for any probe that fires at a fixed rate rather
# than on something the target does. The CPU attribution sampler costs about a
# hundredth of a percent of a core; the benchmark's best-ever noise floor is
# ±1.8%, so it cannot resolve it and three attempts confirmed as much.
#
# ptop must ALREADY be attached — this starts nothing and measures whatever the
# kernel has loaded, from any container on the host.
PROBECOST_ARGS ?= -window 30s

probe-cost:
	@mkdir -p $(BENCH_DIR)
	CGO_ENABLED=0 $(GO) build -o $(BENCH_DIR)/probecost ./bench/probecost
	docker run --rm --privileged -v $(BENCH_DIR):/b $(BENCH_IMAGE) /b/probecost $(PROBECOST_ARGS)

# ─── protobuf codegen ─────────────────────────────────────────────────────────

# buf is pinned via `go run @version` rather than added to go.mod — it keeps the
# module lean (only google.golang.org/protobuf, the runtime dep, is required).
# The codegen plugin is a pinned remote plugin (see buf.gen.yaml), so no local
# protoc-gen-go install is needed. The generated pkg/streampb/*.pb.go is
# committed, so this target is NOT part of `all` — only run it after editing
# proto/event.proto.
BUF_VERSION ?= v1.70.0
BUF         := $(GO) run github.com/bufbuild/buf/cmd/buf@$(BUF_VERSION)

proto:
	$(BUF) format -w
	$(BUF) lint
	$(BUF) generate

proto-lint:
	$(BUF) lint

# ─── syscall names ────────────────────────────────────────────────────────────

# Re-fetch the kernel's syscall tables at the tag pinned in
# internal/syscalltbl/gen.go and regenerate pkg/collector/syscall_names_gen.go
# (#139). Needs network; a build never does — the tables and the generated file
# are committed. `go generate ./pkg/collector` regenerates from the committed
# tables without fetching.
syscalls:
	$(GO) run ./internal/syscalltbl/gen.go -fetch

# Re-fetch IANA's TLS registries and regenerate the names of cipher suites,
# groups, signature schemes and alerts (#215). Needs network; the build never
# does.
tlsparams:
	$(GO) run ./internal/tlsparams/gen.go -fetch

# Re-fetch the excerpt of the DepSurf dataset that
# TestAttachPointsAcrossDepSurfKernels reads (#210): every tracepoint and
# kprobe target ptop's programs hook, in each 5.8+ kernel the dataset
# describes. Needs network; the test never does — the excerpt is committed.
# Run it after adding a SEC("tracepoint/…"), SEC("tp_btf/…") or
# SEC("kprobe/…"), SEC("fentry/…") or SEC("fexit/…"), or after moving the pin in its gen.go.
depsurf:
	$(GO) run ./internal/bpf/testdata/depsurf/gen.go

# ─── builds ──────────────────────────────────────────────────────────────────

# Go sources (excluding tests + build output) — prerequisites of the binary so
# it's relinked only when something that affects it actually changed.
GO_SRCS := $(shell find . -type f -name '*.go' -not -name '*_test.go' -not -path './bin/*')

# Build without eBPF — TUI + /proc collectors. Useful on Linux without root,
# or for quick iteration when you don't need kernel-level tracing. Removes the
# ebpf lane stamp (see below): both lanes write the same output file, so a
# bare build must invalidate the eBPF file target.
build:
	@rm -f bin/.lane-ebpf
	$(GO) build -o bin/$(BINARY) $(PKG)

# Lane check, done at PARSE time via $(shell): if the last bin/$(BINARY) was
# not built by the ebpf lane (stamp absent), inject FORCE so the relink always
# runs. mtime comparison can't express this — macOS ships GNU Make 3.81 with
# 1-second resolution and a cached stat of the target, so a stamp file as a
# plain prerequisite misses same-second lane switches.
EBPF_LANE_FORCE := $(shell test -f bin/.lane-ebpf || echo FORCE)

FORCE:
.PHONY: FORCE

# eBPF-embedded binary as a REAL file target: rebuilt only when a .go source, a
# compiled .bpf.o, or go.mod/go.sum changes (or the lane switched — see above).
# This is what makes the `make` (as your user) → `sudo make install` flow
# cheap — install reuses the binary you already built instead of recompiling
# under root's cold caches, which otherwise re-downloads the Go toolchain and
# every dependency. The stamp is written only after a successful link, so an
# interrupted build still forces the next one.
bin/$(BINARY): $(GO_SRCS) $(BPF_OBJS) go.mod go.sum $(EBPF_LANE_FORCE)
	$(GO) build -tags=ebpf -o $@ $(PKG)
	@touch bin/.lane-ebpf

# Phony alias for the eBPF binary (keeps `make build-ebpf` / `make run` working).
build-ebpf: bin/$(BINARY)

# eBPF mode requires root or CAP_BPF + CAP_PERFMON
run: build-ebpf
	sudo ./bin/$(BINARY) --pid $(PID)

# /proc-only mode — no root, no eBPF
dev: build
	./bin/$(BINARY) --pid $(PID) --no-ebpf

# ebpf-selftest builds the eBPF self-diagnostic. Run the result as root:
# `sudo ./bin/ebpf-selftest` — it reports whether the eBPF collectors can
# observe the target process (useful inside containers / WSL).
ebpf-selftest: gen alpine-musl
	$(GO) build -tags=ebpf -o bin/ebpf-selftest ./cmd/ebpfselftest
	@echo "built bin/ebpf-selftest — run as root: sudo ./bin/ebpf-selftest"

# The kernel matrix's tool (#219): cmd/kernelmatrix/run.sh boots the pinned
# kernels with it as their init. Static, since the guest has nothing else yet.
.PHONY: kernelmatrix
kernelmatrix: gen
	CGO_ENABLED=0 $(GO) build -tags=ebpf -o bin/kernelmatrix ./cmd/kernelmatrix

# Alpine's musl, for the selftest's waitsmusl case (#244): the loader of a
# pinned Alpine release, the libc most musl containers run. It lands beside
# the selftest, which runs a program under it. The case grades each
# architecture against this build: aarch64's keeps frame records, so a lock
# wait's stack names the mutex and its owner is read; x86_64's keeps none, so
# the stack names nothing and no owner is read. A new pin re-checks both.
# Fetched once, from Alpine's own release tree, which keeps every release.
ALPINE_VERSION        := 3.25.1
ALPINE_SHA256_aarch64 := ec3045bc27d4fdb0a6f4405f7f8a71058477832225c03f853f062e949d442964
ALPINE_SHA256_x86_64  := b1382140c8e6c1b83d2aa7a1e2f1ea96d049110e9e75f79ea64af63ec0fa5a53
ALPINE_ARCH           := $(if $(filter arm64,$(GOARCH)),aarch64,x86_64)
ALPINE_MUSL           := bin/alpine-musl/ld-musl-$(ALPINE_ARCH).so.1

alpine-musl: $(ALPINE_MUSL)

$(ALPINE_MUSL):
	@mkdir -p $(@D)
	curl -fsSL -o $(@D)/rootfs.tar.gz \
		https://dl-cdn.alpinelinux.org/alpine/v$(basename $(ALPINE_VERSION))/releases/$(ALPINE_ARCH)/alpine-minirootfs-$(ALPINE_VERSION)-$(ALPINE_ARCH).tar.gz
	echo "$(ALPINE_SHA256_$(ALPINE_ARCH))  $(@D)/rootfs.tar.gz" | sha256sum -c -
	tar -xzf $(@D)/rootfs.tar.gz -C $(@D) --strip-components=2 ./lib/ld-musl-$(ALPINE_ARCH).so.1
	rm -f $(@D)/rootfs.tar.gz

# The helper guard (#211): every compiled program calls only the helpers
# internal/bpf/helpers.allow lists for it, never one that writes a process's
# memory, overrides a return or sends a signal, and reads a process's memory
# only behind the target filter. Over this host's architecture's objects.
check-helpers: gen
	$(GO) test -tags=ebpf -count=1 -run 'TestCompiledObjectsCallOnlyAllowedHelpers|TestUserReadsAreFiltered|TestHelper' ./internal/bpf

# ─── test / lint ─────────────────────────────────────────────────────────────

test:
	$(GO) test -race ./...

# Runs tests in both lanes. The eBPF lane requires .bpf.o (run `make gen`).
test-all: test
	$(MAKE) gen && $(GO) test -race -tags=ebpf ./...

vet:
	$(GO) vet ./...
	@if ls $(BPF_OBJS) >/dev/null 2>&1; then \
		$(GO) vet -tags=ebpf ./...; \
	else \
		echo "(go vet -tags=ebpf skipped: run 'make gen' first)"; \
	fi

clean:
	rm -rf bin/
	# testdata/ holds a committed object (forbidden.bpf.o), not a build output.
	find . -name "*.bpf.o" -not -path "./internal/bpf/testdata/*" -delete
	rm -rf internal/bpf/programs/obj

lint:
	golangci-lint run ./...

# ─── install ─────────────────────────────────────────────────────────────────

# `make install` is the user-facing entry point — it picks the right variant
# for the host OS (see INSTALL_DEFAULT above). Default destination is
# /usr/local/bin which needs sudo; override with `make install PREFIX=~/.local`
# for a user-local install. install(1) exists on both macOS and Linux and
# handles both creation of the target dir (-d) and permissions (-m) in one
# shot.
#
# Recommended flow: `make` (as your user, warm caches) then `sudo make install`
# — the latter only copies the already-built binary. Building under sudo works
# (`sudo make install GO=$(which go)`) but recompiles in root's cold cache.
install: $(INSTALL_DEFAULT)

install-bare: build
	install -d $(DESTDIR)$(BINDIR)
	install -m 0755 bin/$(BINARY) $(DESTDIR)$(BINDIR)/$(BINARY)
	@echo "installed $(DESTDIR)$(BINDIR)/$(BINARY)"

# Linux-only flavor: eBPF-embedded binary. Requires `make gen`
# (libbpf-dev + clang). On macOS this target will fail at the gen step
# since the kernel headers aren't there — use `install` (the default
# alias dispatches by OS).
install-ebpf: bin/$(BINARY)
	install -d $(DESTDIR)$(BINDIR)
	install -m 0755 bin/$(BINARY) $(DESTDIR)$(BINDIR)/$(BINARY)
	@echo "installed $(DESTDIR)$(BINDIR)/$(BINARY) (with embedded eBPF)"

uninstall:
	rm -f $(DESTDIR)$(BINDIR)/$(BINARY)
	@echo "removed $(DESTDIR)$(BINDIR)/$(BINARY)"
