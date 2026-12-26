# Contributing to ptop

Thanks for taking the time to contribute. This guide covers the basics —
the rules live in [`CLAUDE.md`](CLAUDE.md), and the design rationale in
[`docs/design/`](docs/design).

## Development setup

Linux is the full target (eBPF + `/proc`). macOS runs a reduced set through
libproc + Mach (see "Platform support" in the README). Tests and `go vet` work
on any host thanks to build tags, but anything that exercises the eBPF lane
needs Linux.

```bash
git clone https://github.com/trentas/ptop.git
cd ptop
make           # default: gen + vet + test (both lanes) + build-ebpf
```

On Linux you need kernel 5.8+, `clang`, `libbpf-dev` and `bpftool`. Go is the
version `go.mod` names; any Go from 1.21 on downloads it by itself unless
`GOTOOLCHAIN=local` is set.

On macOS, `make` stops at `gen`, which compiles the eBPF programs against
Linux headers. Use `make build` and `go test ./...` there; the libproc
collectors are cgo, so the Xcode command line tools must be installed. A change
to the eBPF lane needs a Linux VM (any flavor; the project has no preference).

## Running

```bash
# full mode (eBPF, needs root)
sudo ./bin/ptop --pid <PID>

# /proc-only mode (no root)
./bin/ptop --pid <PID> --no-ebpf
```

## Tests

```bash
make test         # default lane
make test-all     # default + -tags=ebpf (requires `make gen` to have run)
make vet          # go vet ./... in both lanes
```

Neither lane loads a probe. The planted-behaviour suite does, so it needs
root (see [`docs/design/selftest.md`](docs/design/selftest.md)):

```bash
make ebpf-selftest && sudo ./bin/ebpf-selftest   # every case
sudo ./bin/ebpf-selftest -list                   # what the cases are
sudo ./bin/ebpf-selftest -run cpu                # one of them
```

Some cases need more than root, and fail without it: a C compiler (`heap`,
`waits` and others), `musl-gcc` (`waitsmusl`), and a JDK through `JAVA_HOME`
(`jvmpause`; `sudo env JAVA_HOME="$JAVA_HOME" ./bin/ebpf-selftest`).
`make ebpf-selftest` also fetches a pinned Alpine musl loader into
`bin/alpine-musl` once, for `waitsmusl`.

Always run `make` before submitting a PR, and the selftest when you touch an
eBPF program or a collector. CI runs both lanes on `ubuntu-latest` and the
selftest as root on amd64 and arm64. `main` has no required checks, so a red run
is stopped by whoever merges, not by GitHub.

## Commit style

- Prefix the subject with the area: `tui:`, `collector:`, `ebpf:`,
  `infra:`, `docs:`, `make:`, `ci:`. The goreleaser changelog buckets
  releases by these prefixes.
- Imperative mood: "add X", "fix Y" — not "added", "fixes".
- Keep subjects under ~70 characters. Use the body for context.
- One focused change per PR. Refactors and feature work don't share commits.
- Reference the issue you're closing in the body (`closes #NN`) when
  applicable.

## Pull requests

- Looking for somewhere to start? Issues labelled
  [`good first issue`](https://github.com/trentas/ptop/labels/good%20first%20issue)
  or [`help wanted`](https://github.com/trentas/ptop/labels/help%20wanted) are
  open to anyone. Comment on one before starting, so two people don't take it.
- Fork → branch → PR against `main`.
- The first PR from a new contributor waits for a maintainer to approve its CI
  run. That is GitHub's default for forks, not a judgement of the PR.
- The PR template asks for a summary and a test plan — fill it in.
- Don't bypass hooks (`--no-verify`) or signing. If a hook fails, fix the
  underlying issue.
- Keep diffs minimal. New abstractions need a real second caller; three
  similar lines beat a premature helper.

## Style

- No cgo in any file that compiles on Linux: the Linux binary is
  `CGO_ENABLED=0` and static. cgo is confined to `//go:build darwin` files
  (libproc + Mach).
- No CLI framework — `flag` is the entrypoint contract.
- No logging library — `fmt.Fprintln(os.Stderr, ...)` is enough.
- Default to writing **no comments**. Only document the *why* when it would
  surprise a future reader.
- Build tags for OS/eBPF gating: `//go:build linux && ebpf` for real code,
  `//go:build !linux || !ebpf` for stubs that fail `Start` cleanly.

## Reporting issues

- **Bugs**: include kernel version (`uname -r`), distro, the exact command
  you ran, and the stderr output. The bug template covers this.
- **Security**: see [`SECURITY.md`](SECURITY.md) — don't open public issues.
- **Feature requests**: explain the use case before the proposed solution.
- **Questions**: [Discussions](https://github.com/trentas/ptop/discussions),
  not issues.

## License

By contributing, you agree your changes are released under the
[MIT License](LICENSE).
