package bpf

import (
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/trentas/ptop/pkg/symbol"
)

func TestGoBodyOffset(t *testing.T) {
	for _, c := range []struct {
		name, arch, code string
		off              uint64
		ok               bool
	}{
		{"mallocgc, 1.27", "amd64", "493b66100f869c010000554889e54883ec20", 10, true},
		{"dialSingle, 1.27", "amd64", "4c8d6424b84d3b66100f867e060000554889", 15, true},
		{"clientHandshake, 1.21", "amd64", "4c8da42458feffff4d3b66100f86550a0000", 18, true},
		{"a short function", "amd64", "493b66107620554889e5", 6, true},
		{"no check", "amd64", "554889e54883ec20", 0, false},
		{"the system stack's limit", "amd64", "4c8d6424e84d3b66180f860e040000554889", 0, false},
		{"cut short", "amd64", "4c8da42458feff", 0, false},
		{"cut in the branch", "amd64", "493b66100f869c", 0, false},
		{"empty", "amd64", "", 0, false},
		{"mallocgc, 1.27", "arm64", "900b40f9ff6330eb690d0054fe0e1df8", 12, true},
		{"dialSingle, 1.27", "arm64", "900b40f9f14301d13f0210eb69270054fe0e13f8", 16, true},
		{"the system stack's limit", "arm64", "900f40f9f18300d13f0210eb691f0054", 0, false},
		{"cut short", "arm64", "900b40f9f14301d1", 0, false},
		{"another architecture", "riscv64", "493b66107620554889e5", 0, false},
	} {
		code, err := hex.DecodeString(c.code)
		if err != nil {
			t.Fatal(err)
		}
		if off, ok := goBodyOffset(code, c.arch); off != c.off || ok != c.ok {
			t.Errorf("%s, %s: %d %v, want %d %v", c.name, c.arch, off, ok, c.off, c.ok)
		}
	}
}

// What the toolchain in use emits, for each function probed: a Go that begins
// its functions another way fails here, not in a count.
func TestGoBodyOfThisToolchain(t *testing.T) {
	if testing.Short() {
		t.Skip("builds two programs")
	}
	dir := t.TempDir()
	src := filepath.Join(dir, "main.go")
	if err := os.WriteFile(src, []byte("package main\n\nimport \"crypto/tls\"\n\nfunc main() { _, _ = tls.Dial(\"tcp\", \"x:1\", nil) }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, arch := range []string{"amd64", "arm64"} {
		bin := filepath.Join(dir, arch)
		cmd := exec.Command("go", "build", "-ldflags=-s -w", "-o", bin, src)
		cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH="+arch, "CGO_ENABLED=0")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		f, err := os.Open(bin)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		mod, err := symbol.OpenModule(f, bin)
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"net.(*sysDialer).dialSingle", "crypto/tls.(*Conn).clientHandshake", "runtime.mallocgc"} {
			vaddr, _, ok := mod.FuncStart(name)
			if !ok {
				t.Errorf("%s: no %s", arch, name)
				continue
			}
			if off, once, err := goBodyAt(f, mod, name, vaddr, arch); err != nil || !once {
				t.Errorf("%s: %s: once %v at %#x, %v", arch, name, once, off, err)
			}
		}
	}
}
