package bpf

import "testing"

func TestIsLibc(t *testing.T) {
	for base, want := range map[string]bool{
		"libc.so.6": true, "libc.so": true, "libc-2.31.so": true, "ld-musl-aarch64.so.1": true, "libc.musl-x86_64.so.1": true,
		"app-x86_64-unknown-linux-musl": false, "namesmusl": false, "libc-client.so.2007e": false, "libcrypto.so.3": false, "ld-linux-aarch64.so.1": false,
	} {
		if got := isLibc(base); got != want {
			t.Errorf("%s: %v, want %v", base, got, want)
		}
	}
}
