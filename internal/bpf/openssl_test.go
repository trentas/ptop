package bpf

import (
	"debug/elf"
	"encoding/hex"
	"testing"
)

// The accessors of ten libssl builds, as they were compiled: what they load is
// what each release's struct has there.
var opensslAccessors = []struct {
	name                   string
	machine                elf.Machine
	want                   opensslLayout
	mode, callback, server string
}{
	{"alpine", elf.EM_X86_64, opensslLayout{0x950, 0x78, true},
		"4885ff74238b0785c07420a88074195167e823cc02004889c731c04885ff74068b87500900005ac331c0c38b8750090000c3",
		"4885ff74248b0785c07421a880741a5167e8b8cb02004889c731c04885ff7407488b87580900005ac331c0c3488b8758090000c3",
		"4885ff74208b0785c0741da88074165167e8288502004889c731c04885ff74038b47785ac331c0c38b4778c3"},
	{"alpine", elf.EM_AARCH64, opensslLayout{0x950, 0x78, true},
		"c00000b500008052c0035fd600008052fd7bc1a8c0035fd6020040b90201003422ff3f36fd7bbfa9fd03009159bf0094e0feffb4005049b9f6ffff17005049b9c0035fd6",
		"c00000b5000080d2c0035fd6000080d2fd7bc1a8c0035fd6020040b90201003422ff3f36fd7bbfa9fd03009136bf0094e0feffb400ac44f9f6ffff1700ac44f9c0035fd6",
		"c00000b500008052c0035fd600008052fd7bc1a8c0035fd6020040b90201003422ff3f36fd7bbfa9fd03009107ab0094e0feffb4007840b9f6ffff17007840b9c0035fd6"},
	{"bookworm 3.0", elf.EM_X86_64, opensslLayout{0x968, 0x38, false},
		"8b876809000031ffc3",
		"488b877009000031ffc3",
		"8b473831ffc3"},
	{"bookworm 3.0", elf.EM_AARCH64, opensslLayout{0x968, 0x38, false},
		"006849b9c0035fd6",
		"00b844f9c0035fd6",
		"003840b9c0035fd6"},
	{"bullseye 1.1.1", elf.EM_X86_64, opensslLayout{0x560, 0x38, false},
		"8b8760050000c3",
		"488b8768050000c3",
		"8b4738c3"},
	{"bullseye 1.1.1", elf.EM_AARCH64, opensslLayout{0x560, 0x38, false},
		"006045b9c0035fd6",
		"00b442f9c0035fd6",
		"003840b9c0035fd6"},
	{"arch 3.6", elf.EM_AARCH64, opensslLayout{0x950, 0x78, true},
		"c00200b4020040b9a20100344100191282013836c10600f0215443f9fd7bbfa9fd03009120003fd6000100b4015049b9fd7bc1a8e003012ac0035fd6015049b9e003012ac0035fd601008052e003012afd7bc1a8c0035fd601008052e003012ac0035fd6",
		"400200b4020040b962010034e2013836c10600f0215443f9fd7bbfa9fd03009120003fd6c00000b400ac44f9fd7bc1a8c0035fd600ac44f9c0035fd6000080d2fd7bc1a8c0035fd6000080d2c0035fd6",
		"c00200b4020040b9a20100344100191282013836a10600b0215443f9fd7bbfa9fd03009120003fd6000100b4017840b9fd7bc1a8e003012ac0035fd6017840b9e003012ac0035fd601008052e003012afd7bc1a8c0035fd601008052e003012ac0035fd6"},
	{"arch 4.1", elf.EM_AARCH64, opensslLayout{0x9a0, 0x78, true},
		"c00200b4020040b9a20100344100191282013836a10700f0211442f9fd7bbfa9fd03009120003fd6000100b401a049b9fd7bc1a8e003012ac0035fd601a049b9e003012ac0035fd601008052e003012afd7bc1a8c0035fd601008052e003012ac0035fd6",
		"400200b4020040b962010034e2013836a10700f0211442f9fd7bbfa9fd03009120003fd6c00000b400d444f9fd7bc1a8c0035fd600d444f9c0035fd6000080d2fd7bc1a8c0035fd6000080d2c0035fd6",
		"c00200b4020040b9a2010034410019128201383681070090211442f9fd7bbfa9fd03009120003fd6000100b4017840b9fd7bc1a8e003012ac0035fd6017840b9e003012ac0035fd601008052e003012afd7bc1a8c0035fd601008052e003012ac0035fd6"},
	{"trixie 3.5", elf.EM_X86_64, opensslLayout{0x950, 0x78, true},
		"f30f1efa4885ff74478b0785c07421a880743d4883ec08e8b4d003004885c0741f8b80500900004883c40831ffc366908b875009000031ffc30f1f800000000031c04883c40831ffc30f1f800000000031c031ffc3",
		"f30f1efa4885ff74478b0785c07421a880743d4883ec08e8f4cf03004885c0741f488b80580900004883c40831ffc390488b875809000031ffc3660f1f44000031c04883c40831ffc30f1f800000000031c031ffc3",
		"f30f1efa4885ff74478b0785c07421a880743d4883ec08e8546703004885c0741f8b40784883c40831ffc30f1f4400008b477831ffc3662e0f1f84000000000031c04883c40831ffc30f1f800000000031c031ffc3"},
	{"trixie 3.5", elf.EM_AARCH64, opensslLayout{0x950, 0x78, true},
		"5f2403d5e00300b4020040b9e2010034820338363f2303d5fd7bbfa9fd03009101030194e00100b4fd7bc1a8bf2303d5005049b9010080d2020080d2100080d2110080d2c0035fd6005049b9010080d2020080d2100080d2110080d2c0035fd6fd7bc1a8bf2303d500008052010080d2020080d2100080d2110080d2c0035fd600008052010080d2020080d2100080d2110080d2c0035fd6",
		"5f2403d5e00300b4020040b9e2010034820338363f2303d5fd7bbfa9fd030091b9020194e00100b400ac44f9fd7bc1a8bf2303d5010080d2020080d2100080d2110080d2c0035fd600ac44f9010080d2020080d2100080d2110080d2c0035fd6fd7bc1a8bf2303d5000080d2010080d2020080d2100080d2110080d2c0035fd6000080d2010080d2020080d2100080d2110080d2c0035fd6",
		"5f2403d5e00300b4020040b9e2010034820338363f2303d5fd7bbfa9fd030091d1e30094e00100b4fd7bc1a8bf2303d5007840b9010080d2020080d2100080d2110080d2c0035fd6007840b9010080d2020080d2100080d2110080d2c0035fd6fd7bc1a8bf2303d500008052010080d2020080d2100080d2110080d2c0035fd600008052010080d2020080d2100080d2110080d2c0035fd6"},
}

func TestOpenSSLLayoutIsReadFromTheAccessors(t *testing.T) {
	code := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	for _, a := range opensslAccessors {
		mode, callback, server := code(a.mode), code(a.callback), code(a.server)
		if got, err := opensslLayoutOf(a.machine, mode, callback, server); err != nil || got != a.want {
			t.Errorf("%s, %v: %+v, %v; want %+v", a.name, a.machine, got, err, a.want)
		}
		// Without the server's the mode is still known.
		want := a.want
		want.serverAt = 0
		if got, err := opensslLayoutOf(a.machine, mode, callback, nil); err != nil || got != want {
			t.Errorf("%s, no SSL_is_server: %+v, %v", a.name, got, err)
		}
		// Two that do not agree are no answer, and one missing is none.
		for _, bad := range [][2][]byte{{mode, server}, {server, callback}, {callback, callback}, {mode, nil}, {nil, callback}} {
			if got, err := opensslLayoutOf(a.machine, bad[0], bad[1], server); err == nil {
				t.Errorf("%s: %+v from functions that do not agree", a.name, got)
			}
		}
	}
}

// BoringSSL keeps both behind SSL.config: a pointer first, and then the fields.
func TestABoringSSLIsRefused(t *testing.T) {
	for m, c := range map[elf.Machine][2]string{
		// ldr x0,[x0,#8]; ldrb w0,[x0,#0xf8]; ret, and ldr x0,[x0,#0x68]
		elf.EM_AARCH64: {"000440f900e04339c0035fd6", "000440f9003440f9c0035fd6"},
		// mov rax,[rdi+8]; movzx eax,byte[rax+0xf8]; ret, and mov rax,[rax+0x68]
		elf.EM_X86_64: {"488b47080fb680f8000000c3", "488b4708488b4068c3"},
	} {
		mode, _ := hex.DecodeString(c[0])
		callback, _ := hex.DecodeString(c[1])
		if got, err := opensslLayoutOf(m, mode, callback, nil); err == nil {
			t.Errorf("%v: %+v", m, got)
		}
	}
}

func TestGoTLSConnByVersion(t *testing.T) {
	for _, c := range []struct {
		version, arch string
		config, quic  uint64
		ok            bool
	}{
		{"go1.27.5", "arm64", 80, 32, true}, {"go1.21.0", "amd64", 80, 32, true}, {"go1.20.14", "amd64", 72, 0, true},
		{"go1.18", "arm64", 72, 0, true}, {"go1.17.1", "arm64", 0, 0, false}, {"go1.17.1", "amd64", 72, 0, true},
		{"go1.16", "amd64", 0, 0, false}, {"devel go1.28-abc", "arm64", 80, 32, true}, {"", "amd64", 80, 32, true},
	} {
		config, quic, err := goTLSConn(c.version, c.arch)
		if config != c.config || quic != c.quic || (err == nil) != c.ok {
			t.Errorf("%s %s: %d, %d, %v", c.version, c.arch, config, quic, err)
		}
	}
}
