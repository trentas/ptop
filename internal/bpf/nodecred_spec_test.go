package bpf

import (
	"strings"
	"testing"
	"unsafe"
)

func TestNodeCredLayouts(t *testing.T) {
	for _, c := range []struct {
		what      string
		got, want uintptr
	}{
		{"cred_addr", unsafe.Sizeof(nodeCredAddr{}), 20},
		{"request_key", unsafe.Sizeof(nodeCredRequestKey{}), 48 + nodeCredPathBytes},
		{"open_key", unsafe.Sizeof(nodeCredOpenKey{}), 40},
		{"seen", unsafe.Sizeof(NodeCredSeen{}), 24},
		{"name_key", unsafe.Sizeof(nodeCredNameKey{}), 4 + nodeCredNameBytes},
		{"name_step", unsafe.Sizeof(nodeCredNameStep{}), 8},
		{"lost", unsafe.Sizeof(NodeCredLost{}), 16},
	} {
		if c.got != c.want {
			t.Errorf("%s: %d bytes, want %d", c.what, c.got, c.want)
		}
	}
}

// walk does what the program does with a path.
func walk(names map[nodeCredNameKey]nodeCredNameStep, path string) uint32 {
	state := uint32(0)
	parts := strings.Split(path, "/")
	for i := len(parts) - 1; i > 0; i-- {
		if state != 0 && strings.HasPrefix(parts[i], "..") {
			continue
		}
		k := nodeCredNameKey{State: state}
		copy(k.Name[:nodeCredNameBytes-1], parts[i])
		s, ok := names[k]
		if !ok {
			return 0
		}
		if s.File != 0 {
			return s.File
		}
		state = s.State
	}
	return 0
}

func TestNodeCredNames(t *testing.T) {
	names, err := nodeCredNames(NodeCredFiles)
	if err != nil {
		t.Fatal(err)
	}
	if len(names) > 128 {
		t.Errorf("%d names: cred_names holds 128", len(names))
	}
	for i, f := range NodeCredFiles {
		for _, before := range []string{"", "/run", "/home/somebody", "/proc/7/root/run"} {
			if got := walk(names, before+f.Path); got != uint32(i+1) {
				t.Errorf("%s: %d, want %d", before+f.Path, got, i+1)
			}
		}
		// Each of its ends alone is another file.
		for rest := f.Path[1:]; strings.Contains(rest, "/"); {
			_, rest, _ = strings.Cut(rest, "/")
			if got := walk(names, "/x/"+rest); got != 0 {
				t.Errorf("/x/%s: taken for %s", rest, NodeCredFiles[got-1].Path)
			}
		}
	}
	for path, want := range map[string]string{
		"/run/secrets/kubernetes.io/serviceaccount/..2026_12_31_10_00_00.123/token": "/secrets/kubernetes.io/serviceaccount/token",
		"/root/.aws/..2026_12_31_10_00_00.123/credentials":                          "/.aws/credentials",
		"/run/secrets/kubernetes.io/serviceaccount/ca.crt":                          "",
		"/run/secrets/vault/serviceaccount/token":                                   "",
		"/etc/token":                "",
		"/..token":                  "",
		"/root/.docker/config.json": "",
	} {
		got := ""
		if id := walk(names, path); id != 0 {
			got = NodeCredFiles[id-1].Path
		}
		if got != want {
			t.Errorf("%s: %q, want %q", path, got, want)
		}
	}
	for _, bad := range [][]NodeCredFile{{{"token", 1}}, {{"/a//token", 1}}, {{"/a/token", 1}, {"/token", 1}}, {{"/token", 1}, {"/a/token", 1}},
		{{"/a/token", 1}, {"/a/token", 1}}, {{"/" + strings.Repeat("a", nodeCredNameBytes), 1}}, {{"/..data/token", 1}}} {
		if _, err := nodeCredNames(bad); err == nil {
			t.Errorf("%v: taken", bad)
		}
	}
}

func TestNodeCredEndpoints(t *testing.T) {
	seen := map[[16]byte]bool{}
	for _, e := range NodeCredEndpoints {
		if a := e.Addr; seen[a.As16()] || !(a.IsLinkLocalUnicast() || a.IsPrivate() || strings.HasPrefix(a.String(), "100.100.")) {
			t.Errorf("%s: twice, or an address of the Internet", a)
		}
		seen[e.Addr.As16()] = true
	}
	if len(seen) > 32 {
		t.Errorf("%d addresses: cred_addrs holds 32", len(seen))
	}
}

func TestNodeCredRows(t *testing.T) {
	k := nodeCredRequestKey{Cgroup: 7, NetNS: 8, To: 1, Method: uint8(NodeCredGet)}
	copy(k.Comm[:], "curl")
	copy(k.Path[:], "/latest")
	r, ok := k.request(NodeCredSeen{Count: 2})
	if !ok || r.Path != "/latest" || r.Comm != "curl" || r.To != NodeCredEndpoints[0] || r.Count != 2 || r.CgroupID != 7 {
		t.Errorf("%+v", r)
	}
	k.End = nodeCredPathCut
	if r, _ := k.request(NodeCredSeen{}); r.Path != "" {
		t.Errorf("a path that was cut is told: %q", r.Path)
	}
	k.To = uint32(len(NodeCredEndpoints) + 1)
	if _, ok := k.request(NodeCredSeen{}); ok {
		t.Error("an address of none")
	}
	if o, ok := (&nodeCredOpenKey{File: 1}).open(NodeCredSeen{}); !ok || o.File != NodeCredFiles[0] {
		t.Errorf("%+v", o)
	}
	if _, ok := (&nodeCredOpenKey{}).open(NodeCredSeen{}); ok {
		t.Error("a file of none")
	}
}
