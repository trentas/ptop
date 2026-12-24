//go:build linux

package collector

import (
	"os"
	"path/filepath"
	"testing"
)

func writeRoot(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, body := range files {
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

const dpkgStatus = `Package: libssl3
Status: install ok installed
Architecture: amd64
Multi-Arch: same
Version: 3.0.15-1
Description: Secure Sockets Layer toolkit
 Package: not-a-field

Package: libc6
Status: install ok installed
Architecture: amd64
Version: 2.36-9

Package: removed
Status: deinstall ok config-files
Architecture: amd64
Version: 1

Package: mesa
Status: install ok installed
Architecture: amd64
Version: 22

Package: nvidia
Status: install ok installed
Architecture: amd64
Version: 535

Package: twin
Status: install ok installed
Architecture: amd64
Version: 9
`

func TestPackageOwnersDpkg(t *testing.T) {
	root := writeRoot(t, map[string]string{
		"var/lib/dpkg/status":                  dpkgStatus,
		"var/lib/dpkg/info/libssl3:amd64.list": "/.\n/usr\n/usr/lib/libssl.so.3\n",
		"var/lib/dpkg/info/libc6.list":         "/lib/libc.so.6\n/lib/libshared.so\n",
		"var/lib/dpkg/info/removed.list":       "/usr/lib/libold.so\n",
		"var/lib/dpkg/info/mesa.list":          "/usr/lib/libGL.so\n",
		"var/lib/dpkg/info/nvidia.list":        "/usr/lib/libshared.so\n",
		"var/lib/dpkg/diversions":              "/usr/lib/libGL.so\n/usr/lib/mesa/libGL.so\nnvidia\n",
		"usr/lib/os-release":                   "NAME=\"Debian\"\nID=debian\nVERSION_ID=\"12\"\n",
	})
	if err := os.Symlink("usr/lib", filepath.Join(root, "lib")); err != nil {
		t.Fatal(err)
	}
	got, src := packageOwners(root, []string{
		"/usr/lib/libssl.so.3", "/usr/lib/libc.so.6", "/usr/lib/libold.so",
		"/usr/lib/libGL.so", "/usr/lib/libshared.so", "/opt/app/libssl.so.3",
	})
	if p := got["/usr/lib/libssl.so.3"]; p == nil || *p != (ModulePackage{PackageDeb, "libssl3", "3.0.15-1", "amd64"}) {
		t.Errorf("libssl: %+v", p)
	}
	if p := got["/usr/lib/libc.so.6"]; p == nil || p.Name != "libc6" {
		t.Errorf("libc, listed under /lib where /lib is a link to usr/lib: %+v", p)
	}
	for path, why := range map[string]string{
		"/usr/lib/libold.so":    "its package is removed",
		"/usr/lib/libGL.so":     "its name is diverted",
		"/usr/lib/libshared.so": "two packages list it",
		"/opt/app/libssl.so.3":  "no package lists it",
	} {
		if p := got[path]; p != nil {
			t.Errorf("%s has package %+v, and %s", path, p, why)
		}
	}
	if len(src.DBs) != 1 || !src.DBs[0].Read || src.DBs[0].Type != PackageDeb || src.DistroID != "debian" || src.DistroVersion != "12" {
		t.Errorf("sources %+v", src)
	}
}

// Without the link, /lib and /usr/lib are two directories.
func TestPackageOwnersUnmergedRoot(t *testing.T) {
	root := writeRoot(t, map[string]string{
		"var/lib/dpkg/status":          dpkgStatus,
		"var/lib/dpkg/info/libc6.list": "/lib/libc.so.6\n",
		"lib/keep":                     "",
	})
	got, _ := packageOwners(root, []string{"/usr/lib/libc.so.6", "/lib/libc.so.6"})
	if got["/usr/lib/libc.so.6"] != nil || got["/lib/libc.so.6"] == nil {
		t.Errorf("owners %+v", got)
	}
}

func TestPackageOwnersDistroless(t *testing.T) {
	root := writeRoot(t, map[string]string{
		"var/lib/dpkg/status.d/libssl3":         "Package: libssl3\nVersion: 3.0.15-1\nArchitecture: arm64\n",
		"var/lib/dpkg/status.d/libssl3.md5sums": "0123456789abcdef0123456789abcdef  usr/lib/libssl.so.3\n",
	})
	got, src := packageOwners(root, []string{"/usr/lib/libssl.so.3"})
	if p := got["/usr/lib/libssl.so.3"]; p == nil || p.Version != "3.0.15-1" || p.Arch != "arm64" {
		t.Errorf("owner %+v, sources %+v", p, src)
	}
}

func TestPackageOwnersAPK(t *testing.T) {
	root := writeRoot(t, map[string]string{
		"lib/apk/db/installed": "C:Q1x=\nP:musl\nV:1.2.5-r0\nA:aarch64\nF:lib\nR:ld-musl-aarch64.so.1\nZ:Q1y=\n\n" +
			"P:libssl3\nV:3.3.2-r1\nA:aarch64\nF:usr\nF:usr/lib\nR:libssl.so.3\n\n",
		"etc/os-release": "ID=alpine\nVERSION_ID=3.20.3\n",
	})
	got, src := packageOwners(root, []string{"/usr/lib/libssl.so.3", "/lib/ld-musl-aarch64.so.1"})
	if p := got["/usr/lib/libssl.so.3"]; p == nil || *p != (ModulePackage{PackageAPK, "libssl3", "3.3.2-r1", "aarch64"}) {
		t.Errorf("libssl: %+v", p)
	}
	if p := got["/lib/ld-musl-aarch64.so.1"]; p == nil || p.Name != "musl" {
		t.Errorf("musl: %+v", p)
	}
	if src.DistroID != "alpine" {
		t.Errorf("sources %+v", src)
	}
}

func TestPackageOwnersSaysWhatItDidNotRead(t *testing.T) {
	_, src := packageOwners(writeRoot(t, map[string]string{"var/lib/rpm/rpmdb.sqlite": "x"}), []string{"/lib/a.so"})
	if len(src.DBs) != 1 || src.DBs[0].Type != PackageRPM || src.DBs[0].Read || src.DBs[0].Err == "" {
		t.Errorf("rpm: %+v", src)
	}
	if _, src := packageOwners(writeRoot(t, nil), []string{"/lib/a.so"}); len(src.DBs) != 0 {
		t.Errorf("no database: %+v", src)
	}
	if _, src := packageOwners("/nonexistent", nil); src.Err == "" {
		t.Error("an unreadable root gives no reason")
	}
	// Half a database could hide the second package that lists a file.
	root := writeRoot(t, map[string]string{
		"var/lib/dpkg/status":            dpkgStatus,
		"var/lib/dpkg/info/libssl3.list": "/usr/lib/libssl.so.3\n",
		"var/lib/dpkg/info/twin.list/x":  "",
	})
	got, src := packageOwners(root, []string{"/usr/lib/libssl.so.3"})
	if len(got) != 0 || len(src.DBs) != 1 || src.DBs[0].Read {
		t.Errorf("a list that cannot be read: owners %+v, sources %+v", got, src)
	}
}

// A container's absolute link leads into its own root, never to the host's.
func TestTargetRootConfinesLinks(t *testing.T) {
	outside := filepath.Join(t.TempDir(), "status")
	if err := os.WriteFile(outside, []byte(dpkgStatus), 0o644); err != nil {
		t.Fatal(err)
	}
	root := writeRoot(t, map[string]string{"var/lib/dpkg/info/libssl3:amd64.list": "/usr/lib/libssl.so.3\n"})
	if err := os.Symlink(outside, filepath.Join(root, "var/lib/dpkg/status")); err != nil {
		t.Fatal(err)
	}
	if got, _ := packageOwners(root, []string{"/usr/lib/libssl.so.3"}); len(got) != 0 {
		t.Errorf("read a database outside the root: %+v", got)
	}
	// The same link, with its target inside the root, is followed.
	in := filepath.Join(root, outside)
	if err := os.MkdirAll(filepath.Dir(in), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(in, []byte(dpkgStatus), 0o644); err != nil {
		t.Fatal(err)
	}
	if got, src := packageOwners(root, []string{"/usr/lib/libssl.so.3"}); got["/usr/lib/libssl.so.3"] == nil {
		t.Errorf("an absolute link inside the root: %+v %+v", got, src)
	}
}
