package collector

import (
	"os"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/trentas/ptop/internal/bpf"
)

func TestKubeletMount(t *testing.T) {
	kube := "/var/lib/kubelet/pods/" + podUID
	for _, tc := range []struct {
		path, plugin, vol, rest string
		ok                      bool
	}{
		{kube + "/volumes/kubernetes.io~configmap/app-config", "configmap", "app-config", "", true},
		{kube + "/volumes/kubernetes.io~empty-dir/cache", "empty-dir", "cache", "", true},
		{kube + "/volumes/kubernetes.io~csi/pvc-1234/mount", "csi", "pvc-1234", "mount", true},
		{"/data/kubelet/pods/" + podUID + "/volumes/kubernetes.io~nfs/shared", "nfs", "shared", "", true},
		{kube + "/volume-subpaths/cache/app/0", "", "cache", "subpath", true},
		{kube + "/etc-hosts", "", "", "", false},
		{"/etc/app", "", "", "", false},
	} {
		uid, plugin, vol, rest, ok := kubeletMount(tc.path)
		if ok != tc.ok || plugin != tc.plugin || vol != tc.vol || rest != tc.rest || (ok && uid != podUID) {
			t.Errorf("kubeletMount(%q) = %q %q %q %q %v, want %q %q %q %v", tc.path, uid, plugin, vol, rest, ok, tc.plugin, tc.vol, tc.rest, tc.ok)
		}
	}
}

// Every plugin's volume is a volume for the path class, which configread's
// own list leaves to its three kinds.
func TestVolumePoints(t *testing.T) {
	kube := "/var/lib/kubelet/pods/" + podUID + "/volumes/kubernetes.io~"
	host := []mountEntry{
		{dev: "8:1", root: "/", point: "/"},
		{dev: "0:45", root: "/", point: kube + "secret/tls"},
		{dev: "0:47", root: "/", point: kube + "csi/pvc-1/mount"},
		{dev: "0:46", root: "/", point: "/run"},
	}
	target := []mountEntry{
		{dev: "0:70", root: "/", point: "/"},
		{dev: "8:1", root: kube + "configmap/app-config", point: "/etc/app"},
		{dev: "0:45", root: "/", point: "/etc/tls"},
		{dev: "8:1", root: kube + "empty-dir/cache", point: "/var/cache/app/"},
		{dev: "0:47", root: "/", point: "/data"},
		{dev: "8:1", root: "/var/lib/kubelet/pods/" + podUID + "/volume-subpaths/cache/app/0", point: "/etc/one.conf"},
		{dev: "0:46", root: "/", point: "/run/host"},
		{dev: "8:1", root: "/var/lib/kubelet/pods/" + podUID + "/etc-hosts", point: "/etc/hosts"},
		// The kubelet's own mount, as a target in the host's mount namespace
		// sees it: no consumer's volume.
		{dev: "0:45", root: "/", point: kube + "secret/tls"},
		// A second mount of one volume is one point each.
		{dev: "8:1", root: kube + "configmap/app-config", point: "/etc/app"},
	}
	got := volumePoints(target, [][]mountEntry{host})
	want := []string{"/etc/app", "/etc/tls", "/var/cache/app", "/data", "/etc/one.conf"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("volumePoints = %q, want %q", got, want)
	}
}

func TestPathClassEntries(t *testing.T) {
	long := "/" + strings.Repeat("x", bpf.PathClassLen)
	got := pathClassEntries([]string{"/etc/app", "/data/", "/", long}, true)
	want := map[string]uint8{
		"/":         bpf.PathClassOther,
		"/etc/app/": bpf.PathClassVolume,
		"/data/":    bpf.PathClassVolume,
	}
	for _, d := range SystemDirs {
		want[d+"/"] = bpf.PathClassSystem
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("pathClassEntries = %v, want %v", got, want)
	}
	// Without the target's mounts, a path outside the system directories
	// could be in a volume: no "/" entry, so it stays unclassified.
	if got := pathClassEntries(nil, false); got["/"] != 0 || len(got) != len(SystemDirs) {
		t.Errorf("pathClassEntries(nil, false) = %v: want the system directories alone", got)
	}
}

// TestPathClassLongestPrefix walks a path through the entries as the kernel's
// LPM trie does: the longest prefix the path begins with decides.
func TestPathClassLongestPrefix(t *testing.T) {
	classes := pathClassEntries([]string{"/etc/app", "/srv/data"}, true)
	lookup := func(p string) string {
		best := ""
		for prefix := range classes {
			if strings.HasPrefix(p, prefix) && len(prefix) > len(best) {
				best = prefix
			}
		}
		if best == "" {
			return bpf.PathClassName(bpf.PathClassUnclassified)
		}
		return bpf.PathClassName(classes[best])
	}
	for p, want := range map[string]string{
		"/usr/lib/libfoo.so.1":   "system",
		"/etc/app/app.conf":      "volume", // a volume under /etc is a volume
		"/etc/other.conf":        "system",
		"/etc/application.conf":  "system", // a prefix ends at a '/'
		"/srv/data/missing":      "volume",
		"/srv/other":             "other",
		"/ptop-no-such-dir/file": "other",
		"conf/app.yaml":          "unclassified", // relative
		"./app.yaml":             "unclassified",
	} {
		if got := lookup(p); got != want {
			t.Errorf("%s: %s, want %s", p, got, want)
		}
	}
}

// TestPathFamilyMatchesCollector holds the probe's path family to the
// collector's: a call the probe classes is one the collector calls a path,
// and a path call the probe does not class would read unclassified forever.
func TestPathFamilyMatchesCollector(t *testing.T) {
	src, err := os.ReadFile("../../internal/bpf/programs/syscalls.bpf.c")
	if err != nil {
		t.Fatal(err)
	}
	body := string(src)
	start := strings.Index(body, "static __always_inline int path_arg(")
	if start < 0 {
		t.Fatal("path_arg not found in syscalls.bpf.c")
	}
	end := strings.Index(body[start:], "\n}\n")
	var probe []string
	for _, m := range regexp.MustCompile(`case __NR_(\w+):`).FindAllStringSubmatch(body[start:start+end], -1) {
		probe = append(probe, m[1])
	}
	var collector []string
	for name := range pathCalls {
		collector = append(collector, name)
	}
	sort.Strings(probe)
	sort.Strings(collector)
	if !reflect.DeepEqual(probe, collector) {
		t.Errorf("path_arg classes %q, the collector's pathCalls are %q", probe, collector)
	}
}
