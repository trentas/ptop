package collector

import (
	"errors"
	"reflect"
	"testing"
	"time"
)

const podUID = "0f1e2d3c-4b5a-6978-8a9b-0c1d2e3f4a5b"

func TestParseMountinfo(t *testing.T) {
	got := parseMountinfo([]byte(
		"36 35 98:0 /mnt1 /mnt2 rw,noatime master:1 - ext3 /dev/root rw,errors=continue\n" +
			"40 36 0:45 / /etc/my\\040conf ro,relatime - tmpfs tmpfs rw\n" +
			"\n"))
	want := []mountEntry{{dev: "98:0", root: "/mnt1", point: "/mnt2"}, {dev: "0:45", root: "/", point: "/etc/my conf"}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("parseMountinfo = %+v, want %+v", got, want)
	}
}

func TestKubeletVolume(t *testing.T) {
	for _, tc := range []struct {
		path      string
		kind      ConfigKind
		vol, rest string
		ok        bool
	}{
		{"/var/lib/kubelet/pods/" + podUID + "/volumes/kubernetes.io~configmap/app-config", ConfigKindConfigMap, "app-config", "", true},
		{"/data/kubelet/pods/" + podUID + "/volumes/kubernetes.io~secret/tls", ConfigKindSecret, "tls", "", true},
		{"/var/lib/kubelet/pods/" + podUID + "/volumes/kubernetes.io~projected/kube-api-access-x", ConfigKindProjected, "kube-api-access-x", "", true},
		// A sub-path mount's root is the file it binds.
		{"/var/lib/kubelet/pods/" + podUID + "/volumes/kubernetes.io~configmap/app-config/..2026_12_20_10_00_00.1/app.conf", ConfigKindConfigMap, "app-config", "..2026_12_20_10_00_00.1/app.conf", true},
		{"/var/lib/kubelet/pods/" + podUID + "/volume-subpaths/app-config/app/0", ConfigKindUnspecified, "app-config", "subpath", true},
		// Not the kubelet's, or a volume kind this does not watch.
		{"/var/lib/kubelet/pods/" + podUID + "/volumes/kubernetes.io~empty-dir/cache", 0, "", "", false},
		{"/var/lib/kubelet/pods/" + podUID + "/volumes/kubernetes.io~csi/secrets-store/mount", 0, "", "", false},
		{"/etc/app", 0, "", "", false},
	} {
		uid, kind, vol, rest, ok := kubeletVolume(tc.path)
		if ok != tc.ok || kind != tc.kind || vol != tc.vol || rest != tc.rest || (ok && uid != podUID) {
			t.Errorf("kubeletVolume(%q) = %q %v %q %q %v, want %v %q %q %v", tc.path, uid, kind, vol, rest, ok, tc.kind, tc.vol, tc.rest, tc.ok)
		}
	}
}

// A ConfigMap is a directory on the node's disk, and its bind's root says
// where. A Secret is a tmpfs whose root is "/": only the host's table says the
// kubelet mounted it under the pod's directory.
func TestDiscoverVolumes(t *testing.T) {
	kube := "/var/lib/kubelet/pods/" + podUID + "/volumes/kubernetes.io~"
	host := []mountEntry{
		{dev: "8:1", root: "/", point: "/"},
		{dev: "0:45", root: "/", point: kube + "secret/tls"},
		{dev: "0:46", root: "/", point: "/run"},
	}
	target := []mountEntry{
		{dev: "0:70", root: "/", point: "/"},
		{dev: "8:1", root: kube + "configmap/app-config", point: "/etc/app"},
		{dev: "0:45", root: "/", point: "/etc/tls"},
		{dev: "8:1", root: kube + "configmap/app-config/..2026_12_20_10_00_00.1/extra.conf", point: "/etc/extra.conf"},
		{dev: "0:46", root: "/", point: "/run/host"},
		// The kubelet's own mount, as a target in the host's mount namespace
		// sees it: no consumer's volume.
		{dev: "0:45", root: "/", point: kube + "secret/tls"},
	}
	now := time.Unix(100, 0)
	var got []watchedVolume
	for _, v := range discoverVolumes(target, [][]mountEntry{host}, now) {
		v.files = nil
		got = append(got, *v)
	}
	want := []watchedVolume{
		{uid: podUID, name: "app-config", kind: ConfigKindConfigMap, point: "/etc/app", from: now},
		{uid: podUID, name: "tls", kind: ConfigKindSecret, point: "/etc/tls", from: now},
		{uid: podUID, name: "app-config", kind: ConfigKindConfigMap, point: "/etc/extra.conf", from: now, subPath: true, subKey: "extra.conf"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("discoverVolumes:\n got %+v\nwant %+v", got, want)
	}
}

func TestVolumeKey(t *testing.T) {
	for rel, want := range map[string]string{
		"app.conf":                             "app.conf",
		"..2026_12_20_10_00_00.1/app.conf":     "app.conf",
		"..data/app.conf":                      "app.conf",
		"..2026_12_20_10_00_00.1/dir/key.json": "dir/key.json",
		"..data":                               "",
		"":                                     "",
	} {
		got, ok := volumeKey(rel)
		if got != want || ok != (want != "") {
			t.Errorf("volumeKey(%q) = %q %v, want %q", rel, got, ok, want)
		}
	}
}

// fakeVolume is one volume directory in the atomic writer's layout, as the
// watch reads it.
type fakeVolume struct {
	data string
	keys map[string]uint64 // key → its inode through ..data
}

func (v *fakeVolume) fs(root string) configFS {
	return configFS{
		readlink: func(p string) (string, error) {
			if p != root+"/..data" {
				return "", errors.New("no link")
			}
			return v.data, nil
		},
		ino: func(p string) (uint64, bool) {
			for k, ino := range v.keys {
				if p == root+"/"+k {
					return ino, true
				}
			}
			return 0, false
		},
		names: func(p string) ([]string, error) {
			out := []string{"..data", v.data}
			for k := range v.keys {
				out = append(out, k)
			}
			return out, nil
		},
	}
}

// The facts, against a volume replaced once: a file opened again reads the
// new inode, one not opened again the old, one never opened is unknown
// before the watch, and the swap is placed between two polls.
func TestConfigWatchFacts(t *testing.T) {
	t0 := time.Unix(1000, 0)
	at := func(s int) time.Time { return t0.Add(time.Duration(s) * time.Second) }
	vol := &fakeVolume{data: "..2026_1", keys: map[string]uint64{"app.conf": 11, "other.conf": 12, "unused.conf": 13}}
	w := &configWatch{pid: 7, fs: vol.fs("/proc/7/root/etc/app"), listCap: 8,
		vols: []*watchedVolume{{uid: podUID, name: "app-config", kind: ConfigKindConfigMap, point: "/etc/app", from: t0, files: map[string]*watchedFile{}}}}

	w.poll(at(0))
	w.opened("/etc/app/..2026_1/app.conf", 11, at(1))
	w.opened("/etc/app/other.conf", 12, at(2))
	w.opened("/etc/app/..data", 99, at(2)) // the writer's own name: no key
	w.poll(at(3))
	// The kubelet swaps: every key gets a new inode.
	vol.data, vol.keys = "..2026_2", map[string]uint64{"app.conf": 21, "other.conf": 22, "unused.conf": 23}
	w.poll(at(4))
	w.opened("/etc/app/..2026_2/app.conf", 21, at(5))
	w.poll(at(6))

	r := w.reading(at(6))
	v := r.Volumes[0]
	if v.Replacements != 1 || !v.ReplacedAfter.Equal(at(3)) || !v.ReplacedBy.Equal(at(4)) {
		t.Errorf("replacement = %d in (%v, %v], want 1 in (%v, %v]", v.Replacements, v.ReplacedAfter, v.ReplacedBy, at(3), at(4))
	}
	want := []ConfigFile{
		{Name: "app.conf", Opens: 2, FirstOpen: at(1), LastOpen: at(5), Fact: ConfigRereadAfterReplacement},
		{Name: "other.conf", Opens: 1, FirstOpen: at(2), LastOpen: at(2), Fact: ConfigNotReread},
		{Name: "unused.conf", Fact: ConfigNotOpenedSince},
	}
	if !reflect.DeepEqual(v.Files, want) || v.TotalFiles != 3 {
		t.Errorf("files:\n got %+v\nwant %+v", v.Files, want)
	}
}

// Without a swap, an opened file has no replacement to be judged against.
// A key removed since it was opened stays, marked. The list is cut at the
// cap, and the opens cut are counted.
func TestConfigWatchNoSwapAndCap(t *testing.T) {
	t0 := time.Unix(1000, 0)
	vol := &fakeVolume{data: "..2026_1", keys: map[string]uint64{"a": 1, "b": 2, "c": 3}}
	w := &configWatch{pid: 7, fs: vol.fs("/proc/7/root/etc/app"), listCap: 2,
		vols: []*watchedVolume{{name: "cfg", kind: ConfigKindConfigMap, point: "/etc/app", from: t0, files: map[string]*watchedFile{}}}}
	w.poll(t0)
	w.opened("/etc/app/a", 1, t0.Add(time.Second))
	w.opened("/etc/app/b", 2, t0.Add(2*time.Second))
	w.opened("/etc/app/b", 2, t0.Add(3*time.Second))
	w.opened("/etc/app/c", 3, t0.Add(500*time.Millisecond))
	delete(vol.keys, "b")
	w.poll(t0.Add(4 * time.Second))
	v := w.reading(t0.Add(4 * time.Second)).Volumes[0]
	want := []ConfigFile{
		{Name: "b", Opens: 2, FirstOpen: t0.Add(2 * time.Second), LastOpen: t0.Add(3 * time.Second), Fact: ConfigNoReplacementObserved, Removed: true},
		{Name: "a", Opens: 1, FirstOpen: t0.Add(time.Second), LastOpen: t0.Add(time.Second), Fact: ConfigNoReplacementObserved},
	}
	if !reflect.DeepEqual(v.Files, want) || v.TotalFiles != 3 || v.OmittedOpens != 1 || v.Replacements != 0 {
		t.Errorf("volume = %+v, want files %+v, 3 in all, 1 open omitted", v, want)
	}
}

// A sub-path mount is one file: an open of the mount point is an open of its
// key, and it is never replaced, whatever the volume behind it does.
func TestConfigWatchSubPath(t *testing.T) {
	t0 := time.Unix(1000, 0)
	w := &configWatch{pid: 7, listCap: 8, fs: configFS{
		readlink: func(string) (string, error) { return "", errors.New("a file has no ..data") },
		ino:      func(p string) (uint64, bool) { return 5, p == "/proc/7/root/etc/extra.conf" },
		names:    func(string) ([]string, error) { return nil, errors.New("not a directory") },
	}, vols: []*watchedVolume{{name: "cfg", point: "/etc/extra.conf", subPath: true, subKey: "extra.conf", from: t0, files: map[string]*watchedFile{}}}}
	w.poll(t0)
	w.opened("/etc/extra.conf", 5, t0.Add(time.Second))
	w.opened("/etc/extra.conf.bak", 6, t0.Add(time.Second))
	v := w.reading(t0.Add(2 * time.Second)).Volumes[0]
	want := []ConfigFile{{Name: "extra.conf", Opens: 1, FirstOpen: t0.Add(time.Second), LastOpen: t0.Add(time.Second), Fact: ConfigNoReplacementObserved}}
	if !v.SubPath || !reflect.DeepEqual(v.Files, want) {
		t.Errorf("sub-path volume = %+v, want %+v", v, want)
	}
}

// With no inode to compare, the time decides, and an open inside the swap's
// interval says nothing.
func TestConfigFactWithoutInodes(t *testing.T) {
	t0 := time.Unix(1000, 0)
	v := &watchedVolume{swaps: 1, swapFrom: t0, swapBy: t0.Add(time.Second)}
	for _, tc := range []struct {
		last time.Time
		want ConfigFact
	}{
		{t0.Add(-time.Second), ConfigNotReread},
		{t0, ConfigNotReread},
		{t0.Add(500 * time.Millisecond), ConfigFactUnspecified},
		{t0.Add(2 * time.Second), ConfigRereadAfterReplacement},
	} {
		if got := v.fact(&watchedFile{opens: 1, last: tc.last}); got != tc.want {
			t.Errorf("last open at %v: %s, want %s", tc.last.Sub(t0), got, tc.want)
		}
	}
}

// BenchmarkConfigWatchOpened is the cost the userspace match adds to each
// open record the io collector reads, with a pod's worth of volumes mounted:
// the price of matching by path instead of reading a mount id in the kernel.
func BenchmarkConfigWatchOpened(b *testing.B) {
	t0 := time.Unix(1000, 0)
	w := &configWatch{pid: 7, listCap: 8}
	for _, p := range []string{"/etc/app", "/etc/tls", "/var/run/secrets/kubernetes.io/serviceaccount", "/etc/extra"} {
		w.vols = append(w.vols, &watchedVolume{point: p, from: t0, files: map[string]*watchedFile{}})
	}
	b.Run("outside", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			w.opened("/usr/lib/x86_64-linux-gnu/libssl.so.3", 42, t0)
		}
	})
	b.Run("inside", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			w.opened("/var/run/secrets/kubernetes.io/serviceaccount/..2026_12_20_10_00_00.1/token", 42, t0)
		}
	})
}
