package collector

import (
	"os"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// What a process read of its kubelet-managed volumes, and whether it read them
// again after the kubelet replaced them (#245). Build-tag-free: the rules are
// what a reader has to trust, so they test on every platform.
//
// A ConfigMap, Secret or projected volume is a directory the kubelet keeps in
// the atomic writer's layout: the payload in a timestamped directory
// (..2026_12_20_10_00_00.123456789), a link ..data to it, and one link per key
// through ..data. An update writes a new timestamped directory and renames a
// new link over ..data, and only when the payload changed. In target mode
// there is no view of the kubelet, so the swap is seen as ..data pointing
// somewhere else between two polls, and its time is that interval.
//
// The opens come from the io probe's open records, already traced (#162):
// nothing new runs in the kernel. An open is matched to a volume by its path,
// in userspace. The other candidate the issue named, matching the file's mount
// id in the kernel, would add a read to every open of every file the target
// makes, for a question asked of a handful.
//
// Whether a file was read again after a swap is told by its inode, never its
// content. A swap writes every key into a new directory, so every key gets a
// new inode: an open whose inode is the key's inode now read the current
// payload, and one that is not read an older one. Nothing here opens or reads
// a file: the watch reads links, directory listings and inode numbers.

// ConfigKind is the kind of volume the kubelet manages.
type ConfigKind uint8

const (
	ConfigKindUnspecified ConfigKind = iota // a sub-path mount the host's table names only by its sub-path directory
	ConfigKindConfigMap
	ConfigKindSecret
	ConfigKindProjected
)

func (k ConfigKind) String() string {
	switch k {
	case ConfigKindConfigMap:
		return "configmap"
	case ConfigKindSecret:
		return "secret"
	case ConfigKindProjected:
		return "projected"
	}
	return "unspecified"
}

// ConfigFact is what a file's opens say against its volume's replacements.
type ConfigFact uint8

const (
	ConfigFactUnspecified ConfigFact = iota
	// ConfigRereadAfterReplacement: the last open got the file the volume
	// holds now, after a replacement.
	ConfigRereadAfterReplacement
	// ConfigNotReread: the volume was replaced, and the last open got an
	// older file. The process reads what it read before, if anything.
	ConfigNotReread
	// ConfigNeverOpened: mounted and never opened since the process's exec.
	// Only a capture that saw the exec can say it; target mode never does.
	ConfigNeverOpened
	// ConfigNotOpenedSince: not opened since the watch began. Before that is
	// unknown.
	ConfigNotOpenedSince
	// ConfigNoReplacementObserved: opened, and no replacement seen since the
	// watch began.
	ConfigNoReplacementObserved
)

func (f ConfigFact) String() string {
	switch f {
	case ConfigRereadAfterReplacement:
		return "reread_after_replacement"
	case ConfigNotReread:
		return "not_reread"
	case ConfigNeverOpened:
		return "never_opened"
	case ConfigNotOpenedSince:
		return "not_opened_since"
	case ConfigNoReplacementObserved:
		return "no_replacement_observed"
	}
	return "unspecified"
}

// mountEntry is one line of a mountinfo table: the filesystem (major:minor),
// the path within it that is the mount's root, and where it is mounted.
type mountEntry struct {
	dev, root, point string
}

// parseMountinfo reads a /proc/<pid>/mountinfo table. Fields 3, 4 and 5 are
// the device, the root and the mount point; the two paths escape space, tab,
// newline and backslash in octal.
func parseMountinfo(data []byte) []mountEntry {
	var out []mountEntry
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) < 5 {
			continue
		}
		out = append(out, mountEntry{dev: f[2], root: unescapeMount(f[3]), point: unescapeMount(f[4])})
	}
	return out
}

func unescapeMount(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+4 <= len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(v))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// kubeletPath matches a path under the kubelet's pod directory, wherever its
// root dir is (--root-dir): a volume of any plugin, or a sub-path bind of one.
var kubeletPath = regexp.MustCompile(`/pods/([0-9a-fA-F-]{8,})/(?:volumes/kubernetes\.io~([^/]+)/([^/]+)|volume-subpaths/([^/]+)/[^/]+/[^/]+)(/.*)?$`)

// kubeletMount classifies a path on the host as a kubelet volume of any kind.
// plugin is the volume plugin's name ("configmap", "empty-dir", "csi", …), and
// "" for a sub-path mount, whose kind the path does not say. rest is what lies
// below the volume's directory: empty for the volume itself, "subpath" for a
// sub-path mount.
func kubeletMount(p string) (uid, plugin, vol, rest string, ok bool) {
	m := kubeletPath.FindStringSubmatch(path.Clean(p))
	if m == nil {
		return "", "", "", "", false
	}
	if m[3] != "" {
		return m[1], m[2], m[3], strings.TrimPrefix(m[5], "/"), true
	}
	// volume-subpaths/<volume>/<container>/<index>: bound to one file.
	return m[1], "", m[4], "subpath", true
}

// kubeletVolume classifies a path on the host as a volume that holds
// configuration: a ConfigMap, a Secret, a projected volume, or a sub-path
// mount, whose kind the path does not say.
func kubeletVolume(p string) (uid string, kind ConfigKind, vol, rest string, ok bool) {
	uid, plugin, vol, rest, ok := kubeletMount(p)
	if !ok {
		return "", 0, "", "", false
	}
	switch plugin {
	case "":
		kind = ConfigKindUnspecified
	case "configmap":
		kind = ConfigKindConfigMap
	case "secret":
		kind = ConfigKindSecret
	case "projected":
		kind = ConfigKindProjected
	default:
		return "", 0, "", "", false
	}
	return uid, kind, vol, rest, true
}

// ConfigVolumeOf is the ConfigMap, Secret or projected volume a directory on the
// host is, and its pod's uid. A directory below a volume is none.
func ConfigVolumeOf(dir string) (podUID string, kind ConfigKind, volume string, ok bool) {
	podUID, kind, volume, rest, ok := kubeletVolume(dir)
	if !ok || rest != "" {
		return "", 0, "", false
	}
	return podUID, kind, volume, true
}

// ConfigVolumeOn is ConfigVolumeOf for a volume that is a filesystem of its own,
// as a Secret is: the first of the mountinfo tables that has the device
// ("major:minor") mounted as a volume says which.
func ConfigVolumeOn(device string, mountinfo ...[]byte) (podUID string, kind ConfigKind, volume string, ok bool) {
	for _, table := range mountinfo {
		for _, m := range parseMountinfo(table) {
			if m.dev != device || m.root != "/" {
				continue
			}
			if podUID, kind, volume, ok = ConfigVolumeOf(m.point); ok {
				return podUID, kind, volume, true
			}
		}
	}
	return "", 0, "", false
}

// hostPaths are the paths a mount of the target's is reached by on the host:
// every mount of the same filesystem whose root holds the target mount's root,
// with the rest appended. The target's own root comes last, for a view of the
// host that has none of them: it is the host path when the host mounts that
// filesystem at its root.
func hostPaths(m mountEntry, hosts [][]mountEntry) []string {
	var out []string
	for _, table := range hosts {
		for _, h := range table {
			if h.dev != m.dev {
				continue
			}
			rel, ok := strings.CutPrefix(m.root, h.root)
			if !ok || (rel != "" && !strings.HasPrefix(rel, "/") && h.root != "/") {
				continue
			}
			out = append(out, path.Join(h.point, rel))
		}
	}
	return append(out, m.root)
}

// watchedVolume is one kubelet-managed volume the target mounts.
type watchedVolume struct {
	uid, name string
	kind      ConfigKind
	point     string // where the target mounts it, in its mount namespace
	subPath   bool
	subKey    string // a sub-path mount's file
	from      time.Time

	data     string // ..data's target at the last poll
	polled   time.Time
	swaps    int
	swapFrom time.Time // the last swap happened after this poll…
	swapBy   time.Time // …and by this one
	files    map[string]*watchedFile
}

type watchedFile struct {
	opens       uint64
	first, last time.Time
	lastIno     uint64 // the inode the last open got; 0 when the kernel could not read it
	curIno      uint64 // the key's inode at the last poll
	present     bool   // listed in the volume at the last poll
}

func (v *watchedVolume) file(key string) *watchedFile {
	f := v.files[key]
	if f == nil {
		f = &watchedFile{}
		v.files[key] = f
	}
	return f
}

// discoverVolumes finds the kubelet-managed volumes among the target's mounts.
// A volume reached by two mounts is watched at each. A mount whose own mount
// point is in the kubelet's tree is the kubelet's, not a consumer's: a target
// in the host's mount namespace sees every pod's Secrets mounted there, and
// none of them is its volume.
func discoverVolumes(target []mountEntry, hosts [][]mountEntry, now time.Time) []*watchedVolume {
	var out []*watchedVolume
	for _, m := range target {
		if _, _, _, _, kubelet := kubeletVolume(m.point); kubelet {
			continue
		}
		for _, hp := range hostPaths(m, hosts) {
			uid, kind, vol, rest, ok := kubeletVolume(hp)
			if !ok {
				continue
			}
			v := &watchedVolume{uid: uid, name: vol, kind: kind, point: path.Clean(m.point), from: now,
				files: map[string]*watchedFile{}}
			if rest != "" {
				v.subPath = true
				v.subKey = path.Base(m.root)
			}
			out = append(out, v)
			break
		}
	}
	return out
}

// volumeKey is the key an open of rel, a path inside a volume's directory,
// read: the timestamped directory or ..data in front of it dropped. A name
// of the writer's own (..data, ..2026_…) is no key.
func volumeKey(rel string) (string, bool) {
	rel = strings.TrimPrefix(path.Clean("/"+rel), "/")
	if rel == "" {
		return "", false
	}
	first, rest, nested := strings.Cut(rel, "/")
	if strings.HasPrefix(first, "..") {
		if !nested || rest == "" {
			return "", false
		}
		return rest, true
	}
	return rel, true
}

// configFS is what the watch reads, and nothing else: no call here opens a
// file's content.
type configFS struct {
	readlink func(string) (string, error)
	ino      func(string) (uint64, bool) // stat, following links
	names    func(string) ([]string, error)
}

// configWatch holds the target's volumes and what it opened in them.
type configWatch struct {
	pid     int
	fs      configFS
	vols    []*watchedVolume
	listCap int
}

// match is the volume and key an open of name read, if any: the file's name
// in the target's mount namespace.
//
// It runs for every open the target makes, so it allocates nothing for an
// open outside every volume. The namer's names are clean already: a link the
// kernel printed, or a path made absolute by filepath.Join.
func (w *configWatch) match(name string) (*watchedVolume, string, bool) {
	for _, v := range w.vols {
		if v.subPath {
			if name == v.point {
				return v, v.subKey, true
			}
			continue
		}
		n := len(v.point)
		if len(name) <= n+1 || name[n] != '/' || name[:n] != v.point {
			continue
		}
		if key, ok := volumeKey(name[n+1:]); ok {
			return v, key, true
		}
	}
	return nil, "", false
}

// count takes one open of key in v: the inode it got, and when.
func (v *watchedVolume) count(key string, ino uint64, at time.Time) {
	f := v.file(key)
	f.opens++
	if f.first.IsZero() || at.Before(f.first) {
		f.first = at
	}
	if !at.Before(f.last) {
		f.last, f.lastIno = at, ino
	}
}

// opened takes one open the io probe saw, matched and counted.
func (w *configWatch) opened(name string, ino uint64, at time.Time) {
	if v, key, ok := w.match(name); ok {
		v.count(key, ino, at)
	}
}

// root is a path inside the target's mount namespace, reached from ptop's.
func (w *configWatch) root(p string) string {
	return "/proc/" + strconv.Itoa(w.pid) + "/root" + p
}

// poll reads every volume's ..data link and its keys' inodes. A link that
// points elsewhere than at the last poll is a swap between the two.
func (w *configWatch) poll(now time.Time) {
	for _, v := range w.vols {
		if v.subPath {
			if ino, ok := w.fs.ino(w.root(v.point)); ok {
				f := v.file(v.subKey)
				f.curIno, f.present = ino, true
			}
			continue
		}
		dir := w.root(v.point)
		data, err := w.fs.readlink(dir + "/..data")
		if err != nil {
			continue // not the writer's layout, or gone
		}
		if v.data != "" && data != v.data {
			v.swaps++
			v.swapFrom, v.swapBy = v.polled, now
		}
		v.data, v.polled = data, now
		names, err := w.fs.names(dir)
		if err != nil {
			continue
		}
		listed := map[string]bool{}
		for _, n := range names {
			if strings.HasPrefix(n, "..") {
				continue
			}
			listed[n] = true
			f := v.file(n)
			f.present = true
			if ino, ok := w.fs.ino(dir + "/" + n); ok {
				f.curIno = ino
			}
		}
		for k, f := range v.files {
			// A nested key (dir/key) is listed by its first component.
			first, _, _ := strings.Cut(k, "/")
			if !listed[k] && !listed[first] {
				// Gone: no current inode, so the fact goes by time.
				f.present, f.curIno = false, 0
			}
		}
	}
}

// fact is a file's fact against its volume.
func (v *watchedVolume) fact(f *watchedFile) ConfigFact {
	switch {
	case f.opens == 0:
		return ConfigNotOpenedSince
	case v.subPath || v.swaps == 0:
		// A sub-path mount is bound to one file and never follows a swap.
		return ConfigNoReplacementObserved
	case f.lastIno != 0 && f.curIno != 0:
		if f.lastIno == f.curIno {
			return ConfigRereadAfterReplacement
		}
		return ConfigNotReread
	case f.last.After(v.swapBy):
		return ConfigRereadAfterReplacement
	case !f.last.After(v.swapFrom):
		return ConfigNotReread
	}
	return ConfigFactUnspecified // an open inside the swap's interval, with no inode to tell
}

// reading is the watch now: every volume, its files cut at the list cap, the
// opened ones first, the most recent open first.
func (w *configWatch) reading(now time.Time) ConfigReads {
	out := ConfigReads{Timestamp: now}
	for _, v := range w.vols {
		cv := ConfigVolume{
			Name: v.name, Kind: v.kind, PodUID: v.uid, MountPoint: v.point, SubPath: v.subPath,
			ObservedFrom: v.from, Replacements: v.swaps, ReplacedAfter: v.swapFrom, ReplacedBy: v.swapBy,
		}
		keys := make([]string, 0, len(v.files))
		for k, f := range v.files {
			if f.present || f.opens > 0 {
				keys = append(keys, k)
			}
		}
		sort.Slice(keys, func(i, j int) bool {
			a, b := v.files[keys[i]], v.files[keys[j]]
			if !a.last.Equal(b.last) {
				return a.last.After(b.last)
			}
			return keys[i] < keys[j]
		})
		cv.TotalFiles = len(keys)
		n := len(keys)
		if w.listCap > 0 && n > w.listCap {
			n = w.listCap
		}
		for _, k := range keys[n:] {
			cv.OmittedOpens += v.files[k].opens
		}
		for _, k := range keys[:n] {
			f := v.files[k]
			cv.Files = append(cv.Files, ConfigFile{Name: k, Opens: f.opens, FirstOpen: f.first, LastOpen: f.last,
				Fact: v.fact(f), Removed: !f.present && !v.subPath})
		}
		out.Volumes = append(out.Volumes, cv)
	}
	return out
}

// osConfigFS reads through the real filesystem.
var osConfigFS = configFS{
	readlink: os.Readlink,
	ino: func(p string) (uint64, bool) {
		fi, err := os.Stat(p)
		if err != nil {
			return 0, false
		}
		return fileIno(fi)
	},
	names: func(p string) ([]string, error) {
		ents, err := os.ReadDir(p)
		if err != nil {
			return nil, err
		}
		out := make([]string, len(ents))
		for i, e := range ents {
			out[i] = e.Name()
		}
		return out, nil
	},
}
