//go:build linux

package collector

import (
	"fmt"
	"os"
	"time"
)

// configPoll is how often the watch reads the volumes' ..data links: the
// width of the interval a swap is placed in. configRescan is how often it
// reads the target's mount table again for a volume mounted since.
const (
	configPoll   = time.Second
	configRescan = 10 * time.Second
)

// newConfigWatch finds the target's kubelet-managed volumes (#245). The host's
// view of each mount comes from pid 1's table, then ptop's own: a Secret is a
// tmpfs the target sees from its root, and only the host's table says the
// kubelet mounted it under the pod's directory.
func newConfigWatch(pid, listCap int, now time.Time) *configWatch {
	w := &configWatch{pid: pid, fs: osConfigFS, listCap: listCap}
	w.rescan(now)
	return w
}

// readMountTables reads the target's mount table, and the host's views of
// its mounts: pid 1's table, then ptop's own.
func readMountTables(pid int) (target []mountEntry, hosts [][]mountEntry, err error) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/mountinfo", pid))
	if err != nil {
		return nil, nil, err
	}
	for _, p := range []string{"/proc/1/mountinfo", "/proc/self/mountinfo"} {
		if b, err := os.ReadFile(p); err == nil {
			hosts = append(hosts, parseMountinfo(b))
		}
	}
	return parseMountinfo(data), hosts, nil
}

// PathClassesOf is the prefixes that class the paths of a process (#242, #243), to one of
// bpf's PathClass*: the system directories, its kubelet volumes, and "/" for the rest where
// its mounts could be read. pid 0 is nobody's: the system directories alone.
func PathClassesOf(pid int) map[string]uint8 {
	if pid > 0 {
		if target, hosts, err := readMountTables(pid); err == nil {
			return pathClassEntries(volumePoints(target, hosts), true)
		}
	}
	return pathClassEntries(nil, false)
}

// rescan adds the volumes mounted since the last scan. One already watched
// keeps its counts.
func (w *configWatch) rescan(now time.Time) {
	target, hosts, err := readMountTables(w.pid)
	if err != nil {
		return
	}
	have := map[string]bool{}
	for _, v := range w.vols {
		have[v.point] = true
	}
	for _, v := range discoverVolumes(target, hosts, now) {
		if !have[v.point] {
			w.vols = append(w.vols, v)
			have[v.point] = true
		}
	}
}
