package node

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

// machineRoot is the root of the machine's first process: ptop's own is a container's,
// where it runs in one.
const machineRoot = "/proc/1/root"

// statDisk reads the filesystem mounted at a point of the machine's.
func statDisk(point, device string) (diskLevel, error) {
	fd, err := unix.Open(machineRoot+point, unix.O_PATH|unix.O_CLOEXEC, 0)
	if errors.Is(err, unix.EACCES) || errors.Is(err, unix.EPERM) { // ptop's own, as machineMounts
		fd, err = unix.Open(point, unix.O_PATH|unix.O_CLOEXEC, 0)
	}
	if err != nil {
		return diskLevel{}, err
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return diskLevel{}, err
	}
	// A subvolume has a number of its own, and is not told from another mount.
	if on := deviceOf(st.Dev); on != device && !strings.HasPrefix(device, "0:") {
		return diskLevel{}, unix.ESTALE // another filesystem is mounted over it
	}
	var fs unix.Statfs_t
	if err := unix.Fstatfs(fd, &fs); err != nil {
		return diskLevel{}, err
	}
	unit := uint64(fs.Frsize)
	if unit == 0 {
		unit = uint64(fs.Bsize)
	}
	return diskLevel{
		total: fs.Blocks * unit, used: (fs.Blocks - fs.Bfree) * unit, available: fs.Bavail * unit,
		inodes: fs.Files, usedInodes: fs.Files - fs.Ffree,
	}, nil
}

func deviceOf(dev uint64) string { return fmt.Sprintf("%d:%d", unix.Major(dev), unix.Minor(dev)) }

// statHeld looks at the file behind a thread's descriptor, without opening it.
func statHeld(tid, fd uint32) (heldFile, error) {
	at := fmt.Sprintf("/proc/%d/fd/%d", tid, fd)
	var st unix.Stat_t
	if err := unix.Stat(at, &st); err != nil {
		return heldFile{}, err
	}
	name, _ := os.Readlink(at)
	return heldFile{
		device: deviceOf(st.Dev), ino: st.Ino, bytes: uint64(st.Blocks) * 512,
		path: strings.TrimSuffix(name, " (deleted)"), deleted: st.Nlink == 0,
		mounts: func() []mountPoint {
			b, err := os.ReadFile(fmt.Sprintf("/proc/%d/mountinfo", tid))
			if err != nil {
				return nil
			}
			return mountPoints(b)
		},
	}, nil
}
