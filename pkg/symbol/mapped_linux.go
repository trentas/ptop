//go:build linux

package symbol

import (
	"bytes"
	"debug/elf"
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// MappedFiles lists the files pid has executable mappings of, sampled or not.
func MappedFiles(pid int) ([]MappedFile, error) {
	f, err := os.Open(fmt.Sprintf("/proc/%d/maps", pid))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return parseMappedFiles(f)
}

// BuildID is the GNU build-id of the image pid runs, "" when the file has none.
// It is read out of the process's memory, so a file replaced on disk still gives
// the build that is running, whatever mount namespace it is in. Where the memory
// cannot be read (Yama), the file itself is, if it is still the mapped one.
func (f MappedFile) BuildID(pid int) (string, error) {
	id, err := f.buildIDFromMemory(pid)
	if err == nil {
		return id, nil
	}
	id, ferr := f.buildIDFromFile(pid)
	if ferr == nil {
		return id, nil
	}
	return "", errors.Join(err, ferr)
}

func (f MappedFile) buildIDFromMemory(pid int) (string, error) {
	mem, err := os.Open(fmt.Sprintf("/proc/%d/mem", pid))
	if err != nil {
		return "", err
	}
	defer mem.Close()
	return f.mappedBuildID(mem)
}

func (f MappedFile) buildIDFromFile(pid int) (string, error) {
	if f.Deleted {
		return "", fmt.Errorf("%s: the mapped file has no name left", f.Path)
	}
	err := os.ErrNotExist
	for _, p := range []string{fmt.Sprintf("/proc/%d/root%s", pid, f.Path), f.Path} {
		var id string
		if id, err = f.buildIDAt(p); err == nil {
			return id, nil
		}
	}
	return "", err
}

// buildIDAt reads the build-id of the file at path, refusing any file but the
// mapped one. The device is not compared: overlayfs and btrfs report another in
// maps than stat does.
func (f MappedFile) buildIDAt(path string) (string, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return "", &os.PathError{Op: "open", Path: path, Err: err}
	}
	file := os.NewFile(uintptr(fd), path)
	defer file.Close()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return "", err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Ino != f.Ino {
		return "", fmt.Errorf("%s: not the file that is mapped", path)
	}
	magic := make([]byte, len(elf.ELFMAG))
	if _, err := file.ReadAt(magic, 0); err != nil {
		return "", err
	}
	if !bytes.Equal(magic, []byte(elf.ELFMAG)) {
		return "", nil
	}
	ef, err := elf.NewFile(file)
	if err != nil {
		return "", err
	}
	return readBuildID(ef), nil
}
