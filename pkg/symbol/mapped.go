package symbol

import (
	"bufio"
	"bytes"
	"debug/elf"
	"encoding/binary"
	"errors"
	"io"
	"strconv"
	"strings"
)

// mapping is one line of /proc/<pid>/maps.
type mapping struct {
	start, end uint64
	exec       bool
	off        uint64
	dev        string
	ino        uint64
	path       string // as the kernel prints it, " (deleted)" included; "" when anonymous
}

// scanMaps calls fn for each mapping in r, the text of /proc/<pid>/maps. A line
// it cannot parse is skipped.
func scanMaps(r io.Reader, fn func(mapping)) error {
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		if m, ok := parseMapping(sc.Text()); ok {
			fn(m)
		}
	}
	return sc.Err()
}

// parseMapping reads "start-end perms offset dev inode   path". The path is
// everything after the padding, spaces of its own included.
func parseMapping(line string) (mapping, bool) {
	var f [5]string
	rest := line
	for i := range f {
		rest = strings.TrimLeft(rest, " ")
		n := strings.IndexByte(rest, ' ')
		if n < 0 {
			if i < len(f)-1 {
				return mapping{}, false
			}
			n = len(rest)
		}
		f[i], rest = rest[:n], rest[n:]
	}
	lo, hi, ok := strings.Cut(f[0], "-")
	if !ok {
		return mapping{}, false
	}
	var (
		m    mapping
		errs [4]error
	)
	m.start, errs[0] = strconv.ParseUint(lo, 16, 64)
	m.end, errs[1] = strconv.ParseUint(hi, 16, 64)
	m.off, errs[2] = strconv.ParseUint(f[2], 16, 64)
	m.ino, errs[3] = strconv.ParseUint(f[4], 10, 64)
	if errors.Join(errs[:]...) != nil {
		return mapping{}, false
	}
	m.exec = strings.Contains(f[1], "x")
	m.dev = f[3]
	// The kernel escapes a newline in a path, and nothing else.
	m.path = strings.ReplaceAll(strings.TrimLeft(rest, " "), `\012`, "\n")
	return m, true
}

// AddrRange is a range of runtime addresses, end excluded.
type AddrRange struct{ Start, End uint64 }

// MappedFile is one file a process has executable mappings of (#290).
type MappedFile struct {
	// Path is the file's path as /proc/<pid>/maps gives it, without the
	// kernel's " (deleted)" mark: from the root of the target's mount namespace.
	Path string
	// Deleted is the kernel's mark: no name leads to this file any more. It was
	// removed, or another file was renamed over it.
	Deleted bool
	Dev     string
	Ino     uint64
	// Exec are its executable mappings, in address order.
	Exec []AddrRange

	segs []fileSeg // every mapping of the file, executable or not
}

// fileSeg is a run of the file's bytes in the process's memory.
type fileSeg struct{ addr, off, size uint64 }

// deletedMark is what the kernel appends to the path of an unlinked file.
const deletedMark = " (deleted)"

// notAFile reports whether a mapping's path is a name the kernel gives to shared
// memory or a device, not to a file with code in it. A memfd is kept: code can
// be loaded from one.
func notAFile(path string) bool {
	for _, p := range []string{"/SYSV", "/dev/zero", "/anon_hugepage"} {
		if strings.HasPrefix(path, p) {
			return true
		}
	}
	return strings.HasPrefix(path, "/dev/") && !strings.HasPrefix(path, "/dev/shm/")
}

// parseMappedFiles folds a maps listing into the files with at least one
// executable mapping, in address order.
func parseMappedFiles(r io.Reader) ([]MappedFile, error) {
	type key struct {
		dev  string
		ino  uint64
		path string
	}
	at := map[key]int{}
	var all []MappedFile
	err := scanMaps(r, func(m mapping) {
		if !strings.HasPrefix(m.path, "/") || notAFile(m.path) {
			return
		}
		k := key{m.dev, m.ino, m.path}
		i, ok := at[k]
		if !ok {
			i = len(all)
			at[k] = i
			f := MappedFile{Dev: m.dev, Ino: m.ino}
			f.Path, f.Deleted = strings.CutSuffix(m.path, deletedMark)
			// A memfd never had a name, so the mark says nothing about it.
			f.Deleted = f.Deleted && !strings.HasPrefix(f.Path, "/memfd:")
			all = append(all, f)
		}
		all[i].segs = append(all[i].segs, fileSeg{addr: m.start, off: m.off, size: m.end - m.start})
		if m.exec {
			all[i].Exec = append(all[i].Exec, AddrRange{m.start, m.end})
		}
	})
	var out []MappedFile
	for _, f := range all {
		if len(f.Exec) > 0 {
			out = append(out, f)
		}
	}
	return out, err
}

// SameMapping reports whether f and g are one file mapped at one place: the
// file did not go away and come back between two readings.
func (f MappedFile) SameMapping(g MappedFile) bool {
	if f.Dev != g.Dev || f.Ino != g.Ino {
		return false
	}
	for _, a := range f.Exec {
		for _, b := range g.Exec {
			if a.Start < b.End && b.Start < a.End {
				return true
			}
		}
	}
	return false
}

// errNotMapped is a part of the file the process has no mapping of.
var errNotMapped = errors.New("not mapped")

// readMapped reads file bytes [off, off+len(b)) out of the process's memory.
func (f MappedFile) readMapped(mem io.ReaderAt, b []byte, off uint64) error {
	for _, s := range f.segs {
		if off >= s.off && off-s.off < s.size && uint64(len(b)) <= s.size-(off-s.off) {
			_, err := mem.ReadAt(b, int64(s.addr+off-s.off))
			return err
		}
	}
	return errNotMapped
}

// maxNoteBytes bounds a PT_NOTE segment worth reading: a build-id's is 36
// bytes, and a size out of a target's memory is not to be trusted.
const maxNoteBytes = 64 << 10

// mappedBuildID reads the GNU build-id from the image in the process's memory:
// the ELF header, the program headers and the notes, which a loader maps with
// the first segment. "" with no error is a file that has none, or is not ELF.
func (f MappedFile) mappedBuildID(mem io.ReaderAt) (string, error) {
	hdr := make([]byte, 64)
	if err := f.readMapped(mem, hdr, 0); err != nil {
		return "", err
	}
	if !bytes.HasPrefix(hdr, []byte(elf.ELFMAG)) {
		return "", nil
	}
	var bo binary.ByteOrder = binary.LittleEndian
	if elf.Data(hdr[elf.EI_DATA]) == elf.ELFDATA2MSB {
		bo = binary.BigEndian
	}
	is64 := elf.Class(hdr[elf.EI_CLASS]) == elf.ELFCLASS64
	var phoff uint64
	var phentsize, phnum int
	if is64 {
		phoff = bo.Uint64(hdr[32:])
		phentsize, phnum = int(bo.Uint16(hdr[54:])), int(bo.Uint16(hdr[56:]))
	} else {
		phoff = uint64(bo.Uint32(hdr[28:]))
		phentsize, phnum = int(bo.Uint16(hdr[42:])), int(bo.Uint16(hdr[44:]))
	}
	want := 56
	if !is64 {
		want = 32
	}
	if phentsize < want || phnum == 0 {
		return "", nil
	}
	ph := make([]byte, phentsize*phnum) // two uint16s: 4 GiB would need both at their maximum
	if len(ph) > maxNoteBytes {
		return "", errors.New("implausible program headers")
	}
	if err := f.readMapped(mem, ph, phoff); err != nil {
		return "", err
	}
	for ; len(ph) >= phentsize; ph = ph[phentsize:] {
		if elf.ProgType(bo.Uint32(ph)) != elf.PT_NOTE {
			continue
		}
		var off, size uint64
		if is64 {
			off, size = bo.Uint64(ph[8:]), bo.Uint64(ph[32:])
		} else {
			off, size = uint64(bo.Uint32(ph[4:])), uint64(bo.Uint32(ph[16:]))
		}
		if size == 0 || size > maxNoteBytes {
			continue
		}
		note := make([]byte, size)
		if err := f.readMapped(mem, note, off); err != nil {
			return "", err
		}
		if id := parseBuildIDNote(note, bo); id != "" {
			return id, nil
		}
	}
	return "", nil
}
