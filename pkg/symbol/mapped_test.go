package symbol

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"errors"
	"io"
	"strings"
	"testing"
)

const mapsFixture = `aaaa00000000-aaaa00001000 r--p 00000000 00:21 100                        /usr/bin/app
aaaa00001000-aaaa00002000 r-xp 00001000 00:21 100                        /usr/bin/app
bbbb00000000-bbbb00010000 r-xp 00000000 00:21 100                        /home/x/app
cccc00000000-cccc00001000 r--p 00000000 00:21 200                        /usr/share/locale/locale-archive
dddd00000000-dddd00001000 r-xp 00000000 00:21 300                        /usr/lib/libssl.so.3 (deleted)
eeee00000000-eeee00001000 r-xp 00000000 00:21 301                        /usr/lib/libssl.so.3
eeee00002000-eeee00003000 r-xp 00000000 00:01 9                          /memfd:jit code (deleted)
eeee00004000-eeee00005000 rwxs 00000000 00:01 10                         /dev/zero (deleted)
eeee00006000-eeee00007000 rwxs 00000000 00:01 11                         /SYSV00000000 (deleted)
eeee00008000-eeee00009000 r-xp 00000000 00:21 400                        /opt/two  spaces/lib.so
eeee0000a000-eeee0000b000 r-xp 00000000 00:21 401                        /opt/new\012line.so
eeee0000c000-eeee0000d000 rwxp 00000000 00:00 0 
ffff00000000-ffff00001000 r-xp 00000000 00:00 0                          [vdso]
garbage
`

func TestParseMappedFiles(t *testing.T) {
	files, err := parseMappedFiles(strings.NewReader(mapsFixture))
	if err != nil {
		t.Fatal(err)
	}
	type want struct {
		path    string
		ino     uint64
		deleted bool
	}
	// One inode number on one device is two files on btrfs, where each
	// subvolume numbers its own.
	wants := []want{
		{"/usr/bin/app", 100, false},
		{"/home/x/app", 100, false},
		{"/usr/lib/libssl.so.3", 300, true},
		{"/usr/lib/libssl.so.3", 301, false},
		{"/memfd:jit code", 9, false},
		{"/opt/two  spaces/lib.so", 400, false},
		{"/opt/new\nline.so", 401, false},
	}
	if len(files) != len(wants) {
		t.Fatalf("%d files, want %d: %+v", len(files), len(wants), files)
	}
	for i, w := range wants {
		f := files[i]
		if f.Path != w.path || f.Ino != w.ino || f.Deleted != w.deleted {
			t.Errorf("file %d = %q ino %d deleted %v, want %+v", i, f.Path, f.Ino, f.Deleted, w)
		}
	}
	if f := files[0]; len(f.segs) != 2 || len(f.Exec) != 1 || f.Exec[0].Start != 0xaaaa00001000 {
		t.Errorf("app: segs %v exec %v", f.segs, f.Exec)
	}
	if files[0].SameMapping(files[1]) {
		t.Error("two files with one inode number read as one mapping")
	}
	if !files[2].SameMapping(files[2]) {
		t.Error("a mapping is not itself")
	}
}

// memory is a process's memory with one range of it mapped.
type memory struct {
	at uint64
	b  []byte
}

func (m memory) ReadAt(p []byte, off int64) (int, error) {
	o := uint64(off)
	if o < m.at || o+uint64(len(p)) > m.at+uint64(len(m.b)) {
		return 0, io.ErrUnexpectedEOF
	}
	return copy(p, m.b[o-m.at:]), nil
}

// elfPage is the first page of an ELF64 file whose second PT_NOTE is a build-id.
func elfPage(bo binary.ByteOrder, data elf.Data, id []byte) []byte {
	b := make([]byte, 4096)
	copy(b, elf.ELFMAG)
	b[elf.EI_CLASS], b[elf.EI_DATA] = byte(elf.ELFCLASS64), byte(data)
	bo.PutUint64(b[32:], 64)
	bo.PutUint16(b[54:], 56)
	bo.PutUint16(b[56:], 3)
	ph := func(i int, typ elf.ProgType, off, size uint64) {
		p := b[64+56*i:]
		bo.PutUint32(p, uint32(typ))
		bo.PutUint64(p[8:], off)
		bo.PutUint64(p[32:], size)
	}
	ph(0, elf.PT_LOAD, 0, 4096)
	ph(1, elf.PT_NOTE, 512, 32)
	ph(2, elf.PT_NOTE, 1024, uint64(16+len(id)))
	note := func(off int, name string, typ uint32, desc []byte) {
		bo.PutUint32(b[off:], 4)
		bo.PutUint32(b[off+4:], uint32(len(desc)))
		bo.PutUint32(b[off+8:], typ)
		copy(b[off+12:], name)
		copy(b[off+16:], desc)
	}
	note(512, "GNU\x00", 5, make([]byte, 16)) // .note.gnu.property
	note(1024, "GNU\x00", 3, id)
	return b
}

func TestMappedBuildID(t *testing.T) {
	const at = 0x7000_0000
	id := []byte{0xde, 0xad, 0xbe, 0xef}
	f := MappedFile{segs: []fileSeg{{addr: at, off: 0, size: 4096}}}
	for _, c := range []struct {
		name string
		img  []byte
		want string
	}{
		{"little endian", elfPage(binary.LittleEndian, elf.ELFDATA2LSB, id), "deadbeef"},
		{"big endian", elfPage(binary.BigEndian, elf.ELFDATA2MSB, id), "deadbeef"},
		{"not ELF", bytes.Repeat([]byte{'x'}, 4096), ""},
	} {
		got, err := f.mappedBuildID(memory{at, c.img})
		if err != nil || got != c.want {
			t.Errorf("%s: %q, %v; want %q", c.name, got, err, c.want)
		}
	}

	// A file whose header is not mapped has an unknown build-id, not none.
	tail := MappedFile{segs: []fileSeg{{addr: at, off: 4096, size: 4096}}}
	if _, err := tail.mappedBuildID(memory{at, make([]byte, 4096)}); !errors.Is(err, errNotMapped) {
		t.Errorf("header not mapped: err %v", err)
	}
	// Nor does a header that claims a note outside the mapping.
	img := elfPage(binary.LittleEndian, elf.ELFDATA2LSB, id)
	binary.LittleEndian.PutUint64(img[64+56+8:], 1<<40)
	if _, err := f.mappedBuildID(memory{at, img}); !errors.Is(err, errNotMapped) {
		t.Errorf("note outside the mapping: err %v", err)
	}
}
