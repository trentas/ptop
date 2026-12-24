package collector

import (
	"bufio"
	"bytes"
	"io"
	"strings"
)

// The package that owns a file, from the package database in the target's own
// root (#290). The database is the only witness: a file it does not list, or
// that two packages list, has no package here. Nothing is read off a file name.

// PackageDBType is the kind of a package database, as a purl spells its type.
type PackageDBType string

const (
	PackageDeb PackageDBType = "deb"
	PackageAPK PackageDBType = "apk"
	PackageRPM PackageDBType = "rpm"
)

// maxDBLine bounds a line of a package database.
const maxDBLine = 1 << 20

// eachLine calls fn for each line of r. The slice is reused.
func eachLine(r io.Reader, fn func([]byte)) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), maxDBLine)
	for sc.Scan() {
		fn(sc.Bytes())
	}
	return sc.Err()
}

// field returns the value of a "Key: value" line, if it is key's.
func field(line []byte, key string) (string, bool) {
	if len(line) > len(key) && line[len(key)] == ':' && string(line[:len(key)]) == key {
		return string(bytes.TrimSpace(line[len(key)+1:])), true
	}
	return "", false
}

// owners collects which package owns each wanted file. A file two packages
// claim is owned by neither: dpkg lists a diverted file under both.
type owners struct {
	// want maps a path a database may list to the mapped path it stands for.
	want map[string]string
	got  map[string]*ModulePackage
	torn map[string]bool
}

func newOwners(paths []string, merged map[string]bool) *owners {
	o := &owners{want: map[string]string{}, got: map[string]*ModulePackage{}, torn: map[string]bool{}}
	for _, p := range paths {
		o.want[p] = p
		// Where /lib is a link to usr/lib, the kernel maps /usr/lib/x and the
		// package may still list /lib/x.
		if rest, ok := strings.CutPrefix(p, "/usr"); ok {
			if top, _, ok := strings.Cut(strings.TrimPrefix(rest, "/"), "/"); ok && merged[top] {
				o.want[rest] = p
			}
		}
	}
	return o
}

func (o *owners) claim(listed []byte, pkg *ModulePackage) {
	p, ok := o.want[string(listed)]
	if !ok {
		return
	}
	if prev := o.got[p]; prev != nil && *prev != *pkg {
		o.torn[p] = true
	}
	o.got[p] = pkg
}

// disown takes a file out: the database says its name is not one package's.
func (o *owners) disown(listed string) {
	if p, ok := o.want[listed]; ok {
		o.torn[p] = true
	}
}

// result is the owned files.
func (o *owners) result() map[string]*ModulePackage {
	for p := range o.torn {
		delete(o.got, p)
	}
	return o.got
}

// parseDpkgStatus reads dpkg's status file: the installed packages, by name and
// by name:arch, which is how the file lists of a multi-arch package are named.
func parseDpkgStatus(r io.Reader, into map[string]*ModulePackage) error {
	var p ModulePackage
	state := ""
	flush := func() {
		// Distroless images keep one stanza per file, with no Status line.
		if p.Name != "" && p.Version != "" && (state == "" || dpkgUnpacked[state]) {
			q := p
			q.Type = PackageDeb
			into[q.Name] = &q
			into[q.Name+":"+q.Arch] = &q
		}
		p, state = ModulePackage{}, ""
	}
	err := eachLine(r, func(line []byte) {
		if len(line) == 0 {
			flush()
			return
		}
		if v, ok := field(line, "Package"); ok {
			p.Name = v
		} else if v, ok := field(line, "Version"); ok {
			p.Version = v
		} else if v, ok := field(line, "Architecture"); ok {
			p.Arch = v
		} else if v, ok := field(line, "Status"); ok {
			if f := strings.Fields(v); len(f) == 3 {
				state = f[2]
			} else {
				state = "?"
			}
		}
	})
	flush()
	return err
}

// dpkgUnpacked are the states in which a package's files are the ones on disk.
// half-installed is not: its files are partly another version's.
var dpkgUnpacked = map[string]bool{
	"installed": true, "unpacked": true, "half-configured": true,
	"triggers-awaited": true, "triggers-pending": true,
}

// parseDpkgList reads a package's file list: a path a line (info/<pkg>.list), or
// "<md5>  <path without its slash>" (a distroless image's .md5sums).
func parseDpkgList(r io.Reader, md5sums bool, pkg *ModulePackage, o *owners) error {
	buf := make([]byte, 0, 256)
	return eachLine(r, func(line []byte) {
		if md5sums {
			_, path, ok := bytes.Cut(line, []byte("  "))
			if !ok {
				return
			}
			buf = append(append(buf[:0], '/'), path...)
			line = buf
		}
		o.claim(line, pkg)
	})
}

// parseDpkgDiversions disowns every diverted name: the file under it is not the
// one its lister installed. The file has three lines a diversion: the name, the
// name it was moved to, and the package that asked.
func parseDpkgDiversions(r io.Reader, o *owners) error {
	n := 0
	return eachLine(r, func(line []byte) {
		if n%3 != 2 {
			o.disown(string(line))
		}
		n++
	})
}

// parseAPKInstalled reads apk's installed database: a stanza a package, with
// its folders (F:) and the files in each (R:).
func parseAPKInstalled(r io.Reader, o *owners) error {
	pkg := &ModulePackage{Type: PackageAPK}
	dir := ""
	path := make([]byte, 0, 256)
	return eachLine(r, func(line []byte) {
		if len(line) == 0 {
			pkg, dir = &ModulePackage{Type: PackageAPK}, ""
			return
		}
		if len(line) < 2 || line[1] != ':' {
			return
		}
		v := line[2:]
		switch line[0] {
		case 'P':
			pkg.Name = string(v)
		case 'V':
			pkg.Version = string(v)
		case 'A':
			pkg.Arch = string(v)
		case 'F':
			dir = string(v)
		case 'R':
			path = append(path[:0], '/')
			if dir != "" {
				path = append(append(path, dir...), '/')
			}
			path = append(path, v...)
			o.claim(path, pkg)
		}
	})
}

// parseOSRelease reads the distribution's ID and VERSION_ID.
func parseOSRelease(r io.Reader) (id, version string, err error) {
	err = eachLine(r, func(line []byte) {
		k, v, ok := strings.Cut(string(line), "=")
		if !ok {
			return
		}
		v = strings.Trim(strings.TrimSpace(v), `"'`)
		switch k {
		case "ID":
			id = v
		case "VERSION_ID":
			version = v
		}
	})
	return id, version, err
}
