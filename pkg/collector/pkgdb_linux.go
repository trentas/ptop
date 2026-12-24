//go:build linux

package collector

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"strings"

	"golang.org/x/sys/unix"
)

// Bounds on what is read of a target's package database, which the target
// controls.
const (
	maxDBFile  = 64 << 20
	maxDBFiles = 50_000
)

// targetRoot is a target's root directory. Every path is resolved inside it,
// links included (RESOLVE_IN_ROOT, 5.6+): an absolute link in a container's root
// would otherwise lead ptop to a file of the host.
type targetRoot struct{ dir int }

func openTargetRoot(root string) (targetRoot, error) {
	fd, err := unix.Open(root, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return targetRoot{}, &os.PathError{Op: "open", Path: root, Err: err}
	}
	return targetRoot{fd}, nil
}

func (r targetRoot) close() { _ = unix.Close(r.dir) }

func (r targetRoot) openat(name string, flags uint64) (*os.File, error) {
	how := unix.OpenHow{
		Flags:   flags | unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NONBLOCK,
		Resolve: unix.RESOLVE_IN_ROOT | unix.RESOLVE_NO_MAGICLINKS,
	}
	var err error
	for range 5 {
		var fd int
		if fd, err = unix.Openat2(r.dir, name, &how); err == nil {
			return os.NewFile(uintptr(fd), name), nil
		}
		// A rename anywhere on the host can race the walk; the kernel asks for
		// another try.
		if err != unix.EAGAIN && err != unix.EINTR {
			break
		}
	}
	return nil, &os.PathError{Op: "open", Path: name, Err: err}
}

// file opens a regular file of a plausible size.
func (r targetRoot) file(name string) (*os.File, error) {
	f, err := r.openat(name, 0)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err == nil && !st.Mode().IsRegular() {
		err = fmt.Errorf("%s: not a regular file", name)
	}
	if err == nil && st.Size() > maxDBFile {
		err = fmt.Errorf("%s: %d bytes, more than ptop reads", name, st.Size())
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// read runs parse over a file's bytes.
func (r targetRoot) read(name string, parse func(io.Reader) error) error {
	f, err := r.file(name)
	if err != nil {
		return err
	}
	defer f.Close()
	return parse(io.LimitReader(f, maxDBFile))
}

func (r targetRoot) names(dir string) ([]string, error) {
	f, err := r.openat(dir, unix.O_DIRECTORY)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	names, err := f.Readdirnames(maxDBFiles + 1)
	if err != nil && err != io.EOF {
		return nil, err
	}
	if len(names) > maxDBFiles {
		return nil, fmt.Errorf("%s: more than %d files", dir, maxDBFiles)
	}
	return names, nil
}

func (r targetRoot) exists(name string) bool {
	return unix.Faccessat(r.dir, name, unix.F_OK, unix.AT_SYMLINK_NOFOLLOW) == nil
}

// mergedDirs are the top-level directories that are links into /usr.
func (r targetRoot) mergedDirs() map[string]bool {
	out := map[string]bool{}
	buf := make([]byte, 64)
	for _, d := range []string{"lib", "lib64", "lib32", "libx32", "bin", "sbin"} {
		n, err := unix.Readlinkat(r.dir, d, buf)
		if err == nil && strings.TrimPrefix(string(buf[:n]), "/") == "usr/"+d {
			out[d] = true
		}
	}
	return out
}

var (
	apkInstalled = []string{"lib/apk/db/installed", "usr/lib/apk/db/installed"}
	rpmDatabases = []string{
		"var/lib/rpm/rpmdb.sqlite", "var/lib/rpm/Packages", "var/lib/rpm/Packages.db",
		"usr/lib/sysimage/rpm/rpmdb.sqlite", "usr/lib/sysimage/rpm/Packages.db",
	}
)

const dpkgDir = "var/lib/dpkg"

// packageOwners finds the package of each path in the databases of the root. A
// database that could not be read whole answers for nothing.
func packageOwners(root string, paths []string) (map[string]*ModulePackage, PackageSources) {
	var src PackageSources
	r, err := openTargetRoot(root)
	if err != nil {
		src.Err = err.Error()
		return nil, src
	}
	defer r.close()
	for _, p := range []string{"etc/os-release", "usr/lib/os-release"} {
		if r.read(p, func(f io.Reader) (err error) {
			src.DistroID, src.DistroVersion, err = parseOSRelease(f)
			return err
		}) == nil {
			break
		}
	}

	o := newOwners(paths, r.mergedDirs())
	ran := func(t PackageDBType, err error) {
		db := PackageDB{Type: t, Read: err == nil}
		if err != nil {
			db.Err = err.Error()
		}
		src.DBs = append(src.DBs, db)
	}
	broken := false
	if r.exists(dpkgDir+"/status") || r.exists(dpkgDir+"/status.d") {
		err := r.dpkgOwners(o)
		ran(PackageDeb, err)
		broken = broken || err != nil
	}
	// Alpine's usr-merge links one of these to the other.
	for _, p := range apkInstalled {
		if r.exists(p) {
			err := r.read(p, func(f io.Reader) error { return parseAPKInstalled(f, o) })
			ran(PackageAPK, err)
			broken = broken || err != nil
			break
		}
	}
	for _, p := range rpmDatabases {
		if r.exists(p) {
			ran(PackageRPM, errors.New("ptop does not read rpm databases"))
			break
		}
	}
	if broken {
		return nil, src
	}
	return o.result(), src
}

// dpkgOwners reads dpkg's database: the status file and a file list a package,
// or the stanza and checksum list a package of a distroless image.
func (r targetRoot) dpkgOwners(o *owners) error {
	pkgs := map[string]*ModulePackage{}
	status := func(name string) error {
		return r.read(name, func(f io.Reader) error { return parseDpkgStatus(f, pkgs) })
	}
	if err := status(dpkgDir + "/status"); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	lists := func(dir, suffix string, md5sums bool) error {
		names, err := r.names(dir)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if md5sums {
			for _, n := range names {
				if !strings.HasSuffix(n, suffix) {
					one := map[string]*ModulePackage{}
					if err := r.read(path.Join(dir, n), func(f io.Reader) error { return parseDpkgStatus(f, one) }); err != nil {
						return err
					}
					// The file's name is not the package's in every image.
					for k, p := range one {
						if k == p.Name {
							pkgs[n] = p
						}
					}
				}
			}
		}
		for _, n := range names {
			base, ok := strings.CutSuffix(n, suffix)
			if !ok || pkgs[base] == nil {
				continue
			}
			err := r.read(path.Join(dir, n), func(f io.Reader) error {
				return parseDpkgList(f, md5sums, pkgs[base], o)
			})
			if err != nil {
				return err
			}
		}
		return nil
	}
	if err := lists(dpkgDir+"/info", ".list", false); err != nil {
		return err
	}
	if err := lists(dpkgDir+"/status.d", ".md5sums", true); err != nil {
		return err
	}
	err := r.read(dpkgDir+"/diversions", func(f io.Reader) error { return parseDpkgDiversions(f, o) })
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}
