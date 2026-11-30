package hostfs

import (
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"unsafe"

	"github.com/samyfodil/laboon/core"
	"golang.org/x/sys/unix"
)

// darwin has no O_PATH: a directory's handle is an O_SEARCH descriptor of it,
// and any other object is reached by its name in its directory's handle.

const darwinDirOpen = unix.O_SEARCH | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC

func darwinStatAt(d int, name string) (*HostInfo, error) {
	fi := &HostInfo{name: filepath.Base(name)}
	if err := unix.Fstatat(d, name, (*unix.Stat_t)(unsafe.Pointer(&fi.st)), unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return nil, err
	}
	return fi, nil
}

func darwinStatFd(d int) (*HostInfo, error) {
	fi := &HostInfo{}
	if err := unix.Fstat(d, (*unix.Stat_t)(unsafe.Pointer(&fi.st))); err != nil {
		return nil, err
	}
	return fi, nil
}

func (fs *DarwinFS) lookupH(dir *hostHandle, rel string) (*hostHandle, os.FileInfo, error) {
	if rel == "" || rel == "." {
		fd, err := unix.Openat(dir.fd, ".", darwinDirOpen, 0)
		if err != nil {
			return nil, nil, err
		}
		return fs.dirHandle(fd)
	}
	if i := strings.LastIndexByte(rel, '/'); i >= 0 {
		p, pfi, err := fs.lookupH(dir, rel[:i])
		if err != nil {
			return nil, nil, err
		}
		defer p.unref()
		if HostKind(pfi) != core.Dir {
			return nil, nil, unix.ENOTDIR
		}
		return fs.lookupH(p, rel[i+1:])
	}
	fi, err := darwinStatAt(dir.fd, rel)
	if err != nil {
		return nil, nil, &os.PathError{Op: "lookup", Path: rel, Err: err}
	}
	if HostKind(fi) != core.Dir {
		return newNamedHandle(-1, dir, rel, fileID(fi)), fi, nil
	}
	fd, err := unix.Openat(dir.fd, rel, darwinDirOpen, 0)
	if err != nil {
		return nil, nil, &os.PathError{Op: "lookup", Path: rel, Err: err}
	}
	return fs.dirHandle(fd)
}

// dirHandle tracks the directory descriptor fd, its identity read off the
// descriptor so it is the object the handle pins.
func (fs *DarwinFS) dirHandle(fd int) (*hostHandle, os.FileInfo, error) {
	fi, err := darwinStatFd(fd)
	if err != nil {
		unix.Close(fd)
		return nil, nil, err
	}
	return newHandle(fd, fileID(fi)), fi, nil
}

func (fs *DarwinFS) statH(h *hostHandle) (os.FileInfo, error) {
	if h.fd >= 0 {
		return darwinStatFd(h.fd)
	}
	return named(h)
}

// named stats the name h's object is reached by, ENOENT once the name
// reaches another object: a non-directory has no descriptor to pin it, so
// each operation checks the object it reaches is the one the lookup found.
func named(h *hostHandle) (*HostInfo, error) {
	fi, err := darwinStatAt(h.parent.fd, h.name)
	if err != nil {
		return nil, err
	}
	if fileID(fi) != h.id {
		return nil, unix.ENOENT
	}
	return fi, nil
}

func (fs *DarwinFS) readlinkH(h *hostHandle) (string, error) {
	if h.fd >= 0 {
		return "", unix.EINVAL
	}
	if _, err := named(h); err != nil {
		return "", err
	}
	for n := 256; ; n *= 2 {
		b := make([]byte, n)
		m, err := unix.Readlinkat(h.parent.fd, h.name, b)
		if err != nil {
			return "", err
		}
		if m < n {
			return string(b[:m]), nil
		}
	}
}

func (fs *DarwinFS) openH(h *hostHandle, flags int) (*os.File, error) {
	d, name := h.fd, "."
	flags &^= unix.O_CREAT | unix.O_EXCL
	of := flags &^ os.O_APPEND
	trunc := false
	if d < 0 {
		d, name = h.parent.fd, h.name
		fi, err := named(h)
		if err != nil {
			return nil, &os.PathError{Op: "open", Path: h.name, Err: err}
		}
		if HostKind(fi) != core.Fifo {
			of |= unix.O_NONBLOCK
		}
		// A truncation waits until the descriptor is known to be h's.
		trunc = flags&unix.O_TRUNC != 0 && HostKind(fi) == core.Reg
		of &^= unix.O_TRUNC
	}
	var fd int
	var err error
	for {
		if fd, err = unix.Openat(d, name, of|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NOCTTY, 0); err != unix.EINTR {
			break
		}
	}
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: h.name, Err: err}
	}
	if h.fd < 0 {
		err = sameObject(fd, h.id)
		if err == nil && of&unix.O_NONBLOCK != flags&unix.O_NONBLOCK {
			err = unix.SetNonblock(fd, false)
		}
		if err == nil && trunc {
			err = fs.truncNamed(h, fd, flags)
		}
		if err != nil {
			unix.Close(fd)
			return nil, &os.PathError{Op: "open", Path: h.name, Err: err}
		}
	}
	if err := openedAs(fd, flags); err != nil {
		unix.Close(fd)
		return nil, &os.PathError{Op: "open", Path: h.name, Err: err}
	}
	return os.NewFile(uintptr(fd), h.name), nil
}

// truncNamed empties h's file, opened as fd, as an O_TRUNC open does: through
// fd when it was opened for writing, else through a checked writable open of
// the same name, which needs the write access O_TRUNC does.
func (fs *DarwinFS) truncNamed(h *hostHandle, fd, flags int) error {
	if flags&unix.O_ACCMODE != unix.O_RDONLY {
		return unix.Ftruncate(fd, 0)
	}
	w, err := fs.openH(h, unix.O_WRONLY)
	if err != nil {
		return err
	}
	defer w.Close()
	return unix.Ftruncate(int(w.Fd()), 0)
}

// sameObject fails ENOENT when the descriptor fd is not of the object id.
func sameObject(fd int, id core.NodeID) error {
	fi, err := darwinStatFd(fd)
	if err != nil {
		return err
	}
	if fileID(fi) != id {
		return unix.ENOENT
	}
	return nil
}

func (fs *DarwinFS) chmodH(h *hostHandle, mode uint32) error {
	if h.fd >= 0 {
		return unix.Fchmodat(h.fd, ".", mode, 0)
	}
	if _, err := named(h); err != nil {
		return err
	}
	return unix.Fchmodat(h.parent.fd, h.name, mode, unix.AT_SYMLINK_NOFOLLOW)
}

func (fs *DarwinFS) utimesH(h *hostHandle, atime, mtime syscall.Timespec) error {
	ts := []unix.Timespec{unix.Timespec(atime), unix.Timespec(mtime)}
	if h.fd >= 0 {
		return unix.UtimesNanoAt(h.fd, ".", ts, 0)
	}
	if _, err := named(h); err != nil {
		return err
	}
	return unix.UtimesNanoAt(h.parent.fd, h.name, ts, unix.AT_SYMLINK_NOFOLLOW)
}

func (fs *DarwinFS) statfsH(h *hostHandle) (core.StatFS, error) {
	d := h.fd
	if d < 0 {
		d = h.parent.fd
	}
	return fstatfsFd(d)
}

func (fs *DarwinFS) readDirH(dir *hostHandle) ([]os.FileInfo, error) {
	fd, err := unix.Openat(dir.fd, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), ".")
	defer f.Close()
	names, err := f.Readdirnames(-1)
	if err != nil {
		return nil, err
	}
	sort.Strings(names)
	out := make([]os.FileInfo, 0, len(names))
	for _, n := range names {
		if fi, err := darwinStatAt(fd, n); err == nil {
			out = append(out, fi)
		}
	}
	return out, nil
}

func (fs *DarwinFS) makeAt(dir *hostHandle, name string, spec core.CreateSpec, perm uint32) error {
	switch spec.Kind {
	case core.Dir:
		return unix.Mkdirat(dir.fd, name, perm)
	case core.Symlink:
		return unix.Symlinkat(spec.Target, dir.fd, name)
	case core.Fifo:
		if fs.workAbs == "" {
			return inDirFd(dir.fd, func() error { return unix.Mkfifo(name, perm) })
		}
		tmp := filepath.Join(fs.workAbs, "fifo-"+strconv.FormatUint(hostSeq.Add(1), 10))
		if err := unix.Mkfifo(tmp, perm); err != nil {
			return err
		}
		err := unix.RenameatxNp(unix.AT_FDCWD, tmp, dir.fd, name, unix.RENAME_EXCL)
		if err != nil {
			unix.Unlink(tmp)
		}
		return err
	case core.Socket:
		s, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM, 0)
		if err != nil {
			return err
		}
		defer unix.Close(s)
		err = inDirFd(dir.fd, func() error {
			if err := unix.Bind(s, &unix.SockaddrUnix{Name: name}); err != nil {
				return err
			}
			return unix.Fchmodat(dir.fd, name, perm, unix.AT_SYMLINK_NOFOLLOW)
		})
		if err == unix.EADDRINUSE {
			return unix.EEXIST
		}
		return err
	}
	fd, err := unix.Openat(dir.fd, name, unix.O_CREAT|unix.O_EXCL|unix.O_WRONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, perm&0o777)
	if err != nil {
		return err
	}
	return unix.Close(fd)
}

func (fs *DarwinFS) unlinkAt(dir *hostHandle, name string, isDir bool) error {
	fl := 0
	if isDir {
		fl = unix.AT_REMOVEDIR
	}
	return unix.Unlinkat(dir.fd, name, fl)
}

func (fs *DarwinFS) renameAt(from *hostHandle, fname string, to *hostHandle, tname string, exchange bool) error {
	var fl uint32 = unix.RENAME_NOFOLLOW_ANY
	if exchange {
		fl |= unix.RENAME_SWAP
	}
	return unix.RenameatxNp(from.fd, fname, to.fd, tname, fl)
}

func (fs *DarwinFS) linkAt(target, dir *hostHandle, name string) error {
	if target.fd >= 0 {
		return unix.EPERM
	}
	if _, err := named(target); err != nil {
		return err
	}
	if err := unix.Linkat(target.parent.fd, target.name, dir.fd, name, 0); err != nil {
		return err
	}
	if id, ok := fs.idAt(dir, name); !ok || id != target.id {
		unix.Unlinkat(dir.fd, name, 0)
		return unix.ENOENT
	}
	return nil
}

func (fs *DarwinFS) idAt(dir *hostHandle, name string) (core.NodeID, bool) {
	fi, err := darwinStatAt(dir.fd, name)
	if err != nil {
		return core.NodeID{}, false
	}
	return fileID(fi), true
}
