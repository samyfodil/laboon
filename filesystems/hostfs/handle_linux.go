package hostfs

import (
	"os"
	"syscall"
	"unsafe"

	"github.com/samyfodil/laboon/core"
	"golang.org/x/sys/unix"
)

// A Linux handle is an O_PATH descriptor of the object itself, opened below
// its directory's handle with openat2 refusing symlinks and any escape.

func (fs *LinuxFS) lookupH(dir *hostHandle, rel string) (*hostHandle, os.FileInfo, error) {
	if rel == "" {
		rel = "."
	}
	fd, err := unix.Openat2(dir.fd, rel, &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_NOFOLLOW | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		return nil, nil, &os.PathError{Op: "lookup", Path: rel, Err: err}
	}
	fi := &HostInfo{}
	if err := unix.Fstat(fd, (*unix.Stat_t)(unsafe.Pointer(&fi.st))); err != nil {
		unix.Close(fd)
		return nil, nil, err
	}
	return newHandle(fd, core.NodeID{Dev: fi.st.Dev, Ino: fi.st.Ino}), fi, nil
}

func (fs *LinuxFS) idAt(dir *hostHandle, name string) (core.NodeID, bool) {
	var st unix.Stat_t
	if unix.Fstatat(dir.fd, name, &st, unix.AT_SYMLINK_NOFOLLOW) != nil {
		return core.NodeID{}, false
	}
	return core.NodeID{Dev: st.Dev, Ino: st.Ino}, true
}

func (fs *LinuxFS) statH(h *hostHandle) (os.FileInfo, error) {
	fi := &HostInfo{}
	if err := unix.Fstat(h.fd, (*unix.Stat_t)(unsafe.Pointer(&fi.st))); err != nil {
		return nil, err
	}
	return fi, nil
}

func (fs *LinuxFS) readlinkH(h *hostHandle) (string, error) {
	for n := 256; ; n *= 2 {
		b := make([]byte, n)
		m, err := unix.Readlinkat(h.fd, "", b)
		if err != nil {
			return "", err
		}
		if m < n {
			return string(b[:m]), nil
		}
	}
}

// openH opens the object through its descriptor's /proc magic link, which
// reaches the object itself with the usual permission checks; the handle
// already refused a symlink, so O_NOFOLLOW would only trip on the link.
func (fs *LinuxFS) openH(h *hostHandle, flags int) (*os.File, error) {
	var st unix.Stat_t
	if err := unix.Fstat(h.fd, &st); err != nil {
		return nil, err
	}
	if st.Mode&unix.S_IFMT == unix.S_IFLNK {
		return nil, &os.PathError{Op: "open", Path: "", Err: unix.ELOOP}
	}
	fd, err := unix.Openat(unix.AT_FDCWD, procFdPath(h.fd), flags&^(unix.O_NOFOLLOW|unix.O_CREAT|unix.O_EXCL)|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: "", Err: err}
	}
	return os.NewFile(uintptr(fd), ""), nil
}

func (fs *LinuxFS) chmodH(h *hostHandle, mode uint32) error {
	var st unix.Stat_t
	if err := unix.Fstat(h.fd, &st); err != nil {
		return err
	}
	if st.Mode&unix.S_IFMT == unix.S_IFLNK {
		return nil
	}
	return unix.Fchmodat(unix.AT_FDCWD, procFdPath(h.fd), mode, 0)
}

func (fs *LinuxFS) utimesH(h *hostHandle, atime, mtime syscall.Timespec) error {
	return unix.UtimesNanoAt(h.fd, "", []unix.Timespec{unix.Timespec(atime), unix.Timespec(mtime)}, unix.AT_EMPTY_PATH)
}

func (fs *LinuxFS) statfsH(h *hostHandle) (core.StatFS, error) { return fstatfsFd(h.fd) }

func (fs *LinuxFS) readDirH(dir *hostHandle) ([]os.FileInfo, error) {
	fd, err := unix.Openat(dir.fd, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	return readDirFd(fd)
}

func (fs *LinuxFS) makeAt(dir *hostHandle, name string, spec core.CreateSpec, perm uint32) error {
	switch spec.Kind {
	case core.Dir:
		return unix.Mkdirat(dir.fd, name, perm)
	case core.Symlink:
		return unix.Symlinkat(spec.Target, dir.fd, name)
	case core.Fifo:
		return unix.Mkfifoat(dir.fd, name, perm)
	case core.Socket:
		return unix.Mknodat(dir.fd, name, unix.S_IFSOCK|perm, 0)
	}
	fd, err := unix.Openat(dir.fd, name, unix.O_CREAT|unix.O_EXCL|unix.O_WRONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, perm&0o777)
	if err != nil {
		return err
	}
	return unix.Close(fd)
}

func (fs *LinuxFS) unlinkAt(dir *hostHandle, name string, isDir bool) error {
	fl := 0
	if isDir {
		fl = unix.AT_REMOVEDIR
	}
	return unix.Unlinkat(dir.fd, name, fl)
}

func (fs *LinuxFS) renameAt(from *hostHandle, fname string, to *hostHandle, tname string, exchange bool) error {
	var fl uint
	if exchange {
		fl = unix.RENAME_EXCHANGE
	}
	return unix.Renameat2(from.fd, fname, to.fd, tname, fl)
}

// linkAt links the object itself through its descriptor's /proc magic link,
// which an unprivileged process may follow where AT_EMPTY_PATH needs
// CAP_DAC_READ_SEARCH.
func (fs *LinuxFS) linkAt(target, dir *hostHandle, name string) error {
	return unix.Linkat(unix.AT_FDCWD, procFdPath(target.fd), dir.fd, name, unix.AT_SYMLINK_FOLLOW)
}
