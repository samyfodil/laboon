package hostfs

import (
	"os"
	"strconv"
	"sync/atomic"
	"syscall"
	"unsafe"

	"github.com/samyfodil/laboon/core"
	"golang.org/x/sys/unix"
)

// A Linux handle is an O_PATH descriptor of the object itself, opened below
// its directory's handle with openat2 refusing symlinks and any escape. A
// non-directory's handle also keeps its name in its directory, so it opens
// without the host's /proc (absent, or synthetic under a nested laboon).

func openBeneath(dir int, name string, flags int) (int, error) {
	how := unix.OpenHow{
		Flags:   uint64(flags | unix.O_NOFOLLOW | unix.O_CLOEXEC),
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS,
	}
	for {
		fd, err := unix.Openat2(dir, name, &how)
		if err != unix.EINTR {
			return fd, err
		}
	}
}

func (fs *LinuxFS) lookupH(dir *hostHandle, rel string) (*hostHandle, os.FileInfo, error) {
	if rel == "" {
		rel = "."
	}
	fd, err := openBeneath(dir.fd, rel, unix.O_PATH)
	if err != nil {
		return nil, nil, &os.PathError{Op: "lookup", Path: rel, Err: err}
	}
	fi := &HostInfo{}
	if err := unix.Fstat(fd, (*unix.Stat_t)(unsafe.Pointer(&fi.st))); err != nil {
		unix.Close(fd)
		return nil, nil, err
	}
	if HostKind(fi) == core.Dir || rel == "." {
		return newHandle(fd, fileID(fi)), fi, nil
	}
	// A non-directory keeps the names that led to it below dir; every use
	// of them checks it reached this object again.
	return newNamedHandle(fd, dir, rel, fileID(fi)), fi, nil
}

func (fs *LinuxFS) idAt(dir *hostHandle, name string) (core.NodeID, bool) {
	fi := &HostInfo{}
	if unix.Fstatat(dir.fd, name, (*unix.Stat_t)(unsafe.Pointer(&fi.st)), unix.AT_SYMLINK_NOFOLLOW) != nil {
		return core.NodeID{}, false
	}
	return fileID(fi), true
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

// procFd names this process's descriptors as magic links, which reach an
// object whatever became of its names.
var procFd = "/proc/self/fd/"

// openH opens the object itself: a directory below its own descriptor, any
// other by its name in its directory while that name still reaches it, and
// otherwise (renamed or unlinked) through its descriptor's /proc magic link,
// as a reopen of /proc/self/fd/N does on Linux. An open whose name another
// object took is caught off the opened descriptor and never kept.
func (fs *LinuxFS) openH(h *hostHandle, flags int) (*os.File, error) {
	var st unix.Stat_t
	if err := unix.Fstat(h.fd, &st); err != nil {
		return nil, err
	}
	if st.Mode&unix.S_IFMT == unix.S_IFLNK {
		return nil, &os.PathError{Op: "open", Path: h.name, Err: unix.ELOOP}
	}
	flags = flags&^(unix.O_NOFOLLOW|unix.O_CREAT|unix.O_EXCL) | unix.O_CLOEXEC | unix.O_NOCTTY
	if h.parent == nil {
		fd, err := openBeneath(h.fd, ".", flags)
		if err != nil {
			return nil, &os.PathError{Op: "open", Path: "", Err: err}
		}
		return os.NewFile(uintptr(fd), ""), nil
	}
	fd, err := fs.openNamed(h, flags, st.Mode&unix.S_IFMT == unix.S_IFIFO)
	if err == unix.ENOENT || err == unix.ELOOP {
		fd, err = openProc(h.fd, flags)
	}
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: h.name, Err: err}
	}
	return os.NewFile(uintptr(fd), h.name), nil
}

// openNamed opens h's name in its directory, ENOENT when the name reaches
// another object. Anything but a fifo opens nonblocking first, so an
// impostor fifo cannot hold the open, and gets its own flags back after; a
// truncation waits until the descriptor is known to be h's.
func (fs *LinuxFS) openNamed(h *hostHandle, flags int, fifo bool) (int, error) {
	of := flags &^ unix.O_TRUNC
	if !fifo {
		of |= unix.O_NONBLOCK
	}
	fd, err := openBeneath(h.parent.fd, h.name, of)
	if err != nil {
		if id, ok := fs.idAt(h.parent, h.name); !ok || id != h.id {
			err = unix.ENOENT
		}
		return -1, err
	}
	fi := &HostInfo{}
	if err := unix.Fstat(fd, (*unix.Stat_t)(unsafe.Pointer(&fi.st))); err != nil {
		unix.Close(fd)
		return -1, err
	}
	if fileID(fi) != h.id {
		unix.Close(fd)
		return -1, unix.ENOENT
	}
	if of&unix.O_NONBLOCK != flags&unix.O_NONBLOCK {
		fl, err := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
		if err == nil {
			_, err = unix.FcntlInt(uintptr(fd), unix.F_SETFL, fl&^unix.O_NONBLOCK)
		}
		if err != nil {
			unix.Close(fd)
			return -1, err
		}
	}
	if flags&unix.O_TRUNC != 0 && fi.st.Mode&unix.S_IFMT == unix.S_IFREG {
		if err := fs.truncNamed(h, fd, flags); err != nil {
			unix.Close(fd)
			return -1, err
		}
	}
	return fd, nil
}

// truncNamed empties h's file, opened as fd, as an O_TRUNC open does: through
// fd when it was opened for writing, else through a checked writable open of
// the same name, which needs the write access O_TRUNC does.
func (fs *LinuxFS) truncNamed(h *hostHandle, fd, flags int) error {
	if flags&unix.O_ACCMODE != unix.O_RDONLY {
		return unix.Ftruncate(fd, 0)
	}
	w, err := fs.openNamed(h, unix.O_WRONLY|unix.O_CLOEXEC|unix.O_NOCTTY, false)
	if err != nil {
		return err
	}
	defer unix.Close(w)
	return unix.Ftruncate(w, 0)
}

// openProc reopens fd through its magic link; a host without that /proc
// fails ENOENT, as the name the object had is gone.
func openProc(fd, flags int) (int, error) {
	nfd, err := unix.Openat(unix.AT_FDCWD, procFd+strconv.Itoa(fd), flags, 0)
	if err == unix.ENOTDIR || err == unix.ELOOP {
		err = unix.ENOENT
	}
	return nfd, err
}

// chmodH changes the object's mode through its own descriptor: fchmodat2
// with AT_EMPTY_PATH where the kernel has it, the /proc magic link where the
// host mounts one, and last its name in its directory, checked to still name
// it.
func (fs *LinuxFS) chmodH(h *hostHandle, mode uint32) error {
	var st unix.Stat_t
	if err := unix.Fstat(h.fd, &st); err != nil {
		return err
	}
	if st.Mode&unix.S_IFMT == unix.S_IFLNK {
		return nil
	}
	if h.parent == nil {
		return unix.Fchmodat(h.fd, ".", mode, 0)
	}
	if err := fchmodat2(h.fd, "", mode, unix.AT_EMPTY_PATH); err != unix.ENOSYS && err != unix.EINVAL && err != unix.EOPNOTSUPP {
		return err
	}
	if err := unix.Fchmodat(unix.AT_FDCWD, procFd+strconv.Itoa(h.fd), mode, 0); err != unix.ENOENT && err != unix.ENOTDIR {
		return err
	}
	if id, ok := fs.idAt(h.parent, h.name); !ok || id != h.id {
		return unix.ENOENT
	}
	return unix.Fchmodat(h.parent.fd, h.name, mode, 0)
}

var noFchmodat2 atomic.Bool

func fchmodat2(dir int, name string, mode uint32, flags int) error {
	if noFchmodat2.Load() {
		return unix.ENOSYS
	}
	p, err := unix.BytePtrFromString(name)
	if err != nil {
		return err
	}
	_, _, e := unix.Syscall6(unix.SYS_FCHMODAT2, uintptr(dir), uintptr(unsafe.Pointer(p)), uintptr(mode), uintptr(flags), 0, 0)
	if e == 0 {
		return nil
	}
	if e == unix.ENOSYS {
		noFchmodat2.Store(true)
	}
	return e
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
// CAP_DAC_READ_SEARCH. Without that /proc it links its name in its directory
// and undoes a link that reached another object.
func (fs *LinuxFS) linkAt(target, dir *hostHandle, name string) error {
	err := unix.Linkat(unix.AT_FDCWD, procFd+strconv.Itoa(target.fd), dir.fd, name, unix.AT_SYMLINK_FOLLOW)
	if (err != unix.ENOENT && err != unix.ENOTDIR) || target.parent == nil {
		return err
	}
	if id, ok := fs.idAt(target.parent, target.name); !ok || id != target.id {
		return unix.ENOENT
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
