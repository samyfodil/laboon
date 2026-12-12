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

// A Linux handle is an O_PATH descriptor of the object itself, opened by one
// name below its directory's handle with openat2 refusing symlinks and any
// escape. A non-directory is opened by that name, checked to still reach it,
// so it opens without the host's /proc (absent, or synthetic under a nested
// laboon).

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

func (fs *LinuxFS) openChild(dir *hostHandle, name string) (int, os.FileInfo, error) {
	fd, err := openBeneath(dir.fd, name, unix.O_PATH)
	if err != nil {
		return -1, nil, &os.PathError{Op: "lookup", Path: name, Err: err}
	}
	fi := &HostInfo{name: name}
	if err := fi.statx(fd, "", unix.AT_EMPTY_PATH); err != nil {
		unix.Close(fd)
		return -1, nil, err
	}
	return fd, fi, nil
}

func (fs *LinuxFS) openDeep(dir *hostHandle, rel string) (int, os.FileInfo, error) {
	return fs.openChild(dir, rel)
}

func (fs *LinuxFS) idAt(dir *hostHandle, name string) (core.NodeID, bool) {
	fi, err := fs.statAt(dir, name)
	if err != nil {
		return core.NodeID{}, false
	}
	return fileID(fi), true
}

func (fs *LinuxFS) statAt(dir *hostHandle, name string) (os.FileInfo, error) {
	fi := &HostInfo{name: name}
	if err := unix.Fstatat(dir.fd, name, (*unix.Stat_t)(unsafe.Pointer(&fi.st)), unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return nil, &os.PathError{Op: "lookup", Path: name, Err: err}
	}
	return fi, nil
}

func (fs *LinuxFS) statH(h *hostHandle) (os.FileInfo, error) {
	fi := &HostInfo{}
	if err := fi.statx(h.fd, "", unix.AT_EMPTY_PATH); err != nil {
		return nil, err
	}
	return fi, nil
}

func (fs *LinuxFS) readlinkH(h *hostHandle) (string, error) {
	s, err := fs.hostReadlinkH(h)
	return guestTarget(s), err
}

// hostReadlinkH is what the symlink h holds on the host.
func (fs *LinuxFS) hostReadlinkH(h *hostHandle) (string, error) {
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
// otherwise (renamed outside laboon, or unlinked) through its descriptor's
// /proc magic link, as a reopen of /proc/self/fd/N does on Linux. A blocking
// open of a fifo, which waits for its peer, waits on the object itself
// through that link, never on whatever holds its name.
func (fs *LinuxFS) openH(h *hostHandle, flags int) (*os.File, error) {
	var st unix.Stat_t
	if err := unix.Fstat(h.fd, &st); err != nil {
		return nil, err
	}
	kind := st.Mode & unix.S_IFMT
	if kind == unix.S_IFLNK {
		return nil, &os.PathError{Op: "open", Path: "", Err: unix.ELOOP}
	}
	flags = flags&^(unix.O_NOFOLLOW|unix.O_CREAT|unix.O_EXCL) | unix.O_CLOEXEC | unix.O_NOCTTY
	if kind == unix.S_IFDIR {
		fd, err := openBeneath(h.fd, ".", flags)
		if err != nil {
			return nil, &os.PathError{Op: "open", Path: "", Err: err}
		}
		return os.NewFile(uintptr(fd), ""), nil
	}
	if kind == unix.S_IFIFO && flags&unix.O_NONBLOCK == 0 {
		fd, err := openProc(h.fd, flags)
		if err != unix.ENOENT {
			if err != nil {
				return nil, &os.PathError{Op: "open", Path: "", Err: err}
			}
			return os.NewFile(uintptr(fd), ""), nil
		}
	}
	fd, err := fs.openNamed(h, flags)
	if err == unix.ENOENT || err == unix.ELOOP {
		fd, err = openProc(h.fd, flags)
	}
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: "", Err: err}
	}
	return os.NewFile(uintptr(fd), ""), nil
}

// openNamed opens h's name in its directory, ENOENT when the name reaches
// another object. The open is nonblocking, so an impostor fifo cannot hold
// it, and the descriptor gets its own flags back once it is known to be h's,
// as does a truncation.
func (fs *LinuxFS) openNamed(h *hostHandle, flags int) (int, error) {
	dir, name, err := h.named()
	if err != nil {
		return -1, err
	}
	defer dir.unref()
	of := flags&^unix.O_TRUNC | unix.O_NONBLOCK
	fd, err := openBeneath(dir.fd, name, of)
	if err != nil {
		if id, ok := fs.idAt(dir, name); !ok || id != h.id {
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
	if flags&unix.O_NONBLOCK == 0 {
		if err := unix.SetNonblock(fd, false); err != nil {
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
	w, err := fs.openNamed(h, unix.O_WRONLY|unix.O_CLOEXEC|unix.O_NOCTTY)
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
// host mounts one, and last fchmod of a descriptor its checked name opened.
// An object that cannot be opened (a socket) has no such last resort.
func (fs *LinuxFS) chmodH(h *hostHandle, mode uint32) error {
	var st unix.Stat_t
	if err := unix.Fstat(h.fd, &st); err != nil {
		return err
	}
	switch st.Mode & unix.S_IFMT {
	case unix.S_IFLNK:
		return nil
	case unix.S_IFDIR:
		return unix.Fchmodat(h.fd, ".", mode, 0)
	}
	if err := fchmodat2(h.fd, "", mode, unix.AT_EMPTY_PATH); err != unix.ENOSYS && err != unix.EINVAL && err != unix.EOPNOTSUPP {
		return err
	}
	if err := unix.Fchmodat(unix.AT_FDCWD, procFd+strconv.Itoa(h.fd), mode, 0); err != unix.ENOENT && err != unix.ENOTDIR {
		return err
	}
	fd, err := fs.openNamed(h, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC|unix.O_NOCTTY)
	if err == unix.EACCES {
		fd, err = fs.openNamed(h, unix.O_WRONLY|unix.O_NONBLOCK|unix.O_CLOEXEC|unix.O_NOCTTY)
	}
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	return unix.Fchmod(fd, mode)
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
		t, err := symlinkTarget(fs.inert, spec.Target)
		if err != nil {
			return err
		}
		return unix.Symlinkat(t, dir.fd, name)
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

func (fs *LinuxFS) cloneAt(src, dir *hostHandle, name string, perm uint32) error {
	in, err := fs.openH(src, unix.O_RDONLY)
	if err != nil {
		return err
	}
	defer in.Close()
	fd, err := unix.Openat(dir.fd, name, unix.O_CREAT|unix.O_EXCL|unix.O_WRONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, perm&0o777)
	if err != nil {
		return err
	}
	err = unix.IoctlFileClone(fd, hostFd(in))
	if err == nil {
		err = unix.Fchmod(fd, perm&0o777)
	}
	if err != nil {
		unix.Close(fd)
		unix.Unlinkat(dir.fd, name, 0)
		return cloneErr(err)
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

// linkAt links the object itself through its descriptor: by its /proc magic
// link, which an unprivileged process may follow, else by AT_EMPTY_PATH,
// which needs CAP_DAC_READ_SEARCH. A host offering neither has no way to
// link an object rather than whatever holds its name, and the link fails.
func (fs *LinuxFS) linkAt(target, dir *hostHandle, name string) error {
	err := unix.Linkat(unix.AT_FDCWD, procFd+strconv.Itoa(target.fd), dir.fd, name, unix.AT_SYMLINK_FOLLOW)
	if err != unix.ENOENT && err != unix.ENOTDIR {
		return err
	}
	var st unix.Stat_t
	if err := unix.Fstat(target.fd, &st); err != nil || st.Nlink == 0 {
		return unix.ENOENT
	}
	if err := unix.Linkat(target.fd, "", dir.fd, name, unix.AT_EMPTY_PATH); err == nil || err == unix.EEXIST {
		return err
	}
	return unix.EPERM
}

func (fs *LinuxFS) liveLink(p string) (string, bool, error) {
	h, err := fs.hostReadlink(p)
	return h, live(h), err
}

func (fs *LinuxFS) liveLinkH(hd *hostHandle) (string, bool, error) {
	h, err := fs.hostReadlinkH(hd)
	return h, live(h), err
}
