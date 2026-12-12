package hostfs

import (
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"syscall"
	"unsafe"

	"github.com/samyfodil/laboon/core"
	"golang.org/x/sys/unix"
)

// darwin has no O_PATH: a directory's handle is an O_SEARCH descriptor of it,
// and any other object is reached through a descriptor of it pinned while it
// is held, else by its name in its directory's handle, checked to reach it
// (withName), or through a descriptor opened by that name and checked to be
// it (objectOpens).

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

func (fs *DarwinFS) openChild(dir *hostHandle, name string) (int, os.FileInfo, error) {
	fi, err := darwinStatAt(dir.fd, name)
	if err != nil {
		return -1, nil, &os.PathError{Op: "lookup", Path: name, Err: err}
	}
	if HostKind(fi) != core.Dir {
		return -1, fi, nil
	}
	fd, err := unix.Openat(dir.fd, name, darwinDirOpen, 0)
	if err != nil {
		return -1, nil, &os.PathError{Op: "lookup", Path: name, Err: err}
	}
	if fi, err = darwinStatFd(fd); err != nil {
		unix.Close(fd)
		return -1, nil, err
	}
	return fd, fi, nil
}

func (fs *DarwinFS) idAt(dir *hostHandle, name string) (core.NodeID, bool) {
	fi, err := darwinStatAt(dir.fd, name)
	if err != nil {
		return core.NodeID{}, false
	}
	return fileID(fi), true
}

// withName runs op on the name h's object is reached by, its directory
// referenced and the name checked to still reach the object: a
// non-directory has no descriptor to pin it, so each operation fails ENOENT
// once its name reaches another object.
func withName(h *hostHandle, op func(dir int, name string, fi *HostInfo) error) error {
	dir, name, err := h.named()
	if err != nil {
		return err
	}
	defer dir.unref()
	fi, err := darwinStatAt(dir.fd, name)
	if err != nil {
		return err
	}
	if fileID(fi) != h.id {
		return unix.ENOENT
	}
	if nameCheckedHook != nil {
		nameCheckedHook(name)
	}
	return op(dir.fd, name, fi)
}

// nameCheckedHook, set only by tests, runs between withName's check and its
// operation.
var nameCheckedHook func(name string)

// actByName runs act on the name h's object is reached by, checked to reach
// it, with the names in its directory held still meanwhile (actIn): the
// act cannot reach another object a rename or unlink made by laboon put
// there.
func actByName(h *hostHandle, act func(dir int, name string) error) error {
	dir, name, err := h.named()
	if err != nil {
		return err
	}
	defer dir.unref()
	defer actIn(dir.id)()
	fi, err := darwinStatAt(dir.fd, name)
	if err != nil {
		return err
	}
	if fileID(fi) != h.id {
		return unix.ENOENT
	}
	if nameCheckedHook != nil {
		nameCheckedHook(name)
	}
	return act(dir.fd, name)
}

// pinH opens a held regular file by its checked name, read-write where the
// host allows it, so the file is still reached once the name is removed.
func (fs *DarwinFS) pinH(h *hostHandle) {
	pinWith(h, func() (int, error) { return pinByName(h) })
}

// pinByName opens the regular file h by its checked name, read-write where
// the host allows it.
func pinByName(h *hostHandle) (int, error) {
	var fd int
	err := withName(h, func(dir int, name string, _ *HostInfo) error {
		var err error
		for _, acc := range []int{unix.O_RDWR, unix.O_RDONLY} {
			if fd, err = openAtRetry(dir, name, acc|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_CLOEXEC); err == nil {
				break
			}
		}
		if err != nil {
			return err
		}
		if err = sameObject(fd, h.id); err != nil {
			unix.Close(fd)
		}
		return err
	})
	return fd, err
}

// pinFileH pins a held regular file as pinH does, or, where no name reaches
// it any more, through a duplicate of f, open on it.
func (fs *DarwinFS) pinFileH(h *hostHandle, f *os.File) {
	pinWith(h, func() (int, error) {
		if fd, err := pinByName(h); err == nil {
			return fd, nil
		}
		fd, err := dupHandleFd(f)
		if err != nil {
			return -1, err
		}
		if err = sameObject(fd, h.id); err != nil {
			unix.Close(fd)
		}
		return fd, err
	})
}

// pinWith counts a pin of h, a regular file, giving it the descriptor open
// opens when it has none.
func pinWith(h *hostHandle, open func() (int, error)) {
	if h.kind != core.Reg {
		return
	}
	h.mu.Lock()
	h.pins++
	have := h.pin != nil
	h.mu.Unlock()
	if have {
		return
	}
	fd, err := open()
	if err != nil {
		return
	}
	f := os.NewFile(uintptr(fd), "")
	h.mu.Lock()
	if h.pin == nil && h.pins > 0 {
		h.pin, f = f, nil
	}
	h.mu.Unlock()
	if f != nil {
		f.Close()
	}
}

func (fs *DarwinFS) unpinH(h *hostHandle) {
	if h.kind != core.Reg {
		return
	}
	h.mu.Lock()
	h.pins--
	var f *os.File
	if h.pins == 0 {
		f, h.pin = h.pin, nil
	}
	h.mu.Unlock()
	if f != nil {
		f.Close()
	}
}

// pinDup is a descriptor of h's pin for the caller to close, taken while
// the pin is kept, as the last hold's release may close the pin at any
// time; false without one.
func pinDup(h *hostHandle) (int, bool, error) {
	h.mu.Lock()
	if h.pin == nil {
		h.mu.Unlock()
		return -1, false, nil
	}
	fd, err := dupHandleFd(h.pin)
	h.mu.Unlock()
	if err != nil {
		return -1, true, err
	}
	if pinTakenHook != nil {
		pinTakenHook()
	}
	return fd, true, nil
}

// pinTakenHook, set only by tests, runs once pinDup has taken a pin.
var pinTakenHook func()

// openPin is a new descriptor of h's pin for an open with flags, which the
// pin's own access must cover.
func openPin(h *hostHandle, flags int) (int, error) {
	fd, ok, err := pinDup(h)
	if !ok {
		return -1, unix.ENOENT
	}
	if err != nil {
		return -1, err
	}
	fl, err := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
	if err == nil && flags&unix.O_ACCMODE != unix.O_RDONLY && fl&unix.O_ACCMODE != unix.O_RDWR {
		err = unix.EACCES
	}
	if err != nil {
		unix.Close(fd)
		return -1, err
	}
	return fd, nil
}

func (fs *DarwinFS) statH(h *hostHandle) (os.FileInfo, error) {
	if h.fd >= 0 {
		fi, err := darwinStatFd(h.fd)
		if err == nil && h.kind == core.Dir && fi.st.Nlink != 0 && dirGone(uintptr(h.fd), darwinRdev(uint64(uint32(fi.st.Dev))), fi.st.Ino) {
			fi.st.Nlink = 0
		}
		return fi, err
	}
	if fd, ok, err := pinDup(h); ok {
		if err != nil {
			return nil, err
		}
		defer unix.Close(fd)
		return darwinStatFd(fd)
	}
	var out *HostInfo
	err := withName(h, func(_ int, _ string, fi *HostInfo) error {
		out = fi
		return nil
	})
	if err != nil {
		return nil, err
	}
	if l := h.link.Load(); l != nil {
		out.name = l.name
	}
	return out, nil
}

func (fs *DarwinFS) readlinkH(h *hostHandle) (string, error) {
	s, err := fs.hostReadlinkH(h)
	return guestTarget(s), err
}

// hostReadlinkH is what the symlink h holds on the host.
func (fs *DarwinFS) hostReadlinkH(h *hostHandle) (string, error) {
	if h.fd >= 0 {
		return "", unix.EINVAL
	}
	read := func(rd func([]byte) (int, error)) (string, error) {
		for n := 256; ; n *= 2 {
			b := make([]byte, n)
			m, err := rd(b)
			if err != nil {
				return "", err
			}
			if m < n {
				return string(b[:m]), nil
			}
		}
	}
	var s string
	err := withObject(h, func(fd int) error {
		var err error
		s, err = read(func(b []byte) (int, error) { return freadlink(fd, b) })
		return err
	}, func(dir int, name string) error {
		var err error
		s, err = read(func(b []byte) (int, error) { return unix.Readlinkat(dir, name, b) })
		return err
	})
	return s, err
}

// withObject runs op on a descriptor of h's object itself, a non-directory
// darwin keeps no descriptor of: its pin where it is pinned, else one opened
// by its checked name and checked to be it. A fifo, a socket or a device
// cannot be opened so (objectOpens), nor a file the host user has no access
// to at all: act runs on its checked name in its directory's handle instead
// (actByName).
func withObject(h *hostHandle, op func(fd int) error, act func(dir int, name string) error) error {
	if fd, ok, err := pinDup(h); ok {
		if err != nil {
			return err
		}
		defer unix.Close(fd)
		return op(fd)
	}
	if _, err := objectOpens(h.kind); err != nil {
		return actByName(h, act)
	}
	err := withName(h, func(dir int, name string, _ *HostInfo) error {
		fd, err := openObject(dir, name, h.kind)
		if err == unix.EACCES {
			return errNoAccess
		}
		if err != nil {
			return err
		}
		defer unix.Close(fd)
		if err := sameObject(fd, h.id); err != nil {
			return err
		}
		return op(fd)
	})
	if err == errNoAccess {
		return actByName(h, act)
	}
	return err
}

// errNoAccess is withObject's word that the host user may not open the
// object at all.
var errNoAccess = errors.New("no access")

func openAtRetry(d int, name string, flags int) (int, error) {
	for {
		fd, err := unix.Openat(d, name, flags|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NOCTTY, 0)
		if err != unix.EINTR {
			return fd, err
		}
	}
}

func (fs *DarwinFS) openH(h *hostHandle, flags int) (*os.File, error) {
	flags &^= unix.O_CREAT | unix.O_EXCL
	of := flags &^ os.O_APPEND
	var fd int
	var err error
	if h.fd >= 0 {
		fd, err = openAtRetry(h.fd, ".", of)
	} else {
		// Nonblocking, so a fifo's open does not wait for its peer; a
		// truncation waits until the descriptor is known to be h's.
		err = withName(h, func(dir int, name string, _ *HostInfo) error {
			if fd, err = openAtRetry(dir, name, of&^unix.O_TRUNC|unix.O_NONBLOCK); err != nil {
				return err
			}
			err = sameObject(fd, h.id)
			if err == nil && flags&unix.O_NONBLOCK == 0 {
				err = unix.SetNonblock(fd, false)
			}
			if err == nil && flags&unix.O_TRUNC != 0 && h.kind == core.Reg {
				err = fs.truncNamed(h, fd, flags)
			}
			if err != nil {
				unix.Close(fd)
			}
			return err
		})
		if err == unix.ENOENT {
			if pfd, perr := openPin(h, flags); perr == nil {
				return os.NewFile(uintptr(pfd), ""), nil
			}
			// The object the lookup found is gone: the name may reach
			// another one now.
			return nil, core.Stale("open", "")
		}
	}
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: "", Err: err}
	}
	if err := openedAs(fd, flags); err != nil {
		unix.Close(fd)
		return nil, &os.PathError{Op: "open", Path: "", Err: err}
	}
	return os.NewFile(uintptr(fd), ""), nil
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
	return withObject(h, func(fd int) error { return unix.Fchmod(fd, mode) }, func(dir int, name string) error {
		return unix.Fchmodat(dir, name, mode, unix.AT_SYMLINK_NOFOLLOW)
	})
}

func (fs *DarwinFS) utimesH(h *hostHandle, atime, mtime syscall.Timespec) error {
	ts := []unix.Timespec{unix.Timespec(atime), unix.Timespec(mtime)}
	if h.fd >= 0 {
		return unix.UtimesNanoAt(h.fd, ".", ts, 0)
	}
	return withObject(h, func(fd int) error {
		return futimens(fd, &[2]syscall.Timespec{atime, mtime})
	}, func(dir int, name string) error {
		return unix.UtimesNanoAt(dir, name, ts, unix.AT_SYMLINK_NOFOLLOW)
	})
}

func (fs *DarwinFS) statfsH(h *hostHandle) (core.StatFS, error) {
	if h.fd >= 0 {
		return fstatfsFd(h.fd)
	}
	var s core.StatFS
	err := withName(h, func(dir int, _ string, _ *HostInfo) error {
		var err error
		s, err = fstatfsFd(dir)
		return err
	})
	return s, err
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
		t, err := symlinkTarget(fs.inert, spec.Target)
		if err != nil {
			return err
		}
		return unix.Symlinkat(t, dir.fd, name)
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

func (fs *DarwinFS) cloneAt(src, dir *hostHandle, name string, perm uint32) error {
	in, err := fs.openH(src, unix.O_RDONLY)
	if err != nil {
		return err
	}
	defer in.Close()
	if err := unix.Fclonefileat(hostFd(in), dir.fd, name, unix.CLONE_NOOWNERCOPY); err != nil {
		return cloneErr(err)
	}
	if err := unix.Fchmodat(dir.fd, name, perm&0o777, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		unix.Unlinkat(dir.fd, name, 0)
		return err
	}
	return nil
}

func (fs *DarwinFS) unlinkAt(dir *hostHandle, name string, isDir bool) error {
	defer changeIn(dir.id)()
	fl := 0
	if isDir {
		fl = unix.AT_REMOVEDIR
	}
	return unix.Unlinkat(dir.fd, name, fl)
}

func (fs *DarwinFS) renameAt(from *hostHandle, fname string, to *hostHandle, tname string, exchange bool) error {
	defer changeIn(from.id, to.id)()
	var fl uint32 = unix.RENAME_NOFOLLOW_ANY
	if exchange {
		fl |= unix.RENAME_SWAP
	}
	return unix.RenameatxNp(from.fd, fname, to.fd, tname, fl)
}

// linkAt links the target's name, checked to reach it, and undoes a link
// that another object took the name for in between.
func (fs *DarwinFS) linkAt(target, dir *hostHandle, name string) error {
	if target.fd >= 0 {
		return unix.EPERM
	}
	return actByName(target, func(td int, tname string) error {
		if err := unix.Linkat(td, tname, dir.fd, name, 0); err != nil {
			return err
		}
		if id, ok := fs.idAt(dir, name); !ok || id != target.id {
			unix.Unlinkat(dir.fd, name, 0)
			return unix.ENOENT
		}
		return nil
	})
}

func (fs *DarwinFS) liveLink(p string) (string, bool, error) {
	h, err := fs.hostReadlink(p)
	return h, live(h), err
}

func (fs *DarwinFS) liveLinkH(hd *hostHandle) (string, bool, error) {
	h, err := fs.hostReadlinkH(hd)
	return h, live(h), err
}
