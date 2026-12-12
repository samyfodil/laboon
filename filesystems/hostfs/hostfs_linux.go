package hostfs

import (
	"bytes"
	"encoding/binary"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"github.com/samyfodil/laboon/core"
	"golang.org/x/sys/unix"
)

// Host calls on overlay paths. The guest resolves its own symlinks, so a host
// path under the root or the upper layer never needs one followed; the guest
// can still swap a directory for a symlink between resolving a path and the
// host call that uses it. So every call reaches its last component through
// the parent directory, opened with openat2's RESOLVE_NO_SYMLINKS, and acts
// on it without following: the kernel refuses a symlink anywhere on the way
// instead of leaving the layer through it. A path in the root is reached from
// a descriptor of the root opened once, with RESOLVE_BENEATH as well, so the
// kernel walks only the part of it below the root.

// HostONonblock is the host open flag for a non-blocking open.
const HostONonblock = unix.O_NONBLOCK

type LinuxFS struct {
	rootAbs string
	rootAt  string // rootAbs as it resolved when the backend was made (resolvedRoot)
	mu      sync.Mutex
	root    atomic.Pointer[rootDir]
	inert   bool // the guest's symlinks keep their targets folded (inertlink.go)
}

// keepLinks folds the targets of the guest's symlinks made here.
func (fs *LinuxFS) keepLinks() { fs.inert = true }

func NewHostFS(rootAbs, upperAbs, workAbs string) HostFS {
	return newCachedFS(&LinuxFS{rootAbs: rootAbs, rootAt: resolvedRoot(rootAbs)}, rootAbs, upperAbs)
}

// NewRawHostFS is a host backend confined to root but without the overlay cache,
// for a writable bind whose directory changes under us (the cache assumes an
// immutable lower layer).
func NewRawHostFS(root string) HostFS { return &LinuxFS{rootAbs: root, rootAt: resolvedRoot(root)} }

// HostPath is the host path of resolved guest path gp under root.
func HostPath(root, gp string) string { return joinClean(root, gp) }

// rootFd is the root's descriptor, opened on first use; false while the root
// cannot be opened.
func (fs *LinuxFS) rootFd() (int, bool) {
	if r := fs.root.Load(); r != nil {
		return r.fd, true
	}
	fs.mu.Lock()
	defer fs.mu.Unlock()
	if r := fs.root.Load(); r != nil {
		return r.fd, true
	}
	fd, err := unix.Openat2(unix.AT_FDCWD, fs.rootAt, &unix.OpenHow{Flags: unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_NO_SYMLINKS})
	if err != nil {
		return 0, false
	}
	fs.root.Store(&rootDir{f: os.NewFile(uintptr(fd), fs.rootAbs), fd: fd})
	return fd, true
}

func (fs *LinuxFS) closeRoot() {
	if r := fs.root.Swap(nil); r != nil {
		r.f.Close()
	}
}

func (fs *LinuxFS) rootHeld() bool {
	if fs.rootAbs == "" {
		return false
	}
	_, ok := fs.rootFd()
	return ok
}

// beneath is where the kernel starts p's walk: the root's descriptor and p's
// path below it ("" for the root itself) when p is in the root, else the
// working directory and p as given.
func (fs *LinuxFS) beneath(p string) (int, string, uint64) {
	if rel, ok := relUnder(fs.rootAbs, p); ok {
		if fd, ok := fs.rootFd(); ok {
			return fd, rel, unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_BENEATH
		}
	}
	return unix.AT_FDCWD, p, unix.RESOLVE_NO_SYMLINKS
}

func (fs *LinuxFS) open2(p string, flags int, perm uint32) (int, error) {
	d, rel, res := fs.beneath(p)
	if rel == "" && d != unix.AT_FDCWD {
		rel = "."
	}
	fd, err := unix.Openat2(d, rel, &unix.OpenHow{Flags: uint64(flags | unix.O_CLOEXEC), Mode: uint64(perm), Resolve: res})
	runtime.KeepAlive(fs)
	return fd, err
}

func (fs *LinuxFS) hOpen(p string, flag int, perm os.FileMode) (*os.File, error) {
	fd, err := fs.open2(p, flag, uint32(perm.Perm()))
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: p, Err: err}
	}
	return os.NewFile(uintptr(fd), p), nil
}

// atParent runs call on p's parent directory and last component. A parent
// that is the root is its held descriptor, with nothing to open.
func (fs *LinuxFS) atParent(p string, call func(dir int, base string) error) error {
	defer runtime.KeepAlive(fs)
	d, rel, res := fs.beneath(filepath.Dir(p))
	base := filepath.Base(p)
	if rel == "" && d != unix.AT_FDCWD {
		return call(d, base)
	}
	fd, err := unix.Openat2(d, rel, &unix.OpenHow{Flags: unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: res})
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	return call(fd, base)
}

func (fs *LinuxFS) hLstat(p string) (os.FileInfo, error) {
	fi := &HostInfo{name: filepath.Base(p)}
	var err error
	if d, rel, _ := fs.beneath(p); rel == "" && d != unix.AT_FDCWD {
		err = fi.statx(d, "", unix.AT_EMPTY_PATH)
		runtime.KeepAlive(fs)
	} else {
		err = fs.atParent(p, func(d int, base string) error {
			return fi.statx(d, base, unix.AT_SYMLINK_NOFOLLOW)
		})
	}
	if err != nil {
		return nil, &os.PathError{Op: "lstat", Path: p, Err: err}
	}
	return fi, nil
}

// hLstatBeneath is hLstat, which refuses a symlink anywhere on the path.
func (fs *LinuxFS) hLstatBeneath(p string) (os.FileInfo, error) { return fs.hLstat(p) }

func (fs *LinuxFS) hReadlink(p string) (string, error) {
	s, err := fs.hostReadlink(p)
	return guestTarget(s), err
}

// hostReadlink is what the symlink p holds on the host.
func (fs *LinuxFS) hostReadlink(p string) (string, error) {
	var s string
	err := fs.atParent(p, func(d int, base string) error {
		for n := 256; ; n *= 2 {
			b := make([]byte, n)
			m, err := unix.Readlinkat(d, base, b)
			if err != nil {
				return err
			}
			if m < n {
				s = string(b[:m])
				return nil
			}
		}
	})
	if err != nil {
		return "", &os.PathError{Op: "readlink", Path: p, Err: err}
	}
	return s, nil
}

func (fs *LinuxFS) hMkdir(p string, perm uint32) error {
	return fs.atParent(p, func(d int, base string) error { return unix.Mkdirat(d, base, perm) })
}

func (fs *LinuxFS) hSymlink(target, p string) error {
	t, err := symlinkTarget(fs.inert, target)
	if err != nil {
		return err
	}
	return fs.atParent(p, func(d int, base string) error { return unix.Symlinkat(t, d, base) })
}

func (fs *LinuxFS) hMkfifo(p string, perm uint32) error {
	return fs.atParent(p, func(d int, base string) error { return unix.Mkfifoat(d, base, perm) })
}

func (fs *LinuxFS) hMksock(p string, perm uint32) error {
	return fs.atParent(p, func(d int, base string) error { return unix.Mknodat(d, base, unix.S_IFSOCK|perm, 0) })
}

// sunPathMax is the size of Linux's sun_path, terminator included.
const sunPathMax = 108

// hBindSock binds through the parent directory's descriptor: the address is
// /proc/self/fd/N/name, short whatever the path's length, and reaches no
// further than the confined parent.
func (fs *LinuxFS) hBindSock(p string, bind func(addr string) error) error {
	return fs.atParent(p, func(d int, base string) error {
		addr := "/proc/self/fd/" + strconv.Itoa(d) + "/" + base
		if len(addr) >= sunPathMax {
			return unix.ENAMETOOLONG
		}
		return bind(addr)
	})
}

func (fs *LinuxFS) bindSockH(d *hostHandle, name string, bind func(addr string) error) error {
	addr := "/proc/self/fd/" + strconv.Itoa(d.fd) + "/" + name
	if len(addr) >= sunPathMax {
		return unix.ENAMETOOLONG
	}
	return bind(addr)
}

func (fs *LinuxFS) reachSockH(h *hostHandle, op func(addr string) error) error {
	return op("/proc/self/fd/" + strconv.Itoa(h.fd))
}

// hReachSock reaches the socket file itself through an O_PATH descriptor.
func (fs *LinuxFS) hReachSock(p string, op func(addr string) error) error {
	f, err := fs.open2(p, unix.O_PATH|unix.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer unix.Close(f)
	return op("/proc/self/fd/" + strconv.Itoa(f))
}

func (fs *LinuxFS) hRename(from, to string, exchange bool) error {
	var flags uint
	if exchange {
		flags = unix.RENAME_EXCHANGE
	}
	return fs.atParent(from, func(fd int, fbase string) error {
		return fs.atParent(to, func(td int, tbase string) error {
			return unix.Renameat2(fd, fbase, td, tbase, flags)
		})
	})
}

func (fs *LinuxFS) hUnlink(p string, dir bool) error {
	fl := 0
	if dir {
		fl = unix.AT_REMOVEDIR
	}
	return fs.atParent(p, func(d int, base string) error { return unix.Unlinkat(d, base, fl) })
}

// hChmod changes p's mode through a descriptor of p itself: Linux's fchmodat
// cannot leave a final symlink unfollowed, and a symlink's mode is not used.
func (fs *LinuxFS) hChmod(p string, mode uint32) error {
	fd, err := fs.open2(p, unix.O_PATH|unix.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return err
	}
	if st.Mode&unix.S_IFMT == unix.S_IFLNK {
		return nil
	}
	return unix.Fchmodat(unix.AT_FDCWD, procFdPath(fd), mode, 0)
}

func procFdPath(fd int) string { return "/proc/self/fd/" + strconv.Itoa(fd) }

// reopenOf is a new open file description of f's file, with f's access mode
// but an offset and status flags of its own, as an open of its
// /proc/<pid>/fd link is. A file that will not open again is shared instead.
func reopenOf(f *os.File) (*os.File, error) {
	nf, err := reopenOwn(f)
	if err != nil {
		return dupOf(f)
	}
	return nf, nil
}

// reopenOwn is a new open file description of f's file, with f's access mode.
func reopenOwn(f *os.File) (*os.File, error) {
	fd := int(fdOf(f))
	fl, err := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
	if err != nil {
		return nil, err
	}
	nfd, err := unix.Open(procFdPath(fd), fl&unix.O_ACCMODE|unix.O_CLOEXEC|unix.O_NOCTTY, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(nfd), f.Name()), nil
}

func (fs *LinuxFS) hUtimes(p string, atime, mtime syscall.Timespec) error {
	ts := []unix.Timespec{unix.Timespec(atime), unix.Timespec(mtime)}
	return fs.atParent(p, func(d int, base string) error {
		return unix.UtimesNanoAt(d, base, ts, unix.AT_SYMLINK_NOFOLLOW)
	})
}

// FutimesOf sets the open file f's times.
func FutimesOf(f *os.File, atime, mtime syscall.Timespec) error {
	return unix.UtimesNanoAt(hostFd(f), "", []unix.Timespec{unix.Timespec(atime), unix.Timespec(mtime)}, unix.AT_EMPTY_PATH)
}

func (fs *LinuxFS) hLink(from, to string) error {
	return fs.atParent(from, func(fd int, fbase string) error {
		return fs.atParent(to, func(td int, tbase string) error {
			return unix.Linkat(fd, fbase, td, tbase, 0)
		})
	})
}

// hClone copies from to the new file to, sharing blocks where the filesystem
// can (FICLONE), with its mode.
func (fs *LinuxFS) hClone(from, to string) error {
	f, err := fs.hOpen(from, os.O_RDONLY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	return fs.hCloneFile(f, to)
}

func (fs *LinuxFS) hCloneFile(f *os.File, to string) error {
	var st unix.Stat_t
	if err := unix.Fstat(hostFd(f), &st); err != nil {
		return err
	}
	out, err := fs.hOpen(to, os.O_WRONLY|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW, os.FileMode(st.Mode&0o7777))
	if err != nil {
		return err
	}
	if unix.IoctlFileClone(hostFd(out), hostFd(f)) != nil {
		if _, err = io.Copy(out, io.NewSectionReader(f, 0, st.Size)); err != nil {
			out.Close()
			fs.hUnlink(to, false)
			return err
		}
	}
	unix.Fchmod(hostFd(out), st.Mode&0o7777)
	return out.Close()
}

func (fs *LinuxFS) hTruncate(p string, n int64) error {
	f, err := fs.hOpen(p, os.O_WRONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Truncate(n)
}

func (fs *LinuxFS) hStatfs(dir string) (core.StatFS, error) {
	d, err := fs.hOpen(dir, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return core.StatFS{}, err
	}
	defer d.Close()
	return FstatfsOf(d)
}

// FstatfsOf is the statfs of the filesystem holding the open file f.
func FstatfsOf(f *os.File) (core.StatFS, error) { return fstatfsFd(hostFd(f)) }

func fstatfsFd(fd int) (core.StatFS, error) {
	var s unix.Statfs_t
	if err := unix.Fstatfs(fd, &s); err != nil {
		return core.StatFS{}, err
	}
	return core.StatFS{
		Bsize: uint64(s.Bsize), Blocks: s.Blocks, Bfree: s.Bfree, Bavail: s.Bavail,
		Files: s.Files, Ffree: s.Ffree, Fsid: [2]uint32{uint32(s.Fsid.Val[0]), uint32(s.Fsid.Val[1])},
		Type: uint64(s.Type),
	}, nil
}

// hReadDir lists a host directory from one getdents64 stream: each entry's name,
// inode (d_ino) and type (d_type) come straight from the kernel, so there is no
// per-entry stat. An entry whose d_type is DT_UNKNOWN (rare -- some filesystems
// omit it) is stat'd on its own to learn its type.
func (fs *LinuxFS) hReadDir(p string) ([]os.FileInfo, error) {
	f, err := fs.hOpen(p, os.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return readDirFd(hostFd(f))
}

func readDirFd(fd int) ([]os.FileInfo, error) {
	var out []os.FileInfo
	buf := make([]byte, 16<<10)
	for {
		n, err := unix.Getdents(fd, buf)
		if err != nil {
			return nil, err
		}
		if n <= 0 {
			break
		}
		for off := 0; off+19 <= n; {
			// struct linux_dirent64: d_ino(8) d_off(8) d_reclen(2) d_type(1) name.
			reclen := int(binary.LittleEndian.Uint16(buf[off+16:]))
			if reclen < 19 || off+reclen > n {
				break
			}
			ino := binary.LittleEndian.Uint64(buf[off:])
			dtype := buf[off+18]
			name := direntName(buf[off+19 : off+reclen])
			off += reclen
			if name == "" || name == "." || name == ".." {
				continue
			}
			fi := &HostInfo{name: name}
			fi.st.Ino = ino
			if m := modeFromDType(dtype); m != 0 {
				fi.st.Mode = m
			} else if unix.Fstatat(fd, name, (*unix.Stat_t)(unsafe.Pointer(&fi.st)), unix.AT_SYMLINK_NOFOLLOW) != nil {
				continue
			}
			out = append(out, fi)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].(*HostInfo).name < out[j].(*HostInfo).name })
	return out, nil
}

// direntName returns the NUL-terminated name from a linux_dirent64 name field.
func direntName(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return string(b)
}

// modeFromDType maps a getdents64 d_type to the S_IFMT type bits of st_mode, or
// 0 for DT_UNKNOWN (the caller then stats the entry).
func modeFromDType(dt byte) uint32 {
	switch dt {
	case unix.DT_REG:
		return syscall.S_IFREG
	case unix.DT_DIR:
		return syscall.S_IFDIR
	case unix.DT_LNK:
		return syscall.S_IFLNK
	case unix.DT_CHR:
		return syscall.S_IFCHR
	case unix.DT_BLK:
		return syscall.S_IFBLK
	case unix.DT_FIFO:
		return syscall.S_IFIFO
	case unix.DT_SOCK:
		return syscall.S_IFSOCK
	default:
		return 0
	}
}

// StatOf is fi's HostStat when fi describes a host file.
func StatOf(fi os.FileInfo) (HostStat, bool) {
	if h, ok := fi.Sys().(*HostStat); ok {
		return *h, true // a node-backed FileInfo (lstatGuest via the Namespace)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return HostStat{}, false
	}
	s := HostStat{
		dev: st.Dev, ino: st.Ino, rdev: st.Rdev,
		mode: st.Mode, nlink: uint32(st.Nlink), uid: st.Uid, gid: st.Gid,
		size: st.Size, blocks: st.Blocks, blksize: uint32(st.Blksize),
		atime: st.Atim, mtime: st.Mtim, ctime: st.Ctim,
	}
	if h, ok := fi.(*HostInfo); ok {
		s.btime = h.btime
	}
	return s, true
}

// HostInfo is the os.FileInfo of an hLstat, built like the os package's own,
// with the birth time a filesystem that keeps one reports.
type HostInfo struct {
	name  string
	st    syscall.Stat_t
	btime syscall.Timespec
}

// statx fills fi from the object at (dirfd, name).
func (h *HostInfo) statx(dirfd int, name string, flags int) error {
	var x unix.Statx_t
	if err := unix.Statx(dirfd, name, flags, unix.STATX_BASIC_STATS|unix.STATX_BTIME, &x); err != nil {
		return err
	}
	ts := func(t unix.StatxTimestamp) syscall.Timespec { return syscall.Timespec{Sec: t.Sec, Nsec: int64(t.Nsec)} }
	st := &h.st
	*st = syscall.Stat_t{
		Dev: unix.Mkdev(x.Dev_major, x.Dev_minor), Ino: x.Ino, Rdev: unix.Mkdev(x.Rdev_major, x.Rdev_minor),
		Mode: uint32(x.Mode), Uid: x.Uid, Gid: x.Gid, Size: int64(x.Size), Blocks: int64(x.Blocks),
		Atim: ts(x.Atime), Mtim: ts(x.Mtime), Ctim: ts(x.Ctime),
	}
	setInt(&st.Nlink, uint64(x.Nlink))
	setInt(&st.Blksize, uint64(x.Blksize))
	h.btime = syscall.Timespec{}
	if x.Mask&unix.STATX_BTIME != 0 {
		h.btime = ts(x.Btime)
	}
	return nil
}

// setInt stores v in a Stat_t field whose width is the architecture's.
func setInt[T ~int32 | ~int64 | ~uint32 | ~uint64](p *T, v uint64) { *p = T(v) }

// fstatInfo is the os.FileInfo of the open file f, its birth time with it.
func fstatInfo(f *os.File) (os.FileInfo, error) {
	rc, err := f.SyscallConn()
	if err != nil {
		return nil, err
	}
	fi := &HostInfo{name: filepath.Base(f.Name())}
	if cerr := rc.Control(func(fd uintptr) { err = fi.statx(int(fd), "", unix.AT_EMPTY_PATH) }); cerr != nil {
		return nil, cerr
	}
	if err != nil {
		return nil, &os.PathError{Op: "stat", Path: f.Name(), Err: err}
	}
	return fi, nil
}

func (h *HostInfo) Name() string       { return h.name }
func (h *HostInfo) Size() int64        { return h.st.Size }
func (h *HostInfo) ModTime() time.Time { return time.Unix(h.st.Mtim.Unix()) }
func (h *HostInfo) IsDir() bool        { return h.Mode().IsDir() }
func (h *HostInfo) Sys() any           { return &h.st }

func (h *HostInfo) Mode() os.FileMode {
	m := os.FileMode(h.st.Mode & 0o777)
	switch h.st.Mode & syscall.S_IFMT {
	case syscall.S_IFBLK:
		m |= os.ModeDevice
	case syscall.S_IFCHR:
		m |= os.ModeDevice | os.ModeCharDevice
	case syscall.S_IFDIR:
		m |= os.ModeDir
	case syscall.S_IFIFO:
		m |= os.ModeNamedPipe
	case syscall.S_IFLNK:
		m |= os.ModeSymlink
	case syscall.S_IFSOCK:
		m |= os.ModeSocket
	}
	if h.st.Mode&syscall.S_ISGID != 0 {
		m |= os.ModeSetgid
	}
	if h.st.Mode&syscall.S_ISUID != 0 {
		m |= os.ModeSetuid
	}
	if h.st.Mode&syscall.S_ISVTX != 0 {
		m |= os.ModeSticky
	}
	return m
}
