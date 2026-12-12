//go:build darwin

package hostfs

import (
	"errors"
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
// path under the root or the upper layer never needs a symlink followed. The
// guest can still swap a directory for a symlink (rename, rmdir+symlink)
// between resolving a path and the host call that uses it, so every such call
// passes Darwin's NOFOLLOW_ANY: the kernel then refuses a symlink anywhere in
// the path instead of leaving the layer through it. Both layer roots are
// canonical (no symlinks), which NOFOLLOW_ANY needs.
const (
	atNofollowAny    = 0x0800
	cloneNofollowAny = 0x0008
)

// HostONonblock is the host open flag for a non-blocking open.
const HostONonblock = unix.O_NONBLOCK

// DarwinFS is the darwin HostFS.
type DarwinFS struct {
	rootAbs, workAbs string
	rootAt           string // rootAbs as it resolved when the backend was made (resolvedRoot)
	mu               sync.Mutex
	root             atomic.Pointer[rootDir]
	inert            bool // the guest's symlinks keep their targets folded (inertlink.go)
}

// keepLinks folds the targets of the guest's symlinks made here.
func (fs *DarwinFS) keepLinks() { fs.inert = true }

func NewHostFS(rootAbs, upperAbs, workAbs string) HostFS {
	return newCachedFS(&DarwinFS{rootAbs: rootAbs, rootAt: resolvedRoot(rootAbs), workAbs: workAbs}, rootAbs, upperAbs)
}

// NewRawHostFS is an uncached host backend confined to root (see the linux note).
func NewRawHostFS(root string) HostFS { return &DarwinFS{rootAbs: root, rootAt: resolvedRoot(root)} }

// HostPath is the host path of resolved guest path gp under root.
func HostPath(root, gp string) string { return joinClean(root, gp) }

func (fs *DarwinFS) oAny() int {
	return unix.O_NOFOLLOW_ANY
}

func (fs *DarwinFS) atAny() int {
	return atNofollowAny
}

// at is where the kernel starts p's lookup: the root's descriptor and p's
// path below it when p is in the root, else the working directory and p.
func (fs *DarwinFS) at(p string) (int, string) {
	if rel, ok := relUnder(fs.rootAbs, p); ok {
		if fd, ok := fs.rootFd(); ok {
			if rel == "" {
				rel = "."
			}
			return fd, rel
		}
	}
	return unix.AT_FDCWD, p
}

func (fs *DarwinFS) hOpen(p string, flag int, perm os.FileMode) (*os.File, error) {
	mode := uint32(perm.Perm())
	if perm&os.ModeSetuid != 0 {
		mode |= unix.S_ISUID
	}
	if perm&os.ModeSetgid != 0 {
		mode |= unix.S_ISGID
	}
	if perm&os.ModeSticky != 0 {
		mode |= unix.S_ISVTX
	}
	d, rel := fs.at(p)
	var fd int
	var err error
	for {
		// O_APPEND goes on afterwards: an os.File opened with it refuses WriteAt
		// for good, even after F_SETFL clears the flag.
		if fd, err = unix.Openat(d, rel, flag&^os.O_APPEND|fs.oAny()|unix.O_CLOEXEC, mode); err != unix.EINTR {
			break
		}
	}
	runtime.KeepAlive(fs)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: p, Err: err}
	}
	if err := openedAs(fd, flag); err != nil {
		unix.Close(fd)
		return nil, &os.PathError{Op: "open", Path: p, Err: err}
	}
	return os.NewFile(uintptr(fd), p), nil
}

// openedAs leaves fd as os.OpenFile would for open flags flag, with O_APPEND
// set on the descriptor: an object the runtime poller can wait on (neither a
// regular file, a directory, nor on darwin a FIFO) is non-blocking.
func openedAs(fd, flag int) error {
	if flag&os.O_APPEND != 0 {
		fl, err := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
		if err == nil {
			_, err = unix.FcntlInt(uintptr(fd), unix.F_SETFL, fl|unix.O_APPEND)
		}
		if err != nil {
			return err
		}
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return err
	}
	switch st.Mode & unix.S_IFMT {
	case unix.S_IFREG, unix.S_IFDIR, unix.S_IFIFO:
		return nil
	}
	return unix.SetNonblock(fd, true)
}

// rootFd is the root's descriptor, opened on first use; false while the root
// cannot be opened.
func (fs *DarwinFS) rootFd() (int, bool) {
	if r := fs.root.Load(); r != nil {
		return r.fd, true
	}
	fs.mu.Lock()
	defer fs.mu.Unlock()
	if r := fs.root.Load(); r != nil {
		return r.fd, true
	}
	fd, err := unix.Open(fs.rootAt, unix.O_SEARCH|unix.O_DIRECTORY|unix.O_CLOEXEC|fs.oAny(), 0)
	if err != nil {
		return 0, false
	}
	fs.root.Store(&rootDir{f: os.NewFile(uintptr(fd), fs.rootAbs), fd: fd})
	return fd, true
}

func (fs *DarwinFS) closeRoot() {
	if r := fs.root.Swap(nil); r != nil {
		r.f.Close()
	}
}

func (fs *DarwinFS) rootHeld() bool {
	if fs.rootAbs == "" {
		return false
	}
	_, ok := fs.rootFd()
	return ok
}

// hLstat is os.Lstat that refuses a symlink in any component but the last. A
// path in the root is looked up from the root's descriptor.
func (fs *DarwinFS) hLstat(p string) (os.FileInfo, error) {
	fi := &HostInfo{name: filepath.Base(p)}
	d, rel := fs.at(p)
	var err error
	if rel == "." {
		err = unix.Fstat(d, (*unix.Stat_t)(unsafe.Pointer(&fi.st)))
	} else {
		err = unix.Fstatat(d, rel, (*unix.Stat_t)(unsafe.Pointer(&fi.st)), unix.AT_SYMLINK_NOFOLLOW|fs.atAny())
	}
	runtime.KeepAlive(fs)
	if err != nil {
		return nil, &os.PathError{Op: "lstat", Path: p, Err: err}
	}
	return fi, nil
}

// hLstatBeneath is hLstat, which refuses a symlink anywhere on the path.
func (fs *DarwinFS) hLstatBeneath(p string) (os.FileInfo, error) { return fs.hLstat(p) }

// hParent opens p's parent directory for an *at call on its last component.
func (fs *DarwinFS) hParent(p string) (*os.File, string, error) {
	d, err := fs.hOpen(filepath.Dir(p), unix.O_SEARCH|unix.O_DIRECTORY, 0)
	return d, filepath.Base(p), err
}

func (fs *DarwinFS) hReadlink(p string) (string, error) {
	s, err := fs.hostReadlink(p)
	return guestTarget(s), err
}

// hostReadlink is what the symlink p holds on the host.
func (fs *DarwinFS) hostReadlink(p string) (string, error) {
	d, base, err := fs.hParent(p)
	if err != nil {
		return "", err
	}
	defer d.Close()
	for n := 256; ; n *= 2 {
		b := make([]byte, n)
		m, err := unix.Readlinkat(int(d.Fd()), base, b)
		if err != nil {
			return "", &os.PathError{Op: "readlink", Path: p, Err: err}
		}
		if m < n {
			return string(b[:m]), nil
		}
	}
}

func (fs *DarwinFS) hMkdir(p string, perm uint32) error {
	d, base, err := fs.hParent(p)
	if err != nil {
		return err
	}
	defer d.Close()
	return unix.Mkdirat(int(d.Fd()), base, perm)
}

func (fs *DarwinFS) hSymlink(target, p string) error {
	d, base, err := fs.hParent(p)
	if err != nil {
		return err
	}
	defer d.Close()
	t, err := symlinkTarget(fs.inert, target)
	if err != nil {
		return err
	}
	return unix.Symlinkat(t, int(d.Fd()), base)
}

// hMkfifo has no mkfifoat to call, so the FIFO is made in the private work dir
// and renamed into place.
func (fs *DarwinFS) hMkfifo(p string, perm uint32) error {
	if fs.workAbs == "" {
		return unix.Mkfifo(p, perm)
	}
	tmp := filepath.Join(fs.workAbs, "fifo-"+strconv.FormatUint(hostSeq.Add(1), 10))
	if err := unix.Mkfifo(tmp, perm); err != nil {
		return err
	}
	d, rel := fs.at(p)
	err := unix.RenameatxNp(unix.AT_FDCWD, tmp, d, rel, unix.RENAME_EXCL|unix.RENAME_NOFOLLOW_ANY)
	runtime.KeepAlive(fs)
	if err != nil {
		unix.Unlink(tmp)
	}
	return err
}

// hMksock makes a socket file. Only root may mknod one on macOS, but binding
// a socket leaves the same unbound socket file.
func (fs *DarwinFS) hMksock(p string, perm uint32) error {
	s, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		return err
	}
	defer unix.Close(s)
	err = fs.inDir(p, func(d int, name string) error {
		if err := unix.Bind(s, &unix.SockaddrUnix{Name: name}); err != nil {
			return err
		}
		return unix.Fchmodat(d, name, perm, unix.AT_SYMLINK_NOFOLLOW)
	})
	if err == unix.EADDRINUSE {
		return unix.EEXIST
	}
	return err
}

// hBindSock binds at a name of its own in p's directory and renames it into
// place, refusing an existing one, so the address the kernel reports for the
// socket is unique to it rather than p's bare name, which another directory's
// socket can share.
func (fs *DarwinFS) hBindSock(p string, bind func(addr string) error) error {
	return fs.inDir(p, func(d int, name string) error { return bindExcl(d, name, bind) })
}

func bindExcl(d int, name string, bind func(addr string) error) error {
	tmp := ".lcsock-" + strconv.Itoa(os.Getpid()) + "-" + strconv.FormatUint(sockSeq.Add(1), 36)
	if err := bind(tmp); err != nil {
		return err
	}
	if err := unix.RenameatxNp(d, tmp, d, name, unix.RENAME_EXCL); err != nil {
		unix.Unlinkat(d, tmp, 0)
		if err == unix.EEXIST {
			return unix.EADDRINUSE
		}
		return err
	}
	return nil
}

func (fs *DarwinFS) bindSockH(d *hostHandle, name string, bind func(addr string) error) error {
	return inDirFd(d.fd, func() error { return bindExcl(d.fd, name, bind) })
}

// reachSockH reaches h's socket by its name in its directory's handle,
// checked to reach it, as bindSockH binds one. A socket cannot be opened, so
// the connect itself goes by that name: another socket renamed over it
// between the check and the connect is the one reached.
func (fs *DarwinFS) reachSockH(h *hostHandle, op func(addr string) error) error {
	return actByName(h, func(dir int, name string) error {
		return inDirFd(dir, func() error { return op(name) })
	})
}

var sockSeq atomic.Uint64

func (fs *DarwinFS) hReachSock(p string, op func(addr string) error) error {
	return fs.inDir(p, func(_ int, name string) error { return op(name) })
}

// inDir runs call with the process in p's parent directory, opened confined,
// so a socket address is p's bare name: neither sun_path's 104 bytes nor a
// symlink on the way comes in. macOS has no per-thread chdir in the Go
// standard library, so the whole process's directory changes briefly on a
// locked, serialized thread and is restored; laboon uses absolute paths and
// descriptors, never the working directory, so nothing else sees it.
func (fs *DarwinFS) inDir(p string, call func(dir int, name string) error) error {
	dir, rel := fs.at(filepath.Dir(p))
	d, err := unix.Openat(dir, rel, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|fs.oAny(), 0)
	runtime.KeepAlive(fs)
	if err != nil {
		return err
	}
	defer unix.Close(d)
	return inDirFd(d, func() error { return call(d, filepath.Base(p)) })
}

// inDirFd runs call with the process in the directory d (see inDir).
func inDirFd(d int, call func() error) error {
	bindMu.Lock()
	defer bindMu.Unlock()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	cwd, err := unix.Open(".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(cwd)
	if err := unix.Fchdir(d); err != nil {
		return err
	}
	defer unix.Fchdir(cwd)
	return call()
}

// bindMu serializes the brief process-wide fchdir of inDir.
var bindMu sync.Mutex

func (fs *DarwinFS) hRename(from, to string, exchange bool) error {
	var flags uint32
	if exchange {
		flags = unix.RENAME_SWAP
	}
	flags |= unix.RENAME_NOFOLLOW_ANY
	fd, frel := fs.at(from)
	td, trel := fs.at(to)
	defer runtime.KeepAlive(fs)
	return unix.RenameatxNp(fd, frel, td, trel, flags)
}

func (fs *DarwinFS) hUnlink(p string, dir bool) error {
	fl := fs.atAny()
	if dir {
		fl |= unix.AT_REMOVEDIR
	}
	d, rel := fs.at(p)
	defer runtime.KeepAlive(fs)
	return unix.Unlinkat(d, rel, fl)
}

func (fs *DarwinFS) hChmod(p string, mode uint32) error {
	d, rel := fs.at(p)
	defer runtime.KeepAlive(fs)
	return unix.Fchmodat(d, rel, mode, unix.AT_SYMLINK_NOFOLLOW|fs.atAny())
}

func (fs *DarwinFS) hUtimes(p string, atime, mtime syscall.Timespec) error {
	ts := []unix.Timespec{unix.Timespec(atime), unix.Timespec(mtime)}
	d, rel := fs.at(p)
	defer runtime.KeepAlive(fs)
	return unix.UtimesNanoAt(d, rel, ts, unix.AT_SYMLINK_NOFOLLOW|fs.atAny())
}

// FutimesOf sets the open file f's times. Darwin has no futimens in x/sys;
// futimes keeps microseconds.
func FutimesOf(f *os.File, atime, mtime syscall.Timespec) error {
	return futimens(hostFd(f), &[2]syscall.Timespec{atime, mtime})
}

func (fs *DarwinFS) hLink(from, to string) error {
	fd, frel := fs.at(from)
	td, trel := fs.at(to)
	defer runtime.KeepAlive(fs)
	return unix.Linkat(fd, frel, td, trel, fs.atAny())
}

func (fs *DarwinFS) cloneFlags() int {
	return unix.CLONE_NOFOLLOW | cloneNofollowAny
}

func (fs *DarwinFS) hClone(from, to string, perm uint32) error {
	fd, frel := fs.at(from)
	td, trel := fs.at(to)
	defer runtime.KeepAlive(fs)
	if err := unix.Clonefileat(fd, frel, td, trel, fs.cloneFlags()|unix.CLONE_NOOWNERCOPY); err != nil {
		return cloneErr(err)
	}
	if err := unix.Fchmodat(td, trel, perm&0o777, unix.AT_SYMLINK_NOFOLLOW|fs.atAny()); err != nil {
		fs.hUnlink(to, false)
		return err
	}
	return nil
}

// cloneErr is clonefile's err, errors.ErrUnsupported where the files' volume
// cannot share blocks between them.
func cloneErr(err error) error {
	switch err {
	case unix.ENOTSUP, unix.EOPNOTSUPP, unix.EXDEV:
		return errors.ErrUnsupported
	}
	return err
}

func (fs *DarwinFS) hTruncate(p string, n int64) error {
	f, err := fs.hOpen(p, os.O_WRONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Truncate(n)
}

func (fs *DarwinFS) hStatfs(dir string) (core.StatFS, error) {
	d, err := fs.hOpen(dir, unix.O_SEARCH|unix.O_DIRECTORY, 0)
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
	}, nil
}

// hReadDir lists a host directory: names and lstat info, the info taken with
// hLstat (os.DirEntry.Info would re-walk the path and follow a symlink).
func (fs *DarwinFS) hReadDir(p string) ([]os.FileInfo, error) {
	f, err := fs.hOpen(p, os.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return nil, err
	}
	names, err := f.Readdirnames(-1)
	f.Close()
	if err != nil {
		return nil, err
	}
	sort.Strings(names)
	out := make([]os.FileInfo, 0, len(names))
	for _, n := range names {
		if fi, err := fs.hLstat(p + "/" + n); err == nil {
			out = append(out, fi)
		}
	}
	return out, nil
}

// HostInfo is the os.FileInfo of an hLstat, built like the os package's own.
// StatOf is fi's HostStat when fi describes a host file.
func StatOf(fi os.FileInfo) (HostStat, bool) {
	if h, ok := fi.Sys().(*HostStat); ok {
		return *h, true // a node-backed FileInfo (lstatGuest via the Namespace)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return HostStat{}, false
	}
	// Darwin's S_IFMT type bits are Linux's.
	return HostStat{
		dev: darwinRdev(uint64(uint32(st.Dev))), ino: st.Ino, rdev: darwinRdev(uint64(uint32(st.Rdev))),
		mode: uint32(st.Mode), nlink: uint32(st.Nlink), uid: st.Uid, gid: st.Gid,
		size: st.Size, blocks: st.Blocks, blksize: uint32(st.Blksize),
		atime: st.Atimespec, mtime: st.Mtimespec, ctime: st.Ctimespec, btime: st.Birthtimespec,
	}, true
}

type HostInfo struct {
	name string
	st   syscall.Stat_t
}

func (h *HostInfo) Name() string       { return h.name }
func (h *HostInfo) Size() int64        { return h.st.Size }
func (h *HostInfo) ModTime() time.Time { return timespecTime(h.st.Mtimespec) }
func (h *HostInfo) IsDir() bool        { return h.Mode().IsDir() }
func (h *HostInfo) Sys() any           { return &h.st }

func (h *HostInfo) Mode() os.FileMode {
	m := os.FileMode(h.st.Mode & 0o777)
	switch h.st.Mode & syscall.S_IFMT {
	case syscall.S_IFBLK, syscall.S_IFWHT:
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

func darwinRdev(r uint64) uint64 {
	if r == 0 {
		return 0
	}
	return lxMakedev(r>>24&0xff, r&0xffffff)
}

func lxMakedev(major, minor uint64) uint64 {
	return minor&0xff | (major&0xfff)<<8 | (minor&^0xff)<<12 | (major&^0xfff)<<32
}

// reopenOf is a new open file description of f's file, with f's access mode
// but an offset and status flags of its own, opened by the path the host
// reports for f while that path still names f's file (opened without waiting,
// should it name a FIFO by then). A file that will not open again is shared
// instead.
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
	buf := make([]byte, unix.PathMax)
	if _, err := unix.FcntlInt(uintptr(fd), unix.F_GETPATH, int(uintptr(unsafe.Pointer(&buf[0])))); err != nil {
		return nil, unix.EBADF
	}
	p := unix.ByteSliceToString(buf)
	nfd, err := unix.Open(p, fl&unix.O_ACCMODE|unix.O_CLOEXEC|unix.O_NOCTTY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, unix.EBADF
	}
	var a, b unix.Stat_t
	if unix.Fstat(fd, &a) != nil || unix.Fstat(nfd, &b) != nil || a.Dev != b.Dev || a.Ino != b.Ino {
		unix.Close(nfd)
		return nil, unix.EBADF
	}
	if _, err := unix.FcntlInt(uintptr(nfd), unix.F_SETFL, 0); err != nil {
		unix.Close(nfd)
		return nil, err
	}
	return os.NewFile(uintptr(nfd), f.Name()), nil
}

// fstatInfo is the os.FileInfo of the open file f.
func fstatInfo(f *os.File) (os.FileInfo, error) { return f.Stat() }
