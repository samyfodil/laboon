package sandbox

import (
	"io"
	"os"
	"strconv"

	"github.com/samyfodil/laboon/core"
	"github.com/samyfodil/laboon/filesystems/hostfs"
	"golang.org/x/sys/unix"
)

// oPathHost is the host flags for pinning a file without following a final
// symlink or opening it for I/O.
const oPathHost = unix.O_PATH | unix.O_NOFOLLOW

type devIno struct{ dev, ino uint64 }

func osFstatIno(f *os.File) (devIno, error) {
	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil {
		return devIno{}, err
	}
	return devIno{st.Dev, st.Ino}, nil
}

// pinPathFD opens a confined host O_PATH handle to node, pinning its object so
// the descriptor keeps referring to it after its name is removed (O_PATH inode
// semantics). It returns nil when the backend has no single host file (a
// pseudo or synthetic node), in which case the O_PATH fd stays path-based.
func pinPathFD(n core.Node) *os.File {
	f, err := n.Open(oPathHost)
	if err != nil {
		return nil
	}
	defer f.Close()
	h, ok := f.(interface{ HostFd() uintptr })
	if !ok {
		return nil
	}
	of, e := dupFd(int(h.HostFd()), "")
	if e != 0 {
		return nil
	}
	return of
}

// reopenReadable re-opens a pinned O_PATH handle for reading. The only way to
// get a readable handle from an O_PATH fd is through the supervisor's own
// /proc/self/fd entry; the access derives solely from the already-confined
// O_PATH capability (never a guest path or fd number), and the identity is
// verified so a racing replacement cannot redirect it.
func reopenReadable(p *os.File) (*os.File, lxErrno) {
	return reopenMode(p, os.O_RDONLY)
}

// reopenMode re-opens a pinned O_PATH handle with the host access mode in hf (as
// reopenReadable does, but honoring O_WRONLY/O_RDWR). A container runtime opens
// its exec fifo O_PATH, unlinks it, then reopens it O_WRONLY through
// /proc/self/fd to signal the container to start, so the mode must carry.
func reopenMode(p *os.File, hf int) (*os.File, lxErrno) {
	a, err := osFstatIno(p)
	if err != nil {
		return nil, lxEACCES
	}
	f, err := os.OpenFile(procFdPath(int(p.Fd())), hf&^(os.O_CREATE|os.O_EXCL|os.O_TRUNC), 0)
	if err != nil {
		return nil, osErrno(err)
	}
	b, err := osFstatIno(f)
	if err != nil || a != b {
		f.Close()
		return nil, lxEACCES
	}
	return f, 0
}

// copyUpPin gives the O_PATH fd d, pinning a file a union holds below its
// writable top, a private copy for a write reopen to open, as overlayfs copies
// a file up before writing it: the layer's own file is never written. The copy
// is made once; every later reopen opens it.
func (g *dguest) copyUpPin(d *dfile) (*os.File, lxErrno) {
	src, e := reopenReadable(d.pathFD)
	if e != 0 {
		return nil, e
	}
	defer src.Close()
	fi, err := src.Stat()
	if err != nil {
		return nil, osErrno(err)
	}
	tmp, err := hostfs.AnonFile(g.dfs.tmpDir, "lc-copyup-")
	if err != nil {
		return nil, osErrno(err)
	}
	defer tmp.Close()
	if _, err := io.Copy(tmp, src); err != nil {
		return nil, osErrno(err)
	}
	if err := tmp.Chmod(fi.Mode().Perm() | 0o600); err != nil {
		return nil, osErrno(err)
	}
	up := pinExeFD(tmp)
	if up == nil {
		return nil, lxEIO
	}
	if !d.pinUp.CompareAndSwap(nil, up) {
		up.Close()
	}
	return d.pinUp.Load(), 0
}

// pinExeFD pins the inode f refers to as a fresh confined O_PATH handle, so
// /proc/<pid>/exe keeps resolving the exec'd binary after its name is removed.
// It re-opens through the supervisor's own fd (the O_PATH capability for f),
// independent of f's lifetime.
func pinExeFD(f *os.File) *os.File {
	if f == nil {
		return nil
	}
	fd, err := unix.Open(procFdPath(int(f.Fd())), unix.O_PATH|unix.O_CLOEXEC, 0) // follow the proc magic link to the inode
	if err != nil {
		return nil
	}
	return os.NewFile(uintptr(fd), "exe")
}

// procFdPath is the /proc magic link that names fd of this process.
func procFdPath(fd int) string { return "/proc/self/fd/" + strconv.Itoa(fd) }
