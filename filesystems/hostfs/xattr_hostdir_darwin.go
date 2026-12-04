//go:build darwin

package hostfs

import (
	"os"
	"path/filepath"

	"github.com/samyfodil/laboon/core"
	"golang.org/x/sys/unix"
)

// xattrOp runs an xattr call on n's host object. A held node is reached
// through its handle, wherever it is now; a confined (writable,
// guest-mutable) layer is reached through a descriptor of the object its
// confined lookup found, opened without following a symlink and checked to be
// that object, so neither a dir→symlink swap nor a name swapped in since
// redirects the call; a fifo, socket or device, which is not opened so, by
// its name in its directory, checked to reach it just before; a read-only
// layer uses the path directly.
func (n *HostNode) xattrOp(byFd func(int) error, byPath func(string) error) error {
	if n.ref != nil {
		h, err := n.handle()
		if err != nil {
			return err
		}
		defer h.unref()
		return xattrH(h, byFd, byPath)
	}
	f := n.fs
	hp := f.hp(n.p)
	if !f.confine {
		return byPath(hp)
	}
	fi, err := f.h.hLstat(hp)
	if err != nil {
		return err
	}
	id, k := fileID(fi), HostKind(fi)
	byName := func(d int, name string) error { return inDirFd(d, func() error { return byPath(name) }) }
	if _, err := objectOpens(k); err != nil {
		return f.byName(hp, id, byName)
	}
	o, err := f.openObject(hp, k)
	if err == unix.EACCES {
		return f.byName(hp, id, byName)
	}
	if err != nil {
		return err
	}
	defer o.Close()
	if err := sameObject(int(o.Fd()), id); err != nil {
		return err
	}
	return byFd(int(o.Fd()))
}

// openObject opens the object of kind k at hp as objectOpens does: a
// directory itself, anything else by its name in its directory, as an open
// that follows no symlink (hOpen's) refuses a final one even with O_SYMLINK.
func (f *HostDirFS) openObject(hp string, k core.Kind) (*os.File, error) {
	const dirOpen = unix.O_SEARCH | unix.O_DIRECTORY
	if k == core.Dir {
		return f.h.hOpen(hp, dirOpen, 0)
	}
	d, err := f.h.hOpen(filepath.Dir(hp), dirOpen, 0)
	if err != nil {
		return nil, err
	}
	defer d.Close()
	fd, err := openObject(int(d.Fd()), filepath.Base(hp), k)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), hp), nil
}

// byName runs act on hp's name in its directory, opened confined, once the
// name is checked to reach the object id.
func (f *HostDirFS) byName(hp string, id core.NodeID, act func(dir int, name string) error) error {
	d, err := f.h.hOpen(filepath.Dir(hp), unix.O_SEARCH|unix.O_DIRECTORY, 0)
	if err != nil {
		return err
	}
	defer d.Close()
	name := filepath.Base(hp)
	fi, err := darwinStatAt(int(d.Fd()), name)
	if err != nil {
		return err
	}
	if fileID(fi) != id {
		return unix.ENOENT
	}
	return act(int(d.Fd()), name)
}

// xattrH runs an xattr call on h's object: a directory through its own
// descriptor, anything else as withObject reaches it.
func xattrH(h *hostHandle, byFd func(int) error, byPath func(string) error) error {
	if h.fd >= 0 {
		return byFd(h.fd)
	}
	return withObject(h, byFd, func(dir int, name string) error {
		return inDirFd(dir, func() error { return byPath(name) })
	})
}

func (n *HostNode) Getxattr(name string) ([]byte, error) {
	val := make([]byte, xattrSizeMax)
	var nn int
	err := n.xattrOp(func(fd int) (e error) {
		nn, e = unix.Fgetxattr(fd, name, val)
		return
	}, func(p string) (e error) {
		nn, e = unix.Lgetxattr(p, name, val)
		return
	})
	if err != nil {
		return nil, err
	}
	out := make([]byte, nn)
	copy(out, val)
	return out, nil
}

func (n *HostNode) Listxattr() ([]byte, error) {
	raw := make([]byte, 1<<16)
	var nn int
	err := n.xattrOp(func(fd int) (e error) {
		nn, e = unix.Flistxattr(fd, raw)
		return
	}, func(p string) (e error) {
		nn, e = unix.Llistxattr(p, raw)
		return
	})
	if err != nil {
		return nil, err
	}
	out := make([]byte, nn)
	copy(out, raw)
	return out, nil
}

func (n *HostNode) Setxattr(name string, value []byte, flags int) error {
	return n.xattrOp(func(fd int) error {
		return fsetxattr(fd, name, value, flags)
	}, func(p string) error {
		return unix.Lsetxattr(p, name, value, flags)
	})
}

func (n *HostNode) Removexattr(name string) error {
	return n.xattrOp(func(fd int) error {
		return unix.Fremovexattr(fd, name)
	}, func(p string) error {
		return unix.Lremovexattr(p, name)
	})
}
