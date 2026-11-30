//go:build darwin

package hostfs

import (
	"os"

	"golang.org/x/sys/unix"
)

// xattrOp runs an xattr call on n's host object. A held node is reached
// through its handle, wherever it is now; a confined (writable,
// guest-mutable) layer is reached through an fd opened without following a
// symlink, so a dir→symlink swap cannot redirect the call; a read-only layer
// uses the path directly.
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
	fd, err := f.h.hOpen(hp, os.O_RDONLY|unix.O_SYMLINK|unix.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer fd.Close()
	return byFd(int(fd.Fd()))
}

// xattrH runs an xattr call on h's object: a directory through a readable
// descriptor of its own, anything else as withObject reaches it, by its bare
// name in its directory where it cannot be opened.
func xattrH(h *hostHandle, byFd func(int) error, byPath func(string) error) error {
	byName := func(dir int, name string) error {
		return inDirFd(dir, func() error { return byPath(name) })
	}
	if h.fd < 0 {
		return withObject(h, byFd, byName)
	}
	fd, err := openAtRetry(h.fd, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NONBLOCK)
	if err == nil {
		defer unix.Close(fd)
		return byFd(fd)
	}
	if err != unix.EACCES && err != unix.EPERM {
		return err
	}
	return withName(h, func(dir int, name string, _ *HostInfo) error { return byName(dir, name) })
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
