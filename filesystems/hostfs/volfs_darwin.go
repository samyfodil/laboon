package hostfs

import (
	"errors"
	"strconv"
	"sync"

	"github.com/samyfodil/laboon/core"
	"golang.org/x/sys/unix"
)

// errNoVolfs is an object's volume not being served by volfs.
var errNoVolfs = errors.New("hostfs: volume not served by volfs")

// byID runs act on h's object by its identity: the volfs path
// /.vol/<device>/<inode> names the object itself, so no name swapped in
// since the lookup is acted on, and nothing is opened to reach it (an open
// of a fifo counts as its reader, of a device runs its driver). ENOENT is
// the object having no name left; errNoVolfs is a volume volfs does not
// serve.
func byID(h *hostHandle, act func(path string) error) error {
	return idAct(h.id, act, func() bool { return reachedByName(h) })
}

// idAct runs act on the volfs path of the object id. named is whether the
// object's name still reaches it, which tells a volume volfs does not serve
// from an object that is gone.
func idAct(id core.NodeID, act func(path string) error, named func() bool) error {
	dev := darwinDevOf(id.Dev)
	if _, no := noVolfs.Load(dev); no {
		return errNoVolfs
	}
	err := act("/.vol/" + strconv.FormatUint(dev, 10) + "/" + strconv.FormatUint(id.Ino, 10))
	if err != unix.ENOENT || !named() {
		return err
	}
	noVolfs.Store(dev, true)
	return errNoVolfs
}

// openByID runs act, an open that checks it reached h's object, by h's
// identity, or by its checked name on a volume volfs does not serve.
func openByID(h *hostHandle, act func(dir int, name string) error) error {
	err := byID(h, func(p string) error { return act(unix.AT_FDCWD, p) })
	if err != errNoVolfs {
		return err
	}
	return withName(h, func(dir int, name string, _ *HostInfo) error { return act(dir, name) })
}

// objectFlags open an object of kind k for a descriptor of it alone: no
// read or write access and no wait. Only a directory, a regular file and a
// symbolic link are opened so; an open of a fifo counts as its reader (event
// only or not), of a device runs its driver, and a socket cannot be opened:
// those fail EOPNOTSUPP.
func objectFlags(k core.Kind) (int, error) {
	switch k {
	case core.Dir:
		return darwinDirOpen, nil
	case core.Reg, core.Symlink:
		return unix.O_EVTONLY | unix.O_SYMLINK | unix.O_NONBLOCK | unix.O_CLOEXEC, nil
	}
	return -1, unix.EOPNOTSUPP
}

// openObject opens the object of kind k at name in dir as objectFlags does.
func openObject(dir int, name string, k core.Kind) (int, error) {
	fl, err := objectFlags(k)
	if err != nil {
		return -1, err
	}
	for {
		// O_SYMLINK opens a symlink itself; with O_NOFOLLOW it fails ELOOP.
		fd, err := unix.Openat(dir, name, fl, 0)
		if err != unix.EINTR {
			return fd, err
		}
	}
}

// noVolfs are the devices whose volume volfs does not serve.
var noVolfs sync.Map

// reachedByName is whether h's name still reaches its object.
func reachedByName(h *hostHandle) bool {
	return withName(h, func(int, string, *HostInfo) error { return nil }) == nil
}

// darwinDevOf is the darwin device number of d, a device as darwinRdev
// reports it.
func darwinDevOf(d uint64) uint64 {
	major := d>>8&0xfff | d>>32&^0xfff
	minor := d&0xff | d>>12&^0xff
	return major<<24 | minor&0xffffff
}
