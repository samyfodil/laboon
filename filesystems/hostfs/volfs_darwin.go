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
	if VolfsUnservedHook != nil {
		VolfsUnservedHook(dev, id.Ino)
	}
	noVolfs.Store(dev, true)
	return errNoVolfs
}

// VolfsUnservedHook, when set, sees a device being taken as one volfs does
// not serve, with the inode whose act found it so. A temporary diagnostic
// for the CI host.
var VolfsUnservedHook func(dev, ino uint64)

// openByID runs act, an open that checks it reached h's object, by h's
// identity, or by its checked name on a volume volfs does not serve.
func openByID(h *hostHandle, act func(dir int, name string) error) error {
	err := byID(h, func(p string) error { return act(unix.AT_FDCWD, p) })
	if err != errNoVolfs {
		return err
	}
	return withName(h, func(dir int, name string, _ *HostInfo) error { return act(dir, name) })
}

// objectOpens are the opens, tried in turn, of an object of kind k for a
// descriptor of it alone: no wait, and the least access the host grants,
// none (event only) where the host user may read it, else write, else
// execute. Only a directory, a regular file and a symbolic link are opened
// so; an open of a fifo counts as its reader (event only or not), of a
// device runs its driver, and a socket cannot be opened: those fail
// EOPNOTSUPP.
func objectOpens(k core.Kind) ([]int, error) {
	// O_SYMLINK opens a symlink itself; with O_NOFOLLOW it fails ELOOP.
	const fl = unix.O_SYMLINK | unix.O_NONBLOCK | unix.O_CLOEXEC
	switch k {
	case core.Dir:
		return []int{darwinDirOpen}, nil
	case core.Reg:
		return []int{unix.O_EVTONLY | fl, unix.O_WRONLY | fl, unix.O_EXEC | fl}, nil
	case core.Symlink:
		return []int{unix.O_EVTONLY | fl}, nil
	}
	return nil, unix.EOPNOTSUPP
}

// openObject opens the object of kind k at name in dir as objectOpens does.
func openObject(dir int, name string, k core.Kind) (int, error) {
	opens, err := objectOpens(k)
	if err != nil {
		return -1, err
	}
	for _, fl := range opens {
		var fd int
		for {
			if fd, err = unix.Openat(dir, name, fl, 0); err != unix.EINTR {
				break
			}
		}
		if err != unix.EACCES {
			return fd, err
		}
	}
	return -1, err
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
