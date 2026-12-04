package hostfs

import (
	"github.com/samyfodil/laboon/core"
	"golang.org/x/sys/unix"
)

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
