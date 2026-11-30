//go:build darwin || linux

package hostfs

import (
	"golang.org/x/sys/unix"
)

// SeekData is the host's next data extent at or after off.
func (h hostFile) SeekData(off int64) (int64, error) { return h.seekExtent(off, unix.SEEK_DATA) }

// SeekHole is the host's next hole at or after off.
func (h hostFile) SeekHole(off int64) (int64, error) { return h.seekExtent(off, unix.SEEK_HOLE) }

// seekExtent asks the host where the next extent of kind whence starts. The
// descriptor's kernel offset it moves is laboon's alone: guest I/O is
// positional.
func (h hostFile) seekExtent(off int64, whence int) (int64, error) {
	rc, err := h.File.SyscallConn()
	if err != nil {
		return 0, err
	}
	var pos int64
	var serr error
	if err := rc.Control(func(fd uintptr) { pos, serr = unix.Seek(int(fd), off, whence) }); err != nil {
		return 0, err
	}
	return pos, serr
}

// SetAppend sets or clears O_APPEND on h's open file description.
func (h hostFile) SetAppend(on bool) error {
	fd := fdOf(h.File)
	fl, err := unix.FcntlInt(fd, unix.F_GETFL, 0)
	if err != nil {
		return err
	}
	fl &^= unix.O_APPEND
	if on {
		fl |= unix.O_APPEND
	}
	_, err = unix.FcntlInt(fd, unix.F_SETFL, fl)
	return err
}
