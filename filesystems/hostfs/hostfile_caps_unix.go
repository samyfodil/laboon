//go:build darwin || linux

package hostfs

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// Stream is an owned duplicate of h's descriptor when h is an open host FIFO.
func (h hostFile) Stream() (*os.File, error) {
	var st unix.Stat_t
	if err := unix.Fstat(int(fdOf(h.File)), &st); err != nil {
		return nil, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFIFO {
		return nil, errors.ErrUnsupported
	}
	return dupOf(h.File)
}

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

// SeekData on an inherited file asks a description of its own: lseek on the
// caller's would move the offset the caller shares.
func (h inheritedFile) SeekData(off int64) (int64, error) { return h.ownExtent(off, unix.SEEK_DATA) }

// SeekHole on an inherited file, as SeekData.
func (h inheritedFile) SeekHole(off int64) (int64, error) { return h.ownExtent(off, unix.SEEK_HOLE) }

// ownExtent is seekExtent on a new description of h's file. A file that will
// not open again is all data, its end the only hole.
func (h inheritedFile) ownExtent(off int64, whence int) (int64, error) {
	f, err := reopenOwn(h.File)
	if err != nil {
		var st unix.Stat_t
		if err := unix.Fstat(int(fdOf(h.File)), &st); err != nil {
			return 0, err
		}
		switch {
		case off < 0 || off >= st.Size:
			return 0, unix.ENXIO
		case whence == unix.SEEK_HOLE:
			return st.Size, nil
		}
		return off, nil
	}
	defer f.Close()
	return hostFile{File: f}.seekExtent(off, whence)
}
