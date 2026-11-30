//go:build darwin || linux

package sandbox

import (
	"io"

	"golang.org/x/sys/unix"
)

// hostFionread is FIONREAD of a kind whose bytes are a host descriptor's (a
// host pipe or stream): what is queued in it, or what is left before the end
// of a regular file.
func hostFionread(d *dfile) (int, error) {
	n, err := unix.IoctlGetInt(hostFd(d.f), hostFIONREAD)
	if err == nil {
		return n, nil
	}
	fi, serr := d.f.Stat()
	if serr != nil || !fi.Mode().IsRegular() {
		return 0, err
	}
	off, serr := d.f.Seek(0, io.SeekCurrent)
	if serr != nil {
		return 0, err
	}
	return int(max(fi.Size()-off, 0)), nil
}

func (hostStreamOps) fionread(d *dfile) (int, error) { return hostFionread(d) }

func (pipeOps) fionread(d *dfile) (int, error) { return hostFionread(d) }
