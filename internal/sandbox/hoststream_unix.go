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

// fionread of a pipe: what its supervisor buffer holds, else its host
// pipe's.
func (pipeOps) fionread(d *dfile) (int, error) {
	if d.pipe != nil && d.pipe.io != nil {
		n, _ := ringQueued(d)
		return n, nil
	}
	return hostFionread(d)
}

// readKind is d's host file's, asked of the host once: its kind never changes.
func (d *dfile) readKind() readKind {
	if k := readKind(d.rkind.Load()); k != kindUnknown {
		return k
	}
	k := kindNoBlock
	if pollableBlocking(hostFd(d.f)) {
		k = kindMayBlock
	}
	d.rkind.Store(uint32(k))
	return k
}
