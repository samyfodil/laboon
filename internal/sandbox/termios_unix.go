//go:build darwin || linux

package sandbox

import "golang.org/x/sys/unix"

// ttyIoctl serves the terminal (and generic FIONREAD) requests ioctl does not
// handle itself. Every guest terminal is a supervisor one (tty.go), so a
// terminal request on anything else is ENOTTY, which is what isatty relies
// on.
func (g *dguest) ttyIoctl(d *dfile, req, arg uint64) int64 {
	req = uint64(uint32(req)) // the kernel takes an unsigned int; musl's sign-extends
	if d.vf != nil {          // a regular file: FIONREAD is what is left to read
		if req != lxFIONREAD {
			return sErr(lxENOTTY)
		}
		size, err := d.size0()
		if err != nil {
			return sErr(osErrno(err))
		}
		off, _ := d.tell()
		return g.ttyPutU32(arg, uint32(max(size-off, 0)))
	}
	if d.pty != nil {
		return g.ptyIoctl(d, req, arg)
	}
	if req != lxFIONREAD || d.f == nil || d.ev != nil || d.ep != nil || d.tfd != nil {
		return sErr(lxENOTTY)
	}
	n, err := unix.IoctlGetInt(hostFd(d.f), hostFIONREAD)
	if err != nil {
		if mode, size, serr := d.hostStat(); serr == nil && mode.IsRegular() {
			off, _ := d.tell()
			n, err = int(max(size-off, 0)), nil
		}
	}
	if err != nil {
		return sErr(osErrno(err))
	}
	return g.ttyPutU32(arg, uint32(n))
}
