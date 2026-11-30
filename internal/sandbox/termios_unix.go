//go:build darwin || linux

package sandbox

// ttyIoctl serves the terminal (and generic FIONREAD) requests ioctl does not
// handle itself. Every guest terminal is a supervisor one (tty.go), so a
// terminal request on anything else is ENOTTY, which is what isatty relies
// on.
func (g *dguest) ttyIoctl(d *dfile, req, arg uint64) int64 {
	req = uint64(uint32(req)) // the kernel takes an unsigned int; musl's sign-extends
	if d.pty != nil {
		return g.ptyIoctl(d, req, arg)
	}
	q, ok := d.ops.(interface{ fionread(*dfile) (int, error) })
	if req != lxFIONREAD || !ok {
		return sErr(lxENOTTY)
	}
	n, err := q.fionread(d)
	if err != nil {
		return sErr(osErrno(err))
	}
	return g.ttyPutU32(arg, uint32(n))
}
