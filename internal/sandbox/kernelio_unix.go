//go:build darwin || linux

package sandbox

// kread and kwrite of a socket are its host socket's.
func (sockOps) kread(_ *dguest, d *dfile, b []byte, off int64, nonblock bool) (int, error) {
	if off >= 0 {
		return 0, lxErr(lxESPIPE)
	}
	sp := d.sk.sp
	if sp == nil {
		return hostKRead(d, b, -1, nonblock)
	}
	full := nextRecord(hostFd(d.f))
	n, err := hostKRead(d, b, -1, nonblock)
	if err == nil {
		sp.queue(d.sk.side, -full)
		sp.received(d.sk.side, n == 0)
	}
	return n, err
}

func (sockOps) kwrite(_ *dguest, d *dfile, b []byte, off int64, nonblock bool) (int, error) {
	if off >= 0 {
		return 0, lxErr(lxESPIPE)
	}
	sp := d.sk.sp
	if sp == nil {
		return hostKWrite(d, b, -1, nonblock)
	}
	sp.queue(1-d.sk.side, len(b))
	n, err := hostKWrite(d, b, -1, nonblock)
	if n < len(b) {
		sp.queue(1-d.sk.side, -len(b))
	}
	return n, err
}
