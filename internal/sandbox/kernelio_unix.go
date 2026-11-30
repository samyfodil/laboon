//go:build darwin || linux

package sandbox

// kread and kwrite of a socket are its host socket's. SPLICE_F_NONBLOCK
// (nonblock) reaches only a unix stream socket's read, as Linux's
// unix_stream_splice_read honours it and other sockets wait as their own
// O_NONBLOCK says.
func (sockOps) kread(g *dguest, d *dfile, b []byte, off int64, nonblock bool) (int, error) {
	if off >= 0 {
		return 0, lxErr(lxESPIPE)
	}
	nonblock = nonblock && d.sk.family == lxAFUnix && d.sk.typ == lxSockStream
	sp := d.sk.sp
	if sp == nil {
		return hostKRead(g, d, b, -1, nonblock)
	}
	full := nextRecord(hostFd(d.f))
	n, err := hostKRead(g, d, b, -1, nonblock)
	if err == nil {
		sp.queue(d.sk.side, -full)
		sp.received(d.sk.side, n == 0)
	}
	return n, err
}

func (sockOps) kwrite(g *dguest, d *dfile, b []byte, off int64, nonblock bool) (int, error) {
	if off >= 0 {
		return 0, lxErr(lxESPIPE)
	}
	sp := d.sk.sp
	if sp == nil {
		return hostKWrite(g, d, b, -1, nonblock)
	}
	sp.queue(1-d.sk.side, len(b))
	n, err := hostKWrite(g, d, b, -1, nonblock)
	if n < len(b) {
		sp.queue(1-d.sk.side, -len(b))
	}
	return n, err
}
