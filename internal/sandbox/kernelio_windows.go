package sandbox

// kread and kwrite of a socket are its receive and send. SPLICE_F_NONBLOCK
// (nonblock) reaches only a unix stream socket's read, as Linux's
// unix_stream_splice_read honours it and other sockets wait as their own
// O_NONBLOCK says; a write takes it as MSG_DONTWAIT.
func (sockOps) kread(g *dguest, d *dfile, b []byte, off int64, nonblock bool) (int, error) {
	if off >= 0 {
		return 0, lxErr(lxESPIPE)
	}
	var flags uint32
	if nonblock && d.sk.family == lxAFUnix && d.sk.typ == lxSockStream {
		flags = lxMsgDontwait
	}
	r, e := g.recv(d, len(b), 0, flags)
	if e != 0 {
		return 0, lxErr(e)
	}
	if d.sk.nl != nil {
		g.netlinkReceived(d.sk, len(b))
	}
	return copy(b, r.data), nil
}

func (sockOps) kwrite(g *dguest, d *dfile, b []byte, off int64, nonblock bool) (int, error) {
	if off >= 0 {
		return 0, lxErr(lxESPIPE)
	}
	var flags uint32
	if nonblock {
		flags = lxMsgDontwait
	}
	r := g.send(d, sendSrc{b: b}, len(b), nil, nil, flags)
	if r < 0 {
		return 0, lxErr(lxErrno(-r))
	}
	return int(r), nil
}
