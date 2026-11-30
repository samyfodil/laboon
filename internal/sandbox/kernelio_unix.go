//go:build darwin || linux

package sandbox

// kread and kwrite of a socket are its host socket's.
func (sockOps) kread(_ *dguest, d *dfile, b []byte, off int64, nonblock bool) (int, error) {
	if off >= 0 {
		return 0, lxErr(lxESPIPE)
	}
	return hostKRead(d, b, -1, nonblock)
}

func (sockOps) kwrite(_ *dguest, d *dfile, b []byte, off int64, nonblock bool) (int, error) {
	if off >= 0 {
		return 0, lxErr(lxESPIPE)
	}
	return hostKWrite(d, b, -1, nonblock)
}
