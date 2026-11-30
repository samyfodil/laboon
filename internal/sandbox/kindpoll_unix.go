//go:build darwin || linux

package sandbox

import "golang.org/x/sys/unix"

// hostReadiness is a kind whose readiness is its own host descriptors': it
// names them, and what they mean, for the host wait.
type hostReadiness interface {
	hostReq(d *dfile) (pollReq, bool)
}

// hostReq of a pipe end is its ring's descriptors, or its host pipe's, which
// at hangup with nothing left is not readable and, as a write end, never
// hangs up.
func (pipeOps) hostReq(d *dfile) (pollReq, bool) {
	if d.f == nil {
		return pollReq{}, false
	}
	if r, w, ok := ringFds(d); ok {
		return pollReq{rfd: r, wfd: w, xfd: -1}, true
	}
	fd := hostFd(d.f)
	fl, err := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
	return pollReq{rfd: fd, wfd: fd, xfd: -1, fifo: true, wronly: err == nil && fl&unix.O_ACCMODE == unix.O_WRONLY}, true
}

// hostReq of a socket is its host socket, with its side of the run's own
// loopback when it has one.
func (sockOps) hostReq(d *dfile) (pollReq, bool) {
	if d.f == nil {
		return pollReq{}, false
	}
	fd := hostFd(d.f)
	return pollReq{rfd: fd, wfd: fd, xfd: vloFd(d), sock: d.sk.typ == lxSockStream}, true
}
