//go:build linux

package sandbox

import (
	"os"

	"golang.org/x/sys/unix"
)

func (g *dguest) pipeFiles() (*os.File, *os.File, pipeIO, error) {
	r, w, err := hostPipe(lxPipeDefSize)
	return r, w, nil, err
}

func (g *dguest) pollNote() pollNote { return pollNote{} }

func ringPoll(*dfile, *waiter) (uint16, bool) { return 0, false }

func ringQueued(*dfile) (int, bool) { return 0, false }

// hostPipeHead peeks the host pipe behind d: the host's tee into a pipe of
// its own, read back.
func hostPipeHead(d *dfile, b []byte) (int, lxErrno, bool) {
	if d.f == nil {
		return 0, 0, false
	}
	var p [2]int
	if err := unix.Pipe2(p[:], unix.O_CLOEXEC|unix.O_NONBLOCK); err != nil {
		return 0, osErrno(err), true
	}
	defer unix.Close(p[0])
	defer unix.Close(p[1])
	if len(b) > lxPipeDefSize {
		setHostPipeSize(p[1], len(b))
	}
	n, err := unix.Tee(hostFd(d.f), p[1], len(b), unix.SPLICE_F_NONBLOCK)
	if err != nil {
		return 0, osErrno(err), true
	}
	if n == 0 {
		return 0, 0, true
	}
	r, err := unix.Read(p[0], b[:n])
	if err != nil {
		return 0, osErrno(err), true
	}
	return r, 0, true
}

// hostPipeRoom is the free space of the host pipe behind d.
func hostPipeRoom(d *dfile) (int, bool) {
	if d.f == nil {
		return 0, false
	}
	fd := hostFd(d.f)
	size, err := unix.FcntlInt(uintptr(fd), unix.F_GETPIPE_SZ, 0)
	if err != nil {
		return 0, false
	}
	used, err := unix.IoctlGetInt(fd, hostFIONREAD)
	if err != nil {
		return 0, false
	}
	return max(size-used, 0), true
}

// hostTee is the host's tee between the host pipes behind in and out.
func hostTee(in, out *dfile, n int) (int, lxErrno) {
	if in.f == nil || out.f == nil {
		return 0, lxEINVAL
	}
	r, err := unix.Tee(hostFd(in.f), hostFd(out.f), n, unix.SPLICE_F_NONBLOCK)
	if err != nil {
		return 0, osErrno(err)
	}
	return int(r), 0
}

// pipeStat is fstat of a pipe end with no node: its host pipe's, whose inode both
// ends share, owned by the pipe's creator.
func (g *dguest) pipeStat(d *dfile) (lxStat, lxErrno) {
	if d.f == nil {
		return lxStat{}, lxEBADF
	}
	fi, err := g.fileInfo(d)
	if err != nil {
		return lxStat{}, osErrno(err)
	}
	st := g.linuxStat(fi)
	if p := d.pipe; p != nil {
		st.uid, st.gid = p.uid, p.gid
	}
	d.attrs().over(&st)
	return st, 0
}
