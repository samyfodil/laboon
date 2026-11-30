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
