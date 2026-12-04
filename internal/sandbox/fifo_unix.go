//go:build darwin || linux

package sandbox

import (
	"errors"
	"os"

	"github.com/samyfodil/laboon/core"
	"github.com/samyfodil/laboon/filesystems/hostfs"
)

// openFifoHost opens the FIFO node n non-blocking, so the open never blocks
// while the rendezvous's lock is held (its counts ensure the peer is present,
// so the open returns at once). The host fd stays non-blocking; the guest
// keeps its own flag. On Linux its blocking reads and writes block in the
// interruptible IO path (hostInterruptibleRead/Write poll the fd), not on the
// host open; on darwin the FIFO's bytes go through its supervisor pipe
// (fifo_darwin.go) and the fd is only the end's host identity.
func openFifoHost(n core.Node, gp string, flags int64) (*os.File, lxErrno) {
	hf := goOpenFlags(flags)&^(os.O_CREATE|os.O_EXCL|os.O_TRUNC) | hostfs.HostONonblock
	nf, err := n.Open(hf)
	if err != nil {
		return nil, osErrno(err)
	}
	defer nf.Close()
	s, ok := nf.(core.FifoStreamer)
	if !ok {
		return nil, lxEINVAL
	}
	of, err := s.Stream()
	if errors.Is(err, errors.ErrUnsupported) {
		return nil, lxEINVAL
	}
	if err != nil {
		return nil, osErrno(err)
	}
	return of, 0
}
