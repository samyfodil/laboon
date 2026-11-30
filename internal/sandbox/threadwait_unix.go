//go:build darwin || linux

package sandbox

import (
	"time"

	"golang.org/x/sys/unix"
)

// threadWait is a thread's block in poll, select or epoll_wait: its wake pipe,
// which a waiter's wake-up, a signal and the guest's teardown make readable.
type threadWait struct {
	t  *sigThread
	fd int
}

func (g *dguest) threadWait() (*threadWait, lxErrno) {
	t, fd, e := g.wakeFd()
	if e != 0 {
		return nil, e
	}
	return &threadWait{t: t, fd: fd}, 0
}

func (tw *threadWait) wake()    { tw.t.wakeWrite() }
func (tw *threadWait) release() { tw.t.putWake() }

// block waits for a wake-up (0), a signal (errRestart), teardown (lxEINTR) or
// the deadline (lxEAGAIN; zero is none). A signal or teardown after its checks
// writes the wake pipe; a signal already pending has none.
func (g *dguest) block(tw *threadWait, deadline time.Time) lxErrno {
	if g.sigIntr() {
		return errRestart
	}
	if g.ch.dead() {
		return lxEINTR
	}
	if !deadline.IsZero() && !time.Now().Before(deadline) {
		return lxEAGAIN
	}
	fds := []unix.PollFd{{Fd: int32(tw.fd), Events: unix.POLLIN}}
	if _, err := unix.Poll(fds, waitMs(deadline)); err != nil && err != unix.EINTR {
		return osErrno(err)
	}
	if fds[0].Revents != 0 {
		drainWake(tw.fd)
	}
	return 0
}
