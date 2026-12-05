package sandbox

import "time"

// threadWait is a thread's block in poll, select or epoll_wait: a wake-up
// token a waiter's wake-up leaves; a signal or teardown kicks the thread.
type threadWait struct{ ch chan struct{} }

func (g *dguest) threadWait() (*threadWait, lxErrno) {
	return &threadWait{ch: make(chan struct{}, 1)}, 0
}

func (tw *threadWait) wake() {
	select {
	case tw.ch <- struct{}{}:
	default:
	}
}

func (tw *threadWait) release() {}

// block waits for a wake-up (0), a signal (errRestart), teardown (lxEINTR) or
// the deadline (lxEAGAIN; zero is none).
func (g *dguest) block(tw *threadWait, deadline time.Time) lxErrno {
	return g.waitOn(nil, tw.ch, deadline)
}
