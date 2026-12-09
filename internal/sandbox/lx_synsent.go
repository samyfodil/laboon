//go:build darwin || linux || windows

package sandbox

import "time"

// synSent is a stream connect whose SYN went out of a loopback that is down,
// which drops it, as Linux's TCP_SYN_SENT: the SYN is sent again on the
// retransmission schedule, and the connect ends with the first that finds
// the loopback up, or fails ETIMEDOUT after the last. Its socket's lock
// guards it.
type synSent struct {
	done   chan struct{} // closed once it ends
	ended  bool
	failed bool    // it ended unconnected: the socket is closed, as tcp_done leaves it
	err    lxErrno // the failure until SO_ERROR or a connect takes it
	sent   int     // retransmissions so far
	tm     *time.Timer
	q      waitQueue // polls waiting for it to end
}

// synRetransmits is when the SYN is sent again, from the first: the initial
// RTO (TCP_TIMEOUT_INIT, 1 s) doubling for each of tcp_syn_retries (6); the
// last is when the connect times out.
var synRetransmits = [...]time.Duration{1 * time.Second, 3 * time.Second, 7 * time.Second, 15 * time.Second,
	31 * time.Second, 63 * time.Second, 127 * time.Second}

// newSynSent starts the retransmissions, the socket's lock (taken by lock)
// held: retransmit runs for each and says whether the connect ended; with
// the last unanswered, it times out, and then timedOut runs.
func newSynSent(lock func() func(), retransmit func(s *synSent) bool, timedOut func()) *synSent {
	s := &synSent{done: make(chan struct{})}
	var next func()
	next = func() {
		unlock := lock()
		defer unlock()
		if s.ended {
			return
		}
		s.sent++
		if s.sent < len(synRetransmits) && retransmit(s) {
			return
		}
		if s.sent == len(synRetransmits) {
			s.end(lxETIMEDOUT)
			timedOut()
			return
		}
		s.tm = time.AfterFunc(synRetransmits[s.sent]-synRetransmits[s.sent-1], next)
	}
	s.tm = time.AfterFunc(synRetransmits[0], next)
	return s
}

// endedSyn is a handshake that already failed with e: its SYN was answered
// with a reset before the connect returned.
func endedSyn(e lxErrno) *synSent {
	s := &synSent{done: make(chan struct{}), ended: true, failed: true, err: e}
	close(s.done)
	return s
}

// end ends the connect, connected for e 0, else failed with e. Lock held.
func (s *synSent) end(e lxErrno) {
	if s.ended {
		return
	}
	s.ended, s.failed, s.err = true, e != 0, e
	s.tm.Stop()
	close(s.done)
	s.q.wakeAll(^uint16(0))
}

// stop aborts it, as its socket closes or disconnects. Lock held.
func (s *synSent) stop() {
	if !s.ended {
		s.ended, s.failed = true, true
		s.tm.Stop()
		close(s.done)
		s.q.wakeAll(^uint16(0))
	}
}

// takeErr is SO_ERROR's: the failure, once. Lock held.
func (s *synSent) takeErr() lxErrno {
	e := s.err
	s.err = 0
	return e
}

// closedMask is the poll of a socket the failed connect closed (tcp_poll of
// TCP_CLOSE with both directions shut).
func (s *synSent) closedMask() uint16 {
	m := uint16(lxPollIn | lxPollRdnorm | lxPollRdhup | lxPollHup | lxPollOut | lxPollWrnorm)
	if s.err != 0 {
		m |= lxPollErr
	}
	return m
}
