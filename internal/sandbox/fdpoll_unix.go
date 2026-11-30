//go:build darwin || linux

package sandbox

import (
	"time"

	"golang.org/x/sys/unix"
)

// ppoll, pselect6 and the blocking waits of host-backed kinds ask only each
// open file's poll (fileOps), with one waiter queued on every file waited on,
// which wakes the waiting thread through its wake pipe; a signal or the
// guest's teardown wakes it the same way.

// pollWait asks ds's files (nil ones are skipped) for their readiness until
// ready holds for it, timeout passes (negative: no limit), or a signal
// (errRestart) or teardown (lxEINTR) arrives.
func (g *dguest) pollWait(ds []*dfile, timeout time.Duration, ready func([]uint16) bool) ([]uint16, lxErrno) {
	masks := make([]uint16, len(ds))
	ask := func(w *waiter) {
		for i, d := range ds {
			if d != nil {
				masks[i], _ = d.ops.poll(g, d, w)
			}
		}
	}
	if timeout == 0 {
		ask(nil)
		return masks, 0
	}
	wt, wake, e := g.wakeFd()
	if e != 0 {
		return nil, e
	}
	defer wt.putWake()
	w := &waiter{wake: func(uint16) bool {
		wt.wakeWrite()
		return true
	}}
	defer w.done()
	var deadline time.Time
	if timeout > 0 {
		deadline = time.Now().Add(timeout)
	}
	ask(w)
	fds := []unix.PollFd{{Fd: int32(wake), Events: unix.POLLIN}}
	for {
		if ready(masks) {
			return masks, 0
		}
		// A signal or teardown after these checks writes the wake pipe; a
		// signal already pending has none.
		if g.sigIntr() {
			return nil, errRestart
		}
		if g.ch.dead() {
			return nil, lxEINTR
		}
		if !deadline.IsZero() && !time.Now().Before(deadline) {
			return masks, 0
		}
		if _, err := unix.Poll(fds, waitMs(deadline)); err != nil && err != unix.EINTR {
			return nil, osErrno(err)
		}
		if fds[0].Revents != 0 {
			drainWake(wake)
		}
		ask(nil)
	}
}

// waitIn waits up to timeout for d to be readable or hung up, reporting its
// readiness.
func (g *dguest) waitIn(d *dfile, timeout time.Duration) (uint16, lxErrno) {
	m, e := g.pollWait([]*dfile{d}, timeout, func(m []uint16) bool { return m[0]&pollInSelect != 0 })
	if e != 0 {
		return 0, e
	}
	return m[0], 0
}

// What select reports a file in each of its sets for, as Linux's POLLIN_SET,
// POLLOUT_SET and POLLEX_SET.
const (
	pollInSelect  = lxPollIn | lxPollRdnorm | lxPollRdband | lxPollHup | lxPollErr
	pollOutSelect = lxPollOut | lxPollWrnorm | lxPollWrband | lxPollErr
	pollExSelect  = lxPollPri
)

func (g *dguest) ppoll(fdsAddr, nfds, tmo uint64) int64 {
	timeout, e := g.timeoutAt(tmo)
	if e != 0 {
		return sErr(e)
	}
	return g.pollFor(fdsAddr, nfds, timeout, tmo)
}

// pollFor is ppoll with its timeout read: the time left goes back to the
// timespec at tmo, if any.
func (g *dguest) pollFor(fdsAddr, nfds uint64, timeout time.Duration, tmo uint64) int64 {
	if nfds > 1<<16 {
		return sErr(lxEINVAL)
	}
	start := time.Now()
	var b []byte
	if nfds > 0 {
		var err error
		if b, err = g.argRead(fdsAddr, int(8*nfds)); err != nil {
			return sErr(lxEFAULT)
		}
	}
	ds := make([]*dfile, nfds)
	evs := make([]uint16, nfds)
	nval := make([]bool, nfds)
	for i := range ds {
		fd := int32(le32(b[8*i:]))
		evs[i] = (uint16(b[8*i+4]) | uint16(b[8*i+5])<<8) | lxPollHup | lxPollErr
		if fd < 0 {
			continue
		}
		if d, ok := g.ft.get(int(fd)); ok && d.ops != nil {
			ds[i] = d
		} else {
			nval[i] = true
			timeout = 0
		}
	}
	ready := func(m []uint16) bool {
		for i := range m {
			if m[i]&evs[i] != 0 {
				return true
			}
		}
		return false
	}
	masks, e := g.pollWait(ds, timeout, ready)
	if e == errRestart {
		e = errRestartNoHand
	}
	if e != 0 {
		return sErr(e)
	}
	count := 0
	for i := range ds {
		rev := masks[i] & evs[i]
		if nval[i] {
			rev = lxPollNval
		}
		b[8*i+6], b[8*i+7] = byte(rev), byte(rev>>8)
		if rev != 0 {
			count++
		}
	}
	if nfds > 0 {
		if err := g.putOut(fdsAddr, b); err != nil {
			return sErr(lxEFAULT)
		}
	}
	g.writeRemaining(tmo, timeout, start)
	return int64(count)
}

func (g *dguest) pselect6(nfds int64, rAddr, wAddr, xAddr, tmo uint64) int64 {
	timeout, e := g.timeoutAt(tmo)
	if e != 0 {
		return sErr(e)
	}
	return g.selectFor(nfds, rAddr, wAddr, xAddr, timeout, tmo)
}

// selectFor is pselect6 with its timeout read: the time left goes back to the
// timespec at tmo, if any.
func (g *dguest) selectFor(nfds int64, rAddr, wAddr, xAddr uint64, timeout time.Duration, tmo uint64) int64 {
	if nfds < 0 || nfds > 1<<16 {
		return sErr(lxEINVAL)
	}
	start := time.Now()
	words := int((nfds + 63) / 64)
	sets := [3][]byte{}
	for i, addr := range []uint64{rAddr, wAddr, xAddr} {
		if addr == 0 || words == 0 {
			continue
		}
		b, err := g.argRead(addr, 8*words)
		if err != nil {
			return sErr(lxEFAULT)
		}
		sets[i] = b
	}
	isSet := func(s []byte, fd int) bool { return s != nil && s[fd/8]&(1<<(fd%8)) != 0 }
	var fds []int
	var ds []*dfile
	var want [][3]bool
	for fd := 0; fd < int(nfds); fd++ {
		w := [3]bool{isSet(sets[0], fd), isSet(sets[1], fd), isSet(sets[2], fd)}
		if w == [3]bool{} {
			continue
		}
		d, ok := g.ft.get(fd)
		if !ok || d.ops == nil {
			return sErr(lxEBADF)
		}
		fds = append(fds, fd)
		ds = append(ds, d)
		want = append(want, w)
	}
	setMasks := [3]uint16{pollInSelect, pollOutSelect, pollExSelect}
	ready := func(m []uint16) bool {
		for i := range m {
			for k := range 3 {
				if want[i][k] && m[i]&setMasks[k] != 0 {
					return true
				}
			}
		}
		return false
	}
	masks, e := g.pollWait(ds, timeout, ready)
	if e == errRestart {
		e = errRestartNoHand
	}
	if e != 0 {
		return sErr(e)
	}
	for _, s := range sets {
		clear(s)
	}
	count := 0
	for i, fd := range fds {
		for k := range 3 {
			if want[i][k] && masks[i]&setMasks[k] != 0 {
				sets[k][fd/8] |= 1 << (fd % 8)
				count++
			}
		}
	}
	for i, addr := range []uint64{rAddr, wAddr, xAddr} {
		if sets[i] != nil {
			if err := g.putOut(addr, sets[i]); err != nil {
				return sErr(lxEFAULT)
			}
		}
	}
	g.writeRemaining(tmo, timeout, start)
	return int64(count)
}
