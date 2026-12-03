//go:build darwin

package sandbox

import (
	"sync"

	"golang.org/x/sys/unix"
)

// hostPoller is a host kqueue holding every watched descriptor's filters
// edge-triggered (EV_CLEAR). A kevent names its descriptor, so the poller
// keeps each descriptor's registration and generation.
type hostPoller struct {
	kq   int
	mu   sync.Mutex
	next uint64
	regs map[int]pollerReg
	dmu  sync.Mutex
	evs  []unix.Kevent_t // dmu
}

type pollerReg struct {
	gen uint64
	q   *waitQueue
}

func newHostPoller() (*hostPoller, error) {
	kq, err := unix.Kqueue()
	if err != nil {
		return nil, err
	}
	unix.CloseOnExec(kq)
	return &hostPoller{kq: kq, regs: map[int]pollerReg{}, evs: make([]unix.Kevent_t, 256)}, nil
}

// EVFILT_SOCK and its notes are macOS-private (xnu bsd/sys/event_private.h):
// a stream socket's hangup progresses in two steps on Darwin, and the read
// filter reports only the first.
const (
	evfiltSock = -13
	sockHangup = 0x1 | 0x2 | 0x4 | 0x1000 // CONNRESET|READCLOSED|WRITECLOSED|DISCONNECTED
)

func (p *hostPoller) filters(s hostSrc, flags uint16) []unix.Kevent_t {
	ch := []unix.Kevent_t{
		{Ident: uint64(s.fd), Filter: unix.EVFILT_READ, Flags: flags},
		{Ident: uint64(s.fd), Filter: unix.EVFILT_WRITE, Flags: flags},
	}
	if s.stream {
		ch = append(ch, unix.Kevent_t{Ident: uint64(s.fd), Filter: evfiltSock, Flags: flags, Fflags: sockHangup})
	}
	return ch
}

func (p *hostPoller) add(s hostSrc, q *waitQueue) (uint64, bool) {
	p.mu.Lock()
	p.next++
	gen := p.next
	p.regs[s.fd] = pollerReg{gen, q}
	p.mu.Unlock()
	ch := p.filters(s, unix.EV_ADD|unix.EV_CLEAR|unix.EV_RECEIPT)
	out := make([]unix.Kevent_t, len(ch))
	n, err := unix.Kevent(p.kq, ch, out, nil)
	added := 0
	if err == nil {
		for _, k := range out[:n] {
			if k.Flags&unix.EV_ERROR == 0 || k.Data == 0 {
				added++
			}
		}
	}
	if added == 0 {
		p.del(s.fd, gen)
		return 0, false
	}
	return gen, true
}

func (p *hostPoller) del(fd int, gen uint64) {
	p.mu.Lock()
	if r, ok := p.regs[fd]; ok && r.gen == gen {
		delete(p.regs, fd)
	}
	p.mu.Unlock()
	ch := p.filters(hostSrc{fd: fd, stream: true}, unix.EV_DELETE|unix.EV_RECEIPT)
	out := make([]unix.Kevent_t, len(ch))
	unix.Kevent(p.kq, ch, out, nil)
}

// drain takes the events the host has and wakes their queues. Events are
// only ever taken here, with their wake-ups, under dmu: a drain after a
// change made by the supervisor itself (a write to a host pipe) finds its
// event either still with the host or already passed on.
func (p *hostPoller) drain() {
	p.dmu.Lock()
	defer p.dmu.Unlock()
	var zero unix.Timespec
	for {
		n, err := unix.Kevent(p.kq, nil, p.evs, &zero)
		if err != nil || n <= 0 {
			return
		}
		for _, e := range p.evs[:n] {
			p.mu.Lock()
			r, ok := p.regs[int(e.Ident)]
			p.mu.Unlock()
			if ok {
				r.q.wakeAll(keventKey(e))
			}
		}
		if n < len(p.evs) {
			return
		}
	}
}

func (p *hostPoller) fds() []int { return []int{p.kq} }

// keventKey is the wake-up key of host event e: the direction its filter
// watches, with hangup at end of file.
func keventKey(e unix.Kevent_t) uint16 {
	eof := e.Flags&unix.EV_EOF != 0
	switch e.Filter {
	case unix.EVFILT_READ:
		if eof {
			return lxPollIn | lxPollRdnorm | lxPollHup | lxPollRdhup
		}
		return lxPollIn | lxPollRdnorm | lxPollRdband | lxPollPri
	case unix.EVFILT_WRITE:
		if eof {
			return lxPollOut | lxPollWrnorm | lxPollErr | lxPollHup
		}
		return lxPollOut | lxPollWrnorm | lxPollWrband
	}
	return ^uint16(0)
}

// hostHeld is what a read of host descriptor fd could take now. Darwin's
// FIONREAD of a FIFO open for reading and writing asks its write side, which
// holds nothing, so a pipe's count is its read filter's, as poll sees it.
func hostHeld(fd int) (int, error) {
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFIFO {
		return unix.IoctlGetInt(fd, hostFIONREAD)
	}
	kq, err := unix.Kqueue()
	if err != nil {
		return 0, err
	}
	defer unix.Close(kq)
	out := make([]unix.Kevent_t, 1)
	n, err := unix.Kevent(kq, []unix.Kevent_t{{Ident: uint64(fd), Filter: unix.EVFILT_READ, Flags: unix.EV_ADD}}, out, &unix.Timespec{})
	if err != nil || n == 0 || out[0].Flags&unix.EV_ERROR != 0 {
		return 0, err
	}
	return int(out[0].Data), nil
}

// hostLevel is the readiness of host descriptor fd now, in Linux's poll bits.
// Darwin's poll(2) does not support devices, so the answer is a throwaway
// kqueue's, read the way Linux reports the file: a pipe at hangup with nothing
// left is not readable, a write end whose readers are gone is in error, and a
// file the kqueue cannot watch is always ready.
func hostLevel(fd int, h hostLevelHint) uint16 {
	kq, err := unix.Kqueue()
	if err != nil {
		return pollDefaultMask
	}
	defer unix.Close(kq)
	var ch []unix.Kevent_t
	if h&levelWronly == 0 {
		ch = append(ch, unix.Kevent_t{Ident: uint64(fd), Filter: unix.EVFILT_READ, Flags: unix.EV_ADD})
	}
	if h&levelRdonly == 0 {
		ch = append(ch, unix.Kevent_t{Ident: uint64(fd), Filter: unix.EVFILT_WRITE, Flags: unix.EV_ADD})
	}
	out := make([]unix.Kevent_t, len(ch))
	ts := unix.Timespec{}
	n, err := unix.Kevent(kq, ch, out, &ts)
	if err != nil {
		return pollDefaultMask
	}
	var m uint16
	for _, k := range out[:n] {
		if k.Flags&unix.EV_ERROR != 0 {
			if k.Data == 0 {
				continue
			}
			if k.Filter == unix.EVFILT_READ {
				m |= lxPollIn | lxPollRdnorm
			} else {
				m |= lxPollOut | lxPollWrnorm
			}
			continue
		}
		eof := k.Flags&unix.EV_EOF != 0
		switch k.Filter {
		case unix.EVFILT_READ:
			if !(eof && k.Data == 0 && h&levelPipe != 0) {
				m |= lxPollIn | lxPollRdnorm
			}
			if eof {
				m |= lxPollHup
			}
		case unix.EVFILT_WRITE:
			m |= lxPollOut | lxPollWrnorm
			if eof {
				m |= lxPollErr
			}
		}
	}
	return m
}
