package sandbox

import (
	"sync"

	"golang.org/x/sys/unix"
)

// hostPoller is a host epoll holding every watched descriptor edge-triggered,
// with its registration's generation as the event's data.
type hostPoller struct {
	epfd int
	mu   sync.Mutex
	next uint64
	qs   map[uint64]*waitQueue
	dmu  sync.Mutex
	evs  []unix.EpollEvent // dmu
}

func newHostPoller() (*hostPoller, error) {
	fd, err := unix.EpollCreate1(unix.EPOLL_CLOEXEC)
	if err != nil {
		return nil, err
	}
	return &hostPoller{epfd: fd, qs: map[uint64]*waitQueue{}, evs: make([]unix.EpollEvent, 256)}, nil
}

const hostWatched = unix.EPOLLIN | unix.EPOLLOUT | unix.EPOLLPRI | unix.EPOLLRDHUP | unix.EPOLLET

func (p *hostPoller) add(s hostSrc, q *waitQueue) (uint64, bool) {
	p.mu.Lock()
	p.next++
	gen := p.next
	p.qs[gen] = q
	p.mu.Unlock()
	ev := &unix.EpollEvent{Events: hostWatched, Fd: int32(gen), Pad: int32(gen >> 32)}
	err := unix.EpollCtl(p.epfd, unix.EPOLL_CTL_ADD, s.fd, ev)
	if err == unix.EEXIST {
		err = unix.EpollCtl(p.epfd, unix.EPOLL_CTL_MOD, s.fd, ev)
	}
	if err != nil {
		p.mu.Lock()
		delete(p.qs, gen)
		p.mu.Unlock()
		return 0, false
	}
	return gen, true
}

func (p *hostPoller) del(fd int, gen uint64) {
	p.mu.Lock()
	delete(p.qs, gen)
	p.mu.Unlock()
	unix.EpollCtl(p.epfd, unix.EPOLL_CTL_DEL, fd, nil)
}

// drain takes the events the host has and wakes their queues. Events are
// only ever taken here, with their wake-ups, under dmu: a drain after a
// change made by the supervisor itself (a write to a host pipe) finds its
// event either still with the host or already passed on.
func (p *hostPoller) drain() {
	p.dmu.Lock()
	defer p.dmu.Unlock()
	for {
		n, err := unix.EpollWait(p.epfd, p.evs, 0)
		if err != nil || n <= 0 {
			return
		}
		for _, e := range p.evs[:n] {
			gen := uint64(uint32(e.Fd)) | uint64(uint32(e.Pad))<<32
			p.mu.Lock()
			q := p.qs[gen]
			p.mu.Unlock()
			if q != nil {
				q.wakeAll(uint16(e.Events))
			}
		}
		if n < len(p.evs) {
			return
		}
	}
}

func (p *hostPoller) fd() int { return p.epfd }

// hostLevel is the readiness of host descriptor fd now, in Linux's poll bits,
// which on Linux are the host's own; a descriptor the host cannot poll is
// always ready.
func hostLevel(fd int, _ hostLevelHint) uint16 {
	pfd := []unix.PollFd{{Fd: int32(fd), Events: int16(lxPollIn | lxPollPri | lxPollOut | lxPollRdnorm | lxPollRdband | lxPollWrnorm | lxPollWrband | lxPollRdhup)}}
	if n, err := unix.Poll(pfd, 0); err != nil || n == 0 {
		return 0
	}
	if pfd[0].Revents&unix.POLLNVAL != 0 {
		return pollDefaultMask
	}
	return uint16(pfd[0].Revents)
}
