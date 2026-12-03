package sandbox

import (
	"sync"

	"golang.org/x/sys/unix"
)

// hostPoller holds every watched descriptor edge-triggered in two host
// epolls, one for each direction, with its registration's generation as the
// event's data. A host event tells the level, not what changed; the epoll it
// comes from tells the direction of the wake-up that raised it, which is the
// key a wait queue passes on (an EPOLLEXCLUSIVE registration takes a
// one-direction wake-up alone).
type hostPoller struct {
	epfd [2]int
	mu   sync.Mutex
	next uint64
	qs   map[uint64]*waitQueue
	dmu  sync.Mutex
	evs  []unix.EpollEvent // dmu
}

func newHostPoller() (*hostPoller, error) {
	p := &hostPoller{qs: map[uint64]*waitQueue{}, evs: make([]unix.EpollEvent, 256)}
	for i := range p.epfd {
		fd, err := unix.EpollCreate1(unix.EPOLL_CLOEXEC)
		if err != nil {
			if i > 0 {
				unix.Close(p.epfd[0])
			}
			return nil, err
		}
		p.epfd[i] = fd
	}
	return p, nil
}

// hostWatched is what each epoll asks for; hostOther is what its events'
// level says of the other direction, which the wake-up key leaves out.
var (
	hostWatched = [2]uint32{unix.EPOLLIN | unix.EPOLLPRI | unix.EPOLLRDHUP | unix.EPOLLET, unix.EPOLLOUT | unix.EPOLLET}
	hostOther   = [2]uint32{unix.EPOLLOUT | unix.EPOLLWRNORM | unix.EPOLLWRBAND, unix.EPOLLIN | unix.EPOLLRDNORM | unix.EPOLLRDBAND | unix.EPOLLPRI | unix.EPOLLRDHUP}
)

func (p *hostPoller) add(s hostSrc, q *waitQueue) (uint64, bool) {
	p.mu.Lock()
	p.next++
	gen := p.next
	p.qs[gen] = q
	p.mu.Unlock()
	for i, epfd := range p.epfd {
		ev := &unix.EpollEvent{Events: hostWatched[i], Fd: int32(gen), Pad: int32(gen >> 32)}
		err := unix.EpollCtl(epfd, unix.EPOLL_CTL_ADD, s.fd, ev)
		if err == unix.EEXIST {
			err = unix.EpollCtl(epfd, unix.EPOLL_CTL_MOD, s.fd, ev)
		}
		if err != nil {
			p.del(s.fd, gen)
			return 0, false
		}
	}
	return gen, true
}

func (p *hostPoller) del(fd int, gen uint64) {
	p.mu.Lock()
	delete(p.qs, gen)
	p.mu.Unlock()
	for _, epfd := range p.epfd {
		unix.EpollCtl(epfd, unix.EPOLL_CTL_DEL, fd, nil)
	}
}

// drain takes the events the host has and wakes their queues. Events are
// only ever taken here, with their wake-ups, under dmu: a drain after a
// change made by the supervisor itself (a write to a host pipe) finds its
// event either still with the host or already passed on.
func (p *hostPoller) drain() {
	p.dmu.Lock()
	defer p.dmu.Unlock()
	for i, epfd := range p.epfd {
		for {
			n, err := unix.EpollWait(epfd, p.evs, 0)
			if err != nil || n <= 0 {
				break
			}
			for _, e := range p.evs[:n] {
				gen := uint64(uint32(e.Fd)) | uint64(uint32(e.Pad))<<32
				p.mu.Lock()
				q := p.qs[gen]
				p.mu.Unlock()
				if q != nil {
					q.wakeAll(uint16(e.Events &^ hostOther[i]))
				}
			}
			if n < len(p.evs) {
				break
			}
		}
	}
}

func (p *hostPoller) fds() []int { return p.epfd[:] }

// hostHeld is what a read of host descriptor fd could take now.
func hostHeld(fd int) (int, error) { return unix.IoctlGetInt(fd, hostFIONREAD) }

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
