//go:build darwin || linux

package sandbox

import (
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

// A guest epoll instance is the supervisor's own eventpoll. Each registration
// (epItem) queues a waiter on its file's wait queue; a wake-up of the file
// with an event the registration watches puts the item on the instance's
// ready list and wakes the instance's own queue, where its waits are: an
// epoll_wait, a poll of the epoll fd, an epoll holding this one. A wait asks
// the ready items' poll again for what they report: a level-triggered item
// goes back on the list while it is ready, an edge-triggered one waits for
// its next wake-up, a oneshot one is disabled until EPOLL_CTL_MOD. As in the
// kernel, a description's registrations last until it is released
// (epollRelease), and an item that did not fit a wait stays on the list.

type epoll struct {
	self     *dfile // the epoll's own description: the epolls holding it are its epw
	mu       sync.Mutex
	interest map[int]*epItem

	rmu sync.Mutex
	rdl []*epItem // the ready list

	nhost atomic.Int32 // items of host-backed kinds, whose wake-ups the host poller passes on (drainHost)

	wq waitQueue // epoll_wait threads
	pq waitQueue // polls of the epoll as a file: poll, select, an epoll holding it
}

type epItem struct {
	ep     *epoll
	d      *dfile
	events uint32 // ep.mu
	data   uint64 // ep.mu
	want   atomic.Uint32
	w      waiter
	host   bool   // a host-backed kind's
	ready  bool   // on the ready list; ep.rmu
	gone   bool   // removed; ep.rmu and ep.mu
	seq    uint64 // wake-ups; ep.rmu
}

// epMaxNests is how many epolls deep a chain may go below the first, as
// Linux's EP_MAX_NESTS.
const epMaxNests = 4

func (g *dguest) epollCreate1(flags int64) int64 {
	if flags&^lxOCloexec != 0 {
		return sErr(lxEINVAL)
	}
	ep := &epoll{interest: map[int]*epItem{}}
	ep.self = &dfile{gp: "anon_inode:[eventpoll]", stub: -1, ep: ep}
	fd := g.ft.add(ep.self, 0)
	if flags&lxOCloexec != 0 {
		g.ft.setCloexec(fd, true)
	}
	return int64(fd)
}

// itemWant is what a registration for events reports: those asked for, error
// and hangup always.
func itemWant(events uint32) uint32 {
	return events&^(lxEpollEt|lxEpollOneshot|lxEpollExclusive|lxEpollWakeup) | lxEpollErr | lxEpollHup
}

// wake is ep_poll_callback: an exclusive registration takes the wake-up, so
// it reaches no further file waiter, only when a thread waits on the epoll
// and the key is the single direction it watches.
func (it *epItem) wake(key uint16) bool {
	if uint32(key)&it.want.Load() == 0 {
		return false
	}
	ep := it.ep
	ep.rmu.Lock()
	if it.gone {
		ep.rmu.Unlock()
		return false
	}
	it.seq++
	if !it.ready {
		it.ready = true
		ep.rdl = append(ep.rdl, it)
	}
	ep.rmu.Unlock()
	active := ep.wq.active()
	ep.wake()
	if !it.w.exclusive || !active {
		return !it.w.exclusive
	}
	switch key & (lxPollIn | lxPollOut) {
	case lxPollIn:
		return it.want.Load()&lxEpollIn != 0
	case lxPollOut:
		return it.want.Load()&lxEpollOut != 0
	case 0:
		return true
	}
	return false
}

// wake wakes the epoll's waits.
func (ep *epoll) wake() {
	ep.wq.wakeAll(lxPollIn | lxPollRdnorm)
	ep.pq.wakeAll(lxPollIn | lxPollRdnorm)
}

func (g *dguest) epollCtl(epfd int64, op int64, fd int64, evAddr uint64) int64 {
	epd, ok := g.ft.get(int(epfd))
	if !ok || epd.ep == nil {
		return sErr(lxEBADF)
	}
	ep := epd.ep
	d, ok := g.ft.get(int(fd))
	if !ok || d.ops == nil {
		return sErr(lxEBADF)
	}
	if d == epd {
		return sErr(lxEINVAL)
	}
	if _, k := d.ops.poll(g, d, nil); k != pollQueue {
		return sErr(lxEPERM) // no poll of its own
	}
	var events uint32
	var data uint64
	if op != lxEpollCtlDel {
		size := g.abi().epollEventSize
		b, err := g.readMem(evAddr, size)
		if err != nil {
			return sErr(lxEFAULT)
		}
		events, data = le32(b), le64(b[size-8:])
	}
	if e := epollExclusiveCheck(op, events, d.ep != nil); e != 0 {
		return sErr(e)
	}
	if op == lxEpollCtlAdd && d.ep != nil && (d.ep.reaches(ep) || ep.depthUp()+1+d.ep.depthDown() > epMaxNests) {
		return sErr(lxELOOP)
	}
	ep.mu.Lock()
	defer ep.mu.Unlock()
	cur, have := ep.interest[int(fd)]
	if have && cur.d != d {
		ep.drop(int(fd), cur) // the fd number was closed and reused: the old one is gone
		have = false
	}
	switch op {
	case lxEpollCtlAdd:
		if have {
			return sErr(lxEEXIST)
		}
		it := &epItem{ep: ep, d: d, events: events, data: data}
		it.want.Store(itemWant(events))
		it.w.exclusive = events&lxEpollExclusive != 0
		it.w.wake = it.wake
		ep.interest[int(fd)] = it
		d.epw.add(ep)
		m, _ := d.ops.poll(g, d, &it.w)
		if it.host = d.hw.Load() != nil; it.host {
			ep.nhost.Add(1)
		}
		if uint32(m)&it.want.Load() != 0 {
			ep.ready(it)
		}
	case lxEpollCtlMod:
		if !have {
			return sErr(lxENOENT)
		}
		if cur.events&lxEpollExclusive != 0 {
			return sErr(lxEINVAL)
		}
		cur.events, cur.data = events, data
		cur.want.Store(itemWant(events))
		if m, _ := d.ops.poll(g, d, nil); uint32(m)&cur.want.Load() != 0 {
			ep.ready(cur)
		}
	case lxEpollCtlDel:
		if !have {
			return sErr(lxENOENT)
		}
		ep.drop(int(fd), cur)
	default:
		return sErr(lxEINVAL)
	}
	return 0
}

// ready puts it on the ready list and wakes the epoll's waits.
func (ep *epoll) ready(it *epItem) {
	ep.rmu.Lock()
	if !it.ready && !it.gone {
		it.ready = true
		ep.rdl = append(ep.rdl, it)
	}
	ep.rmu.Unlock()
	ep.wake()
}

// drop removes fd's registration it. ep.mu held.
func (ep *epoll) drop(fd int, it *epItem) {
	it.w.done()
	it.want.Store(0)
	ep.rmu.Lock()
	it.gone = true
	ep.rmu.Unlock()
	delete(ep.interest, fd)
	it.d.epw.done(ep)
	if it.host {
		ep.nhost.Add(-1)
	}
}

// forget drops every registration of description d, which is being released.
func (ep *epoll) forget(d *dfile) {
	ep.mu.Lock()
	defer ep.mu.Unlock()
	for fd, it := range ep.interest {
		if it.d == d {
			ep.drop(fd, it)
		}
	}
}

// close drops the registrations of the epoll, whose description is released.
func (ep *epoll) close() {
	ep.mu.Lock()
	defer ep.mu.Unlock()
	for fd, it := range ep.interest {
		ep.drop(fd, it)
	}
}

// take empties the ready list into a scan of it: an item woken while the scan
// runs goes on the list again.
func (ep *epoll) take() []*epItem {
	if ep.nhost.Load() > 0 {
		drainHost()
	}
	ep.rmu.Lock()
	l := ep.rdl
	ep.rdl = nil
	for _, it := range l {
		it.ready = false
	}
	ep.rmu.Unlock()
	return l
}

// putBack returns a scan's items still ready to the front of the list, and
// reports whether the list holds any.
func (ep *epoll) putBack(back []*epItem) bool {
	ep.rmu.Lock()
	defer ep.rmu.Unlock()
	if len(back) > 0 {
		var l []*epItem
		for _, it := range back {
			if !it.ready && !it.gone {
				it.ready = true
				l = append(l, it)
			}
		}
		ep.rdl = append(l, ep.rdl...)
	}
	return len(ep.rdl) > 0
}

// send takes up to max ready events, for a wait in g's thread. dry leaves
// every item as it was, for a wait with nowhere to write them. more reports
// that items are left on the list.
func (ep *epoll) send(g *dguest, max int, dry bool) (evs []pendEv, more bool) {
	l := ep.take()
	if len(l) == 0 {
		return nil, false
	}
	ep.mu.Lock()
	var back []*epItem
	for i, it := range l {
		if len(evs) == max {
			back = append(back, l[i:]...)
			break
		}
		want := it.want.Load()
		if want == 0 || it.gone {
			continue
		}
		m, _ := it.d.ops.poll(g, it.d, nil)
		ev := uint32(m) & want
		if ev == 0 {
			continue
		}
		evs = append(evs, pendEv{ev: ev, data: it.data})
		switch {
		case dry:
			back = append(back, it)
		case it.events&lxEpollOneshot != 0:
			it.want.Store(0)
		case it.events&lxEpollEt == 0:
			back = append(back, it)
		}
	}
	ep.mu.Unlock()
	return evs, ep.putBack(back)
}

// poll is the epoll's own readiness, as a file in a poll or another epoll:
// readable once an item on its ready list reports an event. Items before it
// that report none leave the list, unless woken since, as Linux's
// ep_eventpoll_poll drops them; the list is not taken, so a wait on the epoll
// meanwhile still finds it.
func (ep *epoll) poll(g *dguest, w *waiter) uint16 {
	queue(&ep.pq, w)
	if ep.nhost.Load() > 0 {
		drainHost()
	}
	ep.rmu.Lock()
	l := slices.Clone(ep.rdl)
	seqs := make([]uint64, len(l))
	for i, it := range l {
		seqs[i] = it.seq
	}
	ep.rmu.Unlock()
	var m uint16
	n := 0
	ep.mu.Lock()
	for _, it := range l {
		if want := it.want.Load(); want != 0 && !it.gone {
			if r, _ := it.d.ops.poll(g, it.d, nil); uint32(r)&want != 0 {
				m = lxPollIn | lxPollRdnorm
				break
			}
		}
		n++
	}
	ep.mu.Unlock()
	if n > 0 {
		ep.rmu.Lock()
		ep.rdl = slices.DeleteFunc(ep.rdl, func(it *epItem) bool {
			i := slices.Index(l[:n], it)
			if i < 0 || it.seq != seqs[i] {
				return false
			}
			it.ready = false
			return true
		})
		ep.rmu.Unlock()
	}
	return m
}

func (epOps) poll(g *dguest, d *dfile, w *waiter) (uint16, pollKind) {
	return d.ep.poll(g, w), pollQueue
}

func (epOps) fdinfo(g *dguest, d *dfile) string {
	ep := d.ep
	ep.mu.Lock()
	regs := make([]epollInfo, 0, len(ep.interest))
	for fd, it := range ep.interest {
		regs = append(regs, epollInfo{fd, it.d, it.events, it.data})
	}
	ep.mu.Unlock()
	return epollFdinfo(g, regs)
}

// reaches reports whether to is ep or an epoll registered below it.
func (ep *epoll) reaches(to *epoll) bool {
	if ep == to {
		return true
	}
	for _, c := range ep.children() {
		if c.reaches(to) {
			return true
		}
	}
	return false
}

// depthDown is how many epolls deep the chains below ep go.
func (ep *epoll) depthDown() int {
	n := 0
	for _, c := range ep.children() {
		n = max(n, 1+c.depthDown())
	}
	return n
}

// depthUp is how many epolls deep the chains above ep go.
func (ep *epoll) depthUp() int {
	ep.self.epw.mu.Lock()
	ps := make([]*epoll, 0, len(ep.self.epw.eps))
	for p := range ep.self.epw.eps {
		ps = append(ps, p)
	}
	ep.self.epw.mu.Unlock()
	n := 0
	for _, p := range ps {
		n = max(n, 1+p.depthUp())
	}
	return n
}

func (ep *epoll) children() []*epoll {
	ep.mu.Lock()
	defer ep.mu.Unlock()
	var cs []*epoll
	for _, it := range ep.interest {
		if it.d.ep != nil {
			cs = append(cs, it.d.ep)
		}
	}
	return cs
}

// pendEv is one ready event: its events and its registration's data.
type pendEv struct {
	ev   uint32
	data uint64
}

// epollWait blocks up to timeout ms (-1 = forever) for readiness and writes
// the ready registrations as struct epoll_event. The wait is queued on the
// epoll and wakes on the thread's wake pipe, which a signal or the guest's
// teardown also makes readable.
func (g *dguest) epollWait(epfd int64, evAddr uint64, maxEvents int64, timeout int64) int64 {
	epd, ok := g.ft.get(int(epfd))
	if !ok || epd.ep == nil {
		return sErr(lxEBADF)
	}
	if maxEvents <= 0 || maxEvents > epMaxEvents {
		return sErr(lxEINVAL)
	}
	ep := epd.ep
	// The events the guest's buffer has room for before it stops being
	// writable: Linux copies them one at a time and puts back on the ready
	// list the ones from the first it cannot write on, failing with EFAULT if
	// it wrote none.
	size := uint64(g.abi().epollEventSize)
	fit := int(g.writablePrefix(evAddr, uint64(maxEvents)*size) / size)
	room := max(fit, 1)
	if evs, more := ep.send(g, room, fit == 0); len(evs) > 0 {
		return g.epollDeliver(ep, evAddr, evs, fit, more)
	}
	if timeout == 0 {
		return 0
	}
	var deadline time.Time
	if timeout > 0 {
		deadline = time.Now().Add(time.Duration(timeout) * time.Millisecond)
	}
	wt, wake, e := g.wakeFd()
	if e != 0 {
		return sErr(e)
	}
	defer wt.putWake()
	tw := &waiter{exclusive: true, wake: func(uint16) bool {
		wt.wakeWrite()
		return true
	}}
	defer tw.done()
	ep.wq.add(tw)
	fds := []unix.PollFd{{Fd: int32(wake), Events: unix.POLLIN}}
	for {
		if evs, more := ep.send(g, room, fit == 0); len(evs) > 0 {
			tw.done()
			return g.epollDeliver(ep, evAddr, evs, fit, more)
		}
		// A signal or teardown after this check writes the wake pipe, which
		// ends the poll; a signal already pending has none.
		if g.sigIntr() || g.ch.dead() {
			return sErr(lxEINTR)
		}
		if !deadline.IsZero() && !time.Now().Before(deadline) {
			return 0
		}
		if _, err := unix.Poll(fds, waitMs(deadline)); err != nil && err != unix.EINTR {
			return sErr(osErrno(err))
		}
		if fds[0].Revents != 0 {
			drainWake(wake)
		}
	}
}

// epollDeliver writes the ready events evs to the guest's buffer at evAddr,
// which has room for fit of them; with none, the call fails with EFAULT, as
// on Linux, and the items stay on the ready list. more passes the wake-up on
// to another wait while items are left.
func (g *dguest) epollDeliver(ep *epoll, evAddr uint64, evs []pendEv, fit int, more bool) int64 {
	if more {
		ep.wake()
	}
	if fit == 0 {
		return sErr(lxEFAULT)
	}
	size := g.abi().epollEventSize
	buf := make([]byte, 0, len(evs)*size)
	for _, p := range evs {
		b := make([]byte, size)
		put32(b, p.ev)
		put64(b[size-8:], p.data)
		buf = append(buf, b...)
	}
	if err := g.putOut(evAddr, buf); err != nil {
		return sErr(lxEFAULT)
	}
	return int64(len(evs))
}
