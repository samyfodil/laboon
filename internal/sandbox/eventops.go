//go:build darwin || linux || windows

package sandbox

import (
	"fmt"
	"io"
	"math/bits"
	"slices"
	"strings"
	"sync"

	"github.com/samyfodil/laboon/core"
)

// anonOps is what every anonymous-inode file (eventfd, timerfd, signalfd,
// pidfd, inotify, epoll) shares: Linux's anon_inodefs inode, no positional
// I/O, and noop_llseek's lseek, which reports position 0.
type anonOps struct {
	noXattrs
	noMap
}

// reopen of an anonymous file through /proc/<pid>/fd fails as it does for
// anon_inodefs's inode (EACCES).
func (anonOps) reopen(*dguest, *dfile, int64) (*dfile, lxErrno) { return nil, lxEACCES }

// anonInode marks anon_inodefs's kinds: its inode is private and the initial
// namespace root's.
func (anonOps) anonInode() {}

// anonIno is the one anon_inodefs inode every anonymous file shares, as on
// Linux.
const anonIno = 1

// read and write of a kind without them: EBADF when the description is not
// open for it (an inotify file is read-only), else EINVAL, as vfs_read and
// vfs_write check FMODE_READ/FMODE_WRITE before FMODE_CAN_READ/FMODE_CAN_WRITE.
func (anonOps) read(_ *dguest, d *dfile, _ [][2]uint64, _ int64) int64 { return noIO(d, false) }
func (anonOps) write(_ *dguest, d *dfile, _ [][2]uint64) int64         { return noIO(d, true) }

func noIO(d *dfile, write bool) int64 {
	if !d.accessOK(write) {
		return sErr(lxEBADF)
	}
	return sErr(lxEINVAL)
}

func (anonOps) pread(*dguest, *dfile, [][2]uint64, int64) int64      { return sErr(lxESPIPE) }
func (anonOps) pwrite(*dguest, *dfile, [][2]uint64, int64) int64     { return sErr(lxESPIPE) }
func (anonOps) seek(*dguest, *dfile, int64, int64) int64             { return 0 }
func (anonOps) getdents(*dguest, *dfile, uint64, int64) int64        { return sErr(lxENOTDIR) }
func (anonOps) ioctl(*dguest, *dfile, uint64, uint64) int64          { return sErr(lxENOTTY) }
func (anonOps) stat(*dguest, *dfile) (lxStat, lxErrno)               { return anonStat(anonIno), 0 }
func (anonOps) setattr(*dguest, *dfile, core.AttrUpdate) lxErrno     { return lxEPERM }
func (anonOps) truncate(*dguest, *dfile, int64) int64                { return sErr(lxEINVAL) }
func (anonOps) fallocate(*dguest, *dfile, int64, int64, int64) int64 { return sErr(lxENODEV) }
func (anonOps) fsync(*dguest, *dfile, bool) int64                    { return sErr(lxEINVAL) }
func (anonOps) setFlags(*dguest, *dfile, int64)                      {}
func (anonOps) release(d *dfile)                                     { d.releaseAll() }

func (anonOps) statfs(*dguest, *dfile) (core.StatFS, error) {
	return core.StatFS{Bsize: 4096, Type: anonInodeMagic}, nil
}

// eachVec runs a vectored read or write on a kind with only Linux's ->read or
// ->write as do_loop_readv_writev does: one call per buffer, stopping after a
// short one; an error is the result only when nothing moved.
func eachVec(v [][2]uint64, fn func([][2]uint64) int64) int64 {
	var done int64
	for i := range v {
		r := fn(v[i : i+1])
		if r < 0 {
			if done == 0 {
				return r
			}
			return done
		}
		done += r
		if uint64(r) != v[i][1] {
			break
		}
	}
	return done
}

// queue adds w, when set, to q: a poll's poll_wait.
func queue(q *waitQueue, w *waiter) {
	if w != nil {
		q.add(w)
	}
}

// tfdOps is a timerfd: reads take the expiration count; it is readable while
// the count is non-zero.
type tfdOps struct{ anonOps }

func (tfdOps) read(g *dguest, d *dfile, v [][2]uint64, _ int64) int64 {
	return eachVec(v, func(b [][2]uint64) int64 { return g.timerfdRead(d, b) })
}

func (tfdOps) poll(_ *dguest, d *dfile, w *waiter) (uint16, pollKind) {
	t := d.tfd
	t.mu.Lock()
	defer t.mu.Unlock()
	queue(&t.wq, w)
	if t.catchUp(); t.count != 0 {
		return lxPollIn, pollQueue
	}
	return 0, pollQueue
}

// sfOps is a signalfd: readable while a signal in its mask is pending for the
// thread asking (its own or its process's), as Linux evaluates it in the
// caller's context.
type sfOps struct{ anonOps }

func (sfOps) read(g *dguest, d *dfile, v [][2]uint64, _ int64) int64 {
	return eachVec(v, func(b [][2]uint64) int64 { return g.sigFileRead(d, b) })
}

func (sfOps) poll(g *dguest, d *dfile, w *waiter) (uint16, pollKind) {
	sf := d.sf
	queue(&sf.wq, w)
	if g == nil {
		return 0, pollQueue
	}
	if g.sigs().pendingFor(g, sf.mask.Load()) {
		return lxPollIn, pollQueue
	}
	return 0, pollQueue
}

// pidOps is a pidfd: readable once its process has exited; it has no read and
// no lseek.
type pidOps struct{ anonOps }

func (pidOps) seek(*dguest, *dfile, int64, int64) int64 { return sErr(lxESPIPE) }

func (pidOps) poll(_ *dguest, d *dfile, w *waiter) (uint16, pollKind) {
	x := d.px
	x.mu.Lock()
	defer x.mu.Unlock()
	queue(&x.wq, w)
	if x.done {
		return lxPollIn | lxPollRdnorm, pollQueue
	}
	return 0, pollQueue
}

// inOps is an inotify instance: reads take whole queued events; it is
// readable while any is queued, and FIONREAD reports their bytes.
type inOps struct{ anonOps }

func (inOps) read(g *dguest, d *dfile, v [][2]uint64, _ int64) int64 {
	return eachVec(v, func(b [][2]uint64) int64 { return g.inotifyRead(d, b) })
}

// fdinfo lists the watches newest first, as the group's marks list: the
// watched inode and its device (the kernel's dev_t), and the user's mask. No
// file handle follows, as for a filesystem without export operations, which
// laboon's are (name_to_handle_at).
func (inOps) fdinfo(_ *dguest, _ *pidns, d *dfile) string {
	in := d.fx.in
	in.mu.Lock()
	ws := make([]iwatch, 0, len(in.watch))
	for _, w := range in.watch {
		ws = append(ws, *w)
	}
	in.mu.Unlock()
	slices.SortFunc(ws, func(a, b iwatch) int { return int(b.wd - a.wd) })
	var b strings.Builder
	for _, w := range ws {
		fmt.Fprintf(&b, "inotify wd:%x ino:%x sdev:%x mask:%x ignored_mask:0 \n", w.wd, w.ino, kernelDev(w.dev), w.mask)
	}
	return b.String()
}

func (inOps) ioctl(g *dguest, d *dfile, req, arg uint64) int64 {
	if req != lxFIONREAD {
		return sErr(lxENOTTY)
	}
	in := d.fx.in
	in.mu.Lock()
	n := 0
	for _, r := range in.q {
		n += len(r)
	}
	in.mu.Unlock()
	var b [4]byte
	put32(b[:], uint32(n))
	return g.putMem(arg, b[:])
}

func (inOps) poll(_ *dguest, d *dfile, w *waiter) (uint16, pollKind) {
	in := d.fx.in
	in.mu.Lock()
	defer in.mu.Unlock()
	queue(&in.wq, w)
	if len(in.q) != 0 {
		return lxPollIn | lxPollRdnorm, pollQueue
	}
	return 0, pollQueue
}

// eventOpsFor is the implementation of an anonymous-inode description.
func eventOpsFor(d *dfile) fileOps {
	switch {
	case d.ev != nil:
		return evOps{}
	case d.tfd != nil:
		return tfdOps{}
	case d.px != nil:
		return pidOps{}
	case d.sf != nil:
		return sfOps{}
	case d.fx.in != nil && d.fx.in.dn == nil:
		return inOps{}
	case d.ep != nil:
		return epOps{}
	}
	return nil
}

// epOps is an epoll instance, pollable so it nests (epoll_unix.go,
// poll_windows.go).
type epOps struct{ anonOps }

// epollExclusiveCheck is Linux's validation of EPOLLEXCLUSIVE: only on an add,
// with in/out/err/hup/wakeup/et alone, and not on an epoll file.
func epollExclusiveCheck(op int64, events uint32, epollTarget bool) lxErrno {
	if events&lxEpollExclusive == 0 || op == lxEpollCtlDel {
		return 0
	}
	if op == lxEpollCtlMod || epollTarget ||
		events&^(lxEpollIn|lxEpollOut|lxEpollErr|lxEpollHup|lxEpollWakeup|lxEpollEt|lxEpollExclusive) != 0 {
		return lxEINVAL
	}
	return 0
}

// epMaxNests is how many epolls deep a chain may go below the first, as
// Linux's EP_MAX_NESTS.
const epMaxNests = 4

// epNestMu holds the epoll topology still from a nesting check to the add it
// allows, as Linux's epnested_mutex: two adds that each pass alone cannot
// together close a loop.
var epNestMu sync.Mutex

// epollNestCheck is Linux's ep_loop_check for adding epoll target (nil for
// another kind) to ep: ELOOP for a loop or a chain deeper than epMaxNests.
func epollNestCheck(op int64, ep, target *epoll) lxErrno {
	if op != lxEpollCtlAdd || target == nil {
		return 0
	}
	if target.reaches(ep) || ep.depthUp()+1+target.depthDown() > epMaxNests {
		return lxELOOP
	}
	return 0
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

// epollInfo is one registration of an epoll, for its fdinfo.
type epollInfo struct {
	fd     int
	d      *dfile
	events uint32
	data   uint64
}

// kernelDev is the kernel's internal dev_t of a user-space one, as fdinfo
// prints a superblock's.
func kernelDev(dev uint64) uint64 {
	major, minor := (dev>>8)&0xfff, dev&0xff|(dev>>12)&^0xff
	return major<<20 | minor
}

// epollFdinfo lists an epoll's registrations, as Linux's ep_show_fdinfo: the
// target's fd, events (with error and hangup, which every registration has),
// data, offset, inode and device (the kernel's dev_t).
func epollFdinfo(g *dguest, regs []epollInfo) string {
	slices.SortFunc(regs, func(a, b epollInfo) int { return a.fd - b.fd })
	var b strings.Builder
	for _, r := range regs {
		var pos int64
		if p := r.d.ops.seek(g, r.d, 0, io.SeekCurrent); p >= 0 {
			pos = p
		}
		st, _ := r.d.ops.stat(g, r.d)
		fmt.Fprintf(&b, "tfd: %8d events: %8x data: %16x  pos:%d ino:%x sdev:%x\n",
			r.fd, r.events|lxEpollErr|lxEpollHup, r.data, pos, st.ino, kernelDev(st.dev))
	}
	return b.String()
}

// fdinfoer is a kind with lines of its own in /proc/<pid>/fdinfo/<fd>, after
// the common ones, as Linux's show_fdinfo, read through a proc instance of the
// pid namespace in.
type fdinfoer interface {
	fdinfo(g *dguest, in *pidns, d *dfile) string
}

// eventfdIDs numbers eventfds, as Linux's eventfd_ida.
var eventfdIDs ida

// ida hands out the lowest number not in use, as Linux's ida_alloc.
type ida struct {
	mu   sync.Mutex
	used []uint64
}

func (a *ida) get() int64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	for i, w := range a.used {
		if w != ^uint64(0) {
			b := bits.TrailingZeros64(^w)
			a.used[i] |= 1 << b
			return int64(i*64 + b)
		}
	}
	a.used = append(a.used, 1)
	return int64(len(a.used)-1) * 64
}

func (a *ida) put(id int64) {
	a.mu.Lock()
	a.used[id/64] &^= 1 << (id % 64)
	a.mu.Unlock()
}

func (evOps) release(d *dfile) {
	eventfdIDs.put(d.ev.id)
	d.releaseAll()
}

func eventfdInfo(n uint64, id int64, sem bool) string {
	s := 0
	if sem {
		s = 1
	}
	return fmt.Sprintf("eventfd-count: %16x\neventfd-id: %d\neventfd-semaphore: %d\n", n, id, s)
}

func (sfOps) fdinfo(_ *dguest, _ *pidns, d *dfile) string {
	return fmt.Sprintf("sigmask:\t%016x\n", d.sf.mask.Load())
}

func (tfdOps) fdinfo(_ *dguest, _ *pidns, d *dfile) string {
	t := d.tfd
	t.mu.Lock()
	b := t.current()
	clock, count, flags := t.clock, t.count, t.flags
	t.mu.Unlock()
	return fmt.Sprintf("clockid: %d\nticks: %d\nsettime flags: 0%o\nit_value: (%d, %d)\nit_interval: (%d, %d)\n",
		clock, count, flags, le64(b[16:]), le64(b[24:]), le64(b), le64(b[8:]))
}

// fdinfo names the process in the proc instance's pid namespace, as Linux's
// pidfd_show_fdinfo: 0 when it is not there, -1 once it is reaped, and its pid
// in each namespace from there down to its own.
func (pidOps) fdinfo(g *dguest, in *pidns, d *dfile) string {
	nr, ids := -1, "-1"
	g.dfs.mu.Lock()
	ps := g.dfs.pt[d.pid]
	g.dfs.mu.Unlock()
	if ps != nil && ps.exit == d.px {
		nr, ids = g.pidIn(in, d.pid), g.pidsIn(in, ps.ns, d.pid)
	}
	return fmt.Sprintf("Pid:\t%d\nNSpid:\t%s\n", nr, ids)
}
