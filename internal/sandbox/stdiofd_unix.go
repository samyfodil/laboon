//go:build darwin || linux

package sandbox

import (
	"os"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

// Guest stdio. The stub inherits the run's stdio as its own fds 0-2, and each
// guest process starts with fds 0-2 pointing at descriptions the supervisor
// also holds (a dup of the same host open file, so offsets and flags are
// shared). That makes them ordinary open files to epoll, poll, fstat and the
// tty ioctls. The hot path stays in the stub: while a guest fd 0-2 still refers
// to the original description in blocking mode, the stub reads and writes its
// own fd directly (stdio.zig), with no supervisor round trip. The slot's stdio
// word tells it which: bit i allows write/writev on fd i, bit 8+i read/readv.
//
// None of them is a terminal: the run's terminal is a supervisor one
// (console_unix.go), so the stub writes only to pipes and files the
// supervisor owns, never to the caller's terminal.

const (
	stdioWriteBits = 0
	stdioReadBits  = 8
)

// stdioFile wraps the stub's host stdio file f (as installed at fd n) as an
// open-file description: the supervisor's own dup of the same host open file.
func stdioFile(f *os.File, n int) *dfile {
	if f == nil {
		return &dfile{stub: -1}
	}
	src := hostFd(f)
	fd, err := unix.Dup(src)
	if err != nil {
		return &dfile{stub: -1}
	}
	unix.CloseOnExec(fd)
	gp := "pipe:"
	if fi, err := f.Stat(); err == nil && (fi.Mode().IsRegular() || fi.Mode()&os.ModeCharDevice != 0) {
		gp = "" // a file, or a device such as the /dev/null of discarded stdio
	}
	return &dfile{f: os.NewFile(uintptr(fd), f.Name()), gp: gp, stub: n}
}

// storeStdio publishes the slot's stdio word.
func (g *dguest) storeStdio(m uint64) { atomic.StoreUint64(&g.ch.page.stdio, m) }

// clearTraced drops any stub-visible traced marker on detach. The unix stub
// reads the traced bit from the stdio word, which stdioMask recomputes, so
// there is nothing to clear here; Windows carries it separately.
func (g *dguest) clearTraced() {}

func (g *dguest) stdioMask() uint64 {
	var m uint64
	if g.ps.cpus.Load() != hostCPUMask() || g.vcpu != 0 {
		m |= stdioAffinity
	}
	if g.traced.Load() {
		return m | stdioTraced
	}
	if g.ps.seccomp.Load() == secModeFilter {
		m |= stdioSeccomp
	}
	g.ft.mu.Lock()
	defer g.ft.mu.Unlock()
	for i := 0; i < 3; i++ {
		d := g.ft.fds[i]
		if d == nil || d.stub != i || d.nonblock.Load() {
			continue
		}
		m |= 1 << (stdioWriteBits + i)
		if !d.tty && d.feed == nil {
			m |= 1 << (stdioReadBits + i)
		}
	}
	return m
}

// stdioRead reads a stdio description through the supervisor's dup. That host
// fd is blocking and shared with whoever else holds the terminal or pipe, so
// O_NONBLOCK is emulated with a zero-timeout poll rather than set on the host,
// and a blocking read waits in slices so a torn-down guest does not leave this
// goroutine parked in the kernel.
//
// A regular file never waits. Neither does a blocking read of a terminal in
// non-canonical mode with VMIN 0: the host read applies VTIME itself.
// A read of a feed's empty pipe asks the feed for ask bytes while it waits.
// Only the feed writes the pipe, so a read that finds bytes there does not
// wait and asks for nothing: a want left standing after it took them would
// have the feed read more.
func (g *dguest) stdioRead(d *dfile, bufAddr uint64, n, ask int64) int64 {
	if d.feed == nil || n == 0 || d.feed.held() > 0 {
		return g.stdioReadHost(d, bufAddr, n)
	}
	d.feed.want(int(ask))
	r := g.stdioReadHost(d, bufAddr, n)
	d.feed.done(int(ask))
	return r
}

func (g *dguest) stdioReadHost(d *dfile, bufAddr uint64, n int64) int64 {
	fd := hostFd(d.f)
	r, watch := pollReqOf(d)
	nonblock := d.nonblock.Load()
	if watch && d.tty && !nonblock {
		if t, err := unix.IoctlGetTermios(fd, ioctlGetTermios); err == nil && t.Lflag&unix.ICANON == 0 && t.Cc[unix.VMIN] == 0 {
			watch = false
		}
	}
	if watch {
		timeout := time.Duration(-1)
		if nonblock {
			timeout = 0
		}
		r.in = true
		res, e := g.hostPoll([]pollReq{r}, []bool{false}, timeout, nil)
		if e != 0 {
			return sErr(e)
		}
		if !res[0].in && !res[0].hup {
			return sErr(lxEAGAIN)
		}
	}
	buf := make([]byte, n)
	m, err := unix.Read(fd, buf)
	if err != nil {
		return sErr(osErrno(err))
	}
	if err := g.writeMem(bufAddr, buf[:m]); err != nil {
		return sErr(lxEFAULT)
	}
	return int64(m)
}
