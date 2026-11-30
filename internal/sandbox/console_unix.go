//go:build darwin || linux

package sandbox

import (
	"errors"
	"io"
	"os"
	"os/signal"
	"sync"
	"sync/atomic"

	"golang.org/x/sys/unix"
)

// The run's terminal. When the caller's stdio is a host terminal, or a
// Terminal is passed with WithTerminal, the guest's terminal fds are one
// supervisor terminal (tty.go), /dev/pts/0, whose output goes to that terminal
// and whose input comes from it. The guest's termios, window size and job
// control live in laboon's line discipline, so they never reach the caller's
// terminal, and a guest that dies in raw mode leaves nothing behind. A host
// terminal is only written to, unless the run may take it over (HostTerminal):
// then it is put in raw mode for the run while laboon is its foreground process
// group, read for the guest's input, its size followed, and restored when the
// run ends.

type console struct {
	fds    [3]bool // the guest stdio fds that are the terminal
	out    io.Writer
	in     func([]byte) (int, error) // nil: no input
	stopIn func()

	seed    *lxTermios // the guest's first termios; nil keeps Linux's defaults
	hostOut bool       // the host terminal, not taken over, does output processing itself
	ws      [4]uint16
	size    func() ([4]uint16, bool)
	winch   chan os.Signal // host SIGWINCH, for a host terminal
	resizes <-chan WinSize // a Resizer Terminal's sizes
	restore func()

	stopped   atomic.Bool
	pumping   atomic.Bool
	quit      chan struct{}
	done      chan struct{} // the input pump is gone
	wmu       sync.Mutex    // orders echo and output
	closeOnce sync.Once
}

func newConsole() *console {
	return &console{quit: make(chan struct{}), done: make(chan struct{})}
}

// terminalConsole serves a WithTerminal Terminal as the guest's terminal.
func terminalConsole(t Terminal) *console {
	c := newConsole()
	c.fds = [3]bool{true, true, true}
	c.out, c.in, c.stopIn = t, t.Read, func() { t.Close() }
	if r, ok := t.(Resizer); ok {
		c.resizes = r.Resizes()
	}
	return c
}

// hostConsole serves the caller's host terminal files (tty[i] set for each
// stdio fd that is one) as the guest's terminal, taking the terminal over if
// take.
func hostConsole(tty [3]*os.File, take bool) (*console, error) {
	c := newConsole()
	var outFd int
	switch {
	case tty[1] != nil:
		c.out, outFd = tty[1], hostFd(tty[1])
	case tty[2] != nil:
		c.out, outFd = tty[2], hostFd(tty[2])
	default:
		c.out, outFd = tty[0], hostFd(tty[0])
	}
	for i, f := range tty {
		c.fds[i] = f != nil
	}
	if t, err := unix.IoctlGetTermios(outFd, ioctlGetTermios); err == nil {
		c.seed = toLxTermios(t)
	}
	c.size = func() ([4]uint16, bool) {
		w, err := unix.IoctlGetWinsize(outFd, unix.TIOCGWINSZ)
		if err != nil {
			return [4]uint16{}, false
		}
		return [4]uint16{w.Row, w.Col, w.Xpixel, w.Ypixel}, true
	}
	if ws, ok := c.size(); ok {
		c.ws = ws
	}
	if !take {
		c.hostOut = true
		return c, nil
	}
	c.winch = make(chan os.Signal, 1)
	signal.Notify(c.winch, unix.SIGWINCH)
	// The keyboard is the terminal's, whichever fd it is open on readably (a
	// program reading stdin from a pipe still reads keys from /dev/tty). It
	// is read only while laboon is in the terminal's foreground: from the
	// background a read would stop it, and its keystrokes are the shell's.
	inFd := -1
	for _, f := range tty {
		if f == nil {
			continue
		}
		if fl, err := unix.FcntlInt(uintptr(hostFd(f)), unix.F_GETFL, 0); err == nil && fl&unix.O_ACCMODE != unix.O_WRONLY {
			inFd = hostFd(f)
			break
		}
	}
	if inFd < 0 || !hostForeground(inFd) {
		return c, nil
	}
	saved, err := unix.IoctlGetTermios(inFd, ioctlGetTermios)
	if err != nil {
		return c, nil
	}
	qp := make([]int, 2)
	if err := unix.Pipe(qp); err != nil {
		signal.Stop(c.winch)
		return nil, err
	}
	unix.CloseOnExec(qp[0])
	unix.CloseOnExec(qp[1])
	raw := *saved
	raw.Iflag &^= unix.IGNBRK | unix.BRKINT | unix.PARMRK | unix.ISTRIP | unix.INLCR | unix.IGNCR | unix.ICRNL | unix.IXON
	raw.Oflag &^= unix.OPOST
	raw.Lflag &^= unix.ECHO | unix.ECHONL | unix.ICANON | unix.ISIG | unix.IEXTEN
	raw.Cflag &^= unix.CSIZE | unix.PARENB
	raw.Cflag |= unix.CS8
	raw.Cc[unix.VMIN], raw.Cc[unix.VTIME] = 1, 0
	if err := unix.IoctlSetTermios(inFd, ioctlSetTermiosW, &raw); err != nil {
		unix.Close(qp[0])
		unix.Close(qp[1])
		return c, nil
	}
	c.restore = func() {
		if hostForeground(inFd) {
			unix.IoctlSetTermios(inFd, ioctlSetTermiosW, saved)
		}
		unix.Close(qp[0])
		unix.Close(qp[1])
	}
	c.in = func(b []byte) (int, error) {
		for {
			fds := []unix.PollFd{{Fd: int32(inFd), Events: unix.POLLIN}, {Fd: int32(qp[0]), Events: unix.POLLIN}}
			if _, err := unix.Poll(fds, -1); err != nil {
				if err == unix.EINTR {
					continue
				}
				return 0, err
			}
			if fds[1].Revents != 0 {
				return 0, io.EOF
			}
			if fds[0].Revents == 0 {
				continue
			}
			n, err := unix.Read(inFd, b)
			if err == unix.EINTR || err == unix.EAGAIN {
				continue
			}
			if err != nil {
				return 0, err
			}
			if n == 0 {
				return 0, io.EOF
			}
			return n, nil
		}
	}
	c.stopIn = func() { unix.Write(qp[1], []byte{0}) }
	return c, nil
}

// hostForeground reports whether this process may use the terminal at fd as
// its foreground: its group is the terminal's foreground group, or the
// terminal is not this process's controlling terminal, so job control does
// not stand between them.
func hostForeground(fd int) bool {
	fg, err := unix.IoctlGetInt(fd, unix.TIOCGPGRP)
	if err == unix.ENOTTY {
		return true
	}
	return err == nil && fg == unix.Getpgrp()
}

// attachConsole makes the guest stdio fds of pid 1 that are the run's
// terminal one supervisor terminal, controlled by session 1 with group 1 in
// the foreground.
func (fs *dfs) attachConsole(g *dguest, c *console) {
	if c == nil {
		return
	}
	h, e := newTTYHub()
	if e != 0 {
		return
	}
	d := fs.term.newDev(fs, h, -1)
	d.mu.Lock()
	d.con = c
	d.sid, d.pgrp = 1, 1
	d.slaves, d.slaveSeen = 1, true
	if c.seed != nil {
		d.ld.setTermios(*c.seed)
	}
	d.ld.ws = c.ws
	d.touch()
	d.mu.Unlock()
	f, e := d.sideFile(false, d.name())
	if e != 0 {
		return
	}
	df := &dfile{f: f, gp: d.name(), stub: -1, tty: true, pty: &ptmx{dev: d}}
	df.fx.oflags, df.fx.hasFlags = lxORdwr, true
	for i, on := range c.fds {
		if on {
			if old := g.ft.fds[i]; old != nil {
				old.unref()
			}
			g.ft.installAt(i, df)
		}
	}
	go c.watchSize(d)
	if c.in != nil {
		c.pumping.Store(true)
		go c.pump(d)
	}
}

// watchSize applies the terminal's new window sizes; a change raises SIGWINCH
// in the foreground group.
func (c *console) watchSize(d *ttyDev) {
	for {
		select {
		case <-c.quit:
			return
		case <-c.winch:
			if ws, ok := c.size(); ok {
				d.setWinsize(ws)
			}
		case w, ok := <-c.resizes:
			if !ok {
				c.resizes = nil
				continue
			}
			d.mu.Lock()
			ws := d.ld.ws
			d.mu.Unlock()
			ws[0], ws[1] = w.Rows, w.Cols
			d.setWinsize(ws)
		}
	}
}

// pump moves typed bytes into the line discipline. The terminal going away
// while the run lasts is a hangup: the foreground group gets SIGHUP.
func (c *console) pump(d *ttyDev) {
	defer close(c.done)
	buf := make([]byte, 4096)
	for {
		n, err := c.in(buf)
		if n > 0 {
			c.input(d, buf[:n])
		}
		if err == nil {
			continue
		}
		if c.stopped.Load() {
			return
		}
		d.mu.Lock()
		fg := d.pgrp
		d.mu.Unlock()
		if fg > 0 {
			d.fs.signalPgrp(fg, sigHUP)
			d.fs.signalPgrp(fg, sigCONT)
		}
		return
	}
}

// input runs typed bytes through the line discipline, writes their echo and
// raises the signals they generate. Out of canonical mode, bytes beyond the
// room left wait for the guest to read, as a pty master's writer does.
func (c *console) input(d *ttyDev, in []byte) {
	for len(in) > 0 {
		d.mu.Lock()
		for !d.ld.canon() && d.ld.room() == 0 {
			ch := d.bus
			d.mu.Unlock()
			select {
			case <-ch:
			case <-c.quit:
				return
			}
			d.mu.Lock()
		}
		d.mu.Unlock()
		c.wmu.Lock()
		d.mu.Lock()
		n := len(in)
		if !d.ld.canon() {
			n = min(n, d.ld.room())
		}
		sigs := d.ld.receive(in[:n])
		in = in[n:]
		out := d.ld.takeOut(len(d.ld.out))
		fg := d.pgrp
		d.touch()
		d.mu.Unlock()
		c.writeOut(out)
		c.wmu.Unlock()
		for _, s := range sigs {
			d.fs.signalPgrp(fg, s)
		}
	}
}

// write is a guest write to the terminal: output processing, then out.
func (c *console) write(d *ttyDev, b []byte) lxErrno {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if c.hostOut {
		return c.writeOut(b)
	}
	d.mu.Lock()
	d.ld.output(b)
	out := d.ld.takeOut(len(d.ld.out))
	d.mu.Unlock()
	return c.writeOut(out)
}

// flush writes output held back by a stop (TCOOFF, ^S) once restarted.
func (c *console) flush(d *ttyDev) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	d.mu.Lock()
	out := d.ld.takeOut(len(d.ld.out))
	d.mu.Unlock()
	c.writeOut(out)
}

func (c *console) writeOut(b []byte) lxErrno {
	if len(b) == 0 {
		return 0
	}
	if _, err := c.out.Write(b); err != nil {
		if errors.Is(err, os.ErrClosed) {
			return lxEIO
		}
		return osErrno(err)
	}
	return 0
}

// close stops the input pump and the size watch and gives the caller's
// terminal back its settings. It runs once the guest is gone.
func (c *console) close() {
	c.closeOnce.Do(func() {
		c.stopped.Store(true)
		close(c.quit)
		if c.winch != nil {
			signal.Stop(c.winch)
		}
		if c.stopIn != nil {
			c.stopIn()
		}
		if c.pumping.Load() {
			<-c.done
		}
		if c.restore != nil {
			c.restore()
		}
	})
}
