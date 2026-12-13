package sandbox

import "sync"

// A Terminal, passed with WithTerminal for a run or an exec, is the far side
// of a supervisor terminal of its own: what the guest writes there, after the
// line discipline's output processing, is written to the Terminal, and what
// the Terminal reads is typed input, its ^C, ^Z and ^\ signals to the
// foreground group. The Terminal ending its input is a hangup: the
// foreground group gets SIGHUP and SIGCONT. The terminal is hung up, and the
// Terminal closed, once its program is done (close).
type termConsole struct {
	t       Terminal
	resizes <-chan WinSize
	hangup  func() // after the hangup's signals (nil: nothing more)
	d       *ttyDev

	wmu       sync.Mutex // orders echo and output
	quit      chan struct{}
	done      chan struct{} // the input pump is gone
	closeOnce sync.Once
	stopped   bool // closeOnce ran: the pump's read failing is no hangup (wmu)
}

func newTermConsole(t Terminal) *termConsole {
	c := &termConsole{t: t, quit: make(chan struct{}), done: make(chan struct{})}
	if r, ok := t.(Resizer); ok {
		c.resizes = r.Resizes()
	}
	return c
}

// attach makes fds 0-2 of ft one new terminal of g's run, the controlling
// terminal of session sid with group sid in the foreground, and starts serving
// it.
func (c *termConsole) attach(g *dguest, ft *ftable, sid int) {
	d := g.dfs.term.baseInst().newDev(g.dfs, g.ttyHub(), -1)
	d.mu.Lock()
	d.con = c
	d.sid, d.pgrp = sid, sid
	d.slaves, d.slaveSeen = 1, true
	c.d = d
	d.touch()
	d.mu.Unlock()
	df := &dfile{gp: d.name(), stub: -1, pty: &ptmx{dev: d}}
	df.fx.oflags, df.fx.hasFlags = lxORdwr, true
	for fd := range 3 {
		ft.mu.Lock()
		old := ft.fds[fd]
		ft.mu.Unlock()
		if old != nil {
			old.unref()
		}
		ft.installAt(fd, df)
	}
	go c.watchSize()
	go c.pump()
}

func (c *termConsole) watchSize() {
	for {
		select {
		case <-c.quit:
			return
		case w, ok := <-c.resizes:
			if !ok {
				c.resizes = nil
				continue
			}
			d := c.d
			d.mu.Lock()
			ws := d.ld.ws
			d.mu.Unlock()
			ws[0], ws[1] = w.Rows, w.Cols
			d.setWinsize(ws)
		}
	}
}

// pump moves typed bytes into the line discipline until the Terminal's input
// ends, a hangup unless the terminal is closing.
func (c *termConsole) pump() {
	defer close(c.done)
	buf := make([]byte, 4096)
	for {
		n, err := c.t.Read(buf)
		if n > 0 {
			c.input(buf[:n])
		}
		if err == nil {
			continue
		}
		c.wmu.Lock()
		stopped := c.stopped
		c.wmu.Unlock()
		if stopped {
			return
		}
		d := c.d
		d.mu.Lock()
		fg := d.pgrp
		d.mu.Unlock()
		if fg > 0 {
			d.fs.signalPgrp(fg, sigHUP)
			d.fs.signalPgrp(fg, sigCONT)
		}
		if c.hangup != nil {
			c.hangup()
		}
		return
	}
}

// input runs typed bytes through the line discipline, writes their echo and
// raises the signals they generate. Out of canonical mode, bytes beyond the
// room left wait for the guest to read, as a pty master's writer does.
func (c *termConsole) input(in []byte) {
	d := c.d
	for len(in) > 0 {
		d.mu.Lock()
		for !d.ld.canon() && d.ld.room() == 0 {
			ch := d.changed()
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

// write is a guest write to the terminal: output processing, then the
// Terminal.
func (c *termConsole) write(d *ttyDev, b []byte) lxErrno {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	d.mu.Lock()
	d.ld.output(b)
	out := d.ld.takeOut(len(d.ld.out))
	d.mu.Unlock()
	return c.writeOut(out)
}

// flush writes output held back by a stop (TCOOFF, ^S) once restarted.
func (c *termConsole) flush(d *ttyDev) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	d.mu.Lock()
	out := d.ld.takeOut(len(d.ld.out))
	d.mu.Unlock()
	c.writeOut(out)
}

// writeOut writes to the Terminal; c.wmu is held. A Terminal that fails a
// write is one hung up.
func (c *termConsole) writeOut(b []byte) lxErrno {
	if len(b) == 0 || c.stopped {
		return 0
	}
	if _, err := c.t.Write(b); err != nil {
		return lxEIO
	}
	return 0
}

// close hangs the terminal up, as its master closing would, closes the
// Terminal and waits for the input pump to end.
func (c *termConsole) close() {
	c.closeOnce.Do(func() {
		c.wmu.Lock()
		c.stopped = true
		c.wmu.Unlock()
		close(c.quit)
		c.t.Close()
		d := c.d
		if d == nil {
			return
		}
		<-c.done
		d.mu.Lock()
		d.con = nil
		d.hungup = true
		gone := d.masters == 0 && d.slaves == 0
		d.touch()
		d.mu.Unlock()
		if gone && d.inst.drop(d) {
			d.free()
		}
	})
}
