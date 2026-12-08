//go:build darwin

package sandbox

import (
	"os"
	"sync"

	"golang.org/x/sys/unix"
)

// A guest pipe on darwin is the supervisor's, as on windows: a host pipe has
// no capacity the guest can set (F_SETPIPE_SZ), and its atomicity and
// readiness follow Darwin's buffer sizing, not Linux's. ringPipe holds the
// bytes, and its wait queue signals its readiness (ringPoll). A read end's
// description is a dup of a host pipe's read end, a write end's of another's
// write end, which give the ends their host descriptors; both ends are the
// pipe's one pipefs inode (pipeStat). A FIFO's ring has no host pipe: its
// ends are the FIFO node's own host descriptors (fifo_darwin.go).
type ringPipe struct {
	mu               sync.Mutex
	bus              chan struct{}
	buf              []byte
	head, used       int
	readers, writers int
	wgen             uint64 // write ends ever opened, as Linux's w_counter
	inR, inW         *os.File
	outR, outW       *os.File
	rq, wq           waitQueue // the read ends' pollers, the write ends'
}

func newRing(readers, writers int) *ringPipe {
	return &ringPipe{bus: make(chan struct{}), buf: make([]byte, lxPipeDefSize), readers: readers, writers: writers}
}

func (g *dguest) pipeFiles() (*os.File, *os.File, pipeIO, error) {
	p := newRing(1, 1)
	var err error
	if p.inR, p.inW, err = os.Pipe(); err == nil {
		p.outR, p.outW, err = os.Pipe()
	}
	if err != nil {
		p.free()
		return nil, nil, nil, err
	}
	r, e := p.file(lxORdonly)
	if e != 0 {
		p.free()
		return nil, nil, nil, lxErr(e)
	}
	w, e := p.file(lxOWronly)
	if e != 0 {
		r.Close()
		p.free()
		return nil, nil, nil, lxErr(e)
	}
	return r, w, p, nil
}

func (g *dguest) pollNote() pollNote { return pollNote{} }

// file is the host file behind a new description of the pipe opened mode.
func (p *ringPipe) file(mode int64) (*os.File, lxErrno) {
	if p.inR == nil {
		return nil, 0 // a FIFO's: the description's own host end is its identity
	}
	src := p.inR
	if mode == lxOWronly {
		src = p.outW
	}
	fd, err := unix.Dup(hostFd(src))
	if err != nil {
		return nil, osErrno(err)
	}
	unix.CloseOnExec(fd)
	return os.NewFile(uintptr(fd), "pipe:"), 0
}

func (p *ringPipe) free() {
	for _, f := range []*os.File{p.inR, p.inW, p.outR, p.outW} {
		if f != nil {
			f.Close()
		}
	}
}

// touch wakes the waiters blocked in a read or write, and those polling the
// read ends (rd: bytes came in) or the write ends (wr: room was made), as
// Linux's rd_wait and wr_wait. Called with p.mu held.
func (p *ringPipe) touch(rd, wr bool) {
	close(p.bus)
	p.bus = make(chan struct{})
	switch {
	case rd && wr:
		p.rq.wakeAll(^uint16(0))
		p.wq.wakeAll(^uint16(0))
	case rd:
		p.rq.wakeAll(lxPollIn | lxPollRdnorm)
	case wr:
		p.wq.wakeAll(lxPollOut | lxPollWrnorm)
	}
}

func (p *ringPipe) wait(g *dguest) lxErrno {
	return g.waitOn(&p.mu, p.bus, 0)
}

func (p *ringPipe) open(mode int64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.openLocked(mode)
}

func (p *ringPipe) openLocked(mode int64) {
	if mode != lxOWronly {
		p.readers++
	}
	if mode != lxORdonly {
		p.writers++
		p.wgen++
	}
	p.touch(true, true)
}

func (p *ringPipe) close(mode int64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.closeLocked(mode)
}

// closeLocked drops an end. The last end of all frees the pipe: a FIFO's
// next opener finds it empty, as Linux frees a FIFO's pipe with its last end.
func (p *ringPipe) closeLocked(mode int64) {
	if mode != lxOWronly {
		p.readers--
	}
	if mode != lxORdonly {
		p.writers--
	}
	if p.readers == 0 && p.writers == 0 {
		p.head, p.used = 0, 0
		p.free()
		return
	}
	p.touch(true, true)
}

func (p *ringPipe) resize(size int32) lxErrno {
	p.mu.Lock()
	defer p.mu.Unlock()
	if int(size) < p.used {
		return lxEBUSY
	}
	b := make([]byte, size)
	k := copy(b, p.buf[p.head:min(p.head+p.used, len(p.buf))])
	copy(b[k:], p.buf[:p.used-k])
	p.buf, p.head = b, 0
	p.touch(true, true)
	return 0
}

func (p *ringPipe) read(g *dguest, d *dfile, b []byte, nb, whole bool) (int, error) {
	if !holdPipe(d) {
		return 0, lxErr(lxEBADF)
	}
	defer d.unref()
	if d.fx.oflags&lxOAccmod == lxOWronly {
		return 0, lxErr(lxEBADF)
	}
	if len(b) == 0 && !whole {
		return 0, nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for p.used == 0 {
		if p.writers == 0 {
			return 0, nil
		}
		if nb {
			return 0, lxErr(lxEAGAIN)
		}
		if readParkHook != nil {
			readParkHook(g)
		}
		if e := p.wait(g); e != 0 {
			return 0, pipeWaitError(e)
		}
	}
	if whole && p.used > len(b) {
		return 0, errFaultRead
	}
	take := min(len(b), p.used)
	k := copy(b[:take], p.buf[p.head:min(p.head+take, len(p.buf))])
	copy(b[k:take], p.buf[:take-k])
	p.head = (p.head + take) % len(p.buf)
	p.used -= take
	p.touch(false, true)
	return take, nil
}

// write takes all of b or, past PIPE_BUF, what fits, as Linux does; a write
// of PIPE_BUF or less waits for room for all of it.
func (p *ringPipe) write(g *dguest, d *dfile, b []byte, nb bool) (int, error) {
	if !holdPipe(d) {
		return 0, lxErr(lxEBADF)
	}
	defer d.unref()
	if d.fx.oflags&lxOAccmod == lxORdonly {
		return 0, lxErr(lxEBADF)
	}
	if len(b) == 0 {
		return 0, nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for {
		if p.readers == 0 {
			return 0, lxErr(lxEPIPE)
		}
		room := len(p.buf) - p.used
		if room >= len(b) || len(b) > lxPipeBuf && room > 0 {
			take := min(room, len(b))
			tail := (p.head + p.used) % len(p.buf)
			k := copy(p.buf[tail:], b[:take])
			copy(p.buf, b[k:take])
			p.used += take
			p.touch(true, false)
			return take, nil
		}
		if nb {
			return 0, lxErr(lxEAGAIN)
		}
		if e := p.wait(g); e != 0 {
			return 0, pipeWaitError(e)
		}
	}
}

// poll is the mask of an end opened mode. seen is a FIFO read end's writer
// generation at a non-blocking open that found no writer, plus one: its
// hangup waits for a writer to come, as Linux's f_version.
func (p *ringPipe) poll(mode int64, seen uint64) uint16 {
	p.mu.Lock()
	defer p.mu.Unlock()
	var m uint16
	if mode != lxOWronly {
		if p.used > 0 {
			m |= pollInSet
		}
		if p.writers == 0 && seen != p.wgen+1 {
			m |= lxPollHup
		}
	}
	if mode != lxORdonly {
		if p.used < len(p.buf) || p.readers == 0 {
			m |= pollOutSet
		}
		if p.readers == 0 {
			m |= lxPollErr
		}
	}
	return m
}

func ringOf(d *dfile) (*ringPipe, bool) {
	if d.pipe == nil {
		return nil, false
	}
	p, ok := d.pipe.io.(*ringPipe)
	return p, ok
}

// ringPoll is a supervisor pipe end's poll mask, with w queued for the
// pipe's next change.
func ringPoll(d *dfile, w *waiter) (uint16, bool) {
	p, ok := ringOf(d)
	if !ok {
		return 0, false
	}
	mode := d.fx.oflags & lxOAccmod
	if mode != lxOWronly {
		queue(&p.rq, w)
	}
	if mode != lxORdonly {
		queue(&p.wq, w)
	}
	return p.poll(mode, d.fx.pipeSeen.Load()), true
}

// ringQueued is what a supervisor pipe holds (FIONREAD).
func ringQueued(d *dfile) (int, bool) {
	p, ok := ringOf(d)
	if !ok {
		return 0, false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.used, true
}

func (p *ringPipe) room() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.buf) - p.used
}

// peek copies the bytes at the pipe's head without taking them.
func (p *ringPipe) peek(b []byte) (int, lxErrno) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.used == 0 {
		if p.writers == 0 {
			return 0, 0
		}
		return 0, lxEAGAIN
	}
	take := min(len(b), p.used)
	k := copy(b[:take], p.buf[p.head:min(p.head+take, len(p.buf))])
	copy(b[k:take], p.buf[:take-k])
	return take, 0
}

// hostPipeHead: a host pipe here cannot be read without taking its bytes.
func hostPipeHead(*dfile, []byte) (int, lxErrno, bool) { return 0, 0, false }

// hostPipeRoom: a host pipe here does not tell its free space.
func hostPipeRoom(*dfile) (int, bool) { return 0, false }

// hostTee: a host pipe here cannot be read without taking its bytes.
func hostTee(*dfile, *dfile, int) (int, lxErrno) { return 0, lxEINVAL }
