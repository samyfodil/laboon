//go:build windows

package sandbox

import (
	"os"
	"time"
)

// bufferPipe belongs to the supervisor, including across fork/exec and
// SCM_RIGHTS. n.mu protects the ring and endpoint counts; its blocked reads
// and writes wait on the run's bus, its pollers on q, as Linux's rd_wait and
// wr_wait. No guest ever receives the placeholder NUL handles.
type bufferPipe struct {
	n                *dnet
	buf              []byte
	head, used       int
	readers, writers int
	wgen             uint64       // write ends ever opened, so a FIFO's read open that raced a writer is not stranded
	q                [2]waitQueue // the read ends' pollers, the write ends'
}

func (g *dguest) pipeFiles() (*os.File, *os.File, pipeIO, error) {
	p := &bufferPipe{n: g.netState(), buf: make([]byte, lxPipeDefSize), readers: 1, writers: 1}
	return nil, nil, p, nil
}

// touch wakes the pipe's blocked calls and the pollers of its read ends
// (end 0) or write ends (end 1) with key. Called under n.mu.
func (p *bufferPipe) touch(end int, key uint16) {
	p.n.notify()
	p.q[end].wakeAll(key)
}

func (p *bufferPipe) open(mode int64) {
	p.n.mu.Lock()
	defer p.n.mu.Unlock()
	if mode != lxOWronly {
		p.readers++
		p.touch(1, ^uint16(0))
	}
	if mode != lxORdonly {
		p.writers++
		p.wgen++
		p.touch(0, ^uint16(0))
	}
}

func (p *bufferPipe) close(mode int64) {
	p.n.mu.Lock()
	defer p.n.mu.Unlock()
	if mode != lxOWronly {
		p.readers--
		if p.readers == 0 {
			p.touch(1, ^uint16(0))
		}
	}
	if mode != lxORdonly {
		p.writers--
		if p.writers == 0 {
			p.touch(0, ^uint16(0))
		}
	}
}

func (p *bufferPipe) resize(size int32) lxErrno {
	p.n.mu.Lock()
	defer p.n.mu.Unlock()
	if int(size) < p.used {
		return lxEBUSY
	}
	b := make([]byte, size)
	k := copy(b, p.buf[p.head:min(p.head+p.used, len(p.buf))])
	copy(b[k:], p.buf[:p.used-k])
	p.buf, p.head = b, 0
	p.touch(1, lxPollOut|lxPollWrnorm)
	return 0
}

func (p *bufferPipe) read(g *dguest, d *dfile, b []byte, nb, whole bool) (int, error) {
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
	p.n.mu.Lock()
	defer p.n.mu.Unlock()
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
		if e := g.wait(p.n, time.Time{}); e != 0 {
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
	p.touch(1, lxPollOut|lxPollWrnorm)
	return take, nil
}

func (p *bufferPipe) write(g *dguest, d *dfile, b []byte, nb bool) (int, error) {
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
	p.n.mu.Lock()
	defer p.n.mu.Unlock()
	for {
		if p.readers == 0 {
			return 0, lxErr(lxEPIPE) // stub raises SIGPIPE
		}
		room := len(p.buf) - p.used
		if room >= len(b) || len(b) > 4096 && room > 0 {
			take := min(room, len(b))
			tail := (p.head + p.used) % len(p.buf)
			k := copy(p.buf[tail:], b[:take])
			copy(p.buf, b[k:take])
			p.used += take
			p.touch(0, lxPollIn|lxPollRdnorm)
			return take, nil // large writes may be partial; never restart these bytes
		}
		if nb {
			return 0, lxErr(lxEAGAIN)
		}
		if e := g.wait(p.n, time.Time{}); e != 0 {
			return 0, pipeWaitError(e)
		}
	}
}

// poll is the readiness of an end opened with mode, with w queued on that
// end's waiters.
func (p *bufferPipe) poll(mode int64, w *waiter) uint16 {
	p.n.mu.Lock()
	defer p.n.mu.Unlock()
	var m uint16
	if mode != lxOWronly {
		queue(&p.q[0], w)
		if p.used > 0 {
			m |= pollInSet
		}
		if p.writers == 0 {
			m |= lxPollHup
		}
	}
	if mode != lxORdonly {
		queue(&p.q[1], w)
		if p.used < len(p.buf) || p.readers == 0 {
			m |= pollOutSet
		}
		if p.readers == 0 {
			m |= lxPollErr
		}
	}
	return m
}

func (g *dguest) pollNote() pollNote {
	n := g.netState()
	return pollNote{notify: func() { n.mu.Lock(); n.notify(); n.mu.Unlock() }}
}

func (p *bufferPipe) room() int {
	p.n.mu.Lock()
	defer p.n.mu.Unlock()
	return len(p.buf) - p.used
}

// peek copies the bytes at the pipe's head without taking them.
func (p *bufferPipe) peek(b []byte) (int, lxErrno) {
	p.n.mu.Lock()
	defer p.n.mu.Unlock()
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
