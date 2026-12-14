//go:build linux || darwin

package sandbox

import (
	"errors"
	"io"
	"os"
	"sync"
	"time"
)

// errExecTerminal refuses a terminal among an exec's standard streams.
var errExecTerminal = errors.New("laboon: exec: a terminal is not supported as an exec's stdio")

// execIO is an exec's standard streams: the run's kind (newStdio) without a
// host terminal, served by the supervisor alone, since no stub holds them, and
// detached rather than finished when the exec's process ends.
type execIO struct {
	s        *stdio
	mu       sync.Mutex
	ended    bool
	dropping sync.WaitGroup
}

func newExecIO(ec ExecConfig) (*execIO, error) {
	for _, v := range []any{ec.Stdin, ec.Stdout, ec.Stderr} {
		if f, ok := v.(*os.File); ok && f != nil && hostIsTTY(f) {
			return nil, errExecTerminal
		}
	}
	s, err := newStdio(Config{Stdin: ec.Stdin, Stdout: ec.Stdout, Stderr: ec.Stderr, Terminal: ec.Terminal})
	if err != nil {
		return nil, err
	}
	return &execIO{s: s}, nil
}

// terminal is the exec's Terminal, if it has one.
func (x *execIO) terminal() *termConsole { return x.s.term }

// files are new descriptions of the streams, for a child's fds 0-2: the
// supervisor's alone, which no stub holds.
func (x *execIO) files() [3]*dfile {
	var out [3]*dfile
	for fd, f := range x.s.files {
		d := inheritedFile(x.s.reg[fd])
		if d == nil {
			if d = stdioFile(f, fd); d != nil {
				d.stub = -1
			}
		}
		if d != nil && fd == 0 && x.s.feed != nil && f == x.s.feed.in {
			d.feed = x.s.feed
		}
		out[fd] = d
	}
	return out
}

// detach is finish for the streams of an exec whose process is gone, whose
// pipes what it left running may still hold and write: what they hold now,
// all that process wrote, is copied out, and what comes after is read and
// dropped until every writer is gone or the run ends (end).
func (x *execIO) detach() {
	s := x.s
	s.stop()
	for _, p := range s.pumps {
		if n, err := hostHeld(hostFd(p.r)); err == nil {
			p.drain(n)
		}
		if p.dup != nil {
			p.dup.Close()
		}
		x.mu.Lock()
		if x.ended {
			p.r.Close()
		} else {
			x.dropping.Add(1)
			go func() {
				defer x.dropping.Done()
				io.Copy(io.Discard, p.r)
				p.r.Close()
			}()
		}
		x.mu.Unlock()
	}
}

// wait waits for what detach left reading to end.
func (x *execIO) wait() { x.dropping.Wait() }

// end stops what detach left reading, now or once it is detached: the run is
// gone.
func (x *execIO) end() {
	x.mu.Lock()
	x.ended = true
	for _, p := range x.s.pumps {
		p.r.SetReadDeadline(time.Now())
	}
	x.mu.Unlock()
	x.dropping.Wait()
}

func (x *execIO) release() {}

func (x *execIO) finish() { x.s.finish() }
