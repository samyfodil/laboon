//go:build linux || darwin

package sandbox

import (
	"errors"
	"io"
	"os"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// stdio gives the guest files for its standard fds that the supervisor owns,
// so that it can close, dup and redirect them like any other (a shell's
// background job reopens fd 0 on /dev/null) and never acts on the caller's
// descriptors. A host terminal is the run's console (console_unix.go), a
// WithTerminal Terminal its own supervisor terminal (termcon.go). A regular file is
// the guest's open file, served by the supervisor on a duplicate of its own
// (inheritedFile), and the stub's fd is /dev/null. Other output is joined to
// its writer through a pipe and a copier; so is a stdin reader that is not a
// file, while a stdin file of any other kind is the guest's as it is. A
// missing reader, and a missing or io.Discard writer, is /dev/null: the stub
// reads and writes its own fd for those, so discarded output never reaches
// the supervisor.
type stdio struct {
	files [3]*os.File // the stub's
	reg   [3]*os.File // the caller's regular files
	own   []*os.File  // ours to close once the guest is gone
	pumps []pump      // the output copiers
	wg    sync.WaitGroup
	feed  *stdinFeed // the copier of a stdin reader that is not a file
	con   *console   // the host terminal among the stdio, if any
	term  *termConsole
}

// pump copies the guest's output from r, a pipe's read end, to w. A caller's
// file is written through dup, our own descriptor for it: a write to a gone
// reader on the caller's fd 1 or 2 would end this process with SIGPIPE.
type pump struct {
	r   *os.File
	w   io.Writer
	dup *os.File
}

// copy moves the guest's output until finish stops it. Output that can no
// longer be delivered closes the pipe, so the guest's next write raises
// SIGPIPE or fails with EPIPE, as a write to a pipe whose reader is gone.
func (p pump) copy() {
	_, err := io.Copy(p.w, p.r)
	if err != nil && !errors.Is(err, os.ErrDeadlineExceeded) {
		p.r.Close()
	}
}

func newStdio(cfg Config) (*stdio, error) {
	s := &stdio{}
	var tty [3]*os.File
	var conFds [3]bool // the stdio fds the terminal is
	if cfg.Terminal != nil {
		s.term = newTermConsole(cfg.Terminal)
		conFds = [3]bool{true, true, true}
	} else {
		found := false
		for i, v := range []any{cfg.Stdin, cfg.Stdout, cfg.Stderr} {
			if f, ok := v.(*os.File); ok && f != nil && hostIsTTY(f) {
				tty[i], found = f, true
			}
		}
		if found {
			c, err := hostConsole(tty, cfg.HostTerminal)
			if err != nil {
				return nil, err
			}
			s.con, conFds = c, c.fds
		}
	}
	null := func(fd int, flag int) error {
		f, err := os.OpenFile(os.DevNull, flag, 0)
		if err != nil {
			return err
		}
		s.files[fd] = f
		s.own = append(s.own, f)
		return nil
	}
	if cfg.Terminal != nil {
		cfg.Stdin, cfg.Stdout, cfg.Stderr = nil, nil, nil
	}
	switch r := cfg.Stdin.(type) {
	case *os.File:
		if isRegular(r) {
			s.reg[0] = r
		} else {
			s.files[0] = r
		}
	case nil:
	default:
		pr, pw, err := os.Pipe()
		if err != nil {
			return nil, err
		}
		s.feed = newStdinFeed(r, pr, pw)
		s.files[0] = pr
		s.own = append(s.own, pr)
	}
	if s.files[0] == nil && s.feed == nil || conFds[0] {
		s.files[0] = nil
		if err := null(0, os.O_RDONLY); err != nil {
			s.finish()
			return nil, err
		}
	}
	for i, w := range []io.Writer{cfg.Stdout, cfg.Stderr} {
		fd := i + 1
		if discarded(w) || conFds[fd] {
			if err := null(fd, os.O_WRONLY); err != nil {
				s.finish()
				return nil, err
			}
			continue
		}
		if f, ok := w.(*os.File); ok && isRegular(f) {
			s.reg[fd] = f
			if err := null(fd, os.O_WRONLY); err != nil {
				s.finish()
				return nil, err
			}
			continue
		}
		if fd == 2 && sameOutput(cfg.Stdout, cfg.Stderr) && !conFds[1] {
			// One pipe keeps the order of the two streams.
			s.files[2] = s.files[1]
			continue
		}
		p := pump{w: w}
		if f, ok := w.(*os.File); ok {
			nfd, err := unix.Dup(hostFd(f))
			if err != nil {
				s.finish()
				return nil, err
			}
			unix.CloseOnExec(nfd)
			p.dup = os.NewFile(uintptr(nfd), f.Name())
			p.w = p.dup
		}
		pr, pw, err := os.Pipe()
		if err != nil {
			if p.dup != nil {
				p.dup.Close()
			}
			s.finish()
			return nil, err
		}
		p.r = pr
		s.files[fd] = pw
		s.own = append(s.own, pw)
		s.pumps = append(s.pumps, p)
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			p.copy()
		}()
	}
	return s, nil
}

func (c *console) has(fd int) bool { return c != nil && c.fds[fd] }

func isRegular(f *os.File) bool {
	if f == nil {
		return false
	}
	fi, err := f.Stat()
	return err == nil && fi.Mode().IsRegular()
}

// sameOutput reports whether a and b are one writer, or files open on one
// host pipe or file (a caller's 2>&1), whose order one pipe keeps.
func sameOutput(a, b io.Writer) bool {
	if sameWriter(a, b) {
		return true
	}
	fa, ok1 := a.(*os.File)
	fb, ok2 := b.(*os.File)
	if !ok1 || !ok2 || fa == nil || fb == nil {
		return false
	}
	var x, y unix.Stat_t
	if unix.Fstat(hostFd(fa), &x) != nil || unix.Fstat(hostFd(fb), &y) != nil {
		return false
	}
	return x.Dev == y.Dev && x.Ino == y.Ino
}

// finish closes our ends of the pipes and copies out the guest's output. It
// runs once the guest is gone, every stub and every serve loop with it, so no
// one writes to the pipes any more and what they hold is all the output
// there is.
func (s *stdio) finish() {
	s.stop()
	for _, p := range s.pumps {
		p.drain(-1)
		p.r.Close()
		if p.dup != nil {
			p.dup.Close()
		}
	}
}

// stop closes our ends of the pipes and stops the copiers: a write end
// someone still holds would keep them from seeing end of file.
func (s *stdio) stop() {
	if s.con != nil {
		s.con.close()
	}
	if s.term != nil {
		s.term.close()
	}
	if s.feed != nil {
		s.feed.stop()
	}
	for _, f := range s.own {
		f.Close()
	}
	for _, p := range s.pumps {
		p.r.SetReadDeadline(time.Now())
	}
	s.wg.Wait()
	for _, p := range s.pumps {
		p.r.SetReadDeadline(time.Time{})
	}
}

// drain copies what the stopped pipe holds to its writer: n bytes, or all
// of it for n < 0.
func (p pump) drain(n int) {
	rc, err := p.r.SyscallConn()
	if err != nil {
		return
	}
	buf := make([]byte, 32<<10)
	for n != 0 {
		m := 0
		rc.Read(func(fd uintptr) bool {
			if n > 0 && n < len(buf) {
				buf = buf[:n]
			}
			m, _ = unix.Read(int(fd), buf)
			return true
		})
		if m <= 0 {
			return
		}
		if n > 0 {
			n -= m
		}
		if _, err := p.w.Write(buf[:m]); err != nil {
			return
		}
	}
}
