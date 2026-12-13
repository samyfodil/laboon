//go:build darwin

package sandbox

import (
	"bytes"
	"debug/elf"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"

	"golang.org/x/sys/unix"
)

// execSrc is a program or dynamic linker an exec loads, read through the File
// it was opened as. A host program reaches the stub as the run's clone of the
// host object its core.Mapper lends (the loader image, which the stub maps
// copy-on-write); a program with no host object reaches it as its bytes, sent
// over a pipe the stub reads into memory (imgLink), never as a host file.
type execSrc struct {
	po    progOpen
	fi    os.FileInfo
	clone string // the run's clone of its host object
	img   []byte // its bytes, when it has no host object
}

// release lets go of the open file s holds.
func (s *execSrc) release() { s.po.release() }

func (s *execSrc) ReadAt(p []byte, off int64) (int, error) {
	if s.img != nil {
		return bytes.NewReader(s.img).ReadAt(p, off)
	}
	return s.po.f.ReadAt(p, off)
}

func (s *execSrc) size() int64 { return s.fi.Size() }

func (s *execSrc) elf() (*elf.File, error) {
	return elf.NewFile(io.NewSectionReader(s, 0, s.size()))
}

// openExecSrc takes po over as an execSrc: a clone of its host object in dir
// when it has one APFS can clone (clone, when not nil, keeps one per file
// version), else its bytes.
func openExecSrc(dir string, po progOpen, clone func(fi os.FileInfo, mk func() (string, error)) (string, error)) (execSrc, error) {
	fi, err := po.f.Stat()
	if err != nil {
		po.release()
		return execSrc{}, err
	}
	s := execSrc{po: po, fi: fi}
	if !fi.Mode().IsRegular() {
		s.release()
		return execSrc{}, errNotRegular
	}
	mk := func() (string, error) { return cloneProg(dir, po) }
	switch {
	case !hostBacked(po.f):
	case clone == nil:
		s.clone, err = mk()
	default:
		s.clone, err = clone(fi, mk)
	}
	if err != nil {
		s.release()
		return execSrc{}, err
	}
	if s.clone == "" {
		s.img = make([]byte, fi.Size())
		if _, err := io.ReadFull(io.NewSectionReader(po.f, 0, fi.Size()), s.img); err != nil {
			s.release()
			return execSrc{}, err
		}
	}
	return s, nil
}

var errNotRegular = fmt.Errorf("not a regular file")

// cloneProg clones the host object po's File lends (core.Mapper) into dir and
// returns its path; "" when there is none or APFS cannot clone it.
func cloneProg(dir string, po progOpen) (string, error) {
	tmp, err := os.CreateTemp(dir, "lc-exec-*")
	if err != nil {
		return "", err
	}
	p := tmp.Name()
	tmp.Close()
	os.Remove(p)
	cloned := false
	ok, err := withMapObject(po.f, false, func(fd int) error {
		cloned = unix.Fclonefileat(fd, unix.AT_FDCWD, p, 0) == nil
		return nil
	})
	if !ok || err != nil || !cloned {
		return "", err
	}
	return p, nil
}

// head is the first bytes of s, for the #! check.
func (s *execSrc) head() ([]byte, error) {
	b := make([]byte, binprmBuf)
	n, err := s.ReadAt(b, 0)
	if err != nil && err != io.EOF {
		return nil, err
	}
	return b[:n], nil
}

// interp is s's PT_INTERP, "" for a static executable.
func (s *execSrc) interp() (string, error) {
	f, err := s.elf()
	if err != nil {
		return "", fmt.Errorf("laboon: read guest ELF: %w", err)
	}
	for _, p := range f.Progs {
		if p.Type != elf.PT_INTERP {
			continue
		}
		b := make([]byte, p.Filesz)
		if _, err := p.ReadAt(b, 0); err != nil {
			return "", fmt.Errorf("laboon: read PT_INTERP: %w", err)
		}
		return strings.TrimRight(string(b), "\x00"), nil
	}
	return "", nil
}

// stubImageFd is a spawned stub's first inherited image pipe: after its
// stdio, its fdlink end (3) and the lifeline (4).
const stubImageFd = 5

// imgLink hands one stub the images it loads: a clone by its path, else a
// pipe that carries the image's bytes, which the stub inherits at spawn (from
// fd base on) or is lent through its fdlink pairing mp. add names each image;
// commit sends what mp lends and starts the writers; done closes what the
// supervisor still holds of the pipes.
type imgLink struct {
	mp    *memProc
	base  int
	files []*os.File // inherited read ends, in fd order
	pipes []imgPipe
}

type imgPipe struct {
	id   uint64
	r, w *os.File
	img  []byte
}

// add returns what the stub is told to load s from: the clone's path,
// "fd:<fd>:<size>" or "fdlink:<id>:<size>" (hex); "" for no s.
func (l *imgLink) add(s *execSrc) (string, error) {
	if s == nil {
		return "", nil
	}
	if s.clone != "" {
		return s.clone, nil
	}
	r, w, err := os.Pipe()
	if err != nil {
		return "", err
	}
	p := imgPipe{r: r, w: w, img: s.img}
	var tok string
	if l.mp != nil {
		p.id = stubFiles.fresh()
		tok = fmt.Sprintf("fdlink:%x:%x", p.id, len(s.img))
	} else {
		tok = fmt.Sprintf("fd:%x:%x", l.base+len(l.files), len(s.img))
		l.files = append(l.files, r)
	}
	l.pipes = append(l.pipes, p)
	return tok, nil
}

// commit lends mp the read ends and starts feeding every pipe.
func (l *imgLink) commit() error {
	if l.mp != nil {
		l.mp.mu.Lock()
		defer l.mp.mu.Unlock()
		for i := range l.pipes {
			p := &l.pipes[i]
			if err := l.mp.send(fdOpInstall, p.id, int(p.r.Fd())); err != nil {
				return err
			}
			p.r.Close()
			p.r = nil
		}
	}
	for i := range l.pipes {
		p := &l.pipes[i]
		go feedImage(p.w, p.img)
		p.w = nil
	}
	return nil
}

// feedImage writes img into the pipe w and closes it; a stub that is gone
// before it read it all ends the write with EPIPE.
func feedImage(w *os.File, img []byte) {
	w.Write(img)
	w.Close()
}

// done closes the supervisor's ends of the pipes it still holds: the read
// ends a started stub inherited, and both ends of what was never committed.
func (l *imgLink) done() {
	for _, p := range l.pipes {
		if p.r != nil {
			p.r.Close()
		}
		if p.w != nil {
			p.w.Close()
		}
	}
	l.pipes, l.files = nil, nil
}

// needsHvf reports whether the arm64 guest s must run in the VM: a non-PIE
// low-linked ET_EXEC, which the native (map-and-rewrite) stub cannot load, or
// a PIE linked for 4 KiB pages. Any other PIE, or a high-linked ET_EXEC, loads
// the native way and returns false.
func needsHvf(s *execSrc) bool {
	f, err := s.elf()
	if err != nil {
		return false
	}
	if f.Machine == elf.EM_X86_64 {
		return false // the x86-64 stub maps and rewrites the guest; there is no HVF backend for it
	}
	for _, p := range f.Progs {
		if p.Type != elf.PT_LOAD {
			continue
		}
		if f.Type == elf.ET_EXEC && p.Vaddr < pageZeroSize {
			return true
		}
		if f.Type == elf.ET_DYN && (p.Vaddr-p.Off)%hostPage != 0 {
			return true
		}
	}
	return false
}

// errNoHvf is a run whose guest needsHvf on a host with neither Rosetta nor
// Hypervisor.framework, such as a virtual machine that does not nest it.
var errNoHvf = errors.New("the guest (a non-PIE or 4 KiB-page arm64 binary) needs Rosetta or Hypervisor.framework, and this host has neither")

// hvfAvailable reports whether this host offers Hypervisor.framework.
var hvfAvailable = sync.OnceValue(func() bool {
	v, err := unix.SysctlUint32("kern.hv_support")
	return err == nil && v != 0
})

// guestIsX64 reports whether the guest ELF s is x86-64 (so it runs in the
// x86-64 stub, under Rosetta on an arm64 host), rather than the native machine.
func guestIsX64(s *execSrc) (bool, error) {
	f, err := s.elf()
	if err != nil {
		return false, err
	}
	return f.Machine == elf.EM_X86_64, nil
}
