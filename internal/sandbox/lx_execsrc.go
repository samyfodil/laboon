//go:build linux || windows

package sandbox

import (
	"io"
)

// execSrc is the program an execve runs: a guest path opened through the
// Namespace when it loads, or the open file execveat(AT_EMPTY_PATH) names.
type execSrc struct {
	gp string
	po progOpen
}

// release lets go of the open file s holds, if any.
func (s *execSrc) release() { s.po.release() }

// open is s's program file: the one s holds, which the caller takes over, or
// the file at its path.
func (g *dguest) open(s *execSrc) (progOpen, lxErrno) {
	if s.po.f != nil {
		po := s.po
		s.po = progOpen{}
		return po, 0
	}
	rp, e := g.resolve(s.gp, true)
	if e != 0 {
		return progOpen{}, e
	}
	return g.openProg(rp)
}

func (g *dguest) execSource(gp string, po progOpen) (execSrc, lxErrno) {
	if po.f != nil {
		return execSrc{po: po}, 0
	}
	fi, e := g.lstatGuest(gp)
	if e != 0 {
		return execSrc{}, e
	}
	if !fi.Mode().IsRegular() {
		return execSrc{}, lxEACCES
	}
	return execSrc{gp: gp}, 0
}

func (g *dguest) execSrcHead(s execSrc) ([]byte, lxErrno) {
	f := s.po.f
	if f == nil {
		po, e := g.open(&s)
		if e != 0 {
			return nil, e
		}
		defer po.release()
		f = po.f
	}
	b, err := io.ReadAll(io.NewSectionReader(f, 0, binprmBuf))
	if err != nil {
		return nil, osErrno(err)
	}
	return b, 0
}
