//go:build linux || windows

package sandbox

import (
	"io"
)

// execSrc is the program an execve runs: the file its walk found, opened
// through the Namespace, or the open file execveat(AT_EMPTY_PATH) names.
type execSrc struct {
	po progOpen
}

// release lets go of the open file s holds, if any.
func (s *execSrc) release() { s.po.release() }

// open is s's program file, which the caller takes over.
func (g *dguest) open(s *execSrc) (progOpen, lxErrno) {
	po := s.po
	s.po = progOpen{}
	if po.f == nil {
		return progOpen{}, lxENOENT
	}
	return po, 0
}

// execSource takes po over as the program an exec runs.
func (g *dguest) execSource(po progOpen) (execSrc, lxErrno) {
	return execSrc{po: po}, 0
}

func (g *dguest) execSrcHead(s execSrc) ([]byte, lxErrno) {
	b, err := io.ReadAll(io.NewSectionReader(s.po.f, 0, binprmBuf))
	if err != nil {
		return nil, osErrno(err)
	}
	return b, 0
}
