//go:build linux

package sandbox

import (
	"os"

	"github.com/samyfodil/laboon/core"
)

// Code in shared memory needs no supervisor here: Linux runs shared memory
// as it is, its syscalls trapped (codereg.go).

// codeStop marks p's address space stopped before the host stops it, under
// its lock, which a host call another process makes into it holds: none is
// on its way when the stop lands, and none waits on the stop after.
func (sr *sigRun) codeStop(p *sigProc) { sr.markStopped(p, true) }

func (sr *sigRun) codeGo(p *sigProc, cont func()) {
	cont()
	sr.markStopped(p, false)
}

func (sr *sigRun) markStopped(p *sigProc, stopped bool) {
	sr.fs.mu.Lock()
	var m *memProc
	if dp := sr.fs.procs[p.tgid]; dp != nil && dp.g != nil {
		m = dp.g.mp
	}
	sr.fs.mu.Unlock()
	if m != nil {
		m.mu.Lock()
		m.stopped = stopped
		m.mu.Unlock()
	}
}

func (g *dguest) codeFile(fi os.FileInfo) {}

func (g *dguest) modified(d *dfile) {
	g.killPriv(d)
	g.notifyFd(d, inModify)
}

func (g *dguest) fileModified(core.File) {}

func (g *dguest) truncated(host hostObj, truncate func() error) error {
	return truncate()
}
