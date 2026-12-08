//go:build darwin || linux || windows

package sandbox

import (
	"os"
	"sync/atomic"
	"time"

	"github.com/samyfodil/laboon/core"
)

var pipeInos atomic.Uint64

// newPipeObj is a new pipe over io.
func newPipeObj(io pipeIO) *pipeObj {
	return &pipeObj{io: io, ino: pipeInos.Add(1), born: time.Now().UnixNano()}
}

// newPipe is a new pipe over io that g's thread creates, and owns.
func (g *dguest) newPipe(io pipeIO) *pipeObj {
	po := newPipeObj(io)
	g.withCreds(func(c *creds) int64 {
		po.uid, po.gid = c.fsuid, c.fsgid
		return 0
	})
	return po
}

// pipeVector makes a vector one operation, rather than waiting separately on
// its elements. In particular a <= PIPE_BUF writev is indivisible.
func (g *dguest) pipeVector(d *dfile, v [][2]uint64, write bool) int64 {
	if d.fx.opath {
		return sErr(lxEBADF)
	}
	want := iovTotal(v)
	buf := make([]byte, min(want, ioChunk))
	if write {
		var e lxErrno
		buf, e = g.gather(v, 0, len(buf))
		if e != 0 {
			return sErr(e)
		}
	}
	var n int
	var err error
	if write {
		n, err = d.pipe.io.write(g, d, buf, d.nonblock.Load())
	} else {
		// Where the guest's buffer stops being writable, Linux's copy takes
		// the pipe's next chunk whole or not at all: here, what it holds.
		whole := false
		if p := g.writableVecPrefix(v, len(buf)); p < len(buf) {
			buf, whole = buf[:p], true
		}
		n, err = d.pipe.io.read(g, d, buf, d.nonblock.Load(), whole)
	}
	if n == 0 && err != nil {
		if err == errSigIntr {
			return restartSys
		}
		return sErr(osErrno(err))
	}
	if !write {
		if e := g.scatter(v, 0, buf[:n]); e != 0 {
			return sErr(e)
		}
	}
	return int64(n)
}

func pipeWaitError(e lxErrno) error {
	if e == errRestart || e == lxEINTR {
		return errSigIntr
	}
	return lxErr(e)
}

// readParkHook, when set, sees thread g's blocking read of a pipe, a FIFO, a
// socket or a host stream find nothing to read, before it waits.
var readParkHook func(g *dguest)

// pipeIOFile is the host file behind a new description of a supervisor pipe,
// opened acc through d (a reopen of /proc/<pid>/fd/<n>): the pipe's own, else
// a duplicate of d's.
func pipeIOFile(io pipeIO, d *dfile, acc int64) (*os.File, lxErrno) {
	if f, ok := io.(interface {
		file(int64) (*os.File, lxErrno)
	}); ok {
		if hf, e := f.file(acc); hf != nil || e != 0 {
			return hf, e
		}
	}
	if d.f == nil {
		return nil, 0
	}
	return dupFile(d.f)
}

// holdPipe pins an open description for an in-flight syscall. A concurrent
// close must not announce EOF/EPIPE until its last active I/O also finishes.
func holdPipe(d *dfile) bool {
	for {
		r := d.refs.Load()
		if r <= 0 {
			return false
		}
		if d.refs.CompareAndSwap(r, r+1) {
			return true
		}
	}
}

func (pipeOps) isPipe(*dfile) bool { return true }

func (pipeOps) setPipeSize(d *dfile, n int64) lxErrno {
	if d.pipe != nil && d.pipe.io != nil {
		d.pipe.mu.Lock()
		defer d.pipe.mu.Unlock()
		return d.pipe.io.resize(int32(n))
	}
	return setHostPipeSize(hostFd(d.f), int(n))
}

// reopen of a pipe end opens the pipe anew with the access asked for, as
// Linux's fifo_open on the pipe's inode; a FIFO's is its host descriptor's.
func (pipeOps) reopen(g *dguest, d *dfile, flags int64) (*dfile, lxErrno) {
	p := d.pipe
	if p == nil {
		return g.reopenHost(d, flags)
	}
	acc := flags & lxOAccmod
	if p.io != nil {
		// A FIFO's new description is of the same guest object: it keeps its
		// node and a handle of its own on it.
		nd := &dfile{gp: d.gp, stub: -1, pipe: p, sn: d.sn, nfs: d.nfs, spec: d.spec}
		if h := d.metaFile(); h != nil && d.sn != nil {
			var nf core.File
			var err error
			if du, ok := h.(interface{ Dup() (core.File, error) }); ok {
				nf, err = du.Dup()
			} else {
				nf, err = d.sn.Open(os.O_RDONLY)
			}
			if err != nil {
				return nil, osErrno(err)
			}
			nd.hf = nf
		}
		f, e := pipeIOFile(p.io, d, acc)
		if e != 0 {
			if nd.hf != nil {
				nd.hf.Close()
			}
			return nil, e
		}
		p.io.open(acc)
		nd.f = f
		nd.fx.oflags, nd.fx.hasFlags = acc, true
		return nd, 0
	}
	w, src := 0, d
	switch acc {
	case lxORdonly:
		src = p.end(0)
	case lxOWronly:
		w, src = 1, p.end(1)
	}
	if src == nil {
		return nil, lxENXIO
	}
	f, e := dupFile(src.f)
	if e != 0 {
		return nil, lxENXIO
	}
	nd := &dfile{f: f, gp: "pipe:", stub: -1, pipe: p}
	if acc != lxORdwr {
		p.keep(w, nd)
	}
	return nd, 0
}
