//go:build darwin || linux || windows

package sandbox

import "github.com/samyfodil/laboon/core"

// streamOps is what pipes and sockets share: no file offset (lseek, pread and
// pwrite fail with ESPIPE, as without FMODE_PREAD), no directory listing, no
// truncate, allocation or flush, and a stat and statfs of their own inode.
type streamOps struct{}

func (streamOps) pread(_ *dguest, _ *dfile, _ [][2]uint64, off int64) int64 {
	if off < 0 {
		return sErr(lxEINVAL)
	}
	return sErr(lxESPIPE)
}

func (streamOps) pwrite(_ *dguest, _ *dfile, _ [][2]uint64, off int64) int64 {
	if off < 0 {
		return sErr(lxEINVAL)
	}
	return sErr(lxESPIPE)
}

func (streamOps) seek(*dguest, *dfile, int64, int64) int64             { return sErr(lxESPIPE) }
func (streamOps) getdents(*dguest, *dfile, uint64, int64) int64        { return sErr(lxENOTDIR) }
func (streamOps) truncate(*dguest, *dfile, int64) int64                { return sErr(lxEINVAL) }
func (streamOps) fallocate(*dguest, *dfile, int64, int64, int64) int64 { return sErr(lxESPIPE) }
func (streamOps) fsync(*dguest, *dfile, bool) int64                    { return sErr(lxEINVAL) }
func (streamOps) setFlags(*dguest, *dfile, int64)                      {}
func (streamOps) poll(*dguest, *dfile, *waiter) (uint16, pollKind)     { return 0, pollHost }
func (streamOps) stat(g *dguest, d *dfile) (lxStat, lxErrno)           { return g.hostKindStat(d) }
func (streamOps) statfs(g *dguest, d *dfile) (core.StatFS, error)      { return g.statfsOf(d) }

func (streamOps) setattr(g *dguest, d *dfile, u core.AttrUpdate) lxErrno {
	return g.handleSetAttr(d, u)
}

func (streamOps) ioctl(g *dguest, d *dfile, req, arg uint64) int64 {
	if r, ok := g.sockIoctl(d, req, arg); ok {
		return r
	}
	return g.ttyIoctl(d, req, arg)
}

// pipeOps is an anonymous pipe's end or a FIFO's: a host pipe, or the
// supervisor's own buffer (pipe.io) where the host's cannot carry Linux's
// semantics. A vector is one pipe operation, so a writev of at most PIPE_BUF
// is indivisible and a readv fills from one read.
type pipeOps struct{ streamOps }

func (pipeOps) read(g *dguest, d *dfile, v [][2]uint64, _ int64) int64 {
	if badLen(v) {
		return sErr(lxEINVAL)
	}
	if d.pipe != nil && d.pipe.io != nil {
		return g.pipeVector(d, v, false)
	}
	return g.readHost(d, v, min(iovTotal(v), ioChunk))
}

func (pipeOps) write(g *dguest, d *dfile, v [][2]uint64) int64 {
	if badLen(v) {
		return sErr(lxEINVAL)
	}
	if d.pipe != nil && d.pipe.io != nil {
		return g.pipeVector(d, v, true)
	}
	return g.writeHost(d, v, int64(iovTotal(v)))
}

// stat is a FIFO end's node, through the handle its open took, else the
// pipe's own inode.
func (pipeOps) stat(g *dguest, d *dfile) (lxStat, lxErrno) {
	h := d.metaFile()
	if h == nil {
		return g.hostKindStat(d)
	}
	info, err := h.Stat()
	if err != nil {
		return lxStat{}, osErrno(err)
	}
	id := info.ID()
	if d.sn != nil {
		id = d.sn.ID()
	}
	st := nodeStat(info.Attr(), id)
	if p := d.perm().Load(); p&permSet != 0 {
		st.mode = st.mode&^0o7777 | p&0o7777
	}
	return st, 0
}

// release closes the end, so its peer sees end of file or EPIPE once no
// other description holds it, and drops the FIFO's open count.
func (pipeOps) release(d *dfile) {
	if d.pipe != nil && d.pipe.io != nil {
		d.pipe.io.close(d.fx.oflags & lxOAccmod)
	}
	if d.fifo != nil {
		d.fifo.drop(d.fx.oflags & lxOAccmod)
	}
	d.releaseAll()
}

// sockOps is a socket of any family: read and write are recv and send with no
// flags, a vector one datagram.
type sockOps struct{ streamOps }

func (sockOps) read(g *dguest, d *dfile, v [][2]uint64, _ int64) int64 {
	if badLen(v) {
		return sErr(lxEINVAL)
	}
	return g.sockRead(d, v)
}

func (sockOps) write(g *dguest, d *dfile, v [][2]uint64) int64 {
	if badLen(v) {
		return sErr(lxEINVAL)
	}
	return g.sockWrite(d, v)
}

func (sockOps) release(d *dfile) { d.releaseAll() }

// hostKindStat is fstat of an object with no filesystem node of its own
// behind the description: its host object's identity, with the mode fchmod
// gave it where the host keeps none.
func (g *dguest) hostKindStat(d *dfile) (lxStat, lxErrno) {
	if d.f == nil {
		return lxStat{}, lxEBADF
	}
	fi, err := g.fileInfo(d)
	if err != nil {
		return lxStat{}, osErrno(err)
	}
	st := g.linuxStat(fi)
	if p := d.perm().Load(); p&permSet != 0 {
		st.mode = st.mode&^0o7777 | p&0o7777
	}
	return st, 0
}
