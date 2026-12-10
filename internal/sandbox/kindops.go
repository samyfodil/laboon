//go:build darwin || linux || windows

package sandbox

import (
	"os"
	"sync"
	"syscall"
	"time"

	"github.com/samyfodil/laboon/core"
	"github.com/samyfodil/laboon/filesystems/hostfs"
)

// streamOps is what pipes and sockets share: no file offset (lseek, pread and
// pwrite fail with ESPIPE, as without FMODE_PREAD), no directory listing, no
// truncate, allocation or flush, and a stat and statfs of their own inode.
type streamOps struct {
	noXattrs
	noMap
}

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
func (streamOps) stat(g *dguest, d *dfile) (lxStat, lxErrno)           { return g.hostKindStat(d) }
func (streamOps) statfs(g *dguest, d *dfile) (core.StatFS, error)      { return g.statfsOf(d) }

func (streamOps) setattr(_ *dguest, d *dfile, u core.AttrUpdate) lxErrno {
	d.attrs().set(u)
	return 0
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

// xattrs of a FIFO is its node's; an anonymous pipe has none.
func (pipeOps) xattrs(g *dguest, d *dfile) (core.XattrFile, bool) {
	return fsXattrs{}.xattrs(g, d)
}

func (pipeOps) read(g *dguest, d *dfile, v [][2]uint64, _ int64) int64 {
	if badLen(v) {
		return sErr(lxEINVAL)
	}
	var n int64
	if d.pipe != nil && d.pipe.io != nil {
		n = g.pipeVector(d, v, false)
	} else {
		n = g.readHost(d, v, min(iovTotal(v), ioChunk))
	}
	if n > 0 && d.pipe != nil && !d.pipe.named {
		d.pipe.attrs.accessed()
	}
	return n
}

func (pipeOps) write(g *dguest, d *dfile, v [][2]uint64) int64 {
	if badLen(v) {
		return sErr(lxEINVAL)
	}
	var n int64
	if d.pipe != nil && d.pipe.io != nil {
		n = g.pipeVector(d, v, true)
	} else {
		n = g.writeHost(d, v, int64(iovTotal(v)))
	}
	if n > 0 && d.pipe != nil && !d.pipe.named {
		d.pipe.attrs.modified()
	}
	return n
}

// stat is a FIFO end's node, through the handle its open took or with the
// identity of the node it was opened at, else the pipe's own inode.
func (pipeOps) stat(g *dguest, d *dfile) (lxStat, lxErrno) {
	h := d.metaFile()
	if h == nil {
		st, e := g.pipeStat(d)
		if n := d.spec.Node; e == 0 && n != nil && n.Kind() == core.Fifo {
			id := n.ID()
			st.dev, st.ino = id.Dev, id.Ino
		}
		return st, e
	}
	info, err := h.Stat()
	if err != nil {
		return lxStat{}, osErrno(err)
	}
	id := info.ID()
	if d.sn != nil {
		id = d.sn.ID()
	}
	return nodeStat(info.Attr(), id), 0
}

// setattr of a FIFO end changes its node; an anonymous pipe's, its pipefs
// inode.
func (pipeOps) setattr(g *dguest, d *dfile, u core.AttrUpdate) lxErrno {
	if d.metaFile() != nil {
		return g.handleSetAttr(d, u)
	}
	d.attrs().set(u)
	return 0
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
	d.closeHost()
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

// protoName is the socket's protocol's name, sockfs's system.sockprotoname.
func (sockOps) protoName(d *dfile) string {
	return sockProtoName(d.sk.family, d.sk.typ, d.sk.proto)
}

func (sockOps) release(d *dfile) {
	done := d.sk.closing()
	q := d.dropQueued()
	d.releaseAll()
	d.closeHost()
	done()
	d.sk.released()
	q.drop()
}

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
	d.attrs().over(&st)
	return st, 0
}

// nodeAttrs are the attributes fchmod, fchown and futimens gave an object no
// filesystem the guest names holds (the pipefs or sockfs inode of a pipe or
// socket): its stat reports them over the host's, and a change sets ctime.
type nodeAttrs struct {
	mu                  sync.Mutex
	has                 uint8
	mode, uid, gid      uint32
	atime, mtime, ctime int64
}

const (
	attrMode = 1 << iota
	attrUid
	attrGid
	attrAtime
	attrMtime
	attrCtime
)

func (a *nodeAttrs) set(u core.AttrUpdate) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if u.Mode != nil {
		a.mode, a.has = *u.Mode&0o7777, a.has|attrMode
	}
	if u.Uid != nil {
		a.uid, a.has = *u.Uid, a.has|attrUid
	}
	if u.Gid != nil {
		a.gid, a.has = *u.Gid, a.has|attrGid
	}
	if u.Atime != nil {
		a.atime, a.has = *u.Atime, a.has|attrAtime
	}
	if u.Mtime != nil {
		a.mtime, a.has = *u.Mtime, a.has|attrMtime
	}
	a.ctime, a.has = time.Now().UnixNano(), a.has|attrCtime
}

// accessed and modified are a pipe's read and write of data, which Linux's
// pipe_read and pipe_write record on its inode: atime, and mtime and ctime.
func (a *nodeAttrs) accessed() {
	now := time.Now().UnixNano()
	a.mu.Lock()
	a.atime, a.has = now, a.has|attrAtime
	a.mu.Unlock()
}

func (a *nodeAttrs) modified() {
	now := time.Now().UnixNano()
	a.mu.Lock()
	a.mtime, a.ctime, a.has = now, now, a.has|attrMtime|attrCtime
	a.mu.Unlock()
}

// over puts the attributes that were set into st.
func (a *nodeAttrs) over(st *lxStat) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.has == 0 {
		return
	}
	if a.has&attrMode != 0 {
		st.mode = st.mode&^0o7777 | a.mode
	}
	if a.has&attrUid != 0 {
		st.uid = a.uid
	}
	if a.has&attrGid != 0 {
		st.gid = a.gid
	}
	if a.has&attrAtime != 0 {
		st.atime = syscall.NsecToTimespec(a.atime)
	}
	if a.has&attrMtime != 0 {
		st.mtime = syscall.NsecToTimespec(a.mtime)
	}
	if a.has&attrCtime != 0 {
		st.ctime = syscall.NsecToTimespec(a.ctime)
	}
}

// reopen of a stream with no inode to open anew keeps the description.
func (streamOps) reopen(_ *dguest, d *dfile, _ int64) (*dfile, lxErrno) { return d, 0 }

// reopen of a socket: Linux's sockfs has no open.
func (sockOps) reopen(*dguest, *dfile, int64) (*dfile, lxErrno) { return nil, lxENXIO }

// fileInfo is fstat's view of an open file: a pseudo file reports its node
// (procfs files are size 0, devices are character devices), anything else the
// host file.
func (g *dguest) fileInfo(d *dfile) (os.FileInfo, error) {
	if d.pty == nil && g.pseudoMount(d.gp) {
		if fi, e, ok := g.pseudoStat(d.gp); ok && e == 0 {
			return fi, nil
		}
	}
	return hostfs.FileStat(d.f)
}
