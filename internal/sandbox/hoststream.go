//go:build darwin || linux || windows

package sandbox

import (
	"errors"
	"io"
	"os"
	"strings"
	"syscall"

	"github.com/samyfodil/laboon/core"
	"github.com/samyfodil/laboon/filesystems/hostfs"
)

// hostStreamOps is a host stream the guest was handed from outside its
// filesystem: the run's stdio pipe or the caller's own stdio stream, or a
// pipe or device received over a host socket. Its bytes, readiness and
// identity are the host descriptor's (d.f), which only this implementation
// touches; a run's or an exec's stdio reads also ask the stdin feed
// (stdioRead).
type hostStreamOps struct{ streamOps }

func (hostStreamOps) read(g *dguest, d *dfile, v [][2]uint64, ask int64) int64 {
	if badLen(v) {
		return sErr(lxEINVAL)
	}
	if d.stub < 0 && d.feed == nil {
		return g.readHost(d, v, min(iovTotal(v), ioChunk))
	}
	var total int64
	for _, x := range v {
		if x[1] == 0 {
			continue
		}
		if d.feed != nil && total > 0 && d.feed.held() == 0 {
			break // the rest would wait for input the guest has not asked for
		}
		n := min(int64(x[1]), ioChunk)
		r := g.stdioRead(d, x[0], n, min(max(ask-total, n), ioChunk))
		if r < 0 {
			if total > 0 {
				return total
			}
			return r
		}
		total += r
		if r < int64(x[1]) {
			break
		}
	}
	return total
}

func (hostStreamOps) write(g *dguest, d *dfile, v [][2]uint64) int64 {
	if badLen(v) {
		return sErr(lxEINVAL)
	}
	return g.writeHost(d, v, int64(iovTotal(v)))
}

func (hostStreamOps) release(d *dfile) {
	d.releaseAll()
	d.closeHost()
}

// closeHost closes the host file a kind's description is served by. A host
// process being spawned holds a copy of every descriptor until it execs,
// which would keep the object open past the guest's close (a listener still
// taking connections, a pipe without its end of file), so the close waits
// out a spawn in progress: spawns hold syscall.ForkLock exclusively.
func (d *dfile) closeHost() {
	if d.f != nil {
		closeOutsideSpawn(d.f)
	}
}

// closeOutsideSpawn closes c once no spawn is in progress (see closeHost).
func closeOutsideSpawn(c io.Closer) {
	syscall.ForkLock.RLock()
	defer syscall.ForkLock.RUnlock()
	c.Close()
}

// specialOps is a special file of the guest's filesystem served by a host
// descriptor of its own: a device the run was given. Its bytes are the descriptor's, its identity and
// attributes its node's (d.sn) and handle's (d.hf).
type specialOps struct{ hostStreamOps }

func (specialOps) xattrs(g *dguest, d *dfile) (core.XattrFile, bool) {
	return fsXattrs{}.xattrs(g, d)
}

// mapObject of a special is its own host descriptor's (an attached device's).
func (specialOps) mapObject(d *dfile, _ bool, fn func(int, io.ReaderAt) error) (bool, error) {
	return true, fn(hostFd(d.f), d.f)
}

func (specialOps) stat(g *dguest, d *dfile) (lxStat, lxErrno) { return g.specialStat(d) }

func (specialOps) setattr(g *dguest, d *dfile, u core.AttrUpdate) lxErrno {
	return g.handleSetAttr(d, u)
}

func (specialOps) fallocate(*dguest, *dfile, int64, int64, int64) int64 { return sErr(lxENODEV) }

// specialStat is fstat of a special through its vfs handle, else its node,
// never the raw descriptor; its identity is the node's (the overlay's, kept
// across copy-up).
func (g *dguest) specialStat(d *dfile) (lxStat, lxErrno) {
	var a core.Attr
	var id core.NodeID
	if h := d.metaFile(); h != nil {
		info, err := h.Stat()
		if err != nil {
			return lxStat{}, osErrno(err)
		}
		a, id = info.Attr(), info.ID()
	} else {
		var err error
		if a, err = d.sn.Stat(); err != nil {
			return lxStat{}, osErrno(err)
		}
	}
	if d.sn != nil {
		id = d.sn.ID()
	}
	st := nodeStat(a, id)
	d.attrs().over(&st)
	return st, 0
}

// writeHost writes the n bytes at the guest's iovecs v to d's host file, a
// chunk at a time so a large write does not stage all of it here, each chunk
// in one host call, as the kernel takes a vector whole: a pipe gets up to
// PIPE_BUF of it atomically. Where the guest's bytes stop being readable the
// write goes as far as Linux's would (writeFaulting).
func (g *dguest) writeHost(d *dfile, v [][2]uint64, n int64) int64 {
	if n > 0 {
		g.killPriv(d)
	}
	var total int64
	for total < n || n == 0 {
		// A vector gathers into a buffer of its own: the window is where a
		// copy from guest memory lands first on some hosts (macOS), which an
		// iovec past the first would overwrite the earlier ones with.
		buf := g.ioBuf(int(min(n-total, ioChunk)))
		if len(v) > 1 {
			buf = g.gbuf(len(buf))
		}
		got := g.gatherPrefix(v, int(total), buf)
		var m int
		var err error
		switch nb := d.nonblock.Load(); {
		case got < len(buf):
			if m, err = g.writeFaulting(d.f, buf[:got], len(buf)-got, nb); err == errFaultWrite && total == 0 {
				return sErr(lxEFAULT)
			}
		case nb:
			m, err = writeNonblock(d.f, buf)
		default:
			m, err = g.writeIntr(d.f, buf)
		}
		if err == errSigIntr && m == 0 && total == 0 {
			return restartSys
		}
		if err != nil && m <= 0 {
			if total == 0 {
				return sErr(osErrno(err))
			}
			break
		}
		total += int64(m)
		if m < len(buf) || n == 0 {
			break
		}
	}
	g.modified(d)
	return total
}

// readHost reads up to n bytes from d's host file into the guest's iovecs v,
// in one host call, as the kernel fills a vector from one read. Where the
// guest's buffer stops being writable the read goes as far as Linux's would
// (readFaulting): what does not fit stays in the pipe or socket, and a file's
// offset moves only past what the guest got.
func (g *dguest) readHost(d *dfile, v [][2]uint64, n int) int64 {
	buf := g.ioBuf(n)
	var m int
	var err error
	switch p, nb := g.writableVecPrefix(v, n), d.nonblock.Load(); {
	case p < len(buf):
		if m, err = g.readFaulting(d.f, buf[:p], len(buf)-p, nb); err == errSigIntr {
			return restartSys
		}
	case nb:
		if m, err = readNonblockKind(d.f, buf, d.readKind()); err != nil {
			return sErr(osErrno(err))
		}
	default:
		if m, err = g.readIntr(d.f, buf, d.readKind()); err == errSigIntr {
			return restartSys
		}
	}
	if m == 0 && err != nil {
		if errors.Is(err, os.ErrClosed) {
			return sErr(lxEBADF)
		}
		if err != io.EOF {
			return sErr(osErrno(err))
		}
		return 0
	}
	if e := g.scatter(v, 0, buf[:m]); e != 0 {
		return sErr(e)
	}
	if m > 0 {
		g.notifyFd(d, inAccess)
	}
	return int64(m)
}

// hostKRead is kernel_read of a kind whose bytes are its host descriptor's. A
// wait for them is cut short by a signal to g's thread (errSigIntr).
func hostKRead(g *dguest, d *dfile, b []byte, off int64, nonblock bool) (int, error) {
	switch {
	case d.f == nil:
		return 0, lxErr(lxEINVAL)
	case off >= 0:
		return noEOF(d.f.ReadAt(b, off))
	case nonblock || d.nonblock.Load():
		return readNonblock(d.f, b)
	}
	return noEOF(g.readIntr(d.f, b, d.readKind()))
}

func hostKWrite(g *dguest, d *dfile, b []byte, off int64, nonblock bool) (int, error) {
	switch {
	case d.f == nil:
		return 0, lxErr(lxEINVAL)
	case off >= 0 && d.fx.oflags&lxOAppend == 0:
		return d.f.WriteAt(b, off)
	case off < 0 && (nonblock || d.nonblock.Load()):
		return writeNonblock(d.f, b)
	}
	return g.writeIntr(d.f, b)
}

func (hostStreamOps) hostMode(d *dfile) os.FileMode {
	fi, err := d.f.Stat()
	if err != nil {
		return 0
	}
	return fi.Mode()
}

// regular reports a regular file handed in as a stream (stdio redirected from
// a file), which has an offset and a size as any regular file.
func (o hostStreamOps) regular(d *dfile) bool { return o.hostMode(d).IsRegular() }

// isPipe of a host stream: a host pipe or FIFO the guest was handed.
func (o hostStreamOps) isPipe(d *dfile) bool { return o.hostMode(d)&os.ModeNamedPipe != 0 }

func (hostStreamOps) setPipeSize(d *dfile, n int64) lxErrno {
	return setHostPipeSize(hostFd(d.f), int(n))
}

// positional reports a host stream with a file offset: a regular file or a
// device handed in as stdio (the null device of discarded stdio), not a
// pipe, FIFO or socket. The host refuses an offset where its object has none
// (a terminal).
func (o hostStreamOps) positional(d *dfile) bool {
	return d.f != nil && o.hostMode(d)&(os.ModeNamedPipe|os.ModeSocket) == 0
}

// pread and pwrite of a host stream with an offset are its descriptor's, as
// Linux's for a file opened with FMODE_PREAD and FMODE_PWRITE.
func (o hostStreamOps) pread(g *dguest, d *dfile, v [][2]uint64, off int64) int64 {
	if off < 0 || !o.positional(d) {
		return o.streamOps.pread(g, d, v, off)
	}
	if badLen(v) {
		return sErr(lxEINVAL)
	}
	buf := g.ioBuf(int(min(iovTotal(v), ioChunk)))
	m, err := noEOF(d.f.ReadAt(buf, off))
	if err != nil && m == 0 {
		return sErr(osErrno(err))
	}
	if e := g.scatter(v, 0, buf[:m]); e != 0 {
		return sErr(e)
	}
	return int64(m)
}

func (o hostStreamOps) pwrite(g *dguest, d *dfile, v [][2]uint64, off int64) int64 {
	if off < 0 || !o.positional(d) {
		return o.streamOps.pwrite(g, d, v, off)
	}
	if badLen(v) {
		return sErr(lxEINVAL)
	}
	buf := g.ioBuf(int(min(iovTotal(v), ioChunk)))
	got := g.gatherPrefix(v, 0, buf)
	if got == 0 && len(buf) > 0 {
		return sErr(lxEFAULT)
	}
	m, err := hostKWrite(g, d, buf[:got], off, false)
	if err != nil && m == 0 {
		return sErr(osErrno(err))
	}
	return int64(m)
}

// seek moves the offset the host descriptor keeps; a pipe or socket has
// none.
func (o hostStreamOps) seek(_ *dguest, d *dfile, off, whence int64) int64 {
	if !o.positional(d) {
		return sErr(lxESPIPE)
	}
	if whence > 4 { // SEEK_DATA and SEEK_HOLE are the host's too
		return sErr(lxEINVAL)
	}
	p, err := d.f.Seek(off, int(whence))
	if err != nil {
		return sErr(osErrno(err))
	}
	return p
}

// reopen of a host stream: a new host descriptor on the same object, with the
// access asked for.
func (hostStreamOps) reopen(g *dguest, d *dfile, flags int64) (*dfile, lxErrno) {
	return g.reopenHost(d, flags)
}

// reopenHost is a new description of what d's own host descriptor reaches;
// d itself where it holds none.
func (g *dguest) reopenHost(d *dfile, flags int64) (*dfile, lxErrno) {
	if d.f == nil {
		return d, 0
	}
	acc := flags & lxOAccmod
	st, err := hostfs.FstatOf(d.f)
	if err != nil {
		return nil, lxEBADF
	}
	if st.Mode()&lxSIFMT == lxSIFSCK {
		return nil, lxENXIO
	}
	f, e := dupMode(d.f, acc)
	if e != 0 {
		return nil, e
	}
	nd := &dfile{f: f, gp: d.name(), isDir: d.isDir, stub: -1, ops: d.ops, spec: d.spec}
	if d.dirNode != nil {
		nd.dirNode, nd.dirFS, nd.dirMnt, nd.dirRel = d.dirNode, d.dirFS, d.dirMnt, core.Hold(d.dirNode)
		if d.dh != nil {
			nd.dh = dirHandle(d.dirNode)
		}
	}
	if d.sn != nil {
		// A special (a device served by a host one): the new description is of
		// the same guest object, so it keeps its node and a handle of its own on
		// it.
		nd.sn = d.sn
		if du, ok := d.metaFile().(interface{ Dup() (core.File, error) }); ok {
			nf, err := du.Dup()
			if err != nil {
				f.Close()
				return nil, osErrno(err)
			}
			nd.hf = nf
		}
		if strings.HasPrefix(nd.gp, "/") {
			g.ov.trackFile(nd)
		}
	}
	return nd, 0
}
