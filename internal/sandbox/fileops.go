//go:build darwin || linux || windows

package sandbox

import (
	"io"
	"os"
	"slices"
	"sync"

	"github.com/samyfodil/laboon/core"
)

// fileOps is what an open file description does, Linux's file_operations: the
// syscall handlers find the description and call only these. Results are a
// syscall's (a count, or a negative errno). v is the guest's iovecs, already
// checked; read, write and seek act at the description's offset, pread and
// pwrite at off without moving it.
//
// Every kind implements it (opsFor); an O_PATH descriptor, which does no I/O,
// has none.
type fileOps interface {
	read(g *dguest, d *dfile, v [][2]uint64, ask int64) int64
	write(g *dguest, d *dfile, v [][2]uint64) int64
	pread(g *dguest, d *dfile, v [][2]uint64, off int64) int64
	pwrite(g *dguest, d *dfile, v [][2]uint64, off int64) int64
	seek(g *dguest, d *dfile, off, whence int64) int64
	getdents(g *dguest, d *dfile, buf uint64, count int64) int64
	ioctl(g *dguest, d *dfile, req, arg uint64) int64
	// poll reports the file's readiness (lxPoll* bits); with w set a kind
	// with readiness of its own queues w on its wait queue. A unix host-backed
	// kind's queue is woken by the host poller (hostwatch_unix.go).
	poll(g *dguest, d *dfile, w *waiter) (uint16, pollKind)
	stat(g *dguest, d *dfile) (lxStat, lxErrno)
	setattr(g *dguest, d *dfile, u core.AttrUpdate) lxErrno
	statfs(g *dguest, d *dfile) (core.StatFS, error)
	truncate(g *dguest, d *dfile, size int64) int64
	fallocate(g *dguest, d *dfile, mode, off, n int64) int64
	fsync(g *dguest, d *dfile, data bool) int64
	// setFlags applies a change of the F_SETFL status flags, after the
	// description's own copy (fx.oflags) is checked and before it is updated.
	setFlags(g *dguest, d *dfile, flags int64)
	// xattrs is what an fd-level xattr call acts on, the file's inode: false
	// for an object of no filesystem (a pipe, a socket, an anonymous file),
	// which keeps none.
	xattrs(g *dguest, d *dfile) (core.XattrFile, bool)
	// mapObject lends fn the host object a mapping of the file is made from,
	// with the file's bytes for the code a mapping must rewrite, for that one
	// mapping only (core.Mapper). ok is false for a file with no host object
	// to map: a non-host regular file (mapped from its bytes instead) or a
	// kind that cannot be mapped at all.
	mapObject(d *dfile, write bool, fn func(fd int, r io.ReaderAt) error) (ok bool, err error)
	// reopen is open(2) of the magic link /proc/<pid>/fd/<n> naming the
	// description's object, with flags: a new description of the object.
	reopen(g *dguest, d *dfile, flags int64) (*dfile, lxErrno)
	release(d *dfile)
}

// noMap is mapObject of a kind with nothing to map: mmap answers ENODEV.
type noMap struct{}

func (noMap) mapObject(*dfile, bool, func(int, io.ReaderAt) error) (bool, error) {
	return false, nil
}

// fsXattrs is the xattrs of a filesystem object: its open handle's, else the
// node of a directory or a special.
type fsXattrs struct{}

func (fsXattrs) xattrs(g *dguest, d *dfile) (core.XattrFile, bool) {
	if h := d.metaFile(); h != nil {
		x, ok := h.(core.XattrFile)
		return x, ok
	}
	if d.vf != nil {
		x, ok := d.vf.(core.XattrFile)
		return x, ok
	}
	if _, n, ok := g.dirAt(d); ok {
		x, ok := n.(core.XattrNode)
		return x, ok
	}
	if d.sn != nil {
		x, ok := d.sn.(core.XattrNode)
		return x, ok
	}
	return nil, false
}

// noXattrs is the xattrs of an object of no filesystem.
type noXattrs struct{}

func (noXattrs) xattrs(*dguest, *dfile) (core.XattrFile, bool) { return nil, false }

// pollKind says how a poll result was made.
type pollKind uint8

const (
	pollFixed pollKind = iota // no poll of its own: always readable and writable, and epoll refuses it (EPERM), as Linux's DEFAULT_POLLMASK
	pollQueue                 // a readiness of its own, signalled through a wait queue
)

const pollDefaultMask = lxPollIn | lxPollOut | lxPollRdnorm | lxPollWrnorm

// waiter is one wait (a poll, select or epoll registration) queued on the
// files it watches: wake runs, from whatever goroutine changes a file's
// readiness, with the events that may have become ready (the wake-up's key),
// and the wait then asks each poll again. It reports whether the key is one
// the wait watches. exclusive is EPOLLEXCLUSIVE: a wake-up of the queue reaches
// every other waiter but only the first exclusive one that takes it.
type waiter struct {
	wake      func(key uint16) bool
	exclusive bool

	mu sync.Mutex
	qs []*waitQueue
}

// done takes w off every queue it is on, as the end of a poll or the removal
// of an epoll registration does.
func (w *waiter) done() {
	w.mu.Lock()
	qs := w.qs
	w.qs = nil
	w.mu.Unlock()
	for _, q := range qs {
		q.remove(w)
	}
}

// waitQueue is a file's list of waiters, Linux's wait_queue_head_t.
type waitQueue struct {
	mu sync.Mutex
	ws []*waiter
}

// add queues w, once.
func (q *waitQueue) add(w *waiter) {
	q.mu.Lock()
	for _, x := range q.ws {
		if x == w {
			q.mu.Unlock()
			return
		}
	}
	q.ws = append(q.ws, w)
	q.mu.Unlock()
	w.mu.Lock()
	w.qs = append(w.qs, q)
	w.mu.Unlock()
}

func (q *waitQueue) remove(w *waiter) {
	q.mu.Lock()
	for i, x := range q.ws {
		if x == w {
			q.ws = append(q.ws[:i:i], q.ws[i+1:]...)
			break
		}
	}
	q.mu.Unlock()
}

// active reports whether a waiter is queued.
func (q *waitQueue) active() bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.ws) > 0
}

// wakeAll wakes the queued waiters with key, as wake_up_poll does: every
// non-exclusive one, and exclusive ones in turn until one takes the key, which
// then moves to the back so the next wake-up reaches another.
func (q *waitQueue) wakeAll(key uint16) {
	q.mu.Lock()
	if len(q.ws) == 0 {
		q.mu.Unlock()
		return
	}
	ws := slices.Clone(q.ws)
	q.mu.Unlock()
	var took *waiter
	for _, w := range ws {
		if !w.exclusive {
			w.wake(key)
		} else if took == nil && w.wake(key) {
			took = w
		}
	}
	if took != nil {
		q.mu.Lock()
		if i := slices.Index(q.ws, took); i >= 0 {
			q.ws = append(slices.Delete(q.ws, i, i+1), took)
		}
		q.mu.Unlock()
	}
}

// opsFor is the implementation a new description runs through, fixed when it
// is first installed. Every kind has one, except an O_PATH descriptor, which
// does no I/O; a description of no known kind is a supervisor bug.
func opsFor(d *dfile) fileOps {
	switch {
	case d.fx.opath:
		return nil
	case d.vf != nil:
		return regOps{}
	case d.isDir && d.dirIDok:
		return dirOps{}
	case d.mem != nil && !d.isDir:
		return memOps{}
	case d.pty != nil:
		return ptyOps{}
	case d.pipe != nil, d.fifo != nil:
		return pipeOps{}
	case d.sk != nil:
		return sockOps{}
	}
	if o := eventOpsFor(d); o != nil {
		return o
	}
	panic("sandbox: an open file of no kind: " + d.gp)
}

// oneVec is a single buffer as an iovec list; a negative n stays negative in it.
func oneVec(addr uint64, n int64) [][2]uint64 { return [][2]uint64{{addr, uint64(n)}} }

func badLen(v [][2]uint64) bool { return len(v) == 1 && int64(v[0][1]) < 0 }

// regOps is a regular file, whatever backs it: its bytes go through its
// core.File at laboon's offset (regfile.go).
type regOps struct{ fsXattrs }

func (regOps) mapObject(d *dfile, write bool, fn func(int, io.ReaderAt) error) (bool, error) {
	return withMapObject(d.vf, write, func(fd int) error { return fn(fd, d.vf) })
}

func (regOps) read(g *dguest, d *dfile, v [][2]uint64, _ int64) int64 {
	if badLen(v) {
		return sErr(lxEINVAL)
	}
	return g.regRead(d, v, -1)
}

func (regOps) write(g *dguest, d *dfile, v [][2]uint64) int64 {
	if badLen(v) {
		return sErr(lxEINVAL)
	}
	return g.regWrite(d, v, -1)
}

func (regOps) pread(g *dguest, d *dfile, v [][2]uint64, off int64) int64 {
	if badLen(v) || off < 0 {
		return sErr(lxEINVAL)
	}
	return g.regRead(d, v, off)
}

func (regOps) pwrite(g *dguest, d *dfile, v [][2]uint64, off int64) int64 {
	if badLen(v) || off < 0 {
		return sErr(lxEINVAL)
	}
	return g.regWrite(d, v, off)
}

func (regOps) seek(g *dguest, d *dfile, off, whence int64) int64 {
	r, err := d.vfSeek(off, int(whence))
	if err != nil {
		return sErr(osErrno(err))
	}
	return r
}

func (regOps) getdents(*dguest, *dfile, uint64, int64) int64 { return sErr(lxENOTDIR) }

// ioctl answers FIONREAD with what is left before end of file, as Linux does
// for a regular file; anything else is not a regular file's.
func (regOps) ioctl(g *dguest, d *dfile, req, arg uint64) int64 {
	if req != lxFIONREAD {
		return sErr(lxENOTTY)
	}
	size, err := d.size0()
	if err != nil {
		return sErr(osErrno(err))
	}
	pos, err := d.vfSeek(0, io.SeekCurrent)
	if err != nil {
		return sErr(osErrno(err))
	}
	var b [4]byte
	put32(b[:], uint32(int32(max(size-pos, 0))))
	return g.putMem(arg, b[:])
}

func (regOps) poll(*dguest, *dfile, *waiter) (uint16, pollKind) { return pollDefaultMask, pollFixed }

func (regOps) stat(g *dguest, d *dfile) (lxStat, lxErrno) { return g.vfFstat(d) }

func (regOps) setattr(g *dguest, d *dfile, u core.AttrUpdate) lxErrno {
	return g.handleSetAttr(d, u)
}

func (regOps) statfs(g *dguest, d *dfile) (core.StatFS, error) { return g.statfsOf(d) }

func (regOps) truncate(g *dguest, d *dfile, length int64) int64 {
	st, e := g.vfFstat(d)
	if e != 0 {
		return sErr(e)
	}
	if e := d.checkSeals(st.size, length, false); e != 0 {
		return sErr(e)
	}
	host := hostObj(d.mapObj)
	if d.vn != nil {
		host = g.dfs.sharedOf(d.vn, d.vf)
	}
	if err := g.truncated(host, func() error { return d.vfTruncate(length) }); err != nil {
		return sErr(osErrno(err))
	}
	g.modified(d)
	return 0
}

func (regOps) fallocate(g *dguest, d *dfile, mode, off, n int64) int64 {
	if d.nonHost() {
		return g.vfFallocate(d, mode, off, n)
	}
	return g.fallocateFile(d, mode, off, n)
}

func (regOps) fsync(g *dguest, d *dfile, data bool) int64 {
	if err := d.vfSync(data); err != nil {
		return sErr(osErrno(err))
	}
	return 0
}

func (regOps) setFlags(g *dguest, d *dfile, flags int64) {
	if (d.fx.oflags^flags)&lxOAppend == 0 || !d.fx.hasFlags {
		return
	}
	if a, ok := d.fsFile().(core.AppendSetter); ok {
		a.SetAppend(flags&lxOAppend != 0)
	}
}

func (regOps) release(d *dfile) { d.releaseAll() }

// dirOps is a directory opened by openat: its stream is the merged listing of
// the directory it opened (dirID), and its metadata that directory's.
type dirOps struct {
	fsXattrs
	noMap
}

func (dirOps) read(*dguest, *dfile, [][2]uint64, int64) int64          { return sErr(lxEISDIR) }
func (dirOps) write(*dguest, *dfile, [][2]uint64) int64                { return sErr(lxEBADF) }
func (dirOps) pread(*dguest, *dfile, [][2]uint64, int64) int64         { return sErr(lxEISDIR) }
func (dirOps) pwrite(*dguest, *dfile, [][2]uint64, int64) int64        { return sErr(lxEBADF) }
func (dirOps) ioctl(*dguest, *dfile, uint64, uint64) int64             { return sErr(lxENOTTY) }
func (dirOps) truncate(*dguest, *dfile, int64) int64                   { return sErr(lxEINVAL) }
func (dirOps) fallocate(*dguest, *dfile, int64, int64, int64) int64    { return sErr(lxEISDIR) }
func (dirOps) setFlags(*dguest, *dfile, int64)                         {}
func (dirOps) release(d *dfile)                                        { d.releaseAll() }
func (dirOps) poll(*dguest, *dfile, *waiter) (uint16, pollKind)        { return pollDefaultMask, pollFixed }
func (dirOps) statfs(g *dguest, d *dfile) (core.StatFS, error)         { return g.statfsOf(d) }
func (dirOps) stat(g *dguest, d *dfile) (lxStat, lxErrno)              { return g.dirStat(d) }
func (dirOps) setattr(g *dguest, d *dfile, u core.AttrUpdate) lxErrno  { return g.dirSetAttr(d, u) }
func (dirOps) getdents(g *dguest, d *dfile, buf uint64, n int64) int64 { return g.dirents(d, buf, n) }

// seek moves the merged listing's cursor, the resume token getdents64 reports
// as d_off; 0 rewinds and re-reads the directory.
func (dirOps) seek(g *dguest, d *dfile, off, whence int64) int64 {
	d.dmu.Lock()
	defer d.dmu.Unlock()
	switch {
	case whence == io.SeekStart && off >= 0:
	case whence == io.SeekCurrent && off == 0:
		return int64(d.dpos)
	default:
		return sErr(lxEINVAL)
	}
	if off == 0 {
		d.dents = nil
	}
	d.dpos = int(off)
	return off
}

// fsync flushes the directory where its host can; a host that cannot flush a
// directory it holds read-only (Windows refuses one without write access) has
// nothing the guest could act on, so it succeeds as on Linux.
func (dirOps) fsync(g *dguest, d *dfile, _ bool) int64 {
	if s, ok := d.dh.(interface{ Sync() error }); ok {
		s.Sync()
	}
	return 0
}

// dirStat is fstat of an opened directory: through its handle, which follows
// it after it is renamed or removed, else the non-host node it opened, else its
// vfs node reached by its current name (dirAt) while that is still the same
// directory, else its stat at open. Its identity is the node's from open (the
// overlay's, stable across copy-up).
func (g *dguest) dirStat(d *dfile) (lxStat, lxErrno) {
	st := nodeStat(d.dinfo.Attr(), d.dinfo.ID())
	if d.dh != nil {
		info, err := d.dh.Stat()
		if err != nil {
			return lxStat{}, osErrno(err)
		}
		st = nodeStat(info.Attr(), d.dinfo.ID())
	} else if d.mem != nil && d.mem.vn != nil {
		a, err := d.mem.vn.Stat()
		if err != nil {
			return lxStat{}, osErrno(err)
		}
		st = nodeStat(a, d.mem.vn.ID())
	} else if _, n, ok := g.dirAt(d); ok {
		a, err := n.Stat()
		if err != nil {
			return lxStat{}, osErrno(err)
		}
		st = nodeStat(a, n.ID())
	}
	d.attrs().over(&st)
	return st, 0
}

// dirSetAttr changes an opened directory's attributes through its handle, else
// the non-host node it opened when that node changes in place, else its node
// while its name still reaches it; ENOENT once it is gone.
func (g *dguest) dirSetAttr(d *dfile, u core.AttrUpdate) lxErrno {
	var err error
	if d.dh != nil {
		err = d.dh.SetAttr(u)
	} else if n := d.memDir(); n != nil {
		err = n.SetAttr(u)
	} else {
		_, n, ok := g.dirAt(d)
		if !ok {
			return lxENOENT
		}
		err = n.SetAttr(u)
	}
	if err != nil {
		return osErrno(err)
	}
	return 0
}

// dirHandle is a handle on the directory node n opened, when its changes are
// made in place (its handle stays the directory's whatever happens to its
// name): nil for a directory a union would copy up first, whose changes must
// go through its node.
func dirHandle(n core.Node) core.File {
	if !core.WritableInPlace(n) {
		return nil
	}
	h, err := n.Open(os.O_RDONLY)
	if err != nil {
		return nil
	}
	if !hostBacked(h) {
		h.Close()
		return nil
	}
	return h
}

// memDir is the non-host directory node d opened when that node is changed in
// place, so it is the directory's handle wherever its name goes; nil otherwise.
func (d *dfile) memDir() core.Node {
	if d.mem == nil || d.mem.vn == nil || !core.WritableInPlace(d.mem.vn) {
		return nil
	}
	return d.mem.vn
}

// reopen of a regular file: a new description of the same open file, with an
// offset of its own, through a second handle on it.
func (regOps) reopen(g *dguest, d *dfile, flags int64) (*dfile, lxErrno) {
	acc := flags & lxOAccmod
	// A regular file: a new description of the same open file, with an offset
	// of its own, through a second handle on it.
	if own := d.fx.oflags & lxOAccmod; d.fx.hasFlags && own != lxORdwr && own != acc {
		return nil, lxEACCES
	}
	du, ok := d.vf.(interface{ Dup() (core.File, error) })
	if !ok {
		return d, 0 // a backing with no second handle: the description itself
	}
	nf, err := du.Dup()
	if err != nil {
		return nil, osErrno(err)
	}
	nd := &dfile{gp: d.gp, stub: -1, vf: nf, vn: d.vn, fs: d.fs}
	if d.hf != nil {
		nd.hf = nf
	}
	return nd, 0
}

func (dirOps) reopen(g *dguest, d *dfile, flags int64) (*dfile, lxErrno) {
	return g.reopenHost(d, flags)
}
