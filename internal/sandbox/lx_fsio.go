//go:build darwin || linux || windows

package sandbox

import (
	"errors"
	"io"
	"os"

	"github.com/samyfodil/laboon/core"
)

// Positional and in-kernel-copy I/O: pread/pwrite and their vector forms,
// sendfile, copy_file_range, splice, vmsplice, fallocate and the sync family.
// Data moves through the supervisor in bounded chunks, like read/write.

const (
	lxFallocate     = 47
	lxPread64       = 67
	lxPwrite64      = 68
	lxPreadv        = 69
	lxPwritev       = 70
	lxSendfile      = 71
	lxVmsplice      = 75
	lxSplice        = 76
	lxTee           = 77
	lxSync          = 81
	lxFsync         = 82
	lxFdatasync     = 83
	lxSyncFileRange = 84
	lxFadvise64     = 223
	lxReadahead     = 213
	lxSyncfs        = 267
	lxCopyFileRange = 285
	lxPreadv2       = 286
	lxPwritev2      = 287

	lxSpliceNonblock  = 2
	lxFallocKeepSize  = 1
	lxFallocPunchHole = 2
	lxFallocZeroRange = 0x10
)

func init() {
	syscalls[lxPread64] = func(g *dguest, a [6]uint64) int64 { return g.pread(int64(a[0]), a[1], int64(a[2]), int64(a[3])) }
	syscalls[lxPwrite64] = func(g *dguest, a [6]uint64) int64 { return g.pwrite(int64(a[0]), a[1], int64(a[2]), int64(a[3])) }
	syscalls[lxPreadv] = func(g *dguest, a [6]uint64) int64 { return g.preadv(int64(a[0]), a[1], int64(a[2]), int64(a[3]), 0) }
	syscalls[lxPwritev] = func(g *dguest, a [6]uint64) int64 { return g.pwritev(int64(a[0]), a[1], int64(a[2]), int64(a[3]), 0) }
	syscalls[lxPreadv2] = func(g *dguest, a [6]uint64) int64 {
		return g.preadv(int64(a[0]), a[1], int64(a[2]), int64(a[3]), a[5])
	}
	syscalls[lxPwritev2] = func(g *dguest, a [6]uint64) int64 {
		return g.pwritev(int64(a[0]), a[1], int64(a[2]), int64(a[3]), a[5])
	}
	syscalls[lxSendfile] = func(g *dguest, a [6]uint64) int64 {
		return g.sigpipe(g.sendfile(int64(a[0]), int64(a[1]), a[2], int64(a[3])))
	}
	syscalls[lxCopyFileRange] = func(g *dguest, a [6]uint64) int64 {
		return g.copyFileRange(int64(a[0]), a[1], int64(a[2]), a[3], int64(a[4]), a[5])
	}
	syscalls[lxSplice] = func(g *dguest, a [6]uint64) int64 {
		return g.sigpipe(g.splice(int64(a[0]), a[1], int64(a[2]), a[3], int64(a[4]), a[5]))
	}
	syscalls[lxTee] = func(g *dguest, a [6]uint64) int64 { return g.sigpipe(g.tee(int64(a[0]), int64(a[1]), a[2], a[3])) }
	syscalls[lxVmsplice] = func(g *dguest, a [6]uint64) int64 { return g.sigpipe(g.vmsplice(int64(a[0]), a[1], int64(a[2]))) }
	syscalls[lxFallocate] = func(g *dguest, a [6]uint64) int64 {
		return g.fallocate(int64(a[0]), int64(a[1]), int64(a[2]), int64(a[3]))
	}
	syscalls[lxFsync] = func(g *dguest, a [6]uint64) int64 { return g.fsync(int64(a[0]), false) }
	syscalls[lxFdatasync] = func(g *dguest, a [6]uint64) int64 { return g.fsync(int64(a[0]), true) }
	syscalls[lxSync] = func(g *dguest, a [6]uint64) int64 { return 0 }
	syscalls[lxFadvise64] = func(g *dguest, a [6]uint64) int64 { return g.fadvise(int64(a[0]), int64(a[2]), a[3]) }
	syscalls[lxReadahead] = func(g *dguest, a [6]uint64) int64 { return g.readahead(int64(a[0]), int64(a[2])) }
	syscalls[lxSyncfs] = func(g *dguest, a [6]uint64) int64 {
		if _, ok := g.ft.get(int(a[0])); !ok {
			return sErr(lxEBADF)
		}
		return 0
	}
	syscalls[lxSyncFileRange] = func(g *dguest, a [6]uint64) int64 {
		if a[3]&^7 != 0 || int64(a[1]) < 0 || int64(a[2]) < 0 {
			return sErr(lxEINVAL)
		}
		if _, ok := g.ft.get(int(a[0])); !ok {
			return sErr(lxEBADF)
		}
		return 0
	}
}

func ioErrno(err error) lxErrno {
	if err == errSigIntr {
		return errRestart
	}
	if errors.Is(err, os.ErrClosed) {
		return lxEBADF
	}
	return osErrno(err)
}

func (d *dfile) sealCheckWrite(off int64, n int) lxErrno {
	if d.fx.sealBits() == 0 {
		return 0
	}
	_, size, err := d.hostStat()
	if err != nil {
		return osErrno(err)
	}
	end := off + int64(n)
	if d.fx.oflags&lxOAppend != 0 {
		end = size + int64(n)
	}
	return d.checkSeals(size, max(end, size), true)
}

func (g *dguest) pread(fd int64, bufAddr uint64, n, off int64) int64 {
	d, ok := g.ft.get(int(fd))
	if !ok || d.ops == nil {
		return sErr(lxEBADF)
	}
	return d.ops.pread(g, d, oneVec(bufAddr, n), off)
}

func (g *dguest) pwrite(fd int64, bufAddr uint64, n, off int64) int64 {
	d, ok := g.ft.get(int(fd))
	if !ok || d.ops == nil {
		return sErr(lxEBADF)
	}
	return d.ops.pwrite(g, d, oneVec(bufAddr, n), off)
}

// rwfKnown are the RWF_* flags preadv2/pwritev2 accept (all advisory here).
const rwfKnown = 0x1f

func (g *dguest) preadv(fd int64, iov uint64, cnt, off int64, rwf uint64) int64 {
	if rwf&^rwfKnown != 0 {
		return sErr(lxEOPNOTSUPP)
	}
	if off == -1 {
		return g.readv(fd, iov, cnt)
	}
	v, e := g.iovecs(iov, cnt)
	if e != 0 {
		return sErr(e)
	}
	d, ok := g.ft.get(int(fd))
	if !ok || d.ops == nil {
		return sErr(lxEBADF)
	}
	return d.ops.pread(g, d, v, off)
}

func (g *dguest) pwritev(fd int64, iov uint64, cnt, off int64, rwf uint64) int64 {
	if rwf&^rwfKnown != 0 {
		return sErr(lxEOPNOTSUPP)
	}
	if off == -1 {
		return g.writev(fd, iov, cnt)
	}
	v, e := g.iovecs(iov, cnt)
	if e != 0 {
		return sErr(e)
	}
	d, ok := g.ft.get(int(fd))
	if !ok || d.ops == nil {
		return sErr(lxEBADF)
	}
	if off >= 0 && iovTotal(v) == 0 && d.accessOK(true) {
		return 0
	}
	return d.ops.pwrite(g, d, v, off)
}

func (d *dfile) isRegular() bool {
	if d.vf != nil {
		return true
	}
	r, ok := d.ops.(interface{ regular(*dfile) bool })
	return ok && r.regular(d)
}

func (d *dfile) isPipe() bool {
	p, ok := d.ops.(pipeKind)
	return ok && p.isPipe(d)
}

// pipeKind is a kind that may be a pipe, Linux's get_pipe_info: F_GETPIPE_SZ,
// F_SETPIPE_SZ, splice, tee and vmsplice act on one.
type pipeKind interface {
	isPipe(d *dfile) bool
	// setPipeSize sets the capacity of the pipe behind d to n bytes.
	setPipeSize(d *dfile, n int64) lxErrno
}

func (g *dguest) readOff(addr uint64) (int64, lxErrno) {
	b, err := g.readMem(addr, 8)
	if err != nil {
		return 0, lxEFAULT
	}
	off := int64(le64(b))
	if off < 0 {
		return 0, lxEINVAL
	}
	return off, 0
}

func (g *dguest) writeOff(addr uint64, off int64) lxErrno {
	var b [8]byte
	put64(b[:], uint64(off))
	if err := g.writeMem(addr, b[:]); err != nil {
		return lxEFAULT
	}
	return 0
}

// sendfile copies from a regular file to any fd.
func (g *dguest) sendfile(outFd, inFd int64, offAddr uint64, count int64) int64 {
	in, ok := g.ft.get(int(inFd))
	out, ok2 := g.ft.get(int(outFd))
	if !ok || !ok2 || (!in.hasData() && in.stub < 0) || in.fx.opath || out.fx.opath {
		return sErr(lxEBADF)
	}
	if !out.writable() || (in.fx.hasFlags && in.fx.oflags&lxOAccmod == lxOWronly) {
		return sErr(lxEBADF)
	}
	// The source is a regular file (host or in-memory); the destination any
	// writable, non-append fd.
	if !in.positional() || !out.hasData() || out.fx.oflags&lxOAppend != 0 {
		return sErr(lxEINVAL)
	}
	if count < 0 {
		return sErr(lxEINVAL)
	}
	var off int64 = -1
	if offAddr != 0 {
		var e lxErrno
		if off, e = g.readOff(offAddr); e != 0 {
			return sErr(e)
		}
	}
	if count > 0 && g.readerGone(out) {
		return sErr(lxEPIPE)
	}
	var total int64
	buf := make([]byte, min(count, ioChunk))
	for total < count {
		chunk := buf[:min(int64(len(buf)), count-total)]
		var n int
		var err error
		if off >= 0 {
			n, err = g.kread(in, chunk, off+total, false)
		} else {
			n, err = g.kread(in, chunk, -1, false)
		}
		if err != nil && n == 0 {
			if total > 0 {
				break
			}
			return sErr(ioErrno(err))
		}
		if n == 0 {
			break
		}
		w, werr := g.kwrite(out, chunk[:n], -1, false)
		if w < n && off < 0 { // give back what was not written
			in.ops.seek(g, in, int64(max(w, 0)-n), io.SeekCurrent)
		}
		total += int64(max(w, 0))
		if werr != nil || w < n {
			if total == 0 {
				return sErr(ioErrno(werr))
			}
			break
		}
	}
	if total > 0 {
		g.notifyFd(in, inAccess)
		g.modified(out)
	}
	if off >= 0 {
		if e := g.writeOff(offAddr, off+total); e != 0 {
			return sErr(e)
		}
	}
	return total
}

func (g *dguest) copyFileRange(inFd int64, offInAddr uint64, outFd int64, offOutAddr uint64, n int64, flags uint64) int64 {
	if flags != 0 {
		return sErr(lxEINVAL)
	}
	in, ok := g.ft.get(int(inFd))
	out, ok2 := g.ft.get(int(outFd))
	if !ok || !ok2 || in.fx.opath || out.fx.opath {
		return sErr(lxEBADF)
	}
	if in.isDir || out.isDir {
		return sErr(lxEISDIR)
	}
	if !out.writable() || out.fx.oflags&lxOAppend != 0 || in.fx.hasFlags && in.fx.oflags&lxOAccmod == lxOWronly {
		return sErr(lxEBADF)
	}
	if !in.isRegular() || !out.isRegular() {
		return sErr(lxEINVAL)
	}
	if n < 0 {
		return sErr(lxEINVAL)
	}
	pos := func(d *dfile, addr uint64) (int64, lxErrno) {
		if addr != 0 {
			return g.readOff(addr)
		}
		p := d.ops.seek(g, d, 0, io.SeekCurrent)
		if p < 0 {
			return 0, lxErrno(-p)
		}
		return p, 0
	}
	ioff, e := pos(in, offInAddr)
	if e != 0 {
		return sErr(e)
	}
	ooff, e := pos(out, offOutAddr)
	if e != 0 {
		return sErr(e)
	}
	ist, e := in.ops.stat(g, in)
	if e != 0 {
		return sErr(e)
	}
	ost, e := out.ops.stat(g, out)
	if e != 0 {
		return sErr(e)
	}
	if ist.dev == ost.dev && ist.ino == ost.ino && ioff < ooff+n && ooff < ioff+n {
		return sErr(lxEINVAL)
	}
	if e := out.sealCheckWrite(ooff, int(n)); e != 0 {
		return sErr(e)
	}
	var total int64
	buf := make([]byte, min(n, ioChunk))
	for total < n {
		chunk := buf[:min(int64(len(buf)), n-total)]
		r, err := g.kread(in, chunk, ioff+total, false)
		if err != nil && r == 0 {
			if total > 0 {
				break
			}
			return sErr(ioErrno(err))
		}
		if r == 0 {
			break
		}
		w, err := g.kwrite(out, chunk[:r], ooff+total, false)
		total += int64(w)
		if err != nil {
			if total == 0 {
				return sErr(ioErrno(err))
			}
			break
		}
	}
	upd := func(d *dfile, addr uint64, base int64) lxErrno {
		if addr != 0 {
			return g.writeOff(addr, base+total)
		}
		if r := d.ops.seek(g, d, base+total, io.SeekStart); r < 0 {
			return lxErrno(-r)
		}
		return 0
	}
	if e := upd(in, offInAddr, ioff); e != 0 {
		return sErr(e)
	}
	if e := upd(out, offOutAddr, ooff); e != 0 {
		return sErr(e)
	}
	if total > 0 {
		g.notifyFd(in, inAccess)
		g.modified(out)
	}
	return total
}

// splice moves up to n bytes between a pipe and another fd by copying through
// the supervisor.
func (g *dguest) splice(inFd int64, offInAddr uint64, outFd int64, offOutAddr uint64, n int64, flags uint64) int64 {
	in, ok := g.ft.get(int(inFd))
	out, ok2 := g.ft.get(int(outFd))
	if !ok || !ok2 || in.fx.opath || out.fx.opath {
		return sErr(lxEBADF)
	}
	if !out.writable() || in.fx.hasFlags && in.fx.oflags&lxOAccmod == lxOWronly {
		return sErr(lxEBADF)
	}
	if !in.hasData() || !out.hasData() {
		return sErr(lxEINVAL)
	}
	inPipe, outPipe := in.isPipe(), out.isPipe()
	if !inPipe && !outPipe {
		return sErr(lxEINVAL)
	}
	if inPipe && offInAddr != 0 || outPipe && offOutAddr != 0 {
		return sErr(lxESPIPE)
	}
	if inPipe && outPipe && g.samePipe(in, out) {
		return sErr(lxEINVAL)
	}
	if n <= 0 {
		return 0
	}
	// The O_NONBLOCK of the side that is not a pipe makes the splice
	// nonblocking, or of either when both are, as Linux's do_splice.
	nb := flags&lxSpliceNonblock != 0
	switch {
	case inPipe && outPipe:
		nb = nb || in.nonblock.Load() || out.nonblock.Load()
	case inPipe:
		nb = nb || out.nonblock.Load()
	default:
		nb = nb || in.nonblock.Load()
	}
	var ioff, ooff int64 = -1, -1
	var e lxErrno
	if offInAddr != 0 {
		if ioff, e = g.readOff(offInAddr); e != 0 {
			return sErr(e)
		}
	}
	if offOutAddr != 0 {
		if ooff, e = g.readOff(offOutAddr); e != 0 {
			return sErr(e)
		}
	}
	if !inPipe && g.readerGone(out) {
		return sErr(lxEPIPE)
	}
	buf := make([]byte, min(n, ioChunk))
	for {
		w, again, e := g.spliceOnce(in, out, buf, ioff, ooff, nb)
		if again {
			continue
		}
		if e != 0 {
			return sErr(e)
		}
		if ioff >= 0 {
			g.writeOff(offInAddr, ioff+int64(w))
		}
		if ooff >= 0 {
			g.writeOff(offOutAddr, ooff+int64(w))
		}
		if w > 0 && !out.isPipe() {
			g.modified(out)
		}
		return int64(w)
	}
}

// spliceOnce moves up to len(buf) bytes from in to out, one of them a pipe,
// as Linux's splice: a pipe read from first holds bytes (or is at its end of
// file), a pipe written to has room, and only what out took is taken from a
// pipe in. again is set, after a wait for out to take bytes, when a pipe out
// with room by its count took none.
func (g *dguest) spliceOnce(in, out *dfile, buf []byte, ioff, ooff int64, nb bool) (n int, again bool, e lxErrno) {
	inPipe, outPipe := in.isPipe(), out.isPipe()
	r, peeked := 0, false
	if inPipe {
		if r, peeked, e = g.pipeHeadWait(in, buf, nb); e != 0 {
			return 0, false, e
		}
	}
	room, known := len(buf), false
	if outPipe {
		k, e := g.pipeSpace(out, nb)
		if e != 0 {
			return 0, false, e
		}
		if known = k >= 0; known {
			room = min(room, k)
		}
	}
	var err error
	switch {
	case peeked:
		if r == 0 {
			return 0, false, 0
		}
		r = min(r, room)
	case ioff >= 0:
		r, err = g.kread(in, buf[:room], ioff, false)
	default:
		r, err = g.kread(in, buf[:room], -1, nb)
	}
	if err != nil && r == 0 {
		return 0, false, ioErrno(err)
	}
	if r == 0 {
		if g.readerGone(out) {
			return 0, false, lxEPIPE
		}
		return 0, false, 0
	}
	var w int
	if ooff >= 0 {
		w, err = g.kwrite(out, buf[:r], ooff, false)
	} else {
		w, err = g.kwrite(out, buf[:r], -1, outPipe && (nb || known || peeked))
	}
	w = max(w, 0)
	if w == 0 && outPipe && !nb && ioErrno(err) == lxEAGAIN {
		if !peeked && !inPipe && ioff < 0 {
			in.ops.seek(g, in, int64(-r), io.SeekCurrent)
		}
		if _, e := g.pollWait([]*dfile{out}, -1, func(m []uint16) bool { return m[0]&pollOutSelect != 0 }); e != 0 {
			return 0, false, e
		}
		return 0, true, 0
	}
	switch {
	case peeked && w > 0:
		g.kread(in, buf[:w], -1, true)
	case !inPipe && ioff < 0 && w < r:
		in.ops.seek(g, in, int64(w-r), io.SeekCurrent)
	}
	if w == 0 && err != nil {
		return 0, false, ioErrno(err)
	}
	return w, false, 0
}

// pipeHeadWait copies the bytes at the head of the pipe in into buf without
// taking them, waiting, unless nb, for it to hold some or reach its end of
// file. peeked is false for a pipe that cannot be read without taking its
// bytes, which the caller then reads.
func (g *dguest) pipeHeadWait(in *dfile, buf []byte, nb bool) (n int, peeked bool, e lxErrno) {
	ps, ok := in.ops.(pipeSplice)
	if !ok {
		return 0, false, 0
	}
	for {
		n, e, ok := ps.head(in, buf)
		if !ok {
			return 0, false, 0
		}
		if e != lxEAGAIN || nb {
			return n, true, e
		}
		if _, e := g.pollWait([]*dfile{in}, -1, func(m []uint16) bool { return m[0]&pollInSelect != 0 }); e != 0 {
			return 0, true, e
		}
	}
}

// pipeSpace waits, unless nb, for the pipe out to have room, and returns it;
// -1 for a pipe that does not tell. EPIPE once no one reads it.
func (g *dguest) pipeSpace(out *dfile, nb bool) (int, lxErrno) {
	ps, ok := out.ops.(pipeSplice)
	for {
		if g.readerGone(out) {
			return 0, lxEPIPE
		}
		if !ok {
			return -1, 0
		}
		k, known := ps.room(out)
		switch {
		case !known:
			return -1, 0
		case k > 0:
			return k, 0
		case nb:
			return 0, lxEAGAIN
		}
		if _, e := g.pollWait([]*dfile{out}, -1, func(m []uint16) bool { return m[0]&pollOutSelect != 0 }); e != 0 {
			return 0, e
		}
	}
}

// tee duplicates up to n of the bytes the pipe in holds into the pipe out,
// without consuming them. It waits, unless SPLICE_F_NONBLOCK, for in to hold
// bytes and for out to have room, as Linux's link_pipe.
func (g *dguest) tee(inFd, outFd int64, n, flags uint64) int64 {
	if flags&^0xf != 0 {
		return sErr(lxEINVAL)
	}
	if n == 0 {
		return 0
	}
	in, ok := g.ft.get(int(inFd))
	out, ok2 := g.ft.get(int(outFd))
	if !ok || !ok2 || in.fx.opath || out.fx.opath {
		return sErr(lxEBADF)
	}
	if !out.writable() || in.fx.hasFlags && in.fx.oflags&lxOAccmod == lxOWronly {
		return sErr(lxEBADF)
	}
	if !in.isPipe() || !out.isPipe() {
		return sErr(lxEINVAL)
	}
	if g.samePipe(in, out) {
		return sErr(lxEINVAL)
	}
	t, ok := in.ops.(teeIO)
	if !ok {
		return sErr(lxEINVAL)
	}
	for {
		r, e := t.ktee(g, in, out, int(min(n, maxRW)))
		if e != lxEAGAIN || flags&lxSpliceNonblock != 0 {
			if e != 0 {
				return sErr(e)
			}
			return int64(r)
		}
		ds := []*dfile{in, out}
		if _, e := g.pollWait(ds, -1, func(m []uint16) bool { return m[0]&pollInSelect != 0 && m[1]&pollOutSelect != 0 }); e != 0 {
			return sErr(e)
		}
	}
}

// sigpipe raises SIGPIPE in the caller's thread for an EPIPE result, as
// Linux's pipe and socket writes do for sendfile, splice, tee and vmsplice.
func (g *dguest) sigpipe(r int64) int64 {
	if r == sErr(lxEPIPE) {
		g.raiseSelf(sigPIPE)
	}
	return r
}

// readerGone reports whether out is a pipe no one reads, which splice and
// sendfile refuse (EPIPE) before taking any bytes, and splice from a pipe at
// its end of file too.
func (g *dguest) readerGone(out *dfile) bool {
	if !out.isPipe() {
		return false
	}
	m, _ := out.ops.poll(g, out, nil)
	return m&lxPollErr != 0
}

func (g *dguest) samePipe(a, b *dfile) bool {
	if a.pipe != nil && b.pipe != nil {
		return a.pipe == b.pipe
	}
	da, ia := g.ident(a)
	db, ib := g.ident(b)
	return da == db && ia == ib
}

// vmsplice on a pipe's write end is writev into it; on its read end, readv.
func (g *dguest) vmsplice(fd int64, iov uint64, cnt int64) int64 {
	d, ok := g.ft.get(int(fd))
	if !ok || !d.isPipe() {
		return sErr(lxEBADF)
	}
	if d.writable() && d.fx.oflags&lxOAccmod == lxOWronly {
		return g.writev(fd, iov, cnt)
	}
	return g.readv(fd, iov, cnt)
}

func (g *dguest) fallocate(fd, mode, off, n int64) int64 {
	d, ok := g.ft.get(int(fd))
	if !ok || d.ops == nil || !d.writable() {
		return sErr(lxEBADF)
	}
	if off < 0 || n <= 0 {
		return sErr(lxEINVAL)
	}
	if mode&lxFallocPunchHole != 0 && mode&lxFallocKeepSize == 0 {
		return sErr(lxEOPNOTSUPP)
	}
	return d.ops.fallocate(g, d, mode, off, n)
}

// fallocateFile services fallocate on a host-backed regular file, under the
// description's seals: a file that manages its own storage (core.Allocator)
// reserves or punches it; otherwise a plain allocate extends the file,
// KEEP_SIZE is a no-op, and a hole is zeroes. A zero-range (which must keep the
// size) zeroes the range.
func (g *dguest) fallocateFile(d *dfile, mode, off, n int64) int64 {
	if off+n < 0 {
		return sErr(lxEFBIG)
	}
	_, size, err := d.hostStat()
	if err != nil {
		return sErr(osErrno(err))
	}
	switch mode {
	case 0, lxFallocKeepSize, lxFallocPunchHole | lxFallocKeepSize, lxFallocZeroRange, lxFallocZeroRange | lxFallocKeepSize:
		g.killPriv(d)
	}
	if a, ok := d.fsFile().(core.Allocator); ok {
		switch mode {
		case 0, lxFallocKeepSize:
			if mode == 0 && off+n > size {
				if e := d.checkSeals(size, off+n, false); e != 0 {
					return sErr(e)
				}
			}
			if err := a.Allocate(off, n, mode != 0); err != nil {
				return sErr(osErrno(err))
			}
			if mode == 0 && off+n > size {
				g.modified(d)
			}
			return 0
		case lxFallocPunchHole | lxFallocKeepSize:
			if e := d.checkSeals(0, 0, true); e != 0 {
				return sErr(e)
			}
			if err := a.PunchHole(off, n); err != nil {
				return sErr(osErrno(err))
			}
			g.modified(d)
			return 0
		}
	}
	switch mode {
	case 0:
	case lxFallocKeepSize:
		return 0
	case lxFallocPunchHole | lxFallocKeepSize, lxFallocZeroRange, lxFallocZeroRange | lxFallocKeepSize:
		if e := d.checkSeals(0, 0, true); e != 0 {
			return sErr(e)
		}
		end := off + n
		if mode&lxFallocKeepSize != 0 {
			end = min(end, size)
		}
		if e := d.zeroRange(off, min(end, size)); e != 0 {
			return sErr(e)
		}
		if end > size {
			if err := d.vf.Truncate(end); err != nil {
				return sErr(osErrno(err))
			}
		}
		g.modified(d)
		return 0
	default:
		return sErr(lxEOPNOTSUPP)
	}
	if off+n <= size {
		return 0
	}
	if e := d.checkSeals(size, off+n, false); e != 0 {
		return sErr(e)
	}
	if err := d.vf.Truncate(off + n); err != nil {
		return sErr(osErrno(err))
	}
	g.modified(d)
	return 0
}

// zeroRange overwrites [off, end) with zeros (a punched hole reads as zeros).
func (d *dfile) zeroRange(off, end int64) lxErrno {
	if end <= off {
		return 0
	}
	z := make([]byte, min(end-off, ioChunk))
	for off < end {
		n, err := d.vf.WriteAt(z[:min(int64(len(z)), end-off)], off)
		if err != nil {
			return osErrno(err)
		}
		off += int64(n)
	}
	return 0
}

// fsync flushes fd's file, its data alone for fdatasync.
func (g *dguest) fsync(fd int64, data bool) int64 {
	d, ok := g.ft.get(int(fd))
	if !ok || d.ops == nil {
		return sErr(lxEBADF)
	}
	return d.ops.fsync(g, d, data)
}

// readahead checks a readahead(2) as Linux does: a readable description of a
// regular file or block device, and a count that is not negative as a file
// offset; the read-ahead itself is the host page cache's.
func (g *dguest) readahead(fd, n int64) int64 {
	d, ok := g.ft.get(int(fd))
	if !ok || d.fx.opath || !d.accessOK(false) {
		return sErr(lxEBADF)
	}
	st, e := d.ops.stat(g, d)
	if e != 0 {
		return sErr(e)
	}
	if t := st.mode & lxSIFMT; t != lxSIFREG && t != lxSIFBLK || n < 0 {
		return sErr(lxEINVAL)
	}
	return 0
}

// fadvise checks a posix_fadvise as Linux does; the advice itself is only a
// hint, which the host's page cache does without.
func (g *dguest) fadvise(fd, n int64, advice uint64) int64 {
	const noreuse = 5 // POSIX_FADV_NOREUSE, the highest
	d, ok := g.ft.get(int(fd))
	switch {
	case !ok:
		return sErr(lxEBADF)
	case d.isPipe():
		return sErr(lxESPIPE)
	case n < 0 || advice > noreuse:
		return sErr(lxEINVAL)
	}
	return 0
}
