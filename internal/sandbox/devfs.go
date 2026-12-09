//go:build darwin || linux || windows

package sandbox

import (
	"crypto/rand"
	"path"
	"strconv"

	"github.com/samyfodil/laboon/core"
	"github.com/samyfodil/laboon/internal/namespace"
)

// memDev is one of Linux's memory devices (drivers/char/mem.c, major 1). The
// supervisor serves them itself: no host device stands behind one, on any host.
type memDev uint8

const (
	devNull    memDev = 3
	devZero    memDev = 5
	devFull    memDev = 7
	devRandom  memDev = 8
	devURandom memDev = 9
)

// memDevOf is the memory device numbered rdev, if laboon serves it.
func memDevOf(rdev uint64) (memDev, bool) {
	if lxMajor(rdev) != 1 {
		return 0, false
	}
	switch m := memDev(lxMinor(rdev)); m {
	case devNull, devZero, devFull, devRandom, devURandom:
		return m, true
	}
	return 0, false
}

// openMemDev opens a description of memory device m for the guest object at
// loc (a synthetic /dev node or one made by mknod), which answers its fstat and
// attribute changes.
func (g *dguest) openMemDev(m memDev, loc namespace.Loc, gp string) *dfile {
	d := &dfile{gp: gp, stub: -1, ops: devOps{m: m}}
	d.holdNode(loc)
	return d
}

// isZeroDev reports whether d is /dev/zero, whose mapping is anonymous memory.
func (d *dfile) isZeroDev() bool {
	dv, ok := d.ops.(devOps)
	return ok && dv.m == devZero
}

// devOps is an open memory device, Linux's null_fops, zero_fops, full_fops and
// the random devices' fops.
type devOps struct {
	fsXattrs
	noMap
	m memDev
}

func (o devOps) fill(b []byte) {
	switch o.m {
	case devRandom, devURandom:
		rand.Read(b)
	default:
		clear(b)
	}
}

func (o devOps) kread(_ *dguest, _ *dfile, b []byte, _ int64, _ bool) (int, error) {
	if o.m == devNull {
		return 0, nil
	}
	o.fill(b)
	return len(b), nil
}

func (o devOps) kwrite(_ *dguest, _ *dfile, b []byte, _ int64, _ bool) (int, error) {
	if o.m == devFull {
		return 0, lxErr(lxENOSPC)
	}
	return len(b), nil
}

func (o devOps) read(g *dguest, d *dfile, v [][2]uint64, _ int64) int64 {
	if badLen(v) {
		return sErr(lxEINVAL)
	}
	if !d.accessOK(false) {
		return sErr(lxEBADF)
	}
	if o.m == devNull {
		return 0
	}
	n := iovTotal(v)
	var total int
	for total < n {
		b := g.ioBuf(min(n-total, ioChunk))
		o.fill(b)
		if g.scatter(v, total, b) != 0 {
			break
		}
		total += len(b)
	}
	if total == 0 && n > 0 {
		return sErr(lxEFAULT)
	}
	return int64(total)
}

func (o devOps) write(g *dguest, d *dfile, v [][2]uint64) int64 {
	if badLen(v) {
		return sErr(lxEINVAL)
	}
	if !d.accessOK(true) {
		return sErr(lxEBADF)
	}
	n := iovTotal(v)
	switch o.m {
	case devFull:
		return sErr(lxENOSPC)
	case devRandom, devURandom:
		// The bytes are mixed into the input pool, so they are read.
		for off := 0; off < n; off += ioChunk {
			if _, e := g.gather(v, off, min(n-off, ioChunk)); e != 0 {
				if off == 0 {
					return sErr(e)
				}
				return int64(off)
			}
		}
	}
	return int64(n)
}

func (o devOps) pread(g *dguest, d *dfile, v [][2]uint64, off int64) int64 {
	if off < 0 {
		return sErr(lxEINVAL)
	}
	return o.read(g, d, v, 0)
}

func (o devOps) pwrite(g *dguest, d *dfile, v [][2]uint64, off int64) int64 {
	if off < 0 {
		return sErr(lxEINVAL)
	}
	return o.write(g, d, v)
}

// seek leaves the position at 0 whatever is asked: null_lseek for null, zero
// and full, noop_llseek (which never moved it) for the random devices.
func (devOps) seek(*dguest, *dfile, int64, int64) int64 { return 0 }

func (devOps) getdents(*dguest, *dfile, uint64, int64) int64 { return sErr(lxENOTDIR) }

// The random devices' ioctls (linux/random.h).
const (
	lxRndGetEntCnt   = 0x80045200
	lxRndAddToEntCnt = 0x40045201
	lxRndAddEntropy  = 0x40085203
	lxRndZapEntCnt   = 0x5204
	lxRndClearPool   = 0x5206
	lxRndReseedCrng  = 0x5207
)

// ioctl: the memory devices have none; the random devices answer
// RNDGETENTCNT with a full pool and refuse the ones that change the pool,
// which need CAP_SYS_ADMIN in the initial namespace, as random_ioctl.
func (o devOps) ioctl(g *dguest, d *dfile, req, arg uint64) int64 {
	if o.m != devRandom && o.m != devURandom {
		return sErr(lxENOTTY)
	}
	switch req {
	case lxRndGetEntCnt:
		var b [4]byte
		put32(b[:], 256)
		return g.putMem(arg, b[:])
	case lxRndAddToEntCnt, lxRndAddEntropy, lxRndZapEntCnt, lxRndClearPool, lxRndReseedCrng:
		return sErr(lxEPERM)
	}
	return sErr(lxEINVAL)
}

// poll: /dev/random is readable once the pool is, which it always is here
// (random_poll); the others have no poll of their own.
func (o devOps) poll(*dguest, *dfile, *waiter) (uint16, pollKind) {
	if o.m == devRandom {
		return lxPollIn | lxPollRdnorm, pollQueue
	}
	return pollDefaultMask, pollFixed
}

func (devOps) stat(g *dguest, d *dfile) (lxStat, lxErrno) {
	var a core.Attr
	if h := d.metaFile(); h != nil {
		info, err := h.Stat()
		if err != nil {
			return lxStat{}, osErrno(err)
		}
		a = info.Attr()
	} else {
		var err error
		if a, err = d.sn.Stat(); err != nil {
			return lxStat{}, osErrno(err)
		}
	}
	st := nodeStat(a, d.sn.ID())
	d.attrs().over(&st)
	return st, 0
}

func (devOps) setattr(g *dguest, d *dfile, u core.AttrUpdate) lxErrno {
	return g.handleSetAttr(d, u)
}

func (devOps) statfs(g *dguest, d *dfile) (core.StatFS, error) { return g.statfsOf(d) }

func (devOps) truncate(*dguest, *dfile, int64) int64                { return sErr(lxEINVAL) }
func (devOps) fallocate(*dguest, *dfile, int64, int64, int64) int64 { return sErr(lxENODEV) }
func (devOps) fsync(*dguest, *dfile, bool) int64                    { return sErr(lxEINVAL) }
func (devOps) setFlags(*dguest, *dfile, int64)                      {}
func (devOps) release(d *dfile)                                     { d.releaseAll() }

// openTermDev opens the terminal device numbered rdev, through the node at
// loc: the pty multiplexor, the controlling terminal, or a pty slave. ok is
// false for any other device.
func (g *dguest) openTermDev(loc namespace.Loc, rdev uint64, flags int64) (int64, bool) {
	switch major, minor := lxMajor(rdev), lxMinor(rdev); {
	case major == 5 && minor == 2:
		in, e := g.ptmxInst(loc)
		if e != 0 {
			return sErr(e), true
		}
		return g.openPtmx(in, loc, flags), true
	case major == 5 && minor == 0:
		d := g.term.cttyOf(g.mySid())
		if d == nil {
			return sErr(lxENXIO), true
		}
		return g.openSlave(d, loc, flags|lxONoctty), true
	case major == 136:
		in := ptsOf(loc.FS)
		if in == nil {
			return sErr(lxEIO), true // pts_unix98_lookup finds no pty off devpts
		}
		d := in.dev(int(minor))
		if d == nil {
			return sErr(lxENOENT), true
		}
		return g.openSlave(d, loc, flags), true
	}
	return 0, false
}

// ptmxInst is the devpts instance Linux's devpts_acquire gives the ptmx at
// loc: its own on a devpts, else the one mounted at "pts" beside it
// (ptsBeside).
func (g *dguest) ptmxInst(loc namespace.Loc) (*ptsInst, lxErrno) {
	if in := ptsOf(loc.FS); in != nil {
		return in, 0
	}
	if loc.FS == nil || loc.Node == nil || loc.Node.ID() == loc.FS.Root().ID() {
		return nil, lxENOENT
	}
	_, in, e := g.ptsBeside(loc.Path)
	return in, e
}

// ptsBeside is the devpts instance mounted at "pts" beside p and where it
// is, as Linux's devpts_ptmx_path finds it: ENOENT with nothing there,
// ENODEV for anything but a devpts's root.
func (g *dguest) ptsBeside(p string) (namespace.Loc, *ptsInst, lxErrno) {
	pts, err := g.vns().Resolve(path.Join(path.Dir(p), "pts"), false)
	if err != nil || pts.Node == nil {
		return pts, nil, lxENOENT
	}
	in := ptsOf(pts.FS)
	if in == nil || pts.Node.Kind() != core.Dir || pts.Node.ID() != pts.FS.Root().ID() {
		return pts, nil, lxENODEV
	}
	return pts, in, 0
}

// peerLoc is the node of d's slave that TIOCGPTPEER opens for the master
// opened at at, as Linux's devpts_mntget finds its mount: the devpts at is
// on when that is d's and at is not a bind of the one file, else the devpts
// beside at, which must be d's (ENODEV).
func (g *dguest) peerLoc(d *ttyDev, at namespace.Loc) (namespace.Loc, lxErrno) {
	dir := path.Dir(at.Path)
	if at.FS == nil || at.Node == nil || ptsOf(at.FS) != d.inst || at.Node.ID() == at.FS.Root().ID() {
		pts, in, e := g.ptsBeside(at.Path)
		if e != 0 {
			return namespace.Loc{}, e
		}
		if in != d.inst {
			return namespace.Loc{}, lxENODEV
		}
		dir = pts.Path
	}
	loc, err := g.vns().Resolve(path.Join(dir, strconv.Itoa(d.idx)), false)
	if err != nil {
		return namespace.Loc{}, osErrno(err)
	}
	return loc, 0
}

// openTTY opens the guest terminal device the walk found, reporting false
// when it is not one of them. A terminal is told by its device, as the kernel
// picks a driver by device number.
func (g *dguest) openTTY(loc namespace.Loc, flags int64) (int64, bool) {
	n, e, ok := pseudoAt(loc)
	if !ok || e != 0 || n.kind != pDev {
		return 0, false
	}
	return g.openTermDev(loc, n.rdev, flags)
}

// reopen of a device: a new description of the same device and guest object,
// with a handle of its own on the object, which still reaches it unlinked.
func (o devOps) reopen(g *dguest, d *dfile, _ int64) (*dfile, lxErrno) {
	nd := &dfile{gp: d.gp, stub: -1, ops: o, sn: d.sn, spec: d.spec}
	if du, ok := d.metaFile().(interface{ Dup() (core.File, error) }); ok {
		nf, err := du.Dup()
		if err != nil {
			return nil, osErrno(err)
		}
		nd.hf = nf
		g.ov.trackFile(nd)
	}
	return nd, 0
}
