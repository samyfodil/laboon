//go:build darwin || linux || windows

package sandbox

import (
	"errors"
	"os"
	"path"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/samyfodil/laboon/core"
	"github.com/samyfodil/laboon/filesystems/hostfs"
	"github.com/samyfodil/laboon/internal/namespace"
)

// open(2) semantics over the overlay: openat/openat2 flags, O_PATH and
// O_TMPFILE descriptions, memfd_create, close_range.

// Linux open flags not in the shared block (arm64 values).
const (
	lxONoctty    = 0x100
	lxODsync     = 0x1000
	lxOAsync     = 0x2000
	lxODirectory = 0x4000
	lxONofollow  = 0x8000
	lxODirect    = 0x10000
	lxOLargefile = 0x20000
	lxONoatime   = 0x40000
	lxOSync      = 0x101000
	lxOPath      = 0x200000
	lxOTmpfile   = 0x400000 // __O_TMPFILE; O_TMPFILE adds O_DIRECTORY

	// status flags F_GETFL reports and F_SETFL may change
	lxOStatusKeep = lxOAccmod | lxOAppend | lxODsync | lxOSync | lxODirect | lxOLargefile | lxONoatime | lxOPath | lxOAsync
	lxOSetflMask  = lxOAppend | lxONonblock | lxOAsync | lxODirect | lxONoatime

	lxOpenat2     = 437
	lxCloseRange  = 436
	lxMemfdCreate = 279

	lxResolveNoXdev       = 0x01
	lxResolveNoMagiclinks = 0x02
	lxResolveNoSymlinks   = 0x04
	lxResolveBeneath      = 0x08
	lxResolveInRoot       = 0x10
	lxResolveCached       = 0x20

	lxMfdCloexec      = 1
	lxMfdAllowSealing = 2
	lxMfdHugetlb      = 4
	lxMfdNoexecSeal   = 8
	lxMfdExec         = 0x10
	lxMfdHugeMask     = 0x3f << 26 // MFD_HUGE_* page-size bits

	lxSealSeal   = 1
	lxSealShrink = 2
	lxSealGrow   = 4
	lxSealWrite  = 8
	lxSealFWrite = 0x10
)

// fileX is the filesystem state of an open-file description beyond the host
// file: the Linux status flags, O_PATH/unnamed markers, memfd seals, the
// inotify instance behind an inotify fd and the lock bookkeeping.
type fileX struct {
	oflags   int64 // access mode + status flags (lxOStatusKeep), when hasFlags
	hasFlags bool
	opath    bool // O_PATH: names a file, no I/O (f is nil)
	unnamed  bool // O_TMPFILE or memfd: no name in the guest namespace
	memfd    bool
	tmpExcl  bool           // O_TMPFILE|O_EXCL: never given a name
	pseudo   bool           // made by memfd_create, which Linux does not count as a writer
	seals    *atomic.Uint32 // a memfd's seals, shared by every description of it
	pipeSz   atomic.Int32
	pipeSeen atomic.Uint64 // a FIFO read end opened non-blocking with no writer: the writer generation then, plus one (darwin's supervisor FIFO)
	in       *inotify
	dn       atomic.Pointer[inotify] // F_NOTIFY on a directory
	sigio    atomic.Int32            // F_SETSIG
	locked   atomic.Bool             // holds flock or OFD locks, released with the description
	moved    atomic.Pointer[string]  // the guest path after a rename moved the file
	attrs    nodeAttrs               // what fchmod, fchown and futimens gave an object of no named filesystem
	ov       *ovState                // registry the description is tracked in for renames
}

// name is the description's current guest path: where it was opened, or where
// a later rename of it (or of a directory above it) moved it.
func (d *dfile) name() string {
	if p := d.fx.moved.Load(); p != nil {
		return *p
	}
	return d.gp
}

// movedPath maps p from under a to under b.
func movedPath(p, a, b string) (string, bool) {
	if p == a {
		return b, true
	}
	if strings.HasPrefix(p, a+"/") {
		return b + p[len(a):], true
	}
	return "", false
}

func (o *ovState) trackFile(d *dfile) {
	o.filesMu.Lock()
	if o.files == nil {
		o.files = map[*dfile]struct{}{}
	}
	o.files[d] = struct{}{}
	o.filesMu.Unlock()
	d.fx.ov = o
}

func (o *ovState) untrackFile(d *dfile) {
	o.filesMu.Lock()
	delete(o.files, d)
	o.filesMu.Unlock()
}

// retarget moves open descriptions under from to the same place under to (and,
// for an exchange, the other way), as Linux open files follow their inode.
func (o *ovState) retarget(from, to string, exchange bool) {
	o.filesMu.Lock()
	defer o.filesMu.Unlock()
	for d := range o.files {
		p := d.name()
		np, ok := movedPath(p, from, to)
		if !ok && exchange {
			np, ok = movedPath(p, to, from)
		}
		if ok {
			d.fx.moved.Store(&np)
		}
	}
}

// writable reports whether the description was opened for writing.
func (d *dfile) writable() bool {
	if !d.fx.hasFlags {
		return true
	}
	m := d.fx.oflags & lxOAccmod
	return m == lxOWronly || m == lxORdwr
}

func (x *fileX) sealBits() uint32 {
	if x.seals == nil {
		return 0
	}
	return x.seals.Load()
}

// checkSeals enforces memfd seals for a size change from size to newSize (and
// a data write when write is set).
func (d *dfile) checkSeals(size, newSize int64, write bool) lxErrno {
	s := d.fx.sealBits()
	if s == 0 {
		return 0
	}
	switch {
	case write && s&(lxSealWrite|lxSealFWrite) != 0:
		return lxEPERM
	case newSize < size && s&lxSealShrink != 0:
		return lxEPERM
	case newSize > size && s&lxSealGrow != 0:
		return lxEPERM
	}
	return 0
}

func init() {
	syscalls[lxOpenat2] = func(g *dguest, a [6]uint64) int64 { return g.openat2(int64(a[0]), a[1], a[2], a[3]) }
	syscalls[lxCloseRange] = func(g *dguest, a [6]uint64) int64 { return g.closeRange(uint32(a[0]), uint32(a[1]), uint32(a[2])) }
	syscalls[lxMemfdCreate] = func(g *dguest, a [6]uint64) int64 { return g.memfdCreate(a[0], uint32(a[1])) }
}

type openHow struct {
	flags, mode, resolve uint64
	raced                bool        // a create lost to another process's: open what it made
	found, stale         core.NodeID // the object this lookup found; the one the last lost
	gone                 bool        // the found object was gone, not replaced
}

func (g *dguest) openat(dirfd int64, pathAddr uint64, flags, mode int64) int64 {
	p, err := g.readCStr(pathAddr)
	if err != nil {
		return sErr(lxEFAULT)
	}
	// open(2) ignores unknown flag bits; openat2 rejects them.
	return g.openPath(dirfd, p, openHow{flags: uint64(uint32(flags)), mode: uint64(mode) & 0o7777})
}

func (g *dguest) openat2(dirfd int64, pathAddr, howAddr, size uint64) int64 {
	if size < 24 {
		return sErr(lxEINVAL)
	}
	if size > 4096 {
		return sErr(lxE2BIG)
	}
	b, err := g.readMem(howAddr, int(size))
	if err != nil {
		return sErr(lxEFAULT)
	}
	for _, x := range b[24:] {
		if x != 0 {
			return sErr(lxE2BIG)
		}
	}
	how := openHow{flags: le64(b), mode: le64(b[8:]), resolve: le64(b[16:])}
	// open and openat reach the shared table through toGeneric, which swaps the
	// few open flags whose bit differs on x86-64 to the generic values the code
	// below uses; openat2's flags come from this struct, so swap them here too.
	how.flags = g.abi().oflags(how.flags)
	const known = lxOAccmod | lxOCreat | lxOExcl | lxONoctty | lxOTrunc | lxOAppend | lxONonblock |
		lxODsync | lxOAsync | lxODirectory | lxONofollow | lxODirect | lxOLargefile | lxONoatime |
		lxOCloexec | lxOSync | lxOPath | lxOTmpfile
	if how.flags&^known != 0 || how.flags&lxOAccmod == 3 {
		return sErr(lxEINVAL)
	}
	if how.mode != 0 && how.flags&(lxOCreat|lxOTmpfile) == 0 || how.mode&^0o7777 != 0 {
		return sErr(lxEINVAL)
	}
	if how.resolve&^0x3f != 0 || how.resolve&(lxResolveBeneath|lxResolveInRoot) == lxResolveBeneath|lxResolveInRoot {
		return sErr(lxEINVAL)
	}
	if how.flags&lxOPath != 0 && how.flags&^(lxOPath|lxOCloexec|lxODirectory|lxONofollow) != 0 {
		return sErr(lxEINVAL)
	}
	if how.resolve&lxResolveCached != 0 && how.flags&(lxOCreat|lxOTrunc|lxOTmpfile) != 0 {
		return sErr(lxEAGAIN)
	}
	p, err := g.readCStr(pathAddr)
	if err != nil {
		return sErr(lxEFAULT)
	}
	return g.openPath(dirfd, p, how)
}

// resolveHow resolves p against dirfd under openat2's RESOLVE_* restrictions.
// IN_ROOT treats dirfd as the root; BENEATH refuses to leave it; NO_SYMLINKS
// refuses any symlink and NO_MAGICLINKS a procfs magic link.
func (g *dguest) resolveHow(dirfd int64, p string, follow bool, resolve uint64) (namespace.Loc, lxErrno) {
	w := namespace.Walk{
		Root:       g.rootLoc(),
		InRoot:     resolve&lxResolveInRoot != 0,
		Beneath:    resolve&lxResolveBeneath != 0,
		NoSymlinks: resolve&lxResolveNoSymlinks != 0,
		NoMagic:    resolve&(lxResolveNoMagiclinks|lxResolveNoSymlinks) != 0,
		FollowLast: follow,
	}
	if !path.IsAbs(p) || w.InRoot || w.Beneath {
		var e lxErrno
		if w.Start, e = g.startLoc(dirfd); e != 0 {
			return namespace.Loc{}, e
		}
	}
	loc, err := w.Loc(g.vns(), p)
	if err != nil {
		return namespace.Loc{}, osErrno(err)
	}
	return loc, 0
}

// openPath opens p. Where the object its lookup found is no longer reached
// by the time the open acts on it (another one took its name, and its
// backend kept nothing of it), it looks the name up again, as Linux does on
// ESTALE, for as long as each lookup finds another object: each retry
// follows a change another process completed, and one that finds the same
// object again ends it.
func (g *dguest) openPath(dirfd int64, p string, how openHow) int64 {
	for {
		how.found, how.gone = core.NodeID{}, false
		fd := g.openOnce(dirfd, p, &how)
		if fd != sErr(lxESTALE) {
			return fd
		}
		if how.found == how.stale {
			if how.gone {
				return sErr(lxENOENT)
			}
			return fd
		}
		how.stale = how.found
		g.vns().Invalidate()
	}
}

func (g *dguest) openOnce(dirfd int64, p string, how *openHow) (fd int64) {
	flags := int64(how.flags)
	if p == "" {
		return sErr(lxENOENT)
	}
	if len(p) >= 4096 {
		return sErr(lxENAMETOOLONG)
	}
	opath := flags&lxOPath != 0
	if opath {
		flags &= lxOPath | lxOCloexec | lxODirectory | lxONofollow
	}
	tmpfile := flags&lxOTmpfile != 0
	creat := flags&lxOCreat != 0 && !tmpfile
	excl := creat && flags&lxOExcl != 0
	slash := strings.HasSuffix(p, "/")
	follow := (flags&lxONofollow == 0 && !excl) || slash
	wloc, e := g.resolveHow(dirfd, p, follow, how.resolve)
	if e != 0 {
		return sErr(e)
	}
	walked(g, "open", wloc)
	gp := wloc.Path
	if wloc.Node != nil {
		how.found = wloc.Node.ID()
	}
	if !opath && !follow && !excl && wloc.Node != nil && wloc.Node.Kind() == core.Symlink {
		return sErr(lxELOOP) // may_open refuses a symlink, a magic link too
	}
	if (creat || flags&lxOAccmod != lxORdonly || flags&lxOTrunc != 0) && readOnlyMount(wloc) {
		return sErr(lxEROFS)
	}
	if !opath {
		if fd, ok := g.openTTY(wloc, flags); ok {
			return fd
		}
		if fd, ok := g.pseudoOpen(wloc, flags); ok {
			return fd // /proc, /sys, /dev (procfs_darwin.go)
		}
	}
	// A node the walk found that is gone by the time it is used is stale,
	// not missing: its name may reach another object now.
	stale := func(e lxErrno) lxErrno {
		if e == lxENOENT {
			how.gone = true
			return lxESTALE
		}
		return e
	}
	var fi os.FileInfo
	se := lxENOENT
	if wloc.Node != nil {
		fi, se = g.lstatLoc(wloc)
		se = stale(se)
	}
	if de := g.dacOpen(wloc, fi, flags); de != 0 {
		return sErr(de)
	}
	if se != 0 {
		if se != lxENOENT || !creat {
			return sErr(se)
		}
		if slash {
			return sErr(lxEISDIR)
		}
		if flags&lxODirectory != 0 {
			return sErr(lxEINVAL)
		}
		fd := g.createFile(wloc, flags, int64(how.mode))
		if fd == sErr(lxEEXIST) && !excl && !how.raced {
			// Another process made it since the lookup: O_CREAT without
			// O_EXCL opens what is there, as on Linux.
			how.raced = true
			return g.openPath(dirfd, p, *how)
		}
		return fd
	}
	isDir := fi.IsDir()
	switch {
	case excl:
		return sErr(lxEEXIST)
	case fi.Mode()&os.ModeSymlink != 0 && !opath:
		return sErr(lxELOOP)
	case flags&lxODirectory != 0 && !isDir:
		return sErr(lxENOTDIR)
	case slash && !isDir:
		return sErr(lxENOTDIR)
	}
	loc := wloc
	defer func() {
		if fd == sErr(lxENOENT) {
			fd = sErr(stale(lxENOENT))
		}
	}()
	if opath {
		d := pathDesc(loc, gp)
		d.isDir = isDir
		if isDir {
			d.dirNode, d.dirFS, d.dirMnt = d.path.Node, d.path.FS, d.path.Mnt
		}
		d.fx.oflags, d.fx.hasFlags = lxOPath, true
		return g.installD(d, flags)
	}
	if tmpfile {
		if !isDir {
			return sErr(lxENOTDIR)
		}
		return g.openTmpfile(loc, flags, int64(how.mode))
	}
	wr := flags&lxOAccmod != lxORdonly
	if isDir {
		if wr || creat {
			return sErr(lxEISDIR)
		}
		return g.openDirLoc(loc, gp, flags)
	}
	if fi.Mode()&os.ModeNamedPipe != 0 {
		// A FIFO blocks on open until its peer end is open; run that wait as an
		// interruptible rendezvous rather than an uncancelable host open.
		d, e := g.fifoDesc(loc, gp, flags)
		if e != 0 {
			return sErr(e)
		}
		return g.installD(d, flags)
	}
	return g.openRest(loc, fi, flags, wr)
}

// found is the location the walk found: the object itself, or, for a walk
// that kept no node, the object its path reaches now.
func (g *dguest) found(wloc namespace.Loc) (namespace.Loc, lxErrno) {
	if wloc.Node != nil {
		return wloc, 0
	}
	loc, err := g.vns().Resolve(wloc.Path, false)
	if err != nil {
		return namespace.Loc{}, osErrno(err)
	}
	return loc, 0
}

// lstatLoc is lstatGuest of the object the walk found.
func (g *dguest) lstatLoc(wloc namespace.Loc) (os.FileInfo, lxErrno) {
	gp := wloc.Path
	if wloc.Node == nil {
		return g.lstatGuest(gp)
	}
	if fi, e, ok := g.ttyLstat(gp); ok {
		return fi, e
	}
	g.ov.mk.await(gp)
	a, err := wloc.Node.Stat()
	if err != nil {
		return nil, osErrno(err)
	}
	return core.FileInfo(path.Base(gp), a, wloc.Node.ID()), 0
}

// lstatFound is lstatLoc, where a missing name its walk looked up in a
// directory is missing without a second walk.
func (g *dguest) lstatFound(loc namespace.Loc) (os.FileInfo, lxErrno) {
	if loc.Node == nil && loc.Dir != nil {
		return nil, lxENOENT
	}
	return g.lstatLoc(loc)
}

// dirOf is the directory loc's final name is in: the one its walk looked the
// name up in, else the one its path's directory resolves to.
func (g *dguest) dirOf(loc namespace.Loc) (namespace.Loc, lxErrno) {
	if loc.Dir != nil {
		return namespace.Loc{FS: loc.FS, Node: loc.Dir, Path: path.Dir(loc.Path)}, 0
	}
	ploc, err := g.vns().Resolve(path.Dir(loc.Path), true)
	if err != nil {
		return namespace.Loc{}, osErrno(err)
	}
	return ploc, 0
}

// emptyDir reports whether the directory loc found has no entries.
func (g *dguest) emptyDir(loc namespace.Loc) bool {
	if loc.Node == nil {
		l, err := g.vns().Resolve(loc.Path, true)
		if err != nil {
			return true // the removal reports why
		}
		loc = l
	}
	des, err := loc.FS.ReadDir(loc.Node)
	return err == nil && len(des) == 0
}

// openDirLoc opens the directory at loc, reached at gp, for reading.
func (g *dguest) openDirLoc(loc namespace.Loc, gp string, flags int64) int64 {
	d, e := g.dirDesc(loc, gp)
	if e != 0 {
		return sErr(e)
	}
	return g.installD(d, flags)
}

// dirDesc is a new description of the directory at loc, reached at gp.
func (g *dguest) dirDesc(loc namespace.Loc, gp string) (*dfile, lxErrno) {
	f, mem, e := g.openDir(loc, gp)
	if e != 0 {
		return nil, e
	}
	d := &dfile{f: f, gp: gp, isDir: true, stub: -1, mem: mem, dirNode: loc.Node, dirFS: loc.FS, dirMnt: loc.Mnt, dirRel: core.Hold(loc.Node)}
	if mem == nil {
		d.dh = dirHandle(loc.Node)
	}
	return d, 0
}

// openRest opens gp, found as fi, which is no directory or FIFO.
func (g *dguest) openRest(loc namespace.Loc, fi os.FileInfo, flags int64, wr bool) int64 {
	gp := loc.Path
	if fi.Mode()&os.ModeDevice != 0 {
		if m, _ := g.mountOf(loc); m.flags&msNodev != 0 || m.sbNodev() {
			return sErr(lxEACCES) // may_open_dev
		}
	}
	if fi.Mode()&os.ModeCharDevice != 0 {
		// A device node the guest made with mknod (a container runtime fills the
		// container's /dev): the backend holds a placeholder, so open the host
		// device its number maps to, as the synthetic /dev nodes do.
		return g.openVirtualDev(loc, flags)
	}
	if !fi.Mode().IsRegular() {
		// A socket opens as nothing (sock_no_open), and a block device has no
		// driver laboon serves: both ENXIO, as Linux gives for a device with
		// no device behind it.
		return sErr(lxENXIO)
	}
	if wr || flags&lxOTrunc != 0 {
		// A writable open copies the file up and opens the top copy, in the
		// backend (ovNode.Open on a write flag copies up first).
		nf, err := loc.Node.Open(goOpenFlags(flags) &^ (os.O_CREATE | os.O_EXCL))
		if err != nil {
			return sErr(osErrno(err))
		}
		if flags&lxOTrunc != 0 {
			g.killPrivAt(loc)
			// The backend truncated the file; a live shared backing is the
			// file's copy while it is mapped, so it is truncated too.
			if wr {
				err := g.truncated(g.dfs.sharedOf(loc.Node, nf), func() error {
					_, err := g.dfs.truncateShared(loc.Node, nf, 0)
					return err
				})
				if err != nil {
					nf.Close()
					return sErr(osErrno(err))
				}
			}
			g.fileModified(nf)
		}
		fd := g.install(loc, nf, gp, flags)
		if fd >= 0 && flags&lxOTrunc != 0 {
			g.notify(gp, inModify, 0)
		}
		return fd
	}
	// A read-only open of a regular file (dirs, fifos, devices and writable opens
	// are handled above). A host backend returns an *os.File; an in-memory backend
	// (tmpfs, WithMount) returns a core.File served through the vfs interface.
	nf, err := loc.Node.Open(goOpenFlags(flags) &^ (os.O_CREATE | os.O_EXCL | os.O_TRUNC))
	if err != nil {
		return sErr(osErrno(err))
	}
	return g.install(loc, nf, gp, flags)
}

// readOnlyMount reports whether the walk found a regular file, directory or
// symlink in a read-only bind mount, so a write-mode open there is refused
// with EROFS; a special's data is not the mount's (Linux's sb_permission).
func readOnlyMount(loc namespace.Loc) bool {
	if loc.Node == nil || !core.IsReadOnly(loc.FS) {
		return false
	}
	switch loc.Node.Kind() {
	case core.Reg, core.Dir, core.Symlink:
		return true
	}
	return false
}

// openVirtualDev opens a mknod'd char device by its number, as the kernel
// picks a driver: a memory device or a terminal laboon serves, or an attached
// Device; any other number has no driver (ENXIO).
func (g *dguest) openVirtualDev(loc namespace.Loc, flags int64) int64 {
	gp := loc.Path
	a, err := loc.Node.Stat()
	if err != nil {
		return sErr(osErrno(err))
	}
	if m, ok := memDevOf(a.Rdev); ok {
		return g.installD(g.openMemDev(m, loc, gp), flags)
	}
	if fd, ok := g.openTermDev(loc, a.Rdev, flags); ok {
		return fd
	}
	d := &dfile{gp: gp, stub: -1}
	d.holdNode(loc)
	if fd, ok := g.openDeviceBacking(d, a.Rdev, flags); ok {
		return fd
	}
	d.releaseNode()
	return sErr(lxENXIO) // a device laboon does not back
}

// holdNode gives d, whose data plane is another object (a mknod'd device served
// by a host device), the guest object's own vfs node at loc and handle, so
// fstat answers from them live: the node's identity, and the attributes of its
// host-backed handle, which follows the object across rename and sees every
// metadata change, or for an in-memory backend of the node itself.
func (d *dfile) holdNode(loc namespace.Loc) {
	n := loc.Node
	d.sn, d.spec = n, loc
	if h, err := n.Open(os.O_RDONLY); err == nil {
		if hostBacked(h) {
			d.hf = h
			return
		}
		h.Close()
	}
}

// dirAt is the directory d opened, with its filesystem: its held node, which
// reaches that directory wherever its name has gone; ok is false for a
// description of no directory.
func (g *dguest) dirAt(d *dfile) (core.FileSystem, core.Node, bool) {
	if !d.dirOpen() {
		return nil, nil, false
	}
	return d.dirFS, d.dirNode, true
}

// dirOpen is whether d is a directory opened for reading.
func (d *dfile) dirOpen() bool { return d.isDir && d.dirNode != nil && !d.fx.opath }

// metaFile is the handle d's metadata is read and changed through: a lower
// device's copy-up once it has one, else the vfs handle hf.
func (d *dfile) metaFile() core.File {
	if up := d.devUp.Load(); up != nil {
		return *up
	}
	return d.hf
}

// copiedUp gives every open device of n, which a metadata change has just
// copied up, a handle on the copy, so its fstat and later changes follow the
// object there as Linux overlayfs does, not the lower placeholder it was opened
// on.
func (o *ovState) copiedUp(n core.Node) {
	if k := n.Kind(); k != core.Chardev && k != core.Blockdev {
		return
	}
	id := n.ID()
	// Held across the opens, so a description released meanwhile (untracked
	// before unref closes its devUp) never keeps one.
	o.filesMu.Lock()
	defer o.filesMu.Unlock()
	for d := range o.files {
		if d.sn == nil || d.vf != nil || d.devUp.Load() != nil || core.WritableInPlace(d.sn) || d.sn.ID() != id {
			continue
		}
		h, err := n.Open(os.O_RDONLY)
		if err != nil {
			return
		}
		if !hostBacked(h) || !d.devUp.CompareAndSwap(nil, &h) {
			h.Close()
		}
	}
}

// releaseNode closes what holdNode took, for a description never installed.
func (d *dfile) releaseNode() {
	if d.hf != nil {
		d.hf.Close()
		d.hf = nil
	}
	d.sn, d.spec = nil, namespace.Loc{}
}

// createFile creates gp (which does not exist) in the upper layer.
func (g *dguest) createFile(at namespace.Loc, flags, mode int64) int64 {
	gp := at.Path
	perm := g.createPerm(mode)
	// Create the empty file in the backend (copy-up of parents, mode floor and
	// sub-floor override all there), then open it for the fd: in the
	// directory the walk looked the name up in, whatever was renamed since.
	ploc := namespace.Loc{FS: at.FS, Node: at.Dir, Path: path.Dir(gp), Mnt: at.Mnt}
	if at.Dir == nil {
		var err error
		if ploc, err = g.vns().Resolve(path.Dir(gp), true); err != nil {
			return sErr(osErrno(err))
		}
	}
	c, err := g.create(ploc, gp, core.CreateSpec{Kind: core.Reg, Mode: perm})
	if err != nil {
		return sErr(osErrno(err))
	}
	nf, err := c.Open(goOpenFlags(flags) &^ (os.O_CREATE | os.O_EXCL))
	if err != nil {
		return sErr(osErrno(err))
	}
	fd := g.install(namespace.Loc{FS: ploc.FS, Node: c, Mnt: ploc.Mnt}, nf, gp, flags)
	if fd >= 0 {
		g.notify(gp, inCreate, 0)
	}
	return fd
}

// openTmpfile makes an O_TMPFILE file in the directory at dir: an object of
// the directory's filesystem with no name, which linkat can give names, where
// the filesystem makes one (core.Tmpfiler), else a file of the run's private
// layer, whose data linkat copies.
func (g *dguest) openTmpfile(dir namespace.Loc, flags, mode int64) int64 {
	if flags&lxOAccmod == lxORdonly {
		return sErr(lxEINVAL)
	}
	d, e := g.tmpfileDesc(dir, g.createPerm(mode))
	if d == nil && e == 0 {
		d, e = g.anonDesc("", g.createPerm(mode))
	}
	if e != 0 {
		return sErr(e)
	}
	d.fx.tmpExcl = flags&lxOExcl != 0
	// Linux names it #<ino> in dir, a name no lookup finds (d_tmpfile).
	d.gp = path.Join(dir.Path, "#"+strconv.FormatUint(d.vn.ID().Ino, 10)) + " (deleted)"
	d.vmnt = dir.Mnt
	return g.installD(d, flags)
}

// install tracks a file freshly opened through the Namespace as a new
// description with the open flags' status bits, honoring O_CLOEXEC and
// O_NONBLOCK. A regular file is its File alone: its bytes go through it at
// laboon's offset, whatever backs it, and one the host can map lends its object
// for one mapping at a time (core.Mapper).
func (g *dguest) install(loc namespace.Loc, nf core.File, gp string, flags int64) int64 {
	d, e := g.describe(loc, nf, gp)
	if e != 0 {
		return sErr(e)
	}
	return g.installD(d, flags)
}

// describe is a new description of the regular file nf, opened through loc at
// gp.
func (g *dguest) describe(loc namespace.Loc, nf core.File, gp string) (*dfile, lxErrno) {
	info, err := nf.Stat()
	if err != nil {
		nf.Close()
		return nil, osErrno(err)
	}
	if !info.Mode().IsRegular() {
		nf.Close()
		return nil, lxENXIO // the name was given to a special since its lookup
	}
	d := &dfile{gp: gp, stub: -1, vf: nf, vn: loc.Node, fs: g.dfs, nfs: loc.FS, vmnt: loc.Mnt, mq: mqInodeOf(loc)}
	if hostBacked(nf) {
		d.hf = nf
	}
	return d, 0
}

// reopenPath opens the object the O_PATH description d holds, as open(2) of
// its /proc/<pid>/fd link does: the object itself, whatever its name reaches
// now. A node that refuses the access (a read-only mount's) refuses the
// reopen too.
func (g *dguest) reopenPath(d *dfile, flags int64) (*dfile, lxErrno) {
	loc := d.path
	if h, ok := loc.Node.(*heldNode); ok {
		return g.reopenHeld(h, flags)
	}
	if n, _ := pseudoNode(loc.Node); n != nil && n.kind == pLink && magicTarget(n.target) {
		return g.openNsFile(loc, n, d.gp) // a namespace file, as nsfs opens it
	}
	switch loc.Node.Kind() {
	case core.Symlink:
		return nil, lxELOOP
	case core.Socket:
		return nil, lxENXIO
	case core.Fifo:
		return g.fifoDesc(loc, d.gp, flags)
	case core.Dir:
		if flags&(lxOAccmod|lxOCreat) != 0 {
			return nil, lxEISDIR
		}
		return g.dirDesc(loc, d.gp)
	case core.Chardev, core.Blockdev:
		a, err := loc.Node.Stat()
		if err != nil {
			return nil, osErrno(err)
		}
		if m, ok := memDevOf(a.Rdev); ok {
			return g.openMemDev(m, loc, d.gp), 0
		}
		return nil, lxENXIO
	}
	hf := goOpenFlags(flags) &^ (os.O_CREATE | os.O_EXCL | os.O_TRUNC)
	if flags&lxONonblock != 0 {
		hf |= hostfs.HostONonblock
	}
	nf, err := loc.Node.Open(hf)
	if err != nil {
		return nil, osErrno(err)
	}
	return g.describe(loc, nf, d.gp)
}

// pathDesc is an O_PATH description of the object at loc, reached at gp: it
// holds the node, so the description names that object whatever is renamed
// onto or away from its name, and a reopen opens the object itself.
func pathDesc(loc namespace.Loc, gp string) *dfile {
	d := &dfile{gp: gp, stub: -1, path: loc, pathRel: core.Hold(loc.Node)}
	d.fx.opath = true
	d.fx.oflags, d.fx.hasFlags = lxOPath, true
	return d
}

// anonFile is a regular file with no name, made on the run's private layer and
// opened read-write: what an O_TMPFILE, a memfd and a private copy are on Linux
// (an inode of an internal tmpfs). Its space goes with its last handle.
func (fs *dfs) anonFile(spec core.CreateSpec) (core.Node, core.File, error) {
	fs.anonOnce.Do(func() { fs.anonFS, fs.anonErr = fs.anonLayer() })
	if fs.anonErr != nil {
		return nil, nil, fs.anonErr
	}
	af, root := fs.anonFS, fs.anonFS.Root()
	name := "anon-" + strconv.FormatUint(fs.anonSeq.Add(1), 10)
	n, err := af.Create(root, name, spec)
	if err != nil {
		return nil, nil, err
	}
	f, err := n.Open(os.O_RDWR)
	if rerr := af.Remove(root, name, false); err == nil && rerr != nil {
		f.Close()
		err = rerr
	}
	if err != nil {
		return nil, nil, err
	}
	return n, f, nil
}

// anonDesc is a description of a new unnamed regular file with mode perm,
// owned by the caller, read and written through its File like any other.
func (g *dguest) anonDesc(gp string, perm uint32) (*dfile, lxErrno) {
	g.dfs.mu.Lock()
	uid, gid := g.cred.fsuid, g.cred.fsgid
	g.dfs.mu.Unlock()
	n, nf, err := g.dfs.anonFile(core.CreateSpec{Kind: core.Reg, Mode: perm, Uid: uid, Gid: gid})
	if err != nil {
		return nil, osErrno(err)
	}
	d := &dfile{vf: nf, vn: n, hf: nf, gp: gp, stub: -1, fs: g.dfs}
	d.fx.unnamed = true
	return d, 0
}

// tmpfileDesc is a description of a new unnamed regular file with mode perm
// made by dir's filesystem; none where the filesystem has no tmpfile
// operation of its own (core.Tmpfiler).
func (g *dguest) tmpfileDesc(dir namespace.Loc, perm uint32) (*dfile, lxErrno) {
	g.dfs.mu.Lock()
	spec := core.CreateSpec{Kind: core.Reg, Mode: perm, Uid: g.ps.cred.fsuid, Gid: g.ps.cred.fsgid}
	g.dfs.mu.Unlock()
	if dfi, e := g.lstatLoc(dir); e == 0 && dfi.Mode()&os.ModeSetgid != 0 {
		_, spec.Gid, _ = g.ownerOf(dfi)
	}
	n, nf, err := core.Tmpfile(dir.FS, dir.Node, spec)
	if errors.Is(err, errors.ErrUnsupported) {
		return nil, 0
	}
	if err != nil {
		return nil, osErrno(err)
	}
	g.dacOwn(n.ID(), spec.Uid, spec.Gid)
	d := &dfile{vf: nf, vn: n, gp: "", stub: -1, fs: g.dfs, nfs: dir.FS}
	if hostBacked(nf) {
		d.hf = nf
	}
	d.fx.unnamed = true
	return d, 0
}

func (g *dguest) installD(d *dfile, flags int64) int64 {
	if !d.fx.opath {
		d.fx.oflags = flags&lxOStatusKeep | lxOLargefile
		d.fx.hasFlags = true
	}
	d.nonblock.Store(flags&lxONonblock != 0)
	if e := g.useVn(d); e != 0 {
		d.refs.Add(1)
		d.unref()
		return sErr(e)
	}
	if !d.fx.unnamed && strings.HasPrefix(d.gp, "/") {
		g.ov.trackFile(d)
	}
	fd := g.ft.add(d, 0)
	if flags&lxOCloexec != 0 {
		g.ft.setCloexec(fd, true)
	}
	if !d.fx.opath {
		g.notifyFd(d, inOpen)
	}
	return int64(fd)
}

func (g *dguest) memfdCreate(nameAddr uint64, flags uint32) int64 {
	if flags&^(lxMfdCloexec|lxMfdAllowSealing|lxMfdHugetlb|lxMfdNoexecSeal|lxMfdExec|lxMfdHugeMask) != 0 ||
		flags&(lxMfdNoexecSeal|lxMfdExec) == lxMfdNoexecSeal|lxMfdExec {
		return sErr(lxEINVAL)
	}
	name, err := g.readCStr(nameAddr)
	if err != nil {
		return sErr(lxEFAULT)
	}
	if len(name) > 249 {
		return sErr(lxEINVAL)
	}
	perm := uint32(0o777)
	if flags&lxMfdNoexecSeal != 0 {
		perm = 0o666
	}
	d, e := g.anonDesc("/memfd:"+name+" (deleted)", perm)
	if e != 0 {
		return sErr(e)
	}
	d.fx.memfd, d.fx.pseudo, d.fx.seals = true, true, new(atomic.Uint32)
	switch {
	case flags&lxMfdNoexecSeal != 0:
		d.fx.seals.Store(0x20) // F_SEAL_EXEC
	case flags&lxMfdAllowSealing == 0:
		d.fx.seals.Store(lxSealSeal)
	}
	of := int64(lxORdwr)
	if flags&lxMfdCloexec != 0 {
		of |= lxOCloexec
	}
	return g.installD(d, of)
}

func (g *dguest) closeRange(first, last, flags uint32) int64 {
	const unshare, cloexec = 2, 4
	if flags&^(unshare|cloexec) != 0 || first > last {
		return sErr(lxEINVAL)
	}
	if flags&unshare != 0 {
		t := g.ft.clone()
		g.dropFtable()
		g.ft = t
	}
	g.ft.mu.Lock()
	var fds []int
	for fd := range g.ft.fds {
		if uint32(fd) >= first && uint32(fd) <= last {
			fds = append(fds, fd)
		}
	}
	g.ft.mu.Unlock()
	for _, fd := range fds {
		if flags&cloexec != 0 {
			g.ft.setCloexec(fd, true)
		} else {
			g.closeFd(int64(fd))
		}
	}
	return 0
}
