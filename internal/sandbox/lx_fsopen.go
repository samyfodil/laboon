//go:build darwin || linux || windows

package sandbox

import (
	"io"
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

// permSet marks fileX.perm as set.
const permSet = 1 << 31

// fileX is the filesystem state of an open-file description beyond the host
// file: the Linux status flags, O_PATH/unnamed markers, memfd seals, the
// inotify instance behind an inotify fd and the lock bookkeeping.
type fileX struct {
	oflags   int64 // access mode + status flags (lxOStatusKeep), when hasFlags
	hasFlags bool
	opath    bool // O_PATH: names a file, no I/O (f is nil)
	unnamed  bool // O_TMPFILE or memfd: no name in the guest namespace
	memfd    bool
	seals    atomic.Uint32
	pipeSz   atomic.Int32
	in       *inotify
	dn       atomic.Pointer[inotify] // F_NOTIFY on a directory
	sigio    atomic.Int32            // F_SETSIG
	locked   atomic.Bool             // holds flock or OFD locks, released with the description
	moved    atomic.Pointer[string]  // the guest path after a rename moved the file
	perm     atomic.Uint32           // permSet | the mode fchmod gave an object the host keeps none for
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

// checkSeals enforces memfd seals for a size change from size to newSize (and
// a data write when write is set).
func (d *dfile) checkSeals(size, newSize int64, write bool) lxErrno {
	s := d.fx.seals.Load()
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
	raced                bool // a create lost to another process's: open what it made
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
func (g *dguest) resolveHow(dirfd int64, p string, follow bool, resolve uint64) (string, lxErrno) {
	w := namespace.Walk{
		Root:       g.rootDir(),
		InRoot:     resolve&lxResolveInRoot != 0,
		Beneath:    resolve&lxResolveBeneath != 0,
		NoSymlinks: resolve&lxResolveNoSymlinks != 0,
		NoMagic:    resolve&(lxResolveNoMagiclinks|lxResolveNoSymlinks) != 0,
		FollowLast: follow,
	}
	if !path.IsAbs(p) {
		var e lxErrno
		if w.Start, p, e = g.relStart(dirfd, p); e != 0 {
			return "", e
		}
	} else if w.InRoot || w.Beneath {
		var e lxErrno
		if w.Start, e = g.startDir(dirfd); e != 0 {
			return "", e
		}
	}
	return g.walk(w, p)
}

func (g *dguest) openPath(dirfd int64, p string, how openHow) (fd int64) {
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
	gp, e := g.resolveHow(dirfd, p, follow, how.resolve)
	if e != 0 {
		return sErr(e)
	}
	if !opath {
		if fd, ok := g.openTTY(gp, flags); ok {
			return fd
		}
		if fd, ok := g.pseudoOpen(gp, flags); ok {
			return fd // /proc, /sys, /dev (procfs_darwin.go)
		}
	}
	if (creat || flags&lxOAccmod != lxORdonly || flags&lxOTrunc != 0) && g.readOnlyMount(gp) {
		return sErr(lxEROFS)
	}
	if de := g.dacOpen(gp, flags); de != 0 {
		return sErr(de)
	}
	fi, se := g.lstatGuest(gp)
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
		fd := g.createFile(gp, flags, int64(how.mode))
		if fd == sErr(lxEEXIST) && !excl && !how.raced {
			// Another process made it since the lookup: O_CREAT without
			// O_EXCL opens what is there, as on Linux.
			how.raced = true
			return g.openPath(dirfd, p, how)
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
	if opath {
		d := &dfile{gp: gp, stub: -1, isDir: isDir}
		if isDir {
			d.dirNode = g.pinPath(gp)
		}
		d.fx.opath = true
		d.fx.oflags, d.fx.hasFlags = lxOPath, true
		if !isDir {
			// Pin the object so the descriptor survives its name being removed
			// and can be re-opened for exec (fexecve) or stat, as Linux O_PATH
			// does. A pseudo/synthetic node has no host file and stays path-based.
			if loc, err := g.vns().Resolve(gp, false); err == nil {
				d.roMount = core.IsReadOnly(loc.FS)
				if d.pathFD = pinPathFD(loc.Node); d.pathFD == nil {
					d.pinned = g.pinOpen(gp, loc.Node)
				}
				d.pinLower = (d.pathFD != nil || d.pinned != nil) && loc.Node.Kind() == core.Reg && !core.WritableInPlace(loc.Node)
			}
		}
		return g.installD(d, flags)
	}
	if tmpfile {
		if !isDir {
			return sErr(lxENOTDIR)
		}
		return g.openTmpfile(gp, flags, int64(how.mode))
	}
	wr := flags&lxOAccmod != lxORdonly
	if isDir {
		if wr || creat {
			return sErr(lxEISDIR)
		}
		loc, err := g.vns().Resolve(gp, false)
		if err != nil {
			return sErr(osErrno(err))
		}
		f, mem, e := g.openDir(loc, gp)
		if e != 0 {
			return sErr(e)
		}
		info, err := loc.Node.Stat()
		if err != nil {
			f.Close()
			return sErr(osErrno(err))
		}
		d := &dfile{f: f, gp: gp, isDir: true, stub: -1, mem: mem, dirNode: loc.Node, dinfo: core.FileInfo(path.Base(gp), info, loc.Node.ID())}
		// Pin the directory's identity so getdents enumerates the directory that
		// was opened, not whichever one later occupies this path: if the path is
		// rmdir'd and remade, or another directory is renamed onto it, a fresh
		// resolve of the (unchanged) path would otherwise list the impostor.
		// canon survives copy-up, so a later write into the directory does not
		// make it look replaced.
		d.dirID, d.dirIDok = g.ov.canon(loc.Node.ID()), true
		if mem == nil {
			d.dh = dirHandle(loc.Node)
		}
		return g.installD(d, flags)
	}
	if fi.Mode()&os.ModeNamedPipe != 0 {
		// A FIFO blocks on open until its peer end is open; run that wait as an
		// interruptible rendezvous rather than an uncancelable host open.
		return g.openFifo(gp, flags)
	}
	if fi.Mode()&os.ModeCharDevice != 0 {
		// A device node the guest made with mknod (a container runtime fills the
		// container's /dev): the backend holds a placeholder, so open the host
		// device its number maps to, as the synthetic /dev nodes do.
		return g.openVirtualDev(gp, flags)
	}
	if !fi.Mode().IsRegular() {
		// Other specials (devices, sockets) are opened in place through the
		// backend (a special node is not copied up); writing one does not
		// modify the file.
		hf := goOpenFlags(flags) &^ (os.O_CREATE | os.O_EXCL | os.O_TRUNC)
		if flags&lxONonblock != 0 {
			hf |= hostfs.HostONonblock
		}
		loc, err := g.vns().Resolve(gp, false)
		if err != nil {
			return sErr(osErrno(err))
		}
		nf, err := loc.Node.Open(hf)
		if err != nil {
			return sErr(osErrno(err))
		}
		return g.install(loc.FS, loc.Node, nf, gp, flags)
	}
	if wr || flags&lxOTrunc != 0 {
		// A writable open copies the file up and opens the top copy, in the
		// backend (ovNode.Open on a write flag copies up first).
		loc, err := g.vns().Resolve(gp, true)
		if err != nil {
			return sErr(osErrno(err))
		}
		nf, err := loc.Node.Open(goOpenFlags(flags) &^ (os.O_CREATE | os.O_EXCL))
		if err != nil {
			return sErr(osErrno(err))
		}
		if flags&lxOTrunc != 0 {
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
		fd := g.install(loc.FS, loc.Node, nf, gp, flags)
		if fd >= 0 && flags&lxOTrunc != 0 {
			g.notify(gp, inModify, 0)
		}
		return fd
	}
	// A read-only open of a regular file (dirs, fifos, devices and writable opens
	// are handled above). A host backend returns an *os.File; an in-memory backend
	// (tmpfs, WithMount) returns a core.File served through the vfs interface.
	loc, err := g.vns().Resolve(gp, false)
	if err != nil {
		return sErr(osErrno(err))
	}
	nf, err := loc.Node.Open(goOpenFlags(flags) &^ (os.O_CREATE | os.O_EXCL | os.O_TRUNC))
	if err != nil {
		return sErr(osErrno(err))
	}
	return g.install(loc.FS, loc.Node, nf, gp, flags)
}

// openVirtualDev opens a mknod'd char device by mapping its device number to
// the matching host device, the same set the synthetic /dev nodes expose.
// readOnlyMount reports whether gp resolves into a read-only bind mount, so a
// write-mode open there is refused with EROFS.
func (g *dguest) readOnlyMount(gp string) bool {
	loc, err := g.vns().Resolve(gp, false)
	return err == nil && core.IsReadOnly(loc.FS)
}

func (g *dguest) openVirtualDev(gp string, flags int64) int64 {
	loc, err := g.vns().Resolve(gp, false)
	if err != nil {
		return sErr(osErrno(err))
	}
	a, err := loc.Node.Stat()
	if err != nil {
		return sErr(osErrno(err))
	}
	d := &dfile{gp: gp, stub: -1}
	d.holdNode(loc.Node)
	if fd, ok := g.openDeviceBacking(d, a.Rdev, flags); ok {
		return fd
	}
	host, full, ok := hostDevByRdev(a.Rdev)
	if !ok {
		d.releaseNode()
		return sErr(lxENXIO) // a device laboon does not back
	}
	f, err := hostDevOpen(host, goOpenFlags(flags)&^(os.O_CREATE|os.O_TRUNC|os.O_EXCL))
	if err != nil {
		d.releaseNode()
		return sErr(osErrno(err))
	}
	d.f, d.full = f, full
	return g.installD(d, flags)
}

// holdNode gives d, whose data plane is another object (a mknod'd device served
// by a host device), the guest object's own vfs node and handle, so fstat
// answers from them live: the node's identity, and the attributes of its
// host-backed handle, which follows the object across rename and sees every
// metadata change, or for an in-memory backend of the node itself.
func (d *dfile) holdNode(n core.Node) {
	d.sn = n
	if h, err := n.Open(os.O_RDONLY); err == nil {
		if _, host := hostFdOf(h); host {
			d.hf = h
			return
		}
		h.Close()
	}
}

// metaFile is the handle d's metadata is read and changed through: a lower
// device's copy-up once it has one, else the vfs handle hf.
// dirAt is the directory d opened, reached by its current name, which follows
// a rename, and confirmed to be that directory, with its filesystem. A node is
// not a handle (a host directory's is its path), so a change or a stat through
// the descriptor must not reach whatever later took the name: ok is false once
// the directory is gone from it.
func (g *dguest) dirAt(d *dfile) (core.FileSystem, core.Node, bool) {
	if !d.dirIDok {
		return nil, nil, false
	}
	loc, err := g.vns().Resolve(d.name(), false)
	if err != nil || g.ov.canon(loc.Node.ID()) != d.dirID {
		return nil, nil, false
	}
	return loc.FS, loc.Node, true
}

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
		if _, host := hostFdOf(h); !host || !d.devUp.CompareAndSwap(nil, &h) {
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
	d.sn = nil
}

// hostDevByRdev maps a Linux character-device number to the host device laboon
// serves it with (full reads as zeros but fails writes with ENOSPC).
func hostDevByRdev(rdev uint64) (host string, full, ok bool) {
	switch rdev {
	case lxMakedev(1, 3):
		return "/dev/null", false, true
	case lxMakedev(1, 5):
		return "/dev/zero", false, true
	case lxMakedev(1, 7):
		return "/dev/zero", true, true
	case lxMakedev(1, 8):
		return "/dev/random", false, true
	case lxMakedev(1, 9):
		return "/dev/urandom", false, true
	case lxMakedev(5, 0):
		return "/dev/tty", false, true
	}
	return "", false, false
}

// createFile creates gp (which does not exist) in the upper layer.
func (g *dguest) createFile(gp string, flags, mode int64) int64 {
	perm := g.createPerm(mode)
	// Create the empty file in the backend (copy-up of parents, mode floor and
	// sub-floor override all there), then open it for the fd.
	ploc, err := g.vns().Resolve(path.Dir(gp), true)
	if err != nil {
		return sErr(osErrno(err))
	}
	c, err := g.create(ploc, gp, core.CreateSpec{Kind: core.Reg, Mode: perm})
	if err != nil {
		return sErr(osErrno(err))
	}
	nf, err := c.Open(goOpenFlags(flags) &^ (os.O_CREATE | os.O_EXCL))
	if err != nil {
		return sErr(osErrno(err))
	}
	fd := g.install(ploc.FS, c, nf, gp, flags)
	if fd >= 0 {
		g.notify(gp, inCreate, 0)
	}
	return fd
}

// openTmpfile makes an O_TMPFILE file: a host temp file, unlinked at once, that
// linkat(AT_EMPTY_PATH) can later give a name (by cloning it).
func (g *dguest) openTmpfile(dir string, flags, mode int64) int64 {
	if flags&lxOAccmod == lxORdonly {
		return sErr(lxEINVAL)
	}
	d, e := g.anonDesc(path.Join(dir, "#tmpfile"), g.createPerm(mode))
	if e != 0 {
		return sErr(e)
	}
	return g.installD(d, flags)
}

// install tracks a file freshly opened through the Namespace as a new
// description with the open flags' status bits, honoring O_CLOEXEC and
// O_NONBLOCK. A regular file is its File alone: its bytes go through it at
// laboon's offset, whatever backs it, and a host-backed one lends its
// descriptor only for what needs the host object (mmap, poll, the stub). A host
// special (a device or socket node) keeps the File as its vfs handle (fstat)
// and streams through an owned duplicate of its descriptor, as a pipe does.
func (g *dguest) install(fsys core.FileSystem, node core.Node, nf core.File, gp string, flags int64) int64 {
	_, host := hostFdOf(nf)
	info, err := nf.Stat()
	if err != nil {
		nf.Close()
		return sErr(osErrno(err))
	}
	d := &dfile{gp: gp, isDir: info.IsDir(), stub: -1}
	switch {
	case info.Mode().IsRegular() || !host:
		d.vf, d.vn, d.fs = nf, node, g.dfs
		if host {
			d.hf = nf
		}
	default:
		f, ok := hostDupOf(nf, gp)
		if !ok {
			nf.Close()
			return sErr(lxEBADF)
		}
		d.f, d.hf, d.sn = f, nf, node
	}
	return g.installD(d, flags)
}

// pinOpen opens the regular file node at gp for reading, in no fd table: what
// an O_PATH descriptor or /proc/<pid>/exe holds where the host cannot pin a
// file without opening it. Each reopen of it is a description of its own (a
// Dup); nil if node is not a regular file or will not open for reading.
func (g *dguest) pinOpen(gp string, node core.Node) *dfile {
	if node.Kind() != core.Reg {
		return nil
	}
	nf, err := node.Open(os.O_RDONLY)
	if err != nil {
		return nil
	}
	d := &dfile{gp: gp, stub: -1, vf: nf, vn: node, fs: g.dfs}
	if _, host := hostFdOf(nf); host {
		d.hf = nf
	}
	d.fx.oflags, d.fx.hasFlags = lxORdonly|lxOLargefile, true
	d.refs.Store(1)
	return d
}

// pin is the regular file an O_PATH description without a host handle holds:
// the private copy once a write reopen made one, else the file itself.
func (d *dfile) pin() *dfile {
	if c := d.pinCopy.Load(); c != nil {
		return c
	}
	return d.pinned
}

// copyUpPinned is copyUpPin where the host has no O_PATH: the private copy of
// the pinned lower-layer file a write reopen opens, made once with the
// source's mode and owner. It is a file of the run's copy directory whose name
// goes once it is open, so its space goes with its last description, each of
// which reads and writes at an offset of its own.
func (g *dguest) copyUpPinned(d *dfile) (*dfile, lxErrno) {
	if c := d.pinCopy.Load(); c != nil {
		return c, 0
	}
	src := d.pinned
	a, err := src.vn.Stat()
	if err != nil {
		return nil, osErrno(err)
	}
	n, f, err := g.dfs.anonFile(core.CreateSpec{Kind: core.Reg, Mode: a.Mode & 0o7777, Uid: a.Uid, Gid: a.Gid})
	if err != nil {
		return nil, osErrno(err)
	}
	if _, err := io.Copy(io.NewOffsetWriter(f, 0), io.NewSectionReader(src.vf, 0, 1<<62)); err != nil {
		f.Close()
		return nil, osErrno(err)
	}
	c := &dfile{gp: src.gp, stub: -1, vf: f, vn: n, hf: f, fs: g.dfs}
	c.fx.oflags, c.fx.hasFlags = lxORdwr|lxOLargefile, true
	c.refs.Store(1)
	if !d.pinCopy.CompareAndSwap(nil, c) {
		c.unref()
	}
	return d.pinCopy.Load(), 0
}

// anonFile is a regular file with no name, made on the run's private layer and
// opened read-write: what an O_TMPFILE, a memfd and a private copy are on Linux
// (an inode of an internal tmpfs). Its space goes with its last handle.
func (fs *dfs) anonFile(spec core.CreateSpec) (core.Node, core.File, error) {
	fs.anonOnce.Do(func() { fs.anonFS, fs.anonErr = fs.tmpLayer() })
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

// anonDesc is a description of a new unnamed file with mode perm, owned by the
// caller: its File for metadata, and a descriptor of it as its data plane.
func (g *dguest) anonDesc(gp string, perm uint32) (*dfile, lxErrno) {
	g.dfs.mu.Lock()
	uid, gid := g.ps.cred.fsuid, g.ps.cred.fsgid
	g.dfs.mu.Unlock()
	_, nf, err := g.dfs.anonFile(core.CreateSpec{Kind: core.Reg, Mode: perm, Uid: uid, Gid: gid})
	if err != nil {
		return nil, osErrno(err)
	}
	f, ok := hostDupOf(nf, gp)
	if !ok {
		nf.Close()
		return nil, lxEBADF
	}
	d := &dfile{f: f, hf: nf, gp: gp, stub: -1}
	d.fx.unnamed = true
	return d, 0
}

func (g *dguest) installD(d *dfile, flags int64) int64 {
	if !d.fx.opath {
		d.fx.oflags = flags&lxOStatusKeep | lxOLargefile
		d.fx.hasFlags = true
	}
	d.nonblock.Store(flags&lxONonblock != 0)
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
	d.fx.memfd = true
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
