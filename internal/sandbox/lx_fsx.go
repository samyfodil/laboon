//go:build darwin || linux || windows

package sandbox

import (
	"errors"
	"io"
	"os"
	"path"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/samyfodil/laboon/core"
	"github.com/samyfodil/laboon/filesystems/readonly"
	"github.com/samyfodil/laboon/internal/namespace"
)

// Namespace-changing and attribute syscalls over the overlay: rename, link,
// symlink, mknod, chmod/chown (ownership in the side table), utimens,
// truncate, statfs, umask, access.

const (
	lxMknodat       = 33
	lxSymlinkat     = 36
	lxLinkat        = 37
	lxRenameat      = 38
	lxStatfs        = 43
	lxFstatfs       = 44
	lxTruncate      = 45
	lxFtruncate     = 46
	lxFchmod        = 52
	lxFchmodat      = 53
	lxFchownat      = 54
	lxFchown        = 55
	lxUtimensat     = 88
	lxUmask         = 166
	lxRenameat2     = 276
	lxFchmodat2     = 452
	lxAtRemovedir   = 0x200
	lxAtEaccess     = 0x200
	lxAtSymlinkFoll = 0x400

	lxRenameNoreplace = 1
	lxRenameExchange  = 2
	lxRenameWhiteout  = 4

	lxUtimeNow  = 1<<30 - 1
	lxUtimeOmit = 1<<30 - 2

	lxSIFMT  = 0xf000
	lxSIFIFO = 0x1000
	lxSIFCHR = 0x2000
	lxSIFDIR = 0x4000
	lxSIFBLK = 0x6000
	lxSIFREG = 0x8000
	lxSIFLNK = 0xa000
	lxSIFSCK = 0xc000

	lxOverlayfsMagic = 0x794c7630
)

// procFs is the per-process filesystem context threads share (CLONE_FS): the
// umask and the working and root directories. Each directory is the object the
// process entered, held, and the guest path that reaches it, which a rename of
// it (or of a directory above it), by any process, moves along.
type procFs struct {
	umask atomic.Uint32
	cwd   atomic.Pointer[dirRef]
	root  atomic.Pointer[dirRef] // chroot: the directory the guest sees as "/", nil for the overlay root
	users atomic.Int32           // the guests sharing it
}

// dirRef is a directory a process keeps: the object, held, which walks begin
// at wherever it is now, and the path it was last reached by, which a rename
// through the sandbox moves along. Once the directory is removed, no name
// below it resolves, "." is the dead directory itself and ".." still leaves
// it for its parent, as on Linux.
type dirRef struct {
	loc namespace.Loc
	pin *dirPin
}

// held is the location walks from r begin at; without a node, the namespace
// root.
func (r *dirRef) held() namespace.Loc {
	l := r.loc
	if r.pin != nil {
		l.Node = r.pin.node
	}
	return l
}

// where is the path that reaches r now, for what shows it (getcwd,
// /proc/<pid>/cwd), and whether any does; once none does, the path it was
// last reached by.
func (r *dirRef) where(g *dguest) (string, bool) {
	if r.pin == nil {
		return r.loc.Path, true
	}
	if a, err := r.pin.node.Stat(); err == nil && a.Nlink == 0 {
		return r.loc.Path, false
	}
	l, ok := g.vns().Locate(r.held())
	if !ok {
		return r.loc.Path, false
	}
	return l.Path, true
}

// dirLoc is the location a held directory, the object at l, enters at path gp.
func dirLoc(gp string, l namespace.Loc) namespace.Loc {
	if gp == "" {
		gp = "/"
	}
	return namespace.Loc{FS: l.FS, Node: l.Node, Path: gp, Mnt: l.Mnt}
}

// dirAt is the held directory d has open, at the path it is named by.
func (d *dfile) dirAt() namespace.Loc {
	return namespace.Loc{FS: d.dirFS, Node: d.dirNode, Path: d.name(), Mnt: d.dirMnt}
}

// dirPin holds the directory's node for one procFs.
type dirPin struct {
	node    core.Node
	release func()
}

func pinDir(n core.Node) *dirPin {
	if n == nil {
		return nil
	}
	return &dirPin{node: n, release: core.Hold(n)}
}

func (p *dirPin) drop() {
	if p != nil {
		p.release()
	}
}

// again is a second hold of the pinned directory, for another procFs.
func (r *dirRef) again() *dirRef {
	if r == nil {
		return nil
	}
	c := *r
	if r.pin != nil {
		c.pin = pinDir(r.pin.node)
	}
	return &c
}

func newProcFs() *procFs {
	p := &procFs{}
	p.umask.Store(0o022)
	p.cwd.Store(&dirRef{loc: namespace.Loc{Path: "/"}})
	p.users.Store(1)
	return p
}

func (p *procFs) clone() *procFs {
	n := &procFs{}
	n.umask.Store(p.umask.Load())
	n.cwd.Store(p.cwd.Load().again())
	n.root.Store(p.root.Load().again())
	n.users.Store(1)
	return n
}

// share is another guest's reference to p.
func (p *procFs) share() *procFs {
	if p != nil {
		p.users.Add(1)
	}
	return p
}

// drop ends a guest's reference to p; the last lets its directories go.
func (p *procFs) drop() {
	if p == nil || p.users.Add(-1) != 0 {
		return
	}
	if c := p.cwd.Load(); c != nil {
		c.pin.drop()
	}
	if r := p.root.Load(); r != nil {
		r.pin.drop()
	}
}

// setPfs makes p, a reference the caller passes over, g's filesystem context.
// The swap is under the dfs lock, which dirRefs holds to reach every
// process's context.
func (g *dguest) setPfs(p *procFs) {
	g.dfs.mu.Lock()
	old := g.pfs
	g.pfs = p
	g.dfs.mu.Unlock()
	old.drop()
}

// ensurePfs gives g a filesystem context if it has none.
func (g *dguest) ensurePfs() {
	if g.pfs == nil {
		g.setPfs(newProcFs())
	}
}

// setRoot makes the directory at loc g's root.
func (g *dguest) setRoot(loc namespace.Loc) {
	g.ensurePfs()
	if old := g.pfs.root.Swap(&dirRef{loc: dirLoc(loc.Path, loc), pin: pinDir(loc.Node)}); old != nil {
		old.pin.drop()
	}
}

// pinPath is the directory node gp names, nil if none.
func (g *dguest) pinPath(gp string) core.Node {
	loc, err := g.vns().Resolve(gp, true)
	if err != nil {
		return nil
	}
	return loc.Node
}

// rootLoc is the held directory g sees as "/", without a node for the
// namespace root.
func (g *dguest) rootLoc() namespace.Loc {
	if g.pfs != nil {
		if r := g.pfs.root.Load(); r != nil {
			return r.held()
		}
	}
	return namespace.Loc{}
}

// chroot sets the process root. Like Linux it needs CAP_SYS_CHROOT, checked
// after the walk, and leaves the working directory where it was (now possibly
// outside the new root, which a following chdir fixes). Chromium's sandbox
// chroots to an empty directory to drop filesystem access; the re-rooting is
// real, so a later path lookup under the old tree no longer resolves.
func (g *dguest) chroot(pathAddr uint64) int64 {
	loc, e := g.enterable(pathAddr)
	if e != 0 {
		return sErr(e)
	}
	g.dfs.mu.Lock()
	ok := g.cred.capable(capSysChroot)
	g.dfs.mu.Unlock()
	if !ok {
		return sErr(lxEPERM)
	}
	g.setRoot(loc)
	return 0
}

// visibleCwd is getcwd's answer for the working directory at the namespace
// path cwd: its path under g's root, or, outside it, its whole path marked
// unreachable, as Linux reports.
func (g *dguest) visibleCwd(cwd string) string {
	if rel, ok := g.rootRel(cwd); ok {
		return rel
	}
	return "(unreachable)" + cwd
}

// dPath is how a /proc link shows g the namespace path p, as Linux's d_path:
// under g's root when it is there, else whole.
func (g *dguest) dPath(p string) string {
	rel, _ := g.rootRel(p)
	return rel
}

// rootRel is the namespace path p as a path from g's root, and whether p is
// at or under that root (p itself when not).
func (g *dguest) rootRel(p string) (string, bool) {
	root := "/"
	if g.pfs != nil {
		if r := g.pfs.root.Load(); r != nil {
			root, _ = r.where(g)
		}
	}
	if root == "/" {
		return p, true
	}
	if p == root {
		return "/", true
	}
	if rest, ok := strings.CutPrefix(p, root+"/"); ok {
		return "/" + rest, true
	}
	return p, false
}

// rootWhere is the namespace path of t's root as g finds it.
func (t *dguest) rootWhere(g *dguest) string {
	if t.pfs != nil {
		if r := t.pfs.root.Load(); r != nil {
			p, _ := r.where(g)
			return p
		}
	}
	return "/"
}

// capableFs reports whether the process holds a capability over user
// namespace u, for the fs layer.
func (g *dguest) capableFs(cap uint, u *userNs) bool {
	g.dfs.mu.Lock()
	defer g.dfs.mu.Unlock()
	return g.cred.nsCapable(u, cap)
}

// mayMount is Linux's may_mount: CAP_SYS_ADMIN over the user namespace that
// owns the caller's mount namespace.
func (g *dguest) mayMount() bool {
	fs := g.dfs
	fs.dynMu.Lock()
	owner := fs.mntOwner[g.mntns()]
	fs.dynMu.Unlock()
	return g.capableFs(capSysAdmin, owner)
}

func (g *dguest) cwdRef() *dirRef {
	if g.pfs != nil {
		if c := g.pfs.cwd.Load(); c != nil {
			return c
		}
	}
	return &dirRef{loc: namespace.Loc{Path: "/"}}
}

// cwdLoc is the held working directory.
func (g *dguest) cwdLoc() namespace.Loc {
	l := g.cwdRef().held()
	if l.Node == nil {
		return g.vns().RootLoc()
	}
	return l
}

// setCwd makes the directory at loc g's working directory.
func (g *dguest) setCwd(loc namespace.Loc) {
	g.ensurePfs()
	if old := g.pfs.cwd.Swap(&dirRef{loc: dirLoc(loc.Path, loc), pin: pinDir(loc.Node)}); old != nil {
		old.pin.drop()
	}
}

// dirRefs runs f on the working and root directory of every live process.
func (fs *dfs) dirRefs(f func(*atomic.Pointer[dirRef])) {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	seen := map[*procFs]bool{}
	for _, p := range fs.procs {
		if p.g == nil || p.g.pfs == nil || seen[p.g.pfs] {
			continue
		}
		seen[p.g.pfs] = true
		f(&p.g.pfs.cwd)
		f(&p.g.pfs.root)
	}
}

// chrootRefs moves the root and working directory of each task of mount
// namespace ns that is at old to nu, as pivot_root does (Linux's
// chroot_fs_refs): a directory without a node is the namespace root, top. A
// task in another mount namespace keeps its own, whatever its process.
func (fs *dfs) chrootRefs(ns int, old, top, nu namespace.Loc) {
	at := func(r *dirRef) bool {
		l := top
		if r != nil && r.held().Node != nil {
			l = r.held()
		}
		return namespace.SameObject(l, old)
	}
	fs.mu.Lock()
	defer fs.mu.Unlock()
	seen := map[*procFs]bool{}
	for _, p := range fs.procs {
		if p.g == nil || p.g.pfs == nil || p.g.nsGone || p.g.mntns() != ns || seen[p.g.pfs] {
			continue
		}
		seen[p.g.pfs] = true
		for _, ref := range []*atomic.Pointer[dirRef]{&p.g.pfs.root, &p.g.pfs.cwd} {
			r := ref.Load()
			if !at(r) {
				continue
			}
			n := &dirRef{loc: dirLoc(nu.Path, nu), pin: pinDir(nu.Node)}
			if !ref.CompareAndSwap(r, n) {
				n.pin.drop()
			} else if r != nil {
				r.pin.drop()
			}
		}
	}
}

// moveNsRefs follows a move of the mount at from to to, with the mounts
// below it (moved, by id), in the root and working directory of each task of
// mount namespace ns that is in one of them.
func (fs *dfs) moveNsRefs(ns int, from, to string, moved map[int]bool) {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	seen := map[*procFs]bool{}
	for _, p := range fs.procs {
		if p.g == nil || p.g.pfs == nil || p.g.nsGone || p.g.mntns() != ns || seen[p.g.pfs] {
			continue
		}
		seen[p.g.pfs] = true
		for _, ref := range []*atomic.Pointer[dirRef]{&p.g.pfs.root, &p.g.pfs.cwd} {
			r := ref.Load()
			if r == nil || r.loc.Mnt != nil && r.loc.Mnt.ID != 0 && !moved[r.loc.Mnt.ID] {
				continue
			}
			if n, ok := movedPath(r.loc.Path, from, to); ok {
				c := *r
				c.loc.Path = n
				ref.CompareAndSwap(r, &c)
			}
		}
	}
}

// refsOnFS follows a mount's filesystem changing as m says in the root and
// working directory of each task of its namespace held on it, so a walk from
// there meets the mount as it is now.
func (fs *dfs) refsOnFS(m fsMove) {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	seen := map[*procFs]bool{}
	for _, p := range fs.procs {
		if p.g == nil || p.g.pfs == nil || p.g.nsGone || p.g.mntns() != m.ns || seen[p.g.pfs] {
			continue
		}
		seen[p.g.pfs] = true
		for _, ref := range []*atomic.Pointer[dirRef]{&p.g.pfs.root, &p.g.pfs.cwd} {
			if r := ref.Load(); r != nil && r.loc.FS == m.old {
				c := *r
				c.loc.FS = m.now
				ref.CompareAndSwap(r, &c)
			}
		}
	}
}

// moveCwds follows a rename of op to np (and np to op, for an exchange) in
// every live process's working and root directory.
func (fs *dfs) moveCwds(op, np string, exchange bool) {
	fs.dirRefs(func(at *atomic.Pointer[dirRef]) {
		r := at.Load()
		if r == nil {
			return
		}
		n, ok := movedPath(r.loc.Path, op, np)
		if !ok && exchange {
			n, ok = movedPath(r.loc.Path, np, op)
		}
		if ok {
			c := *r
			c.loc.Path = n
			at.CompareAndSwap(r, &c)
		}
	})
}

func (g *dguest) getUmask() uint32 {
	if g.pfs == nil {
		return 0o022
	}
	return g.pfs.umask.Load()
}

func init() {
	reg := func(nr uint64, h func(g *dguest, a [6]uint64) int64) { syscalls[nr] = h }
	reg(lxRenameat, func(g *dguest, a [6]uint64) int64 {
		return g.renameat2(int64(a[0]), a[1], int64(a[2]), a[3], 0)
	})
	reg(lxRenameat2, func(g *dguest, a [6]uint64) int64 {
		return g.renameat2(int64(a[0]), a[1], int64(a[2]), a[3], uint32(a[4]))
	})
	reg(lxLinkat, func(g *dguest, a [6]uint64) int64 {
		return g.linkat(int64(a[0]), a[1], int64(a[2]), a[3], int64(a[4]))
	})
	reg(lxSymlinkat, func(g *dguest, a [6]uint64) int64 { return g.symlinkat(a[0], int64(a[1]), a[2]) })
	reg(lxMknodat, func(g *dguest, a [6]uint64) int64 { return g.mknodat(int64(a[0]), a[1], uint32(a[2]), a[3]) })
	reg(lxFchmodat, func(g *dguest, a [6]uint64) int64 { return g.fchmodat(int64(a[0]), a[1], uint32(a[2]), 0) })
	reg(lxFchmodat2, func(g *dguest, a [6]uint64) int64 {
		return g.fchmodat(int64(a[0]), a[1], uint32(a[2]), int64(a[3]))
	})
	reg(lxFchmod, func(g *dguest, a [6]uint64) int64 { return g.fchmod(int64(a[0]), uint32(a[1])) })
	reg(lxFchownat, func(g *dguest, a [6]uint64) int64 {
		return g.fchownat(int64(a[0]), a[1], uint32(a[2]), uint32(a[3]), int64(a[4]))
	})
	reg(lxFchown, func(g *dguest, a [6]uint64) int64 {
		return g.fchownat(int64(a[0]), 0, uint32(a[1]), uint32(a[2]), lxAtEmptyPath)
	})
	reg(lxUtimensat, func(g *dguest, a [6]uint64) int64 { return g.utimensat(int64(a[0]), a[1], a[2], int64(a[3])) })
	reg(lxTruncate, func(g *dguest, a [6]uint64) int64 { return g.truncate(a[0], int64(a[1])) })
	reg(lxFtruncate, func(g *dguest, a [6]uint64) int64 { return g.ftruncate(int64(a[0]), int64(a[1])) })
	reg(lxStatfs, func(g *dguest, a [6]uint64) int64 { return g.statfs(lxAtFdcwd, a[0], a[1]) })
	reg(lxFstatfs, func(g *dguest, a [6]uint64) int64 { return g.statfs(int64(a[0]), 0, a[1]) })
	reg(lxUmask, func(g *dguest, a [6]uint64) int64 {
		g.ensurePfs()
		return int64(g.pfs.umask.Swap(uint32(a[0]) & 0o777))
	})
}

// pathArg reads a path argument and resolves it against dirfd. An empty path
// with AT_EMPTY_PATH (or a NULL path, where the syscall allows one) names
// dirfd's own file; d is then that open file.
func (g *dguest) pathArg(dirfd int64, addr uint64, follow bool, flags int64) (gp string, d *dfile, e lxErrno) {
	loc, d, e := g.pathArgLoc(dirfd, addr, follow, flags)
	return loc.Path, d, e
}

// pathArgLoc is pathArg with the location the walk found. An empty path
// names dirfd's own file: the working directory, an O_PATH description's
// held object or a directory description's directory, or, for another
// description, its name.
func (g *dguest) pathArgLoc(dirfd int64, addr uint64, follow bool, flags int64) (namespace.Loc, *dfile, lxErrno) {
	if addr != 0 {
		p, err := g.readCStr(addr)
		if err != nil {
			return namespace.Loc{}, nil, lxEFAULT
		}
		if p != "" {
			loc, e := g.lookupLoc(dirfd, addr, follow)
			return loc, nil, e
		}
		if flags&lxAtEmptyPath == 0 {
			return namespace.Loc{}, nil, lxENOENT
		}
	}
	if dirfd = int64(int32(dirfd)); dirfd == lxAtFdcwd {
		return g.cwdLoc(), nil, 0
	}
	d, ok := g.ft.get(int(dirfd))
	if !ok {
		return namespace.Loc{}, nil, lxEBADF
	}
	return g.heldLoc(d.ownLoc()), d, 0
}

// ownLoc is the object d holds: an O_PATH description's, a directory's, a
// file's or a special's node, or for a description that keeps none, its name.
func (d *dfile) ownLoc() namespace.Loc {
	switch {
	case d.path.Node != nil:
		l := d.path
		l.Path = d.name()
		return l
	case d.dirNode != nil && d.dirFS != nil:
		return d.dirAt()
	case d.vn != nil && d.nfs != nil:
		return namespace.Loc{FS: d.nfs, Node: d.vn, Path: d.name()}
	case d.sn != nil && d.nfs != nil:
		return namespace.Loc{FS: d.nfs, Node: d.sn, Path: d.name()}
	}
	return namespace.Loc{Path: d.name()}
}

// nodeAt is the object at loc: the one the walk found or the description d
// holds, or for a description that keeps no node, the object its name
// reaches while that is still d's.
func (g *dguest) nodeAt(loc namespace.Loc, d *dfile) (namespace.Loc, lxErrno) {
	switch {
	case loc.Node != nil:
		return loc, 0
	case d == nil || loc.Dir != nil || loc.Path == "":
		return namespace.Loc{}, lxENOENT
	}
	l, err := g.vns().Resolve(loc.Path, false)
	if err != nil {
		return namespace.Loc{}, osErrno(err)
	}
	if !g.sameObject(d, l) {
		return namespace.Loc{}, lxENOENT
	}
	return l, 0
}

// lastName returns the final component of a raw path argument ("" for "/").
func lastName(p string) string {
	p = strings.TrimRight(p, "/")
	if i := strings.LastIndexByte(p, '/'); i >= 0 {
		return p[i+1:]
	}
	return p
}

func (g *dguest) rawPath(addr uint64) string {
	p, err := g.readCStr(addr)
	if err != nil {
		return ""
	}
	return p
}

func (g *dguest) unlinkat(dirfd int64, pathAddr uint64, flags int64) int64 {
	if flags&^lxAtRemovedir != 0 {
		return sErr(lxEINVAL)
	}
	rmdir := flags&lxAtRemovedir != 0
	loc, errno := g.lookupParent(dirfd, pathAddr)
	if errno != 0 {
		return sErr(errno)
	}
	gp := loc.Path
	g.dfs.mountMu.RLock()
	defer g.dfs.mountMu.RUnlock()
	if g.vns().IsMount(gp) {
		// A mount point, a namespace file's bind among them; like the kernel,
		// refuse to remove it until it is unmounted.
		return sErr(lxEBUSY)
	}
	if r, ok := g.pseudoChange(gp, false, 0); ok {
		return r
	}
	ploc, e := g.dirOf(loc)
	if e != 0 {
		return sErr(e)
	}
	if e := g.dacUnlinkIn(ploc, loc); e != 0 {
		return sErr(e)
	}
	if rmdir {
		switch lastName(g.rawPath(pathAddr)) {
		case ".":
			return sErr(lxEINVAL)
		case "..":
			return sErr(lxENOTEMPTY)
		}
	}
	if gp == "/" {
		return sErr(lxEBUSY)
	}
	fi, e := g.lstatFound(loc)
	if e != 0 {
		return sErr(e)
	}
	if rmdir {
		if !fi.IsDir() {
			return sErr(lxENOTDIR)
		}
		if !g.emptyDir(loc) {
			return sErr(lxENOTEMPTY)
		}
	} else if fi.IsDir() {
		return sErr(lxEISDIR)
	}
	if err := ploc.FS.Remove(ploc.Node, path.Base(gp), fi.IsDir()); err != nil {
		return sErr(osErrno(err))
	}
	if fi.IsDir() {
		g.dfs.detachMounts(loc)
	} else {
		g.dfs.unlinked(loc.Node)
	}
	g.notifyRemoved(gp, fi.IsDir())
	return 0
}

func (g *dguest) mkdirat(dirfd int64, pathAddr uint64, mode int64) int64 {
	loc, errno := g.lookupParent(dirfd, pathAddr)
	if errno != 0 {
		return sErr(errno)
	}
	gp := loc.Path
	if r, ok := g.pseudoChange(gp, true, g.createPerm(mode)); ok {
		return r
	}
	ploc, e := g.createIn(loc)
	if e != 0 {
		return sErr(e)
	}
	if _, err := g.create(ploc, gp, core.CreateSpec{Kind: core.Dir, Mode: g.createPerm(mode)}); err != nil {
		return sErr(osErrno(err))
	}
	g.notify(gp, inCreate|inIsdir, 0)
	return 0
}

func (g *dguest) renameat2(odfd int64, oaddr uint64, ndfd int64, naddr uint64, flags uint32) int64 {
	if flags&^(lxRenameNoreplace|lxRenameExchange|lxRenameWhiteout) != 0 ||
		flags&(lxRenameNoreplace|lxRenameExchange) == lxRenameNoreplace|lxRenameExchange ||
		flags&lxRenameWhiteout != 0 {
		return sErr(lxEINVAL)
	}
	exchange := flags&lxRenameExchange != 0
	oloc, e := g.lookupParent(odfd, oaddr)
	if e != 0 {
		return sErr(e)
	}
	nloc, e := g.lookupParent(ndfd, naddr)
	if e != 0 {
		return sErr(e)
	}
	op, np := oloc.Path, nloc.Path
	for _, n := range []string{lastName(g.rawPath(oaddr)), lastName(g.rawPath(naddr))} {
		if n == "." || n == ".." {
			return sErr(lxEBUSY)
		}
	}
	g.dfs.mountMu.RLock()
	defer g.dfs.mountMu.RUnlock()
	if op == "/" || np == "/" || g.vns().IsMount(op) || g.vns().IsMount(np) {
		return sErr(lxEBUSY)
	}
	sfi, e := g.lstatFound(oloc)
	if e != 0 {
		return sErr(e)
	}
	dfi, de := g.lstatFound(nloc)
	dexists := de == 0
	if !dexists && de != lxENOENT {
		return sErr(de)
	}
	ploc, e := g.dirOf(oloc)
	if e != 0 {
		return sErr(e)
	}
	dloc, e := g.dirOf(nloc)
	if e != 0 {
		return sErr(e)
	}
	if e := g.dacUnlinkIn(ploc, oloc); e != 0 {
		return sErr(e)
	}
	if dexists {
		if e := g.dacUnlinkIn(dloc, nloc); e != 0 {
			return sErr(e)
		}
	} else if e := g.dacCreateIn(dloc); e != 0 {
		return sErr(e)
	}
	switch {
	case exchange && !dexists:
		return sErr(lxENOENT)
	case dexists && flags&lxRenameNoreplace != 0:
		return sErr(lxEEXIST)
	case op == np:
		return 0
	case strings.HasPrefix(np, op+"/"):
		return sErr(lxEINVAL)
	case exchange && strings.HasPrefix(op, np+"/"):
		return sErr(lxEINVAL)
	}
	if dexists && !exchange {
		if inodeKey(sfi) == inodeKey(dfi) {
			return 0 // hard links to one inode: POSIX says do nothing
		}
		switch {
		case sfi.IsDir() && !dfi.IsDir():
			return sErr(lxENOTDIR)
		case !sfi.IsDir() && dfi.IsDir():
			return sErr(lxEISDIR)
		case dfi.IsDir() && !g.emptyDir(nloc):
			return sErr(lxENOTEMPTY)
		}
		if strings.HasPrefix(op, np+"/") {
			return sErr(lxENOTEMPTY)
		}
	}
	if !exchange {
		// Rename through the overlay backend: it deep-copies the source subtree up
		// (so a merged directory's lower entries move too), renames in the top, and
		// whiteouts the old path. The sandbox keeps the metadata retarget, cwd move,
		// and inotify. Exchange keeps the engine below (no FileSystem.Rename flag).
		// A rename cannot cross filesystems: Linux returns EXDEV, and mv copies.
		if ploc.FS != dloc.FS {
			return sErr(lxEXDEV)
		}
		if err := ploc.FS.Rename(ploc.Node, path.Base(op), dloc.Node, path.Base(np)); err != nil {
			return sErr(osErrno(err))
		}
		g.ov.retarget(op, np, false)
		if dexists && dfi.IsDir() {
			g.dfs.detachMounts(nloc)
		} else if dexists {
			g.dfs.unlinked(nloc.Node)
		}
		g.dfs.moveCwds(op, np, false)
		g.moveMounts(op, np, false)
		g.notifyMoved(op, np, sfi.IsDir())
		return 0
	}
	// RENAME_EXCHANGE through the overlay backend: it deep-copies both subtrees up
	// and swaps them atomically in the top. The sandbox keeps the metadata retarget,
	// cwd move, and inotify.
	if ploc.FS != dloc.FS {
		return sErr(lxEXDEV)
	}
	xr, ok := ploc.FS.(core.ExchangeRenamer)
	if !ok {
		return sErr(lxEINVAL)
	}
	if err := xr.RenameExchange(ploc.Node, path.Base(op), dloc.Node, path.Base(np)); err != nil {
		return sErr(osErrno(err))
	}
	g.ov.retarget(op, np, true)
	g.dfs.moveCwds(op, np, true)
	g.moveMounts(op, np, true)
	g.notifyMoved(op, np, sfi.IsDir())
	g.notifyMoved(np, op, dfi.IsDir())
	return 0
}

// fdOfPseudo returns the open file behind a /proc/<pid>/fd/<n> magic node or
// the held object a walk through one lands on, or nil for any other node.
func fdOfPseudo(n core.Node) *dfile {
	if h, ok := n.(*heldNode); ok {
		return h.d
	}
	if pn, ok := readonly.UnwrapNode(n).(*pnodeNode); ok && pn.n != nil && pn.n.kind == pFdObj {
		return pn.n.fd
	}
	return nil
}

// fdOfLink returns the open file a /proc/<pid>/fd/<n> link names: one
// fdOfPseudo returns, or a regular file the link jumps to. nil for any other
// node.
func fdOfLink(n core.Node) *dfile {
	if pn, ok := readonly.UnwrapNode(n).(*pnodeNode); ok && pn.n != nil && (pn.n.kind == pFdObj || pn.n.kind == pLink) {
		return pn.n.fd
	}
	return nil
}

// linkUnnamed gives an O_TMPFILE file a name at np: the object itself, made
// by its directory's filesystem, as Linux links it, refused (ENOENT) for one
// made O_EXCL. A memfd lives on shmem's internal mount, which no name is on
// (EXDEV). An O_TMPFILE of a filesystem that makes none, one of the run's
// private layer, has its data copied into a new file there.
func (g *dguest) linkUnnamed(od *dfile, dloc namespace.Loc, np string) int64 {
	if od.vf == nil {
		return sErr(lxEBADF)
	}
	if od.fx.memfd || od.nfs != nil && od.nfs != dloc.FS {
		return sErr(lxEXDEV)
	}
	if od.fx.tmpExcl {
		return sErr(lxENOENT)
	}
	if od.nfs != nil {
		if _, err := dloc.FS.Link(dloc.Node, path.Base(np), od.vn); err != nil {
			return sErr(osErrno(err))
		}
		g.notify(np, inCreate, 0)
		return 0
	}
	mode, size, err := od.hostStat()
	if err != nil {
		return sErr(osErrno(err))
	}
	c, err := dloc.FS.Create(dloc.Node, path.Base(np), core.CreateSpec{Kind: core.Reg, Mode: uint32(mode.Perm())})
	if err != nil {
		return sErr(osErrno(err))
	}
	w, err := c.Open(os.O_WRONLY)
	if err != nil {
		return sErr(osErrno(err))
	}
	_, cerr := io.Copy(io.NewOffsetWriter(w, 0), io.NewSectionReader(od.vf, 0, size))
	w.Close()
	if cerr != nil {
		return sErr(osErrno(cerr))
	}
	g.notify(np, inCreate, 0)
	return 0
}

func (g *dguest) linkat(odfd int64, oaddr uint64, ndfd int64, naddr uint64, flags int64) int64 {
	if flags&^(lxAtSymlinkFoll|lxAtEmptyPath) != 0 {
		return sErr(lxEINVAL)
	}
	if flags&lxAtEmptyPath != 0 && !g.initCapable(capDacReadSearch) {
		return sErr(lxENOENT)
	}
	sloc, od, e := g.pathArgLoc(odfd, oaddr, flags&lxAtSymlinkFoll != 0, flags)
	if e != 0 {
		return sErr(e)
	}
	op := sloc.Path
	nloc, e := g.lookupParent(ndfd, naddr)
	if e != 0 {
		return sErr(e)
	}
	np := nloc.Path
	dloc, e := g.createIn(nloc)
	if e != 0 {
		return sErr(e)
	}
	if od != nil && od.fx.unnamed {
		return g.linkUnnamed(od, dloc, np)
	}
	// A /proc/<pid>/fd/<n> source names an already-open file: the O_TMPFILE
	// materialization apk and dpkg use (write an unnamed file, then link
	// /proc/self/fd/N to its final name) links the file's data.
	if d := fdOfPseudo(sloc.Node); d != nil && d.fx.unnamed {
		return g.linkUnnamed(d, dloc, np)
	}
	if sloc, e = g.found(sloc); e != 0 {
		return sErr(e)
	}
	sfi, e := g.lstatLoc(sloc)
	if e != 0 {
		return sErr(e)
	}
	if sfi.IsDir() {
		return sErr(lxEPERM)
	}
	if a, err := sloc.Node.Stat(); err == nil && a.Nlink == 0 {
		return sErr(lxENOENT)
	}
	var err error
	// A named file behind a /proc/<pid>/fd/<n> source is linked by its path.
	if d := fdOfPseudo(sloc.Node); d != nil {
		if nm := d.name(); strings.HasPrefix(nm, "/") {
			if sloc, err = g.vns().Resolve(nm, false); err != nil {
				return sErr(osErrno(err))
			}
			// The name must still reach the open object: one unlinked, or
			// replaced by another file, has nothing to link (ENOENT, as
			// Linux refuses to link a file whose last name is gone).
			if !g.sameObject(d, sloc) {
				return sErr(lxENOENT)
			}
		}
	}
	// A hard link cannot cross filesystems (a pseudo mount like /proc, or any
	// other mount): Linux returns EXDEV, as does this.
	if sloc.FS != dloc.FS {
		return sErr(lxEXDEV)
	}
	if _, err := dloc.FS.Link(dloc.Node, path.Base(np), sloc.Node); err != nil {
		return sErr(osErrno(err))
	}
	g.notify(op, inAttrib, 0)
	g.notify(np, inCreate, 0)
	return 0
}

// locateOpen is where the object the description d has open is now, found
// by its node from name, where it was last seen; false when no name reaches
// it.
func (g *dguest) locateOpen(d *dfile, name string) (namespace.Loc, bool) {
	n, fs := d.dirNode, d.dirFS
	if n == nil {
		n, fs = d.vn, d.nfs
		if n == nil {
			n = d.sn
		}
	}
	if n == nil || fs == nil {
		return namespace.Loc{}, false
	}
	return g.vns().Locate(namespace.Loc{FS: fs, Node: n, Path: name})
}

// sameObject is whether loc is the object the description d has open.
func (g *dguest) sameObject(d *dfile, loc namespace.Loc) bool {
	ds, e := g.fdStatOf(d)
	if e != 0 {
		return false
	}
	ls, e := g.statLoc(loc)
	return e == 0 && ds.dev == ls.dev && ds.ino == ls.ino
}

// createIn is the directory a create of the name loc's walk ended at goes
// in, once the name is checked missing and the caller allowed to create there.
func (g *dguest) createIn(loc namespace.Loc) (namespace.Loc, lxErrno) {
	if _, e := g.lstatFound(loc); e == 0 {
		return namespace.Loc{}, lxEEXIST
	} else if e != lxENOENT {
		return namespace.Loc{}, e
	}
	ploc, e := g.dirOf(loc)
	if e != 0 {
		return namespace.Loc{}, e
	}
	if e := g.dacCreateIn(ploc); e != 0 {
		return namespace.Loc{}, e
	}
	return ploc, 0
}

func (g *dguest) symlinkat(targetAddr uint64, ndfd int64, naddr uint64) int64 {
	target, err := g.readCStr(targetAddr)
	if err != nil {
		return sErr(lxEFAULT)
	}
	if target == "" {
		return sErr(lxENOENT)
	}
	nloc, e := g.lookupParent(ndfd, naddr)
	if e != 0 {
		return sErr(e)
	}
	np := nloc.Path
	ploc, e := g.createIn(nloc)
	if e != 0 {
		return sErr(e)
	}
	if _, err := g.create(ploc, np, core.CreateSpec{Kind: core.Symlink, Target: target, Mode: 0o777}); err != nil {
		return sErr(osErrno(err))
	}
	g.notify(np, inCreate, 0)
	return 0
}

func (g *dguest) mknodat(dirfd int64, pathAddr uint64, mode uint32, dev uint64) int64 {
	nloc, e := g.lookupParent(dirfd, pathAddr)
	if e != 0 {
		return sErr(e)
	}
	np := nloc.Path
	kind := core.Reg
	switch mode & lxSIFMT {
	case 0, lxSIFREG:
	case lxSIFIFO:
		kind = core.Fifo
	case lxSIFCHR, lxSIFBLK:
		// A container runtime populates the container's /dev with the standard
		// device nodes. The backend holds a device as a placeholder plus its
		// number in the overlay metadata; open maps the number to a host device.
		if !g.capableFs(capMknod, nil) {
			return sErr(lxEPERM)
		}
		if mode&lxSIFMT == lxSIFCHR {
			kind = core.Chardev
		} else {
			kind = core.Blockdev
		}
	case lxSIFSCK:
		kind = core.Socket
	case lxSIFDIR:
		return sErr(lxEPERM)
	default:
		return sErr(lxEINVAL)
	}
	ploc, e := g.createIn(nloc)
	if e != 0 {
		return sErr(e)
	}
	perm := g.createPerm(int64(mode))
	spec := core.CreateSpec{Kind: kind, Mode: perm}
	if kind == core.Chardev || kind == core.Blockdev {
		spec.Rdev = dev
	}
	if _, err := g.create(ploc, np, spec); err != nil {
		return sErr(osErrno(err))
	}
	g.notify(np, inCreate, 0)
	return 0
}

// attrTarget is a stat of an open file's own object, the in-place target for a
// metadata change on it (fdInPlace).
type attrTarget struct {
	fi os.FileInfo
}

// fdInPlace reports whether a metadata change on the open file d applies to its
// own object directly. An unnamed (O_TMPFILE/memfd) file is always its own
// object, as is a directory, whose node a change goes through (a union's copies
// it up). A backend regular file (d.hf and d.vf set) is changed in place when it
// is the writable top — opened for writing, which the overlay has already copied
// up, or a rootless run where the host is the authority. A special (a device,
// fifo or socket node) is changed in place when its own node is the writable
// top: a writable open copies none up, so a lower one routes through the
// Namespace, which copies it up, and its mode and owner never reach a shared
// host device serving it. Everything else routes through the Namespace: a
// read-only lower-backed fd (so it copies up), an O_PATH fd and a pathname.
func (g *dguest) fdInPlace(d *dfile) bool {
	if d == nil {
		return false
	}
	if d.dirOpen() {
		return true
	}
	if !d.held() {
		return false
	}
	if d.fx.unnamed {
		return true
	}
	if d.vf == nil && d.sn != nil {
		return d.devUp.Load() != nil || core.WritableInPlace(d.sn)
	}
	if d.hf == nil || d.vf == nil {
		return false
	}
	return g.upper == nil || d.writable()
}

// nameless reports whether d, a description the call names by its fd, is of
// an object on no filesystem the guest names (a pipe, a socket, an anonymous
// inode: "pipe:", "socket:", "anon_inode:..."), whose attributes its kind
// keeps. A runtime (conmon) chmods its console socket and stderr pipe so.
func nameless(d *dfile) bool {
	return d != nil && !d.fx.opath && !strings.HasPrefix(d.name(), "/")
}

// inPlaceTarget is the in-place target for an open file (see fdInPlace).
func (g *dguest) inPlaceTarget(d *dfile) (attrTarget, lxErrno) {
	h := d.metaFile()
	if h == nil {
		h = d.dh
	}
	if h != nil {
		info, err := h.Stat()
		if err != nil {
			return attrTarget{}, osErrno(err)
		}
		return attrTarget{fi: info}, 0
	}
	n := d.sn
	if n == nil && d.dirOpen() {
		n = d.dirNode
	}
	if n == nil {
		return attrTarget{}, lxEBADF
	}
	a, err := n.Stat()
	if err != nil {
		return attrTarget{}, osErrno(err)
	}
	return attrTarget{fi: core.FileInfo(path.Base(d.name()), a, n.ID())}, 0
}

// setAttrAt changes node n of fsys, which fails with EROFS on a read-only
// mount, as Linux refuses any change through one. The open devices of n still
// on a lower layer's node move onto n's copy-up, which the change is made on
// (copiedUp).
func (g *dguest) setAttrAt(fsys core.FileSystem, n core.Node, u core.AttrUpdate) error {
	if core.IsReadOnly(fsys) {
		return syscall.EROFS
	}
	noteSetid(u)
	if err := n.SetAttr(u); err != nil {
		return err
	}
	if core.WritableInPlace(n) {
		g.ov.copiedUp(n)
	}
	return nil
}

// inPlaceSetAttr applies u to an open file's own object without re-resolving a
// path: through its vfs handle, which owns the host change and the override
// store (and, for the overlay, copy-up), or the node of a special or a
// directory. A read-only mount's handle and node refuse it with EROFS.
func (g *dguest) inPlaceSetAttr(d *dfile, u core.AttrUpdate) lxErrno {
	if g.descRO(d) {
		return lxEROFS
	}
	noteSetid(u)
	if d.ops != nil {
		return d.ops.setattr(g, d, u)
	}
	return g.handleSetAttr(d, u)
}

// handleSetAttr applies u through the description's vfs handle or node.
func (g *dguest) handleSetAttr(d *dfile, u core.AttrUpdate) lxErrno {
	var err error
	switch {
	case d.metaFile() != nil:
		err = d.metaFile().SetAttr(u)
	case d.sn != nil:
		err = d.sn.SetAttr(u)
	case d.dirOpen():
		err = d.dirNode.SetAttr(u)
	default:
		return lxEBADF
	}
	if err != nil {
		return osErrno(err)
	}
	return 0
}

// setLocAttr changes the mode or times of node loc found, if the caller may
// (maySetattr).
func (g *dguest) setLocAttr(loc namespace.Loc, u core.AttrUpdate, touch bool) lxErrno {
	cur, e := g.statLoc(loc)
	if e != 0 {
		return e
	}
	if e := g.maySetattr(core.IsReadOnly(loc.FS), cur, &u, touch); e != 0 {
		return e
	}
	if err := g.setAttrAt(loc.FS, loc.Node, u); err != nil {
		return osErrno(err)
	}
	return 0
}

// setDescAttr is setLocAttr of an open file's own object, t (inPlaceSetAttr).
func (g *dguest) setDescAttr(d *dfile, t attrTarget, u core.AttrUpdate, touch bool) lxErrno {
	if e := g.maySetattr(g.descRO(d), g.linuxStat(t.fi), &u, touch); e != 0 {
		return e
	}
	return g.inPlaceSetAttr(d, u)
}

// setNamelessAttr is setLocAttr of a nameless object, whose kind keeps its
// attributes.
func (g *dguest) setNamelessAttr(d *dfile, u core.AttrUpdate, touch bool) lxErrno {
	cur, e := d.ops.stat(g, d)
	if e != 0 {
		return e
	}
	if e := g.maySetattr(false, cur, &u, touch); e != 0 {
		return e
	}
	return d.ops.setattr(g, d, u)
}

func (g *dguest) fchmodat(dirfd int64, pathAddr uint64, mode uint32, flags int64) int64 {
	if flags&^(lxAtSymlinkNofollow|lxAtEmptyPath) != 0 {
		return sErr(lxEINVAL)
	}
	at, d, e := g.pathArgLoc(dirfd, pathAddr, flags&lxAtSymlinkNofollow == 0, flags)
	if e != 0 {
		return sErr(e)
	}
	gp := at.Path
	if d != nil && !d.held() && !d.fx.opath {
		return sErr(lxEBADF)
	}
	if !g.fdInPlace(d) {
		// chmod routes through the overlay Namespace: resolve the node (a pathname,
		// or a lower/O_PATH fd whose path copies up in the backend) and set its mode;
		// the sub-floor override runs in the backend. Without AT_SYMLINK_NOFOLLOW the
		// final symlink is followed (chmod operates on the target) -- including a
		// /proc/<pid>/fd/<n> magic link, how a runtime chmods a device it holds open.
		loc, e := g.nodeAt(at, d)
		if e != 0 {
			return sErr(e)
		}
		if loc.Node.Kind() == core.Symlink {
			return sErr(lxEOPNOTSUPP)
		}
		m := mode & 0o7777
		if e := g.setLocAttr(loc, core.AttrUpdate{Mode: &m}, false); e != 0 {
			return sErr(e)
		}
		g.notify(gp, inAttrib, 0)
		return 0
	}
	t, e := g.inPlaceTarget(d)
	if e != 0 {
		return sErr(e)
	}
	if t.fi.Mode()&os.ModeSymlink != 0 {
		return sErr(lxEOPNOTSUPP)
	}
	perm := mode & 0o7777
	if e := g.setDescAttr(d, t, core.AttrUpdate{Mode: &perm}, false); e != 0 {
		return sErr(e)
	}
	g.notify(gp, inAttrib, 0)
	return 0
}

func (g *dguest) fchmod(fd int64, mode uint32) int64 {
	d, ok := g.ft.get(int(fd))
	if !ok || d.fx.opath {
		return sErr(lxEBADF)
	}
	perm := mode & 0o7777
	if nameless(d) {
		return sErr(g.setNamelessAttr(d, core.AttrUpdate{Mode: &perm}, false))
	}
	if !g.fdInPlace(d) {
		loc, err := g.vns().Resolve(d.name(), false)
		if err != nil {
			return sErr(osErrno(err))
		}
		if e := g.setLocAttr(loc, core.AttrUpdate{Mode: &perm}, false); e != 0 {
			return sErr(e)
		}
		g.notify(d.name(), inAttrib, 0)
		return 0
	}
	t, e := g.inPlaceTarget(d)
	if e != 0 {
		return sErr(e)
	}
	if e := g.setDescAttr(d, t, core.AttrUpdate{Mode: &perm}, false); e != 0 {
		return sErr(e)
	}
	g.notify(d.name(), inAttrib, 0)
	return 0
}

func (g *dguest) fchownat(dirfd int64, pathAddr uint64, uid, gid uint32, flags int64) int64 {
	if flags&^(lxAtSymlinkNofollow|lxAtEmptyPath) != 0 {
		return sErr(lxEINVAL)
	}
	at, d, e := g.pathArgLoc(dirfd, pathAddr, flags&lxAtSymlinkNofollow == 0, flags)
	if e != 0 {
		return sErr(e)
	}
	g.dfs.mu.Lock()
	named := g.cred.kids(false, &uid) && g.cred.kids(true, &gid)
	g.dfs.mu.Unlock()
	// A read-only mount is EROFS before an id the caller's user namespace
	// does not map (EINVAL) or any of the inode's checks, as Linux's
	// mnt_want_write precedes chown_common; an id the user namespace of the
	// superblock does not map is EOVERFLOW before the owner checks
	// (notify_change).
	refuse := func(ro bool, cur lxStat, owner *userNs) lxErrno {
		switch {
		case ro:
			return lxEROFS
		case !named:
			return lxEINVAL
		case uid != noID && owner.view(uid, false) == noID, gid != noID && owner.view(gid, true) == noID:
			return lxEOVERFLOW
		}
		return g.mayChown(cur, uid, gid)
	}
	gp := at.Path
	if d != nil && !d.held() && !d.fx.opath {
		return 0 // stub-served stdio
	}
	if pathAddr == 0 && d != nil && d.fx.opath {
		return sErr(lxEBADF) // fchown on an O_PATH fd
	}
	if pathAddr == 0 && nameless(d) {
		var u core.AttrUpdate
		if uid != ^uint32(0) {
			u.Uid = &uid
		}
		if gid != ^uint32(0) {
			u.Gid = &gid
		}
		cur, e := d.ops.stat(g, d)
		if e != 0 {
			return sErr(e)
		}
		ml := d.mountLoc()
		var owner *userNs
		if ml.FS != nil {
			m, _ := g.mountOf(ml)
			owner = m.owner
		}
		if e := refuse(ml.FS != nil && core.IsReadOnly(ml.FS), cur, owner); e != 0 {
			return sErr(e)
		}
		if u.Uid == nil && u.Gid == nil {
			return 0
		}
		return sErr(d.ops.setattr(g, d, u))
	}
	if !g.fdInPlace(d) {
		// A pathname (or lower-backed fd) chown routes through the overlay
		// Namespace, copying up in the backend. A -1 id leaves that id
		// unchanged. Without AT_SYMLINK_NOFOLLOW the final symlink is followed
		// (incl. a /proc/<pid>/fd magic link, how a runtime chowns a device it
		// holds open).
		loc, e := g.nodeAt(at, d)
		if e != 0 {
			return sErr(e)
		}
		cur, ce := g.statLoc(loc)
		if ce != 0 {
			return sErr(ce)
		}
		m, _ := g.mountOf(loc)
		if e := refuse(core.IsReadOnly(loc.FS), cur, m.owner); e != 0 {
			return sErr(e)
		}
		perm, e := g.chownMode(cur)
		if e != 0 {
			return sErr(e)
		}
		if uid == ^uint32(0) {
			uid = cur.uid
		}
		if gid == ^uint32(0) {
			gid = cur.gid
		}
		u := chownUpdate(cur, &uid, &gid, perm)
		if err := g.setAttrAt(loc.FS, loc.Node, u); err != nil {
			return sErr(osErrno(err))
		}
		g.notify(gp, inAttrib, 0)
		return 0
	}
	t, e := g.inPlaceTarget(d)
	if e != 0 {
		return sErr(e)
	}
	cur := g.linuxStat(t.fi)
	if e := refuse(g.descRO(d), cur, g.descOwner(d)); e != 0 {
		return sErr(e)
	}
	perm, e := g.chownMode(cur)
	if e != 0 {
		return sErr(e)
	}
	if uid == ^uint32(0) {
		uid = cur.uid
	}
	if gid == ^uint32(0) {
		gid = cur.gid
	}
	u := chownUpdate(cur, &uid, &gid, perm)
	if e := g.inPlaceSetAttr(d, u); e != 0 {
		return sErr(e)
	}
	g.notify(gp, inAttrib, 0)
	return 0
}

// chownUpdate is the change a chown to uid and gid makes of an inode whose
// stat is cur, leaving it the permission bits perm (chownMode): a file other
// than a directory loses its capabilities too (ATTR_KILL_PRIV).
func chownUpdate(cur lxStat, uid, gid *uint32, perm uint32) core.AttrUpdate {
	u := core.AttrUpdate{Uid: uid, Gid: gid}
	if perm != cur.mode&0o7777 {
		u.Mode = &perm
	}
	if cur.fcaps && cur.mode&lxSIFMT != lxSIFDIR {
		u.Fcaps = &core.Fcaps{}
	}
	return u
}

func (g *dguest) utimensat(dirfd int64, pathAddr, timesAddr uint64, flags int64) int64 {
	if flags&^(lxAtSymlinkNofollow|lxAtEmptyPath) != 0 {
		return sErr(lxEINVAL)
	}
	var ts [2]syscall.Timespec
	now := time.Now()
	nowTs := syscall.NsecToTimespec(now.UnixNano())
	omit, touch := [2]bool{}, [2]bool{true, true}
	if timesAddr == 0 {
		ts[0], ts[1] = nowTs, nowTs
	} else {
		b, err := g.readMem(timesAddr, 32)
		if err != nil {
			return sErr(lxEFAULT)
		}
		for i := range ts {
			sec, nsec := int64(le64(b[16*i:])), int64(le64(b[16*i+8:]))
			switch {
			case nsec == lxUtimeNow:
				ts[i] = nowTs
			case nsec == lxUtimeOmit:
				omit[i], touch[i] = true, false
			case nsec < 0 || nsec > 999999999:
				return sErr(lxEINVAL)
			default:
				ts[i], touch[i] = syscall.Timespec{Sec: sec, Nsec: nsec}, false
			}
		}
	}
	if pathAddr == 0 && dirfd != lxAtFdcwd {
		flags |= lxAtEmptyPath
	}
	at, d, e := g.pathArgLoc(dirfd, pathAddr, flags&lxAtSymlinkNofollow == 0, flags)
	if e != 0 {
		return sErr(e)
	}
	gp := at.Path
	if d != nil && !d.held() && !d.fx.opath {
		return 0 // stub-served stdio
	}
	if omit[0] && omit[1] {
		if _, e := g.nodeAt(at, d); e != 0 && d == nil {
			return sErr(e)
		}
		return 0
	}
	var u core.AttrUpdate
	if !omit[0] {
		a := TsNano(ts[0])
		u.Atime = &a
	}
	if !omit[1] {
		m := TsNano(ts[1])
		u.Mtime = &m
	}
	// Both times now is a touch, which write permission allows too.
	bothNow := touch[0] && touch[1]
	if nameless(d) {
		e := g.setNamelessAttr(d, u, bothNow)
		if e == lxEPERM && bothNow {
			e = lxEACCES // a touch by one not the owner needs write permission, which nobody has on it
		}
		return sErr(e)
	}
	if !g.fdInPlace(d) {
		// A pathname (or lower-backed fd) utimes routes through the overlay
		// Namespace: resolve the node and set its times (copy-up and the host
		// utimes run in the backend). An omitted time the backend keeps.
		loc, e := g.nodeAt(at, d)
		if e != 0 {
			return sErr(e)
		}
		if e := g.setLocAttr(loc, u, bothNow); e != 0 {
			return sErr(e)
		}
		g.notify(gp, inAttrib, 0)
		return 0
	}
	t, e := g.inPlaceTarget(d)
	if e != 0 {
		return sErr(e)
	}
	if e := g.setDescAttr(d, t, u, bothNow); e != 0 {
		return sErr(e)
	}
	g.notify(gp, inAttrib, 0)
	return 0
}

func (g *dguest) truncate(pathAddr uint64, length int64) int64 {
	loc, e := g.lookupLoc(lxAtFdcwd, pathAddr, true)
	if e != 0 {
		return sErr(e)
	}
	if loc.Node == nil {
		return sErr(lxENOENT)
	}
	gp := loc.Path
	fi, e := g.lstatLoc(loc)
	if e != 0 {
		return sErr(e)
	}
	if fi.IsDir() {
		return sErr(lxEISDIR)
	}
	if !fi.Mode().IsRegular() {
		return sErr(lxEINVAL)
	}
	if length < 0 {
		return sErr(lxEINVAL)
	}
	// Truncate through the overlay backend: a writable open copies the file up,
	// and the top copy's descriptor is truncated.
	if core.IsReadOnly(loc.FS) {
		return sErr(lxEROFS)
	}
	f, err := loc.Node.Open(os.O_WRONLY)
	if err != nil {
		return sErr(osErrno(err))
	}
	g.killPrivAt(loc)
	sbh := g.dfs.sharedOf(loc.Node, f)
	err = g.truncated(sbh, func() error { return g.dfs.truncateLive(loc.Node, f, length) })
	if err == nil {
		g.fileModified(f) // cool any shared, executable mappings of this file
	}
	f.Close()
	if err != nil {
		return sErr(osErrno(err))
	}
	g.notify(gp, inModify, 0)
	return 0
}

func (g *dguest) ftruncate(fd int64, length int64) int64 {
	d, ok := g.ft.get(int(fd))
	if !ok || d.fx.opath {
		return sErr(lxEBADF)
	}
	if length < 0 {
		return sErr(lxEINVAL)
	}
	if d.isDir || !d.writable() {
		return sErr(lxEINVAL)
	}
	return d.ops.truncate(g, d, length)
}

// statfs fills a Linux struct statfs (arm64: 120 bytes, 64-bit words).
func (g *dguest) statfs(dirfd int64, pathAddr, bufAddr uint64) int64 {
	var s core.StatFS
	var err error
	var fsp string
	var fsys core.FileSystem
	var nsFile, ro bool
	var mf uint64
	if pathAddr == 0 {
		d, ok := g.ft.get(int(dirfd))
		if !ok {
			return sErr(lxEBADF)
		}
		nsFile = d.isNsFile()
		fsp = d.name()
		ro = g.descRO(d)
		if l := d.mountLoc(); l.FS != nil {
			mf = g.mountFlagsOf(l)
		}
		s, err = g.fdStatfs(d)
		if !d.held() && !d.fx.opath {
			fsp = "/dev" // stub-served stdio: the guest's /dev
		}
	} else {
		loc, e := g.lookupLoc(lxAtFdcwd, pathAddr, true)
		if e != 0 {
			return sErr(e)
		}
		if loc.Node == nil {
			return sErr(lxENOENT)
		}
		fsp, fsys, nsFile, ro, mf = loc.Path, loc.FS, nsLink(loc) != nil, core.IsReadOnly(loc.FS), g.mountFlagsOf(loc)
		s, err = g.statfsLoc(loc)
	}
	if err != nil {
		return sErr(osErrno(err))
	}
	var b [120]byte
	magic := g.fsMagic(fsp)
	if fsys != nil {
		magic = fsMagicOf(fsys)
	}
	if magic == lxOverlayfsMagic && s.Type != 0 {
		// A non-pseudo path reports the real backing host filesystem's type, not
		// laboon's internal overlay: the guest sees an ordinary filesystem (ext4,
		// xfs, btrfs, tmpfs...), so a container runtime's overlay storage driver,
		// which refuses to stack overlay on overlayfs, proceeds as it would on a
		// real host. Pseudo mounts keep their own magic below.
		magic = s.Type
	}
	if nsFile {
		magic = nsfsMagic
	}
	put64(b[0:], magic)
	put64(b[8:], s.Bsize)
	put64(b[16:], s.Blocks)
	put64(b[24:], s.Bfree)
	put64(b[32:], s.Bavail)
	put64(b[40:], s.Files)
	put64(b[48:], s.Ffree)
	put32(b[56:], s.Fsid[0])
	put32(b[60:], s.Fsid[1])
	put64(b[64:], 255)                                                            // f_namelen
	put64(b[72:], s.Bsize)                                                        // f_frsize
	flags := uint64(0x20) | mf&(msNosuid|msNodev|msNoexec|msNoatime|msNodiratime) // ST_VALID and the per-mount flags, whose ST_ bits are their MS_ ones
	if mf&(msNoatime|msStrictatime) == 0 {
		flags |= 0x1000 // ST_RELATIME
	}
	if ro {
		flags |= 0x1 // ST_RDONLY
	}
	put64(b[80:], flags)
	if err := g.writeMem(bufAddr, b[:]); err != nil {
		return sErr(lxEFAULT)
	}
	return 0
}

// fsMagic is the f_type of the filesystem mounted over gp when it reports its
// own (a proc, sysfs, cgroup2 or tmpfs instance); for any other it returns
// lxOverlayfsMagic, a sentinel statfs replaces with the backing filesystem's
// type when known.
func (g *dguest) fsMagic(gp string) uint64 {
	if _, mfs := g.vns().MountOf(gp); mfs != nil {
		return fsMagicOf(mfs)
	}
	return lxOverlayfsMagic
}

// fsMagicOf is fsMagic for an object of the filesystem fsys, or of the one a
// read-only remount or a quota wraps.
func fsMagicOf(fsys core.FileSystem) uint64 {
	for {
		if t, ok := fsys.(interface{ fsType() uint64 }); ok {
			return t.fsType()
		}
		u, ok := fsys.(interface{ Unwrap() core.FileSystem })
		if !ok {
			return lxOverlayfsMagic
		}
		fsys = u.Unwrap()
	}
}

// reachedRO reports whether d's object was reached through a read-only mount.
// mountLoc is where d's object was found, for the mount it was opened
// through; FS is nil for a description of no named object.
func (d *dfile) mountLoc() namespace.Loc {
	switch {
	case d.path.Node != nil:
		l := d.path
		l.Path = d.name()
		return l
	case d.nfs != nil:
		return namespace.Loc{FS: d.nfs, Node: d.vn, Path: d.name()}
	case d.dirFS != nil:
		return d.dirAt()
	}
	return namespace.Loc{}
}

func (d *dfile) reachedRO() bool {
	for _, f := range []core.FileSystem{d.nfs, d.path.FS, d.dirFS} {
		if f != nil {
			return core.IsReadOnly(f)
		}
	}
	return false
}

// Magics of the kernel's internal filesystems an fd of no named object is on.
const (
	pipefsMagic    = 0x50495045
	sockfsMagic    = 0x534f434b
	anonInodeMagic = 0x09041934
)

// fdStatfs is fstatfs of an open description: the filesystem holding its open
// file, or its directory's or its special's node, through the vfs; for an
// object of no filesystem (a pipe, a socket, an eventfd, epoll, timerfd or
// signalfd), the kernel-internal filesystem Linux reports for it.
func (g *dguest) fdStatfs(d *dfile) (core.StatFS, error) {
	if d.ops != nil {
		return d.ops.statfs(g, d)
	}
	return g.statfsOf(d)
}

// statfsOf is fstatfs through the open file, its directory or its kind.
func (g *dguest) statfsOf(d *dfile) (core.StatFS, error) {
	if h := d.fsFile(); h != nil {
		if sf, ok := h.(core.FileStatFSer); ok {
			st, err := sf.StatFS()
			if !errors.Is(err, errors.ErrUnsupported) {
				return st, err
			}
		}
		return g.statfsPath(d.name())
	}
	if fsys, n, ok := g.dirAt(d); ok {
		if sf, ok := fsys.(core.StatFSer); ok {
			st, err := sf.StatFS(n)
			if !errors.Is(err, errors.ErrUnsupported) {
				return st, err
			}
		}
		return g.statfsPath(d.name())
	}
	switch {
	case d.pipe != nil && !d.pipe.named:
		return core.StatFS{Bsize: 4096, Type: pipefsMagic}, nil
	case d.sk != nil:
		return core.StatFS{Bsize: 4096, Type: sockfsMagic}, nil
	case d.ev != nil, d.ep != nil, d.tfd != nil, d.sf != nil, d.pid != 0, d.fx.in != nil:
		return core.StatFS{Bsize: 4096, Type: anonInodeMagic}, nil
	case d.fx.opath || strings.HasPrefix(d.name(), "/"):
		return g.statfsPath(d.name())
	}
	return g.statfsPath("/dev")
}

// statfsPath reports the statfs of the filesystem backing gp through the overlay
// backend (which answers from the layer that owns the node). A pseudo path, whose
// synthetic filesystem has no statfs of its own, reports the guest's root fs.
func (g *dguest) statfsPath(gp string) (core.StatFS, error) {
	// gp is already symlink-resolved by the caller (lookup for a pathname, open
	// time for an O_PATH fd), so do not follow the last component again — an
	// O_PATH|O_NOFOLLOW fd names the symlink itself, whose fs statfs reports.
	loc, err := g.vns().Resolve(gp, false)
	if err != nil {
		return core.StatFS{}, err
	}
	return g.statfsLoc(loc)
}

// statfsLoc is statfsPath of the object at loc.
func (g *dguest) statfsLoc(loc namespace.Loc) (core.StatFS, error) {
	if sf, ok := loc.FS.(core.StatFSer); ok {
		st, err := sf.StatFS(loc.Node)
		if !errors.Is(err, errors.ErrUnsupported) {
			return st, err
		}
	}
	loc, err := g.vns().Resolve("/", false)
	if err != nil {
		return core.StatFS{}, err
	}
	sf, ok := loc.FS.(core.StatFSer)
	if !ok {
		return core.StatFS{}, os.ErrInvalid
	}
	return sf.StatFS(loc.Node)
}

// faccessat2 checks access as the guest's root: anything that exists is
// readable and writable; execute needs some x bit on a non-directory.
func (g *dguest) faccessat2(dirfd int64, pathAddr uint64, mode, flags int64) int64 {
	if mode&^7 != 0 || flags&^(lxAtEaccess|lxAtSymlinkNofollow|lxAtEmptyPath) != 0 {
		return sErr(lxEINVAL)
	}
	loc, d, e := g.pathArgLoc(dirfd, pathAddr, flags&lxAtSymlinkNofollow == 0, flags)
	if e != 0 {
		return sErr(e)
	}
	if d != nil && !d.held() && !d.fx.opath {
		return 0
	}
	if d != nil && loc.Node == nil {
		if h := d.metaFile(); h != nil {
			fi, err := h.Stat()
			if err != nil {
				return sErr(osErrno(err))
			}
			return sErr(g.dacAccessInfo(fi, mode, flags))
		}
		l, e := g.nodeAt(loc, d)
		if e != 0 {
			return sErr(e)
		}
		loc = l
	}
	fi, e := g.lstatFound(loc)
	if e != 0 {
		return sErr(e)
	}
	return sErr(g.dacAccessInfo(fi, mode, flags))
}
