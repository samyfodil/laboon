//go:build darwin || linux || windows

package sandbox

import (
	"os"
	"path"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/samyfodil/laboon/core"
	"github.com/samyfodil/laboon/internal/namespace"
)

// Guest file permission checks against the process's fs credentials. Image
// (lower) files and files a root process made are owned by root; files a
// process makes under another fsuid/fsgid record that owner in the overlay's
// side table (overlay_darwin.go), keyed by the upper file's host inode.

// fsCred returns the caller's file-access credentials, and false when every
// DAC check passes anyway (fsuid 0 with the DAC capabilities), the common case.
func (g *dguest) fsCred() (dacCred, bool) {
	fs := g.dfs
	fs.mu.Lock()
	defer fs.mu.Unlock()
	return dacCredOf(g.cred)
}

// dacCredOf is fsCred of c. The caller holds dfs.mu.
func dacCredOf(c *creds) (dacCred, bool) {
	const all = 1<<capDacOverride | 1<<capDacReadSearch | 1<<capFowner
	d := dacCred{uid: c.fsuid, gid: c.fsgid, groups: slices.Clone(c.groups), caps: c.capEff, ns: c.userns}
	return d, c.fsuid != 0 || c.capEff&all != all || c.userns != nil
}

// mayChown is whether the caller may give an inode whose ids cur holds the
// owner uid and group gid (noChange leaves one alone): EPERM if not.
func (g *dguest) mayChown(cur lxStat, uid, gid uint32) lxErrno {
	c := g.attrCred()
	if !dacChownOK(&c, cur.uid, cur.gid, uid, gid) {
		return lxEPERM
	}
	return 0
}

// attrCred is the caller's file-access credentials for a change of an inode.
func (g *dguest) attrCred() dacCred {
	g.dfs.mu.Lock()
	defer g.dfs.mu.Unlock()
	c, _ := dacCredOf(g.cred)
	return c
}

// maySetattr is setattr_prepare's check of a new mode (u.Mode) or new times
// for an inode whose ids and mode cur holds, after a read-only mount's EROFS:
// the caller must own it or hold CAP_FOWNER over its owner, else EPERM, or
// for both times set to now (touch) may write it, else EACCES. A new mode
// drops set-group-ID unless the caller is in the inode's group or holds
// CAP_FSETID over it.
func (g *dguest) maySetattr(ro bool, cur lxStat, u *core.AttrUpdate, touch bool) lxErrno {
	if ro {
		return lxEROFS
	}
	c := g.attrCred()
	switch {
	case dacOwnerOK(&c, cur.uid):
	case !touch:
		return lxEPERM
	case !dacPermits(&c, cur.uid, cur.gid, cur.mode&0o7777, cur.mode&lxSIFMT == lxSIFDIR, mayWrite):
		return lxEACCES
	}
	if u.Mode != nil && *u.Mode&0o2000 != 0 && !dacKeepsSgid(&c, cur.uid, cur.gid) {
		m := *u.Mode &^ 0o2000
		u.Mode = &m
	}
	return 0
}

// chownMode is the mode a chown leaves an inode whose ids and mode cur holds,
// as notify_change's ATTR_KILL_SUID and setattr_should_drop_sgid: one not a
// directory loses set-user-ID, and set-group-ID when group-executable or the
// caller is neither in its group nor holds CAP_FSETID over it. Changing the
// mode needs the caller to own the inode or hold CAP_FOWNER over its owner:
// EPERM.
func (g *dguest) chownMode(cur lxStat) (uint32, lxErrno) {
	perm := cur.mode & 0o7777
	if cur.mode&lxSIFMT == lxSIFDIR || perm&0o6000 == 0 {
		return perm, 0
	}
	c := g.attrCred()
	perm &^= 0o4000
	if perm&0o010 != 0 || !dacKeepsSgid(&c, cur.uid, cur.gid) {
		perm &^= 0o2000
	}
	if perm != cur.mode&0o7777 && !dacOwnerOK(&c, cur.uid) {
		return 0, lxEPERM
	}
	return perm, 0
}

// ownerOf returns a host inode's guest owner and its Linux permission bits
// (the overlay side table's, when chown, chmod or a non-root create set them).
func (g *dguest) ownerOf(fi os.FileInfo) (uid, gid, mode uint32) {
	st := g.linuxStat(fi)
	return st.uid, st.gid, st.mode & 0o7777
}

func (g *dguest) dacFile(c *dacCred, fi os.FileInfo, want int) bool {
	uid, gid, mode := g.ownerOf(fi)
	return dacPermits(c, uid, gid, mode, fi.IsDir(), want)
}

// dacCheck checks want on an existing guest path. A missing path passes:
// the caller's own lookup reports it.
func (g *dguest) dacCheck(gp string, want int) lxErrno {
	c, ok := g.fsCred()
	if !ok {
		return 0
	}
	fi, e := g.lstatGuest(gp)
	if e != 0 || g.dacFile(&c, fi, want) {
		return 0
	}
	return lxEACCES
}

// dacOpen checks an open, with Linux open flags, of what its walk found at
// loc: the object, stated as fi, or for a create the directory the name is
// missing from. An object whose stat failed is left to the caller, which
// fails the open with that error.
func (g *dguest) dacOpen(loc namespace.Loc, fi os.FileInfo, flags int64) lxErrno {
	const oPath = 0x200000
	if fi == nil && loc.Node == nil && flags&lxOCreat != 0 {
		if e := g.fsMapped(loc); e != 0 {
			return e
		}
	}
	c, ok := g.fsCred()
	if !ok {
		return 0
	}
	if fi == nil {
		if loc.Node != nil || flags&lxOCreat == 0 {
			return 0
		}
		if loc.Dir == nil {
			return g.dacCheck(path.Dir(loc.Path), mayWrite|mayExec)
		}
		a, err := loc.Dir.Stat()
		if err != nil {
			return osErrno(err)
		}
		if g.dacFile(&c, core.FileInfo(path.Base(path.Dir(loc.Path)), a, loc.Dir.ID()), mayWrite|mayExec) {
			return 0
		}
		return lxEACCES
	}
	if flags&oPath != 0 {
		return 0
	}
	want := 0
	switch flags & lxOAccmod {
	case lxORdonly:
		want = mayRead
	case lxOWronly:
		want = mayWrite
	case lxORdwr:
		want = mayRead | mayWrite
	}
	if flags&lxOTrunc != 0 {
		want |= mayWrite
	}
	if !g.dacFile(&c, fi, want) {
		return lxEACCES
	}
	return 0
}

// sockDir is the directory a bind of the socket the walk to loc named makes
// it in, as mknod would: the one the walk found the name missing from, which
// the caller may create in; EADDRINUSE when the name is there.
func (g *dguest) sockDir(loc namespace.Loc) (namespace.Loc, lxErrno) {
	if loc.Node != nil {
		return namespace.Loc{}, lxEADDRINUSE
	}
	ploc, e := g.dirOf(loc)
	if e != 0 {
		return namespace.Loc{}, e
	}
	a, err := ploc.Node.Stat()
	switch {
	case err != nil:
		return namespace.Loc{}, osErrno(err)
	case a.Kind != core.Dir:
		return namespace.Loc{}, lxENOTDIR
	}
	if e := g.fsMapped(ploc); e != 0 {
		return namespace.Loc{}, e
	}
	if c, ok := g.fsCred(); ok && !g.dacFile(&c, core.FileInfo(path.Base(ploc.Path), a, ploc.Node.ID()), mayWrite|mayExec) {
		return namespace.Loc{}, lxEACCES
	}
	return ploc, 0
}

// dacCreateIn checks that a name may be created in the directory dir.
func (g *dguest) dacCreateIn(dir namespace.Loc) lxErrno {
	if e := g.fsMapped(dir); e != 0 {
		return e
	}
	c, ok := g.fsCred()
	if !ok {
		return 0
	}
	fi, e := g.lstatLoc(dir)
	if e != 0 || g.dacFile(&c, fi, mayWrite|mayExec) {
		return 0
	}
	return lxEACCES
}

// dacUnlinkIn checks that the object loc found may be removed from the
// directory dir (write and search on the directory, and the sticky-bit rule).
func (g *dguest) dacUnlinkIn(dir, loc namespace.Loc) lxErrno {
	c, ok := g.fsCred()
	if !ok {
		return 0
	}
	dfi, e := g.lstatLoc(dir)
	if e != 0 {
		return 0
	}
	if !g.dacFile(&c, dfi, mayWrite|mayExec) {
		return lxEACCES
	}
	fi, e := g.lstatFound(loc)
	if e != 0 {
		return 0
	}
	duid, _, dmode := g.ownerOf(dfi)
	fuid, fgid, _ := g.ownerOf(fi)
	if !dacStickyOK(c.wrt(fuid, fgid), duid, dmode, fuid) {
		return lxEPERM
	}
	return 0
}

// create makes name in the directory ploc as the caller's new file at gp, as
// Linux does, owned from the moment it exists: by the caller's fsuid, and its
// fsgid unless the directory is set-group-ID, whose group it takes. The owner
// goes into the create, which the overlay records under its own lock; for a
// backend that does not keep it, dacOwn records it while gp is marked as being
// made, which a stat of gp waits out (makes).
func (g *dguest) create(ploc namespace.Loc, gp string, spec core.CreateSpec) (core.Node, error) {
	fs := g.dfs
	fs.mu.Lock()
	spec.Uid, spec.Gid = g.cred.fsuid, g.cred.fsgid
	fs.mu.Unlock()
	if m := mqOf(ploc.FS); m != nil {
		return g.mqCreate(m, ploc, path.Base(gp), spec)
	}
	if dfi, e := g.lstatLoc(ploc); e == 0 && dfi.Mode()&os.ModeSetgid != 0 {
		_, spec.Gid, _ = g.ownerOf(dfi)
	}
	g.ov.mk.begin(gp)
	defer g.ov.mk.end(gp)
	n, err := ploc.FS.Create(ploc.Node, path.Base(gp), spec)
	if err == nil {
		g.dacOwn(n.ID(), spec.Uid, spec.Gid)
	}
	return n, err
}

// makes is the guest paths creates are making, from before the name appears
// until the owner is recorded.
type makes struct {
	n    atomic.Int32
	mu   sync.Mutex
	cond sync.Cond
	m    map[string]int
}

func (m *makes) begin(gp string) {
	m.mu.Lock()
	if m.m == nil {
		m.m, m.cond.L = map[string]int{}, &m.mu
	}
	m.m[gp]++
	m.n.Add(1)
	m.mu.Unlock()
}

func (m *makes) end(gp string) {
	m.mu.Lock()
	if m.m[gp]--; m.m[gp] == 0 {
		delete(m.m, gp)
	}
	m.n.Add(-1)
	m.cond.Broadcast()
	m.mu.Unlock()
}

// await waits until no create is making gp and reports whether one was.
func (m *makes) await(gp string) bool {
	if m.n.Load() == 0 {
		return false
	}
	m.mu.Lock()
	waited := false
	for m.m[gp] > 0 {
		waited = true
		m.cond.Wait()
	}
	m.mu.Unlock()
	return waited
}

// dacOwn records uid and gid as the owner of the node the caller just created,
// for a backend whose create does not keep the owner itself. It keys on the
// created node, not a fresh lookup of its name, which another process's
// concurrent miss can leave stale in the host cache.
func (g *dguest) dacOwn(id core.NodeID, uid, gid uint32) {
	k := ikey{id.Dev, id.Ino}
	if _, ok := g.ov.get(k); !ok && uid == 0 && gid == 0 {
		return
	}
	// Also overwrites a stale owner left by an earlier file with this inode.
	g.ov.update(k, func(m *imeta) { m.uid, m.gid, m.hasOwner = uid, gid, uid != 0 || gid != 0 })
}

// dacAccess is access(2)/faccessat2: mode is F_OK or a mask of R_OK, W_OK and
// X_OK, checked with the real ids unless AT_EACCESS; with the real ids a
// non-root caller has no capabilities and root has its permitted set.
func (g *dguest) dacAccess(gp string, mode, flags int64) lxErrno {
	fi, e := g.lstatGuest(gp)
	if e != 0 {
		return e
	}
	return g.dacAccessInfo(fi, mode, flags)
}

// dacAccessInfo is access(2) of the object found as fi.
func (g *dguest) dacAccessInfo(fi os.FileInfo, mode, flags int64) lxErrno {
	const atEaccess = 0x200
	if mode == 0 {
		return 0
	}
	var c dacCred
	fs := g.dfs
	fs.mu.Lock()
	cr := g.cred
	if flags&atEaccess != 0 {
		c = dacCred{uid: cr.fsuid, gid: cr.fsgid, groups: slices.Clone(cr.groups), caps: cr.capEff, ns: cr.userns}
	} else {
		c = dacCred{uid: cr.ruid, gid: cr.rgid, groups: slices.Clone(cr.groups), ns: cr.userns}
		if cr.ruid == cr.root() {
			c.caps = cr.capPrm
		}
	}
	fs.mu.Unlock()
	if !g.dacFile(&c, fi, int(mode&7)) {
		return lxEACCES
	}
	return 0
}
