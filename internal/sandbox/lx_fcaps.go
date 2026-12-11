//go:build darwin || linux || windows

package sandbox

import (
	"sync/atomic"

	"github.com/samyfodil/laboon/core"
	"github.com/samyfodil/laboon/internal/namespace"
)

// File capabilities: the security.capability attribute, kept by the backend
// with the file's other metadata (core.Fcaps) on every platform, and the
// capability module's rules for it -- setting it needs CAP_SETFCAP over the
// file, a value set from a user namespace names its root, a read shows it as
// the reader's namespace sees it, and a write, truncate or chown drops it.

const xattrCaps = "security.capability"

// capInode is the file a security.capability call acts on: its attributes,
// whether its mount is read-only, and how a change reaches it.
type capInode struct {
	a     core.Attr
	ro    bool
	gp    string
	set   func(u core.AttrUpdate) lxErrno
	owner *userNs // the user namespace its superblock belongs to (s_user_ns)
}

// capInodeOf is the file at loc, for a call by path, or the one d holds, for
// one by descriptor.
func (g *dguest) capInodeOf(loc namespace.Loc, d *dfile) (capInode, lxErrno) {
	if d != nil && g.fdInPlace(d) {
		t, e := g.inPlaceTarget(d)
		if e != 0 {
			return capInode{}, e
		}
		ci, ok := t.fi.(core.Info)
		if !ok {
			return capInode{}, lxEOPNOTSUPP
		}
		return capInode{a: ci.Attr(), ro: g.descRO(d), gp: d.name(), owner: g.descOwner(d), set: func(u core.AttrUpdate) lxErrno { return g.inPlaceSetAttr(d, u) }}, 0
	}
	if d != nil {
		l, e := g.nodeAt(g.heldLoc(d.ownLoc()), d)
		if e != 0 {
			return capInode{}, e
		}
		loc = l
	}
	if loc.Node == nil {
		return capInode{}, lxENOENT
	}
	a, err := loc.Node.Stat()
	if err != nil {
		return capInode{}, osErrno(err)
	}
	m, _ := g.mountOf(loc)
	return capInode{a: a, ro: core.IsReadOnly(loc.FS), gp: loc.Path, owner: m.owner, set: func(u core.AttrUpdate) lxErrno {
		if err := g.setAttrAt(loc.FS, loc.Node, u); err != nil {
			return osErrno(err)
		}
		return 0
	}}, 0
}

// capXattrCall serves an xattr call (op and kind as noXattrCall's) of
// security.capability on a filesystem object; false when the call is not
// one.
func (g *dguest) capXattrCall(op, kind uint64, a [6]uint64) (int64, bool) {
	if op == xattrList {
		return 0, false
	}
	if name, e := g.xattrName(a[1]); e != 0 || name != xattrCaps {
		return 0, false
	}
	var loc namespace.Loc
	var d *dfile
	if kind == 2 {
		dd, ok := g.ft.get(int(int32(a[0])))
		if !ok || dd.fx.opath || nameless(dd) {
			return 0, false
		}
		d = dd
	} else {
		l, e := g.lookupLoc(lxAtFdcwd, a[0], kind == 0)
		if e != 0 {
			return sErr(e), true
		}
		loc = l
	}
	ci, e := g.capInodeOf(loc, d)
	if e != 0 {
		return sErr(e), true
	}
	return g.capXattr(op, ci, a[2], int64(a[3]), int64(a[4])), true
}

// capName is what security.capability adds to a listing of the attributes
// of the file at loc, or the one d holds.
func (g *dguest) capName(loc namespace.Loc, d *dfile) string {
	if d != nil && (d.fx.opath || nameless(d)) {
		return ""
	}
	ci, e := g.capInodeOf(loc, d)
	if e != 0 || ci.a.Fcaps.Magic == 0 {
		return ""
	}
	return xattrCaps + "\x00"
}

// capXattr serves a get, set or remove of security.capability on ci.
func (g *dguest) capXattr(op uint64, ci capInode, buf uint64, size, flags int64) int64 {
	g.dfs.mu.Lock()
	cr := g.cred.clone()
	g.dfs.mu.Unlock()
	cur := ci.a.Fcaps
	switch op {
	case xattrGet:
		if cur.Magic == 0 {
			return sErr(lxENODATA)
		}
		v, e := capsShown(cur, ci.owner, cr.userns)
		if e != 0 {
			return sErr(e)
		}
		return g.xattrValue(string(v), buf, size)
	}
	if op == xattrSet && uint64(size) > xattrSizeMax {
		return sErr(lxE2BIG)
	}
	var val []byte
	if op == xattrSet {
		v, err := g.readMem(buf, int(size))
		if err != nil {
			return sErr(lxEFAULT)
		}
		val = v
	}
	if ci.ro {
		return sErr(lxEROFS)
	}
	dc := dacCred{caps: cr.capEff, ns: cr.userns}
	var c core.Fcaps
	if op == xattrSet {
		v, ok := core.ParseFcaps(val)
		if rev := v.Magic & core.FcapsRevisionMask; !ok || rev != core.FcapsRevision2 && rev != core.FcapsRevision3 {
			return sErr(lxEINVAL)
		}
		if !dc.wrt(ci.a.Uid, ci.a.Gid).has(capSetfcap) {
			return sErr(lxEPERM)
		}
		c = v
		if c.Magic&core.FcapsRevisionMask != core.FcapsRevision2 || !cr.nsCapable(ci.owner, capSetfcap) {
			// cap_convert_nscap: the value names its root as the writer's
			// user namespace does, and is kept naming it as the user
			// namespace of the file's superblock does.
			root := uint32(0)
			if v.Magic&core.FcapsRevisionMask == core.FcapsRevision3 {
				root = v.RootID
			}
			k, ok := cr.userns.kid(root, false)
			if !ok {
				return sErr(lxEINVAL)
			}
			r := ci.owner.view(k, false)
			if r == noID {
				return sErr(lxEINVAL)
			}
			c = core.Fcaps{Magic: core.FcapsRevision3 | v.Magic&core.FcapsEffective, Permitted: v.Permitted, Inheritable: v.Inheritable, RootID: r}
		}
		switch {
		case flags&lxXattrCreate != 0 && cur.Magic != 0:
			return sErr(lxEEXIST)
		case flags&lxXattrReplace != 0 && cur.Magic == 0:
			return sErr(lxENODATA)
		}
	} else {
		if !dc.wrt(ci.a.Uid, ci.a.Gid).has(capSetfcap) {
			return sErr(lxEPERM)
		}
		if cur.Magic == 0 {
			return sErr(lxENODATA)
		}
	}
	if e := ci.set(core.AttrUpdate{Fcaps: &c}); e != 0 {
		return sErr(e)
	}
	g.notify(ci.gp, inAttrib, 0)
	return 0
}

// capsShown is cap_inode_getsecurity: c, recorded on a superblock of user
// namespace fsns, as a reader in user namespace ns sees it, naming its root
// as ns does (revision 3), or as revision 2 when that is ns's root or one
// above it; EOVERFLOW when it is neither.
func capsShown(c core.Fcaps, fsns, ns *userNs) ([]byte, lxErrno) {
	root := uint32(0)
	switch c.Magic & core.FcapsRevisionMask {
	case core.FcapsRevision2:
	case core.FcapsRevision3:
		root = c.RootID
	default:
		return nil, lxEINVAL
	}
	eff := c.Magic & core.FcapsEffective
	root, ok := fsns.kid(root, false)
	if !ok {
		return nil, lxEOVERFLOW
	}
	if m := ns.view(root, false); m != noID && m != 0 {
		c.Magic, c.RootID = core.FcapsRevision3|eff, m
		return c.Bytes(), 0
	}
	if !rootOwnsNs(root, ns) {
		return nil, lxEOVERFLOW
	}
	c.Magic, c.RootID = core.FcapsRevision2|eff, 0
	return c.Bytes(), 0
}

// privGen counts the times a file may have gained a set-id bit or
// capabilities, so a write need not look for them again on a description
// it found none on since (Linux's S_NOSEC).
var privGen atomic.Uint64

// noteSetid counts a change that may give a file a set-id bit.
func noteSetid(u core.AttrUpdate) {
	if u.Mode != nil && *u.Mode&0o6000 != 0 || u.Fcaps != nil && u.Fcaps.Magic != 0 {
		privGen.Add(1)
	}
}

// killPriv is file_remove_privs for a write to, or truncation or fallocate
// of, the file d, before the data reaches it, as Linux's: its set-user-ID
// bit, its set-group-ID bit if group-executable or the writer is outside its
// group, unless the writer holds CAP_FSETID in the initial user namespace,
// and its capabilities in any case.
func (g *dguest) killPriv(d *dfile) {
	gen := privGen.Load() + 1
	if d.privSeen.Load() == gen || d.ops == nil {
		return
	}
	st, e := d.ops.stat(g, d)
	if e != 0 {
		return
	}
	u, kill := g.privKill(st)
	if !kill || st.mode&lxSIFMT != lxSIFREG {
		d.privSeen.Store(gen)
		return
	}
	if g.fdInPlace(d) {
		g.inPlaceSetAttr(d, u)
	} else if l := g.heldLoc(d.ownLoc()); l.Node != nil {
		g.setAttrAt(l.FS, l.Node, u)
	}
}

// killPrivAt is killPriv for a truncation of the file at loc by name.
func (g *dguest) killPrivAt(loc namespace.Loc) {
	st, e := g.statLoc(loc)
	if e != 0 || st.mode&lxSIFMT != lxSIFREG {
		return
	}
	if u, kill := g.privKill(st); kill {
		g.setAttrAt(loc.FS, loc.Node, u)
	}
}

// privKill is the change file_remove_privs makes to a regular file whose
// stat is st, false when none.
func (g *dguest) privKill(st lxStat) (core.AttrUpdate, bool) {
	var u core.AttrUpdate
	kill := false
	if st.fcaps {
		u.Fcaps, kill = &core.Fcaps{}, true
	}
	if st.mode&0o6000 == 0 {
		return u, kill
	}
	g.dfs.mu.Lock()
	cr := g.cred
	fsetid := cr.userns == nil && cr.capable(capFsetid)
	c, _ := dacCredOf(cr)
	g.dfs.mu.Unlock()
	if fsetid {
		return u, kill
	}
	m := st.mode & 0o7777
	drop := m & 0o4000
	if m&0o2000 != 0 && (m&0o010 != 0 || !dacKeepsSgid(&c, st.uid, st.gid)) {
		drop |= 0o2000
	}
	if drop != 0 {
		m &^= drop
		u.Mode, kill = &m, true
	}
	return u, kill
}
