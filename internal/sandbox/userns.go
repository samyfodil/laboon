//go:build darwin || linux || windows

package sandbox

import (
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
)

// userNs is a user namespace, as Linux's struct user_namespace: made by
// clone or unshare with CLONE_NEWUSER, referenced from the credentials of
// the processes in it (a fork or exec keeps it), and named by
// /proc/<pid>/ns/user. nil is the initial user namespace. A credential holds
// kernel ids, those of the initial namespace; a process sees them through
// its namespace's maps (view), an id it names is the one they map it to
// (kid). The maps are written once, through /proc/<pid>/uid_map and gid_map
// of a process in it, their lower ids kept as kernel ids, under dfs.mu.
type userNs struct {
	id     int
	parent *userNs
	level  int
	uidMap []idExtent
	gidMap []idExtent
	// owner and group are the kernel euid and egid of its creator.
	owner, group uint32
	// noSetgroups is setgroups "deny": setgroups(2) is refused in it, as it
	// is in the namespaces made below it.
	noSetgroups bool
	// couldSetfcap is whether its creator held CAP_SETFCAP, which a map of
	// its parent's root written from inside it needs.
	couldSetfcap bool
	// memlock is its creator's RLIMIT_MEMLOCK, bounding the locked segment
	// pages charged in it to its creator (rlimit_max: Linux compares the
	// pages to the limit's bytes).
	memlock uint64
	// msgqueue is its creator's RLIMIT_MSGQUEUE, bounding the queue bytes
	// charged in it to its creator.
	msgqueue uint64
}

// idExtent is one line of a uid or gid map: count ids from first inside
// the namespace are lower in its parent.
type idExtent struct{ first, lower, count uint32 }

const (
	initUserIno    = 4026531837 // the initial user namespace's inode
	maxUserNsLevel = 32         // Linux's nesting limit
	maxIDExtents   = 340
	capSetfcap     = 31
	overflowID     = 65534 // what an id a namespace does not map shows as there
	noID           = ^uint32(0)
)

// newUserNs makes a user namespace below parent for a process with
// credentials c and RLIMIT_MEMLOCK and RLIMIT_MSGQUEUE memlock and msgqueue,
// as CLONE_NEWUSER does: its creator's ids must be mapped in parent. The
// caller holds dfs.mu.
func (fs *dfs) newUserNs(parent *userNs, c *creds, memlock, msgqueue uint64) (*userNs, lxErrno) {
	u := &userNs{id: fs.nextNsID, parent: parent, level: 1, owner: c.euid, group: c.egid, couldSetfcap: c.capable(capSetfcap),
		memlock: min(memlock, math.MaxInt64), msgqueue: min(msgqueue, math.MaxInt64)}
	if parent != nil {
		u.level = parent.level + 1
		u.noSetgroups = parent.noSetgroups
	}
	if u.level > maxUserNsLevel {
		return nil, lxEUSERS
	}
	if parent.view(c.euid, false) == noID || parent.view(c.egid, true) == noID {
		return nil, lxEPERM
	}
	fs.nextNsID++
	return u, 0
}

// userNsIno is the inode /proc/<pid>/ns/user shows for u.
func userNsIno(u *userNs) uint64 {
	if u == nil {
		return initUserIno
	}
	return initUserIno + uint64(u.id)*0x10000
}

// above is whether u is a or an ancestor of it.
func (u *userNs) above(a *userNs) bool {
	for ; a != nil; a = a.parent {
		if a == u {
			return true
		}
	}
	return u == nil
}

func (u *userNs) depth() int {
	if u == nil {
		return 0
	}
	return u.level
}

func (u *userNs) idMap(gid bool) []idExtent {
	if gid {
		return u.gidMap
	}
	return u.uidMap
}

// view is the id the kernel id k is in u, noID when u maps none of it
// (Linux's from_kuid).
func (u *userNs) view(k uint32, gid bool) uint32 {
	if u == nil {
		return k
	}
	if id, ok := inside(u.idMap(gid), k); ok {
		return id
	}
	return noID
}

// shown is view with an id u does not map shown as the overflow id
// (from_kuid_munged).
func (u *userNs) shown(k uint32, gid bool) uint32 {
	if v := u.view(k, gid); v != noID {
		return v
	}
	return overflowID
}

// kid is the kernel id the id u names is, false when u maps none (Linux's
// make_kuid).
func (u *userNs) kid(id uint32, gid bool) (uint32, bool) {
	if u == nil {
		return id, true
	}
	for _, e := range u.idMap(gid) {
		if id >= e.first && id-e.first < e.count {
			return e.lower + (id - e.first), true
		}
	}
	return 0, false
}

// nsCapable is whether c holds capability cap in user namespace u, as
// Linux's cap_capable: in its own namespace by its effective set, and in
// one below it every capability when it owns that one or one above it.
func (c *creds) nsCapable(u *userNs, cap uint) bool {
	for ns := u; ; ns = ns.parent {
		if ns == c.userns {
			return c.capable(cap)
		}
		if ns.depth() <= c.userns.depth() {
			return false
		}
		if ns.parent == c.userns && ns.owner == c.euid {
			return true
		}
	}
}

// idMapNode is /proc/<pid>/uid_map (gid_map) of p.
func (g *dguest) idMapNode(p *dguest, gid bool) *pnode {
	return &pnode{kind: pFile, perm: 0o644, write: true, put: idMapPut(p, gid),
		gen: func(r *dguest) []byte { return g.dfs.idMapText(p, r, gid) }}
}

// idMapText is the uid (or gid) map of p's user namespace as
// /proc/<pid>/uid_map shows it to the reader r: its lower ids as r's
// namespace has them, or as its parent does for a reader in it, as Linux's
// uid_m_show; the identity map of every id for the initial namespace,
// nothing until it is written for another.
func (fs *dfs) idMapText(p, r *dguest, gid bool) []byte {
	fs.mu.Lock()
	u, lns := p.ps.cred.userns, r.ps.cred.userns
	if lns == u && u != nil {
		lns = u.parent
	}
	var b strings.Builder
	if u == nil {
		b.WriteString(fmt.Sprintf("%10d %10d %10d\n", 0, 0, uint32(1<<32-1)))
	} else {
		for _, e := range u.idMap(gid) {
			fmt.Fprintf(&b, "%10d %10d %10d\n", e.first, lns.view(e.lower, gid), e.count)
		}
	}
	fs.mu.Unlock()
	return []byte(b.String())
}

// parseIDMap reads a uid or gid map write: lines of three numbers, the
// extents neither empty, wrapping nor overlapping, as Linux's map_write.
func parseIDMap(b []byte) ([]idExtent, lxErrno) {
	var m []idExtent
	for _, line := range strings.Split(strings.TrimRight(string(b), "\n"), "\n") {
		f := strings.Fields(line)
		if len(f) != 3 {
			return nil, lxEINVAL
		}
		var v [3]uint32
		for i, s := range f {
			n, err := strconv.ParseUint(s, 10, 32)
			if err != nil {
				return nil, lxEINVAL
			}
			v[i] = uint32(n)
		}
		e := idExtent{v[0], v[1], v[2]}
		if e.count == 0 || uint64(e.first)+uint64(e.count) > 1<<32-1 || uint64(e.lower)+uint64(e.count) > 1<<32-1 {
			return nil, lxEINVAL
		}
		for _, o := range m {
			if e.first < o.first+o.count && o.first < e.first+e.count || e.lower < o.lower+o.count && o.lower < e.lower+e.count {
				return nil, lxEINVAL
			}
		}
		m = append(m, e)
	}
	if len(m) == 0 || len(m) > maxIDExtents {
		return nil, lxEINVAL
	}
	return m, 0
}

// inside is the id of u's map that the parent's id lower is, and whether the
// map has it.
func inside(m []idExtent, lower uint32) (uint32, bool) {
	for _, e := range m {
		if lower >= e.lower && lower-e.lower < e.count {
			return e.first + (lower - e.lower), true
		}
	}
	return 0, false
}

// down is m with its lower ids, which name ids of u's parent, as kernel ids:
// false when the parent does not map one of them whole, as Linux's
// map_id_range_down of the parent's map.
func (u *userNs) down(m []idExtent, gid bool) ([]idExtent, bool) {
	out := make([]idExtent, 0, len(m))
	for _, e := range m {
		if u.parent == nil {
			out = append(out, e)
			continue
		}
		var k idExtent
		found := false
		for _, p := range u.parent.idMap(gid) {
			if e.lower >= p.first && uint64(e.lower)+uint64(e.count) <= uint64(p.first)+uint64(p.count) {
				k, found = idExtent{e.first, p.lower + (e.lower - p.first), e.count}, true
				break
			}
		}
		if !found {
			return nil, false
		}
		out = append(out, k)
	}
	return out, true
}

// idMapPut serves a write to /proc/<pid>/uid_map or gid_map of p: it sets
// the map of p's user namespace, once, as Linux's map_write, checked against
// the credentials the file was opened with (f_cred): an opener in that
// namespace or its parent holding CAP_SYS_ADMIN over it, each lower id mapped
// in the parent, and the map permitted (idMapPermitted). The ids the
// namespace's processes hold are kernel ids, which it now shows.
func idMapPut(p *dguest, gid bool) func(w *dguest, by *opener, b []byte) lxErrno {
	return func(w *dguest, by *opener, b []byte) lxErrno {
		fs := w.dfs
		fs.mu.Lock()
		defer fs.mu.Unlock()
		u, f := p.ps.cred.userns, &by.ucred
		if u == nil || f.userns != u && f.userns != u.parent {
			return lxEPERM
		}
		cur := &u.uidMap
		if gid {
			cur = &u.gidMap
		}
		if *cur != nil || !f.nsCapable(u, capSysAdmin) {
			return lxEPERM
		}
		m, e := parseIDMap(b)
		if e != 0 {
			return e
		}
		if !idMapPermitted(&w.ps.cred, f, u, m, gid) {
			return lxEPERM
		}
		k, ok := u.down(m, gid)
		if !ok {
			return lxEPERM
		}
		*cur = k
		return 0
	}
}

// idMapPermitted is Linux's new_idmap_permitted of the map m, whose lower
// ids are ids of u's parent, written by w through a file opened with
// credentials f: a uid map of the parent's root needs CAP_SETFCAP, which u's
// creator had for an opener in u, else the opener holds over u's parent
// (verify_root_map); an opener that owns u may map its own euid (egid, once
// setgroups is denied) alone; any other map needs CAP_SETUID (CAP_SETGID)
// over u's parent, of both the writer and the opener.
func idMapPermitted(w, f *creds, u *userNs, m []idExtent, gid bool) bool {
	if !gid && slices.ContainsFunc(m, func(e idExtent) bool { return e.lower == 0 }) {
		if f.userns == u && !u.couldSetfcap || f.userns != u && !f.nsCapable(u.parent, capSetfcap) {
			return false
		}
	}
	if len(m) == 1 && m[0].count == 1 && u.owner == f.euid {
		if k, ok := u.parent.kid(m[0].lower, gid); ok && (!gid && k == f.euid || gid && u.noSetgroups && k == f.egid) {
			return true
		}
	}
	cp := uint(capSetuid)
	if gid {
		cp = capSetgid
	}
	return w.nsCapable(u.parent, cp) && f.nsCapable(u.parent, cp)
}

// setgroupsNode is /proc/<pid>/setgroups of p: "allow" or "deny" for its
// user namespace. Denying is allowed until its gid map is written, and
// never undone, as Linux's proc_setgroups_write.
func (g *dguest) setgroupsNode(p *dguest) *pnode {
	put := func(w *dguest, _ *opener, b []byte) lxErrno {
		var deny bool
		switch strings.TrimRight(string(b), " \t\n") {
		case "allow":
		case "deny":
			deny = true
		default:
			return lxEINVAL
		}
		fs := w.dfs
		fs.mu.Lock()
		defer fs.mu.Unlock()
		u := p.ps.cred.userns
		switch {
		case u == nil:
			if deny {
				return lxEPERM
			}
		case !deny && u.noSetgroups, deny && u.gidMap != nil:
			return lxEPERM
		case deny:
			u.noSetgroups = true
		}
		return 0
	}
	// A write open needs CAP_SYS_ADMIN over the namespace, as Linux's
	// proc_setgroups_open.
	mayOpen := func(o *dguest, wr bool) lxErrno {
		o.dfs.mu.Lock()
		defer o.dfs.mu.Unlock()
		if wr && !o.ps.cred.nsCapable(p.ps.cred.userns, capSysAdmin) {
			return lxEACCES
		}
		return 0
	}
	return &pnode{kind: pFile, perm: 0o644, write: true, put: put, mayOpen: mayOpen, gen: func(*dguest) []byte {
		g.dfs.mu.Lock()
		defer g.dfs.mu.Unlock()
		if u := p.ps.cred.userns; u != nil && u.noSetgroups {
			return []byte("deny\n")
		}
		return []byte("allow\n")
	}}
}
