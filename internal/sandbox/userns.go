//go:build darwin || linux || windows

package sandbox

import (
	"fmt"
	"strconv"
	"strings"
)

// userNs is a user namespace, as Linux's struct user_namespace: made by
// clone or unshare with CLONE_NEWUSER, referenced from the credentials of
// the processes in it (a fork or exec keeps it), and named by
// /proc/<pid>/ns/user. nil is the initial user namespace. Its uid and gid
// maps are written once, through /proc/<pid>/uid_map and gid_map of a
// process in it, under dfs.mu.
type userNs struct {
	id     int
	parent *userNs
	level  int
	uidMap []idExtent
	gidMap []idExtent
}

// idExtent is one line of a uid or gid map: count ids from first inside
// the namespace are lower in its parent.
type idExtent struct{ first, lower, count uint32 }

const (
	initUserIno    = 4026531837 // the initial user namespace's inode
	maxUserNsLevel = 32         // Linux's nesting limit
	maxIDExtents   = 340
)

// newUserNs makes a user namespace below parent, as CLONE_NEWUSER does.
// The caller holds dfs.mu.
func (fs *dfs) newUserNs(parent *userNs) (*userNs, lxErrno) {
	u := &userNs{id: fs.nextNsID, parent: parent, level: 1}
	if parent != nil {
		u.level = parent.level + 1
	}
	if u.level > maxUserNsLevel {
		return nil, lxEUSERS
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

// idMapNode is /proc/<pid>/uid_map (gid_map) of p.
func (g *dguest) idMapNode(p *dguest, gid bool) *pnode {
	return &pnode{kind: pFile, perm: 0o644, write: true, put: idMapPut(p, gid),
		gen: func(*dguest) []byte { return g.dfs.idMapText(p, gid) }}
}

// idMapText is the uid (or gid) map of p's user namespace as
// /proc/<pid>/uid_map shows it, the lower ids those of its parent: the
// identity map of every id for the initial namespace, nothing until it is
// written for another.
func (fs *dfs) idMapText(p *dguest, gid bool) []byte {
	fs.mu.Lock()
	u := p.ps.cred.userns
	var m []idExtent
	if u != nil {
		m = u.uidMap
		if gid {
			m = u.gidMap
		}
	}
	fs.mu.Unlock()
	if u == nil {
		return []byte(fmt.Sprintf("%10d %10d %10d\n", 0, 0, uint32(1<<32-1)))
	}
	var b strings.Builder
	for _, e := range m {
		fmt.Fprintf(&b, "%10d %10d %10d\n", e.first, e.lower, e.count)
	}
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

// idMapPut serves a write to /proc/<pid>/uid_map or gid_map of p: it sets
// the map of p's user namespace, once, from a writer in that namespace or
// its parent, as Linux's map_write. The processes in the namespace then hold
// the ids inside it their ids are mapped to, laboon keeping one id per
// credential rather than a kernel id and a view of it.
func idMapPut(p *dguest, gid bool) func(w *dguest, by *opener, b []byte) lxErrno {
	return func(w *dguest, _ *opener, b []byte) lxErrno {
		m, e := parseIDMap(b)
		if e != 0 {
			return e
		}
		fs := w.dfs
		fs.mu.Lock()
		defer fs.mu.Unlock()
		u := p.ps.cred.userns
		if u == nil || w.ps.cred.userns != u && w.ps.cred.userns != u.parent {
			return lxEPERM
		}
		cur := &u.uidMap
		if gid {
			cur = &u.gidMap
		}
		if *cur != nil {
			return lxEPERM
		}
		*cur = m
		seen := map[*pstate]bool{}
		for _, t := range fs.procs {
			ps := t.ps
			if ps == nil || seen[ps] || ps.cred.userns != u {
				continue
			}
			seen[ps] = true
			c := &ps.cred
			ids := []*uint32{&c.ruid, &c.euid, &c.suid, &c.fsuid}
			if gid {
				ids = []*uint32{&c.rgid, &c.egid, &c.sgid, &c.fsgid}
			}
			for _, id := range ids {
				if in, ok := inside(m, *id); ok {
					*id = in
				}
			}
		}
		return 0
	}
}
