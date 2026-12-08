package sandbox

import "slices"

// Linux discretionary access control (generic_permission and the capability
// overrides of capable_wrt_inode_uidgid), for backends that serve the file
// system themselves instead of leaving it to a kernel.

const (
	mayExec  = 1
	mayWrite = 2
	mayRead  = 4

	capChown         = 0
	capDacOverride   = 1
	capDacReadSearch = 2
	capFowner        = 3
	capFsetid        = 4
)

// dacCred is the part of a process's credentials file access looks at: the fs
// ids, the supplementary groups and the effective capabilities.
type dacCred struct {
	uid, gid uint32
	groups   []uint32
	caps     uint64
	ns       *userNs // the user namespace caps are held in; nil is the initial one
}

func (c *dacCred) has(cp uint) bool { return c.caps&(1<<cp) != 0 }

// wrt is c for an inode of owner and group: without its capabilities unless
// its user namespace maps both, as Linux's capable_wrt_inode_uidgid.
func (c *dacCred) wrt(owner, group uint32) *dacCred {
	if c.caps == 0 || c.ns.view(owner, false) != noID && c.ns.view(group, true) != noID {
		return c
	}
	d := *c
	d.caps = 0
	return &d
}

func (c *dacCred) inGroup(gid uint32) bool { return c.gid == gid || slices.Contains(c.groups, gid) }

// dacPermits reports whether c may access an inode with the given owner, group
// and mode (permission bits) for want, a mask of mayRead, mayWrite and mayExec.
func dacPermits(c *dacCred, owner, group, mode uint32, isDir bool, want int) bool {
	bits := mode
	switch {
	case c.uid == owner:
		bits = mode >> 6
	case c.inGroup(group):
		bits = mode >> 3
	}
	if uint32(want)&^(bits&7) == 0 {
		return true
	}
	c = c.wrt(owner, group)
	if isDir {
		return c.has(capDacOverride) || want&mayWrite == 0 && c.has(capDacReadSearch)
	}
	if c.has(capDacOverride) && (want&mayExec == 0 || mode&0o111 != 0) {
		return true
	}
	return want == mayRead && c.has(capDacReadSearch)
}

// dacChownOK is chown_ok and chgrp_ok: an inode's owner may give it a group
// it is in, CAP_CHOWN either id; noChange leaves an id alone.
func dacChownOK(c *dacCred, owner, group, uid, gid uint32) bool {
	if c.wrt(owner, group).has(capChown) {
		return true
	}
	if uid != noChange && (c.uid != owner || uid != owner) {
		return false
	}
	return gid == noChange || c.uid == owner && (gid == group || c.inGroup(gid))
}

// dacOwnerOK is inode_owner_or_capable: c is the inode's owner or holds
// CAP_FOWNER in a user namespace that maps it.
func dacOwnerOK(c *dacCred, owner uint32) bool {
	return c.uid == owner || c.has(capFowner) && c.ns.view(owner, false) != noID
}

// dacKeepsSgid is in_group_or_capable: c is in the inode's group or holds
// CAP_FSETID over it, so a change of its mode or owner keeps set-group-ID.
func dacKeepsSgid(c *dacCred, owner, group uint32) bool {
	return c.inGroup(group) || c.wrt(owner, group).has(capFsetid)
}

// dacStickyOK is the sticky-directory rule for unlink and rename: in a +t
// directory only the file's owner, the directory's owner or CAP_FOWNER may
// remove an entry.
func dacStickyOK(c *dacCred, dirOwner, dirMode, fileOwner uint32) bool {
	return dirMode&0o1000 == 0 || c.uid == fileOwner || c.uid == dirOwner || c.has(capFowner)
}
