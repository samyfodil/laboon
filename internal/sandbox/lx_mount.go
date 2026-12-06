package sandbox

import (
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/samyfodil/laboon/core"
	"github.com/samyfodil/laboon/filesystems/bind"
	"github.com/samyfodil/laboon/filesystems/hostfs"
	"github.com/samyfodil/laboon/filesystems/overlayfs"
	"github.com/samyfodil/laboon/filesystems/quota"
	"github.com/samyfodil/laboon/filesystems/readonly"
	"github.com/samyfodil/laboon/internal/namespace"
)

// Mount flags (uapi/linux/mount.h).
const (
	lxUmount2    = 39
	lxMount      = 40
	lxPivotRoot  = 41
	msRdonly     = 0x1
	msRemount    = 0x20
	msBind       = 0x1000
	msRec        = 0x4000
	msPrivate    = 0x40000
	msSlave      = 0x80000
	msShared     = 0x100000
	msUnbindable = 0x200000
)

// dynMount is a mount(2) mount, kept on the dfs so each guest namespace can
// replay it (an exec'd container process inherits its parent's mounts). ns is
// the mount namespace that created it; its mounts are torn down when that
// namespace's last process exits (0 is the root namespace, kept for the run).
type dynMount struct {
	at  string
	mfs core.FileSystem
	rw  core.FileSystem // the filesystem mfs makes read-only, after a read-only remount
	ns  int
	// pt is the directory it is mounted on, held while mounted, so each
	// view places the mount wherever that directory is now.
	pt      namespace.Loc
	release func()
	// keep takes another hold on what the mount keeps alive (its directory,
	// a bound network namespace) and returns its release, for a copy of the
	// mount in a new mount namespace.
	keep func() func()
}

// on is whether the mount is on the object at.
func (m dynMount) on(at namespace.Loc) bool {
	return m.pt.Node != nil && at.Node != nil && m.pt.FS == at.FS && m.pt.Node.ID() == at.Node.ID()
}

func init() {
	syscalls[lxMount] = func(g *dguest, a [6]uint64) int64 { return g.mount(a[0], a[1], a[2], a[3], a[4]) }
	syscalls[lxUmount2] = func(g *dguest, a [6]uint64) int64 { return g.umount2(a[0]) }
	syscalls[lxPivotRoot] = func(g *dguest, a [6]uint64) int64 { return g.pivotRoot(a[0]) }
}

// pivotRoot makes new_root the process's root, as a container runtime does
// after assembling the container's mounts. laboon tracks a per-process root
// (like chroot), so this re-roots the caller and the processes it goes on to
// exec; the old root is simply dropped rather than relocated to put_old (the
// runtime unmounts and removes it immediately). This is a single mount
// namespace, so the re-root is not isolated from unrelated processes.
func (g *dguest) pivotRoot(newAddr uint64) int64 {
	if !g.capableFs(capSysAdmin) {
		return sErr(lxEPERM)
	}
	loc, e := g.enterable(newAddr)
	if e != 0 {
		return sErr(e)
	}
	walked(g, "pivot_root", loc)
	g.setRoot(loc)
	g.pfs.pivoted.Store(true) // the old root is now stacked here, awaiting one umount
	return 0
}

// mount serves a guest mount(2). laboon has a single mount namespace, so a
// propagation-type change is a no-op and a remount of unmodelled flags is
// accepted. A new filesystem is added to the vfs Namespace as a core.FileSystem,
// so paths under it resolve through the same confined chokepoint; it is never a
// direct host path. Binding a path and the non-tmpfs filesystems are not yet
// supported.
func (g *dguest) mount(srcAddr, tgtAddr, fsAddr, flags, dataAddr uint64) int64 {
	const propagation = msPrivate | msSlave | msShared | msUnbindable
	switch {
	case flags&propagation != 0 && flags&^uint64(propagation|msRec) == 0:
		return 0
	case flags&msRemount != 0:
		return g.remount(tgtAddr, flags, dataAddr)
	}
	if !g.ps.cred.capable(capSysAdmin) {
		return sErr(lxEPERM)
	}
	pt, e := g.lookupLoc(lxAtFdcwd, tgtAddr, true)
	if e != 0 {
		return sErr(e)
	}
	if pt.Node == nil {
		return sErr(lxENOENT)
	}
	defer core.Hold(pt.Node)()
	walked(g, "mount", pt)
	target := pt.Path
	if flags&msBind != 0 {
		src, e := g.lookupLoc(lxAtFdcwd, srcAddr, true)
		if e != 0 {
			return sErr(e)
		}
		if src.Node == nil {
			return sErr(lxENOENT)
		}
		defer core.Hold(src.Node)()
		walked(g, "bind", src)
		if n := nsLink(src); n != nil {
			return g.mountNs(pt, n)
		}
		// The target then resolves to the source's node through a bind.Bind
		// filesystem, on the same confined backend and chokepoint. MS_REC is a
		// plain bind: submounts under the source are not replicated.
		return g.mountOn(pt, bind.Bind(src.FS, src.Node), nil, nil)
	}
	fstype, err := g.readCStr(fsAddr)
	if err != nil {
		return sErr(lxEFAULT)
	}
	switch fstype {
	case "tmpfs", "ramfs":
		// A real in-memory filesystem: volatile and separate from the rootfs, as
		// the kernel tmpfs is (writes do not land in the container's overlay upper).
		// /dev/shm is provisioned host-backed elsewhere, since it needs a real host
		// fd for MAP_SHARED; a file mmapped MAP_SHARED on this tmpfs gets ENODEV.
		data, _ := g.readCStr(dataAddr)
		return g.mountMem(pt, data)
	case "mqueue":
		// It needs only a writable mount point here; the container workloads this
		// serves do not exercise its object semantics.
		return g.mountFS(pt)
	case "devpts":
		return g.mountOn(pt, newPnodeFS(g.ptsDir(), devDevtmp, devptsMagic, target), nil, nil)
	case "proc":
		return g.mountOn(pt, newPnodeFS(g.procRoot(), devProc, procMagic, target), nil, nil)
	case "sysfs":
		return g.mountOn(pt, newPnodeFS(sysRoot(g.cgStore()), devSys, sysfsMagic, target), nil, nil)
	case "cgroup2":
		return g.mountOn(pt, newCgroupFS(g.cgStore(), g.cgroupMountRoot(), target), nil, nil)
	case "overlay":
		data, _ := g.readCStr(dataAddr)
		return g.mountOverlay(pt, data)
	default:
		return sErr(lxENOSYS)
	}
}

// mountOverlay services `mount -t overlay` (what a container runtime's overlay
// storage driver issues to assemble a container rootfs): it unions the lowerdirs
// and the upperdir the data string names into a real copy-on-write view and
// mounts it at target. Each layer is a directory resolved through the Namespace
// like any other path (overlayLayer), so a layer named with ".." or a symlink
// stays inside the guest's own tree. lowerdir is colon-separated,
// highest-precedence first; overlayFS takes layers lowest first with the
// writable top last.
func (g *dguest) mountOverlay(pt namespace.Loc, data string) int64 {
	lower, upper, _ := parseOverlayOpts(data)
	if len(lower) == 0 && upper == "" {
		return sErr(lxEINVAL)
	}
	if upper != "" {
		lower = append([]string{upper}, lower...)
	}
	layers := make([]core.FileSystem, len(lower))
	for i, p := range lower {
		l, e := g.overlayLayer(p)
		if e != 0 {
			return sErr(e)
		}
		layers[len(lower)-1-i] = l
	}
	return g.mountOn(pt, overlayfs.OverlayFS(layers...), nil, nil)
}

// overlayLayer presents the directory a guest overlay mount names as a layer as
// a filesystem of its own (a bind view). Under laboon's own union it is the view
// of the layer that holds the directory, which is where a runtime extracted the
// layer's files: the whiteout and opaque markers the nested union reads and
// writes there are then its own, not hidden by the outer union.
func (g *dguest) overlayLayer(p string) (core.FileSystem, lxErrno) {
	loc, e := g.walkLocAt(lxAtFdcwd, p, true)
	switch {
	case e != 0:
		return nil, e
	case loc.Node == nil:
		return nil, lxENOENT
	case loc.Node.Kind() != core.Dir:
		return nil, lxENOTDIR
	}
	fsys, n := loc.FS, loc.Node
	if l, ok := fsys.(core.Layered); ok {
		fsys, n = l.Layer(n)
	}
	return bind.Bind(fsys, n), 0
}

// parseOverlayOpts pulls lowerdir/upperdir/workdir out of an overlay mount's
// comma-separated option string (other options are ignored). lowerdir is a
// colon-separated list of paths.
func parseOverlayOpts(data string) (lower []string, upper, work string) {
	for _, kv := range strings.Split(data, ",") {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		switch k {
		case "lowerdir":
			lower = strings.Split(v, ":")
		case "upperdir":
			upper = v
		case "workdir":
			work = v
		}
	}
	return lower, upper, work
}

// mountMem services `mount -t tmpfs|ramfs` at target: a fresh tmpfs, volatile
// and separate from the rootfs as the kernel's is, the same wherever it is
// mounted. Its files are run-private host files, so a MAP_SHARED mapping maps
// them directly. The root is sticky and world-writable unless a mode= option
// sets its permission bits; size= and nr_inodes= bound it as they bound the
// kernel's.
func (g *dguest) mountMem(pt namespace.Loc, data string) int64 {
	o, e := parseTmpfs(data)
	if e != 0 {
		return sErr(e)
	}
	t, err := g.dfs.newTmpfs(o)
	if err != nil {
		return sErr(osErrno(err))
	}
	if !o.hasMode {
		o.mode = 0o1777
	}
	if err := t.Root().SetAttr(core.AttrUpdate{Mode: &o.mode}); err != nil {
		return sErr(osErrno(err))
	}
	return g.mountOn(pt, t, nil, nil)
}

// remount makes a mount read-only or writable again (MS_RDONLY), and changes a
// tmpfs mount's size= and nr_inodes= as the kernel's remount does. Other
// remounts change only flags laboon does not model.
func (g *dguest) remount(tgtAddr, flags, dataAddr uint64) int64 {
	loc, e := g.lookupLoc(lxAtFdcwd, tgtAddr, true)
	if e != 0 {
		return sErr(e)
	}
	idx, base := g.dynMountAt(loc)
	if idx < 0 {
		base = loc.FS
	}
	t, tmp := base.(tmpfsFS)
	tmp = tmp && loc.Node != nil && loc.Node.ID() == t.Root().ID()
	if idx < 0 && !tmp {
		return 0
	}
	if !g.ps.cred.capable(capSysAdmin) {
		return sErr(lxEPERM)
	}
	if idx >= 0 {
		g.setMountRO(loc, flags&msRdonly != 0)
	}
	if flags&msBind != 0 || !tmp {
		return 0
	}
	data, _ := g.readCStr(dataAddr)
	o, e := parseTmpfs(data)
	if e != 0 {
		return sErr(e)
	}
	if err := t.SetLimits(o.bytes, o.inodes); err != nil {
		return sErr(osErrno(err))
	}
	return 0
}

// dynMountAt is the index of the mount(2) mount whose root loc is, as
// umount2 finds it, and the filesystem it mounts, as it was before a read-only
// remount; -1 when loc is no such mount's root.
func (g *dguest) dynMountAt(loc namespace.Loc) (int, core.FileSystem) {
	g.dfs.dynMu.Lock()
	defer g.dfs.dynMu.Unlock()
	return g.dynMountLocked(loc)
}

func (g *dguest) dynMountLocked(loc namespace.Loc) (int, core.FileSystem) {
	if loc.Node == nil {
		return -1, nil
	}
	for i := len(g.dfs.dynMounts) - 1; i >= 0; i-- {
		m := g.dfs.dynMounts[i]
		if m.mfs == loc.FS && loc.Node.ID() == m.mfs.Root().ID() && (m.ns == g.ps.mntns || m.ns == 0) {
			if m.rw != nil {
				return i, m.rw
			}
			return i, m.mfs
		}
	}
	return -1, nil
}

// setMountRO makes the mount whose root loc is read-only, or writable again,
// as a remount with or without MS_RDONLY changes the mount's flag.
func (g *dguest) setMountRO(loc namespace.Loc, ro bool) {
	fs := g.dfs
	fs.dynMu.Lock()
	defer fs.dynMu.Unlock()
	idx, base := g.dynMountLocked(loc)
	if idx < 0 || (fs.dynMounts[idx].rw != nil) == ro {
		return
	}
	m := fs.dynMounts[idx]
	m.mfs, m.rw = base, nil
	if ro {
		m.mfs, m.rw = readonly.ReadOnly(base), base
	}
	fs.dynMounts = slices.Clone(fs.dynMounts)
	fs.dynMounts[idx] = m
	fs.dynGen.Add(1)
}

// tmpfsOpts is what a tmpfs mount's options set: its root's mode and its
// limits, nil where an option did not name one.
type tmpfsOpts struct {
	mode          uint32
	hasMode       bool
	bytes, inodes *uint64
}

// parseTmpfs reads a tmpfs mount's mode=, size=, nr_blocks= and nr_inodes=
// options. A size is bytes with an optional k, m, g, t, p or e suffix, or a
// percentage of RAM; 0 is unlimited. Options it does not model are ignored.
func parseTmpfs(data string) (tmpfsOpts, lxErrno) {
	var o tmpfsOpts
	for _, kv := range strings.Split(data, ",") {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		switch k {
		case "mode":
			m, err := strconv.ParseUint(v, 8, 32)
			if err != nil {
				return o, lxEINVAL
			}
			o.mode, o.hasMode = uint32(m)&0o7777, true
		case "size":
			n, rest, ok := memparse(v)
			if ok && rest == "%" {
				n, rest = memStats().total/100*n, ""
			}
			if !ok || rest != "" {
				return o, lxEINVAL
			}
			o.bytes = &n
		case "nr_blocks":
			n, rest, ok := memparse(v)
			if !ok || rest != "" {
				return o, lxEINVAL
			}
			n *= quota.PageSize
			o.bytes = &n
		case "nr_inodes":
			n, rest, ok := memparse(v)
			if !ok || rest != "" {
				return o, lxEINVAL
			}
			o.inodes = &n
		}
	}
	return o, 0
}

// memparse reads a number as the kernel's memparse does: decimal, octal or hex,
// then an optional binary-multiple suffix. rest is what follows.
func memparse(s string) (n uint64, rest string, ok bool) {
	digits := "0123456789"
	i := 0
	if len(s) > 1 && s[0] == '0' && s[1]|0x20 == 'x' {
		digits, i = "0123456789abcdefABCDEF", 2
	}
	for i < len(s) && strings.IndexByte(digits, s[i]) >= 0 {
		i++
	}
	n, err := strconv.ParseUint(s[:i], 0, 64)
	if err != nil {
		return 0, s, false
	}
	rest = s[i:]
	if rest != "" {
		if sh := strings.IndexByte("kmgtpe", rest[0]|0x20); sh >= 0 {
			n <<= 10 * (sh + 1)
			rest = rest[1:]
		}
	}
	return n, rest, true
}

// newTmpfs makes a tmpfs bounded as o says, by default as the kernel's is:
// half of RAM and an inode per two pages of it.
func (fs *dfs) newTmpfs(o tmpfsOpts) (tmpfsFS, error) {
	backing, err := fs.tmpLayer()
	if err != nil {
		return tmpfsFS{}, err
	}
	half := memStats().total / 2
	lim := quota.Options{Bytes: half, Inodes: half / quota.PageSize, Shared: fs.disk}
	if o.bytes != nil {
		lim.Bytes = *o.bytes
	}
	if o.inodes != nil {
		lim.Inodes = *o.inodes
	}
	q, err := quota.NewOwned(backing, lim)
	if err != nil {
		return tmpfsFS{}, err
	}
	return tmpfsFS{q}, nil
}

// mountOn mounts mfs on the object a mount's walk found at at, wherever a
// rename has taken it since, and records the mount in the shared table, tagged
// with the caller's mount namespace, then bumps the generation so every guest
// rebuilds its view to include it. Tagging is what lets dropMntnsMounts tear
// it down when the container that made it exits. release, if set, ends with
// the mount; on a failure it ends now. A synthetic filesystem (proc, sysfs,
// cgroup2) mounted here generates its content per reading guest, so the
// single shared instance still reports each reader's own view.
func (g *dguest) mountOn(at namespace.Loc, mfs core.FileSystem, held func(), keep func() func()) int64 {
	fs := g.dfs
	fail := func(e lxErrno) int64 {
		if held != nil {
			held()
		}
		return sErr(e)
	}
	// As Linux's graft_tree, a directory goes only on a directory, and
	// anything else only on a non-directory.
	if (at.Node.Kind() == core.Dir) != (mfs.Root().Kind() == core.Dir) {
		return fail(lxENOTDIR)
	}
	fs.mountMu.Lock()
	defer fs.mountMu.Unlock()
	pt, ok := g.vns().Locate(at)
	if !ok {
		return fail(lxENOENT)
	}
	if g.vns().IsMount(pt.Path) {
		// On another mount's root: each view places that mount at its point
		// (a guest's own /proc is a filesystem of that view), so this one
		// stacks on it there. A mount point cannot be renamed, and a rename
		// above it waits for this mount and then carries it (moveMounts).
		pt = namespace.Loc{Path: pt.Path}
	}
	g.vns().MountOn(pt, mfs)
	// A directory is held so the mount stays on it wherever it goes. Another
	// mount point cannot be renamed or removed while mounted, so only a rename
	// above it moves it, which moveMounts follows; holding a host file would
	// also keep an NTFS host from renaming any directory above it.
	holdDir := func() func() {
		if pt.Node != nil && pt.Node.Kind() == core.Dir {
			return core.Hold(pt.Node)
		}
		return func() {}
	}
	again := func() func() {
		d := holdDir()
		if keep == nil {
			return d
		}
		k := keep()
		return func() {
			d()
			k()
		}
	}
	end := holdDir()
	if held != nil {
		d := end
		end = func() {
			d()
			held()
		}
	}
	fs.dynMu.Lock()
	fs.dynMounts = append(fs.dynMounts, dynMount{at: pt.Path, mfs: mfs, ns: g.ps.mntns, pt: pt, release: end, keep: again})
	fs.dynMu.Unlock()
	fs.dynGen.Add(1)
	return 0
}

// mountNs bind-mounts the namespace file n onto the file at, as a container
// runtime persists a network namespace by binding /proc/<pid>/ns/net onto a
// file under /run/netns. The mount is a one-file filesystem showing n: statfs
// reports nsfs there, the file cannot be removed or renamed while mounted, and
// an open of it holds the network namespace n names (pinned while mounted),
// which setns through that descriptor joins. The bind may pin only a network
// namespace its maker could join by opening n (mayEnterNetns), and only one
// still live: the walk that found n held nothing.
func (g *dguest) mountNs(at namespace.Loc, n *pnode) int64 {
	b := &pnode{kind: pLink, perm: n.perm, target: n.target}
	if !isNetLink(n) {
		return g.mountOn(at, newPnodeFS(b, devProc, nsfsMagic, at.Path), nil, nil)
	}
	fs := g.dfs
	if !n.pins && !g.mayEnterNetns(n.netns) {
		return sErr(lxEPERM)
	}
	if !fs.netHoldLive(n.netns) {
		return sErr(lxENOENT)
	}
	b.pins, b.netns = true, n.netns
	release := func() { fs.netRelease(b.netns) }
	keep := func() func() {
		fs.netHold(b.netns)
		return release
	}
	return g.mountOn(at, newPnodeFS(b, devProc, nsfsMagic, at.Path), release, keep)
}

// inheritMounts gives the new mount namespace child a copy of each mount of
// its parent namespace parent, as CLONE_NEWNS copies the creator's mount
// tree. A copy is child's own mount, holding what the original holds, so it
// outlives parent's mounts and an umount in either namespace leaves the
// other's. The root namespace's mounts are in every view, so a child of it
// copies nothing.
func (fs *dfs) inheritMounts(parent, child int) {
	if parent == 0 {
		return
	}
	fs.dynMu.Lock()
	var dm []dynMount
	for _, m := range fs.dynMounts {
		dm = append(dm, m)
		if m.ns == parent {
			c := m
			c.ns, c.release = child, m.keep()
			dm = append(dm, c)
		}
	}
	copied := len(dm) != len(fs.dynMounts)
	if copied {
		fs.dynMounts = dm
	}
	fs.dynMu.Unlock()
	if copied {
		fs.dynGen.Add(1)
	}
}

// dropMounts ends every mount(2) mount as the run ends.
func (fs *dfs) dropMounts() {
	fs.dynMu.Lock()
	dm := fs.dynMounts
	fs.dynMounts = nil
	fs.dynMu.Unlock()
	for _, m := range dm {
		m.release()
	}
}

// moveMounts carries the mounts below op to np (and below np to op, for an
// exchange) once a rename made through laboon moved op to np: a mount of any
// mount namespace, and a Config.Mounts bind, stays on its directory wherever
// a rename above it takes it.
func (g *dguest) moveMounts(op, np string, exchange bool) {
	fs := g.dfs
	move := func(at string) (string, bool) {
		n, ok := movedPath(at, op, np)
		if !ok && exchange {
			n, ok = movedPath(at, np, op)
		}
		return n, ok
	}
	changed := false
	fs.dynMu.Lock()
	moved := slices.Clone(fs.dynMounts) // a view being built may still read the old table
	for i, m := range moved {
		if n, ok := move(m.at); ok {
			moved[i].at, moved[i].pt.Path = n, n
			changed = true
		}
	}
	binds := slices.Clone(fs.binds)
	bindsMoved := false
	for i, m := range binds {
		if n, ok := move(m.at); ok {
			binds[i].at = n
			bindsMoved = true
		}
	}
	if changed {
		fs.dynMounts = moved
	}
	if bindsMoved {
		fs.binds = binds
	}
	fs.dynMu.Unlock()
	if changed || bindsMoved {
		fs.dynGen.Add(1)
	}
}

// relocated records that a view found the mount of mfs on its directory at
// p, so the table names where it is now (for each namespace's copy of it).
func (fs *dfs) relocated(mfs core.FileSystem, p string) {
	fs.dynMu.Lock()
	defer fs.dynMu.Unlock()
	var moved []dynMount
	for i, m := range fs.dynMounts {
		if m.mfs == mfs && m.at != p {
			if moved == nil {
				moved = slices.Clone(fs.dynMounts)
			}
			moved[i].at, moved[i].pt.Path = p, p
		}
	}
	if moved != nil {
		fs.dynMounts = moved
	}
}

// detachMounts drops the mounts of every mount namespace on the removed
// directory gone and the mounts below them, as Linux detaches the
// mounts of a directory another namespace removes.
func (fs *dfs) detachMounts(gone namespace.Loc) {
	fs.dynMu.Lock()
	var kept []dynMount
	var dropped []func()
	var below []string
	for _, m := range fs.dynMounts {
		if m.on(gone) {
			below = append(below, m.at)
		}
	}
	for _, m := range fs.dynMounts {
		drop := m.on(gone)
		for _, b := range below {
			if _, ok := movedPath(m.at, b, b); ok {
				drop = true
			}
		}
		if drop {
			dropped = append(dropped, m.release)
			continue
		}
		kept = append(kept, m)
	}
	if len(dropped) > 0 {
		fs.dynMounts = kept
	}
	fs.dynMu.Unlock()
	if len(dropped) > 0 {
		for _, r := range dropped {
			r()
		}
		fs.dynGen.Add(1)
	}
}

// leftMntns is ps's mount namespace when ps, leaving it, was its last live
// member, so its mounts are to be dropped; 0 otherwise. fs.mu held.
func (fs *dfs) leftMntns(ps *pstate) int {
	ns := ps.mntns
	if ns == 0 {
		return 0
	}
	for _, p := range fs.pt {
		if p != ps && !p.zombie && p.mntns == ns {
			return 0
		}
	}
	return ns
}

// dropMntnsMounts tears down the mounts a mount namespace created once its last
// process has exited, as the kernel frees a mount namespace when its final
// member goes. Without it a container's relocated /proc and tmpfs mounts would
// outlive the container, and docker's vfs driver removing the rootfs afterwards
// would trip on the synthetic nodes those mounts still show (EPERM on
// <rootfs>/proc/self). The generation bump makes every guest rebuild its view
// without them.
func (fs *dfs) dropMntnsMounts(ns int) {
	fs.dynMu.Lock()
	var kept []dynMount
	var dropped []func()
	for _, m := range fs.dynMounts {
		if m.ns == ns {
			dropped = append(dropped, m.release)
			continue
		}
		kept = append(kept, m)
	}
	if len(dropped) > 0 {
		fs.dynMounts = kept
	}
	fs.dynMu.Unlock()
	if len(dropped) > 0 {
		for _, r := range dropped {
			r()
		}
		fs.dynGen.Add(1)
	}
}

// umount2 removes a mount laboon added with mount(2). A container runtime
// unmounts the old root in a loop until umount fails, so a target that is not a
// tracked mount point must report EINVAL (as the kernel does for a non-mount);
// always reporting success spins that loop forever.
func (g *dguest) umount2(tgtAddr uint64) int64 {
	root, e := g.lookupLoc(lxAtFdcwd, tgtAddr, true)
	if e != 0 {
		return sErr(e)
	}
	walked(g, "umount", root)
	fs := g.dfs
	fs.dynMu.Lock()
	idx := -1
	for i, m := range fs.dynMounts {
		if root.Node != nil && m.mfs == root.FS && root.Node.ID() == m.mfs.Root().ID() && (m.ns == g.ps.mntns || m.ns == 0) {
			idx = i
		}
	}
	var release func()
	if idx >= 0 {
		release = fs.dynMounts[idx].release
		fs.dynMounts = slices.Delete(slices.Clone(fs.dynMounts), idx, idx+1)
	}
	fs.dynMu.Unlock()
	if idx >= 0 {
		release()
		fs.dynGen.Add(1) // every view rebuilds without it, with what it covered back
		return 0
	}
	// pivot_root stacks the old root for one detach; the first umount after it
	// (the old root, not a tracked mount) succeeds, later ones report EINVAL so
	// a runtime's "unmount until it fails" loop terminates.
	if g.pfs != nil && g.pfs.pivoted.CompareAndSwap(true, false) {
		return 0
	}
	return sErr(lxEINVAL) // nothing mounted here
}

// mountFS mounts a fresh writable filesystem at target, backed by a confined
// host layer under the run's temp dir (cleaned when the run ends). It is a
// core.FileSystem in the Namespace, so every path under it resolves through the
// same chokepoint and confined backend as the rest of the guest's view.
func (g *dguest) mountFS(pt namespace.Loc) int64 {
	backing, err := g.dfs.tmpLayer()
	if err != nil {
		return sErr(osErrno(err))
	}
	return g.mountOn(pt, backing, nil, nil)
}

// tmpLayer makes a fresh writable filesystem: a confined host directory under
// the run's temp dir, removed when the run ends. Its backend is rooted at the
// directory itself, whatever the run's root, so no host call made for the
// guest's tree follows a symlink the guest put there. Only the guest changes
// it, through the layer, so walks through it are kept in the resolve cache.
func (fs *dfs) tmpLayer() (hostfs.OwnedDir, error) {
	dir, err := os.MkdirTemp(fs.tmpDir, "lc-mount-")
	if err != nil {
		return hostfs.OwnedDir{}, err
	}
	// The no-symlink resolution refuses a root whose own path has one (/tmp on
	// macOS).
	if dir, err = filepath.EvalSymlinks(dir); err != nil {
		return hostfs.OwnedDir{}, err
	}
	backing := hostfs.NewOwnedDir(dir)
	backing.SetMeta(core.NewMetaStore()) // carry device-node kind/rdev the placeholder cannot
	fs.own(backing.HostDirFS)
	return backing, nil
}

// anonLayer is the layer unnamed files live on, drawing on the run's disk.
func (fs *dfs) anonLayer() (core.FileSystem, error) {
	backing, err := fs.tmpLayer()
	if err != nil || fs.disk == nil {
		return backing, err
	}
	return quota.Wrap(backing, quota.Options{Shared: fs.disk})
}

// own records d, a backend this run made, to be released as the run ends.
func (fs *dfs) own(d *hostfs.HostDirFS) {
	fs.ownedMu.Lock()
	fs.owned = append(fs.owned, d)
	fs.ownedMu.Unlock()
}

// releaseOwned closes the descriptors the run's backends hold.
func (fs *dfs) releaseOwned() {
	fs.ownedMu.Lock()
	owned := fs.owned
	fs.owned = nil
	fs.ownedMu.Unlock()
	for _, d := range owned {
		d.Release()
	}
}

// tmpfsFS is a tmpfs backed by a run-private host directory: volatile like the
// kernel's, with host files a MAP_SHARED mapping can map directly, and its
// space and inodes counted against its size= and nr_inodes=.
type tmpfsFS struct{ quota.Owned }

func (tmpfsFS) fsType() uint64 { return tmpfsMagic }

// shmFS is the run's /dev/shm, shared by every guest: a sticky, world-writable
// tmpfs, as the kernel's is.
func (fs *dfs) shmFS() core.FileSystem {
	fs.shmOnce.Do(func() {
		t, err := fs.newTmpfs(tmpfsOpts{})
		if err != nil {
			return
		}
		mode := uint32(0o1777)
		if t.Root().SetAttr(core.AttrUpdate{Mode: &mode}) == nil {
			fs.shm = t
		}
	})
	return fs.shm
}
