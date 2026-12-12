package sandbox

import (
	"os"
	"path"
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
	lxUmount2     = 39
	lxMount       = 40
	lxPivotRoot   = 41
	msRdonly      = 0x1
	msRemount     = 0x20
	msBind        = 0x1000
	msMove        = 0x2000
	msNosuid      = 0x2
	msNodev       = 0x4
	msNoexec      = 0x8
	msNoatime     = 0x400
	msNodiratime  = 0x800
	msRelatime    = 0x200000
	msStrictatime = 0x1000000
	msAtime       = msNoatime | msNodiratime | msRelatime | msStrictatime
	msMntFlags    = msNosuid | msNodev | msNoexec | msAtime // the per-mount flags it keeps: nosuid, nodev, noexec and the atime ones
	msRec         = 0x4000
	msPrivate     = 0x40000
	msSlave       = 0x80000
	msShared      = 0x100000
	msUnbindable  = 0x20000
)

// dynMount is a mount of a mount namespace, kept on the dfs so each guest's
// view of that namespace can replay it (an exec'd container process inherits
// its parent's mounts): a mount(2) mount, or a base record of one each view
// makes itself. ns is the mount namespace it is in; its mounts are torn down
// when that namespace's last process exits (0 is the root namespace, kept for
// the run).
type dynMount struct {
	at  string
	mfs core.FileSystem
	rw  core.FileSystem // the filesystem mfs makes read-only, while the mount refuses writes
	ns  int
	// ro is the mount's own read-only flag (MNT_READONLY); sbRO is its
	// superblock's, which every mount of that filesystem shares.
	ro, sbRO bool
	// pt is the directory it is mounted on, held while mounted, so each
	// view places the mount wherever that directory is now.
	pt      namespace.Loc
	release func()
	// keep takes another hold on what the mount keeps alive (its directory,
	// a bound network namespace) and returns its release, for a copy of the
	// mount in a new mount namespace.
	keep func() func()
	// unpin lets go of the directory it is on, which it holds so it stays on
	// it wherever it goes (pin).
	unpin func()

	id, parent int
	base       bool   // a mount each view makes itself, not replayed from here
	home       string // where a base mount's view puts it; a pivot_root moves it from there
	sb         int    // the filesystem instance shown; a bind shows its source's
	root       string // the directory of that filesystem at the mount's root
	group      int    // its peer group, 0 if it is not shared
	master     int    // the peer group it receives from, 0 if it is not a slave
	unbindable bool
	flags      uint64 // its per-mount flags (msMntFlags)
	desc       mntDesc
	// owner is the user namespace its superblock belongs to (s_user_ns),
	// nil for the initial one.
	owner *userNs
	// lock is what a namespace less privileged than the one it was made in
	// may not change (lockTree): the read-only, nosuid, nodev and noexec
	// flags it had then (MNT_LOCK_*), its atime flags (lockAtime) and,
	// lockMnt, the mount itself, which may not be unmounted or moved.
	lock uint64
}

const (
	lockAtime = 1 << 32
	lockMnt   = 1 << 33
)

// lockTree locks m as Linux's lock_mnt_tree does for a mount a less
// privileged mount namespace gets.
func (m *dynMount) lockTree() {
	m.lock |= lockAtime | lockMnt | m.flags&(msNosuid|msNodev|msNoexec)
	if strings.HasPrefix(m.desc.opts, "ro") {
		m.lock |= msRdonly
	}
}

// lockedChange is whether giving m the read-only flag ro and per-mount flags
// f clears a flag locked on it, or changes its locked atime flags (Linux's
// can_change_locked_flags).
func (m dynMount) lockedChange(ro bool, f uint64) bool {
	if m.lock&msRdonly != 0 && !ro || m.lock&(msNosuid|msNodev|msNoexec)&^f != 0 {
		return true
	}
	return m.lock&lockAtime != 0 && atimeOf(m.flags) != atimeOf(f)
}

// atimeOf is the atime behaviour the mount flags f give: relatime unless
// noatime or strictatime.
func atimeOf(f uint64) uint64 {
	a := f & (msNoatime | msNodiratime)
	if f&(msNoatime|msStrictatime) == 0 {
		a |= msRelatime
	}
	return a
}

// sbNodev is whether the superblock of m opens no device: one of a user
// namespace other than the initial one, but devpts (SB_I_NODEV).
func (m dynMount) sbNodev() bool {
	return m.owner != nil && m.desc.fstype != "devpts"
}

// mntSrc is what a new mount shows: its filesystem's type and source, or for
// a bind the path of the source within the caller's view, and its options.
type mntSrc struct {
	fstype, source string
	flags          uint64
	bind           string
	bindAt         namespace.Loc
	rec            bool   // a recursive bind: the mounts below the source come too
	root           string // the root mountinfo names, where it is not the filesystem's own
	owner          *userNs
	lock           uint64 // the locked flags a new mount takes from a mount showing the same filesystem (tooRevealing)
}

// tooRevealing is Linux's mount_too_revealing for a new proc or sysfs mount
// with flags in g's mount namespace. One that a user namespace other than the
// initial one owns may mount it only where a mount of the same type already
// shows the whole filesystem (mnt_already_visible): with flags as permissive
// as the new ones, and no locked mount on it covering anything but a
// permanently empty directory. The new mount keeps that mount's locked
// read-only and atime flags, which lock is.
func (g *dguest) tooRevealing(fstype string, flags uint64) (lock uint64, too bool) {
	v := g.vns()
	fs := g.dfs
	ns := g.mntns()
	fs.dynMu.Lock()
	defer fs.dynMu.Unlock()
	if fs.mntOwner[ns] == nil {
		return 0, false
	}
	ms := fs.dynMounts
next:
	for _, m := range ms {
		if m.ns != ns || m.desc.fstype != fstype || m.root != "/" {
			continue
		}
		l := m.lock & (msRdonly | lockAtime)
		if m.sbRO || strings.HasPrefix(m.desc.super, "ro") {
			l |= msRdonly
		}
		if l&msRdonly != 0 && flags&msRdonly == 0 || l&lockAtime != 0 && atimeOf(m.flags) != atimeOf(flags&msMntFlags) {
			continue
		}
		for _, c := range ms {
			if c.ns == ns && c.parent == m.id && c.lock&lockMnt != 0 && !emptyMountPoint(v, m.id, c.at) {
				continue next
			}
		}
		return l, false
	}
	return 0, true
}

// emptyMountPoint is whether the directory at p in the mount id of v is one
// that is always empty.
func emptyMountPoint(v *namespace.Namespace, id int, p string) bool {
	pm := v.ByID(id)
	if pm == nil {
		return false
	}
	rel, ok := below(p, pm.Path)
	if !ok {
		return false
	}
	n := pm.FS.Root()
	for _, c := range strings.Split(strings.Trim(rel, "/"), "/") {
		if c == "" {
			continue
		}
		var err error
		if n, err = pm.FS.Lookup(n, c); err != nil {
			return false
		}
	}
	pn, ok := readonly.UnwrapNode(n).(*pnodeNode)
	return ok && pn.n != nil && pn.n.empty
}

// pin holds the directory m is on. Another mount point cannot be renamed or
// removed while mounted, so only a rename above it moves it, which
// moveMounts follows; holding a host file would also keep an NTFS host from
// renaming any directory above it.
func (m *dynMount) pin() {
	m.unpin = func() {}
	if m.pt.Node != nil && m.pt.Node.Kind() == core.Dir {
		m.unpin = core.Hold(m.pt.Node)
	}
}

// end lets go of what m holds, as it is unmounted.
func (m dynMount) end() {
	m.release()
	if m.unpin != nil {
		m.unpin()
	}
}

// on is whether the mount is on the object at.
func (m dynMount) on(at namespace.Loc) bool {
	return m.pt.Node != nil && at.Node != nil && m.pt.FS == at.FS && m.pt.Node.ID() == at.Node.ID()
}

func init() {
	syscalls[lxMount] = func(g *dguest, a [6]uint64) int64 { return g.mount(a[0], a[1], a[2], a[3], a[4]) }
	syscalls[lxUmount2] = func(g *dguest, a [6]uint64) int64 { return g.umount2(a[0], a[1]) }
	syscalls[lxPivotRoot] = func(g *dguest, a [6]uint64) int64 { return g.pivotRoot(a[0], a[1]) }
}

// pivotRoot serves pivot_root(2): the mount of new_root becomes the root
// of the caller's mount namespace and the old root's mount moves to put_old,
// each with the mounts on it (pivotMounts), and each process of the namespace
// whose root or working directory is the old root moves to the new one.
func (g *dguest) pivotRoot(newAddr, oldAddr uint64) int64 {
	if !g.mayMount() {
		return sErr(lxEPERM)
	}
	nl, e := g.enterable(newAddr)
	if e != 0 {
		return sErr(e)
	}
	ol, e := g.enterable(oldAddr)
	if e != 0 {
		return sErr(e)
	}
	walked(g, "pivot_root", nl)
	g.ensurePfs()
	fs := g.dfs
	fs.mountMu.Lock()
	defer fs.mountMu.Unlock()
	top, root := g.vns().RootLoc(), g.rootLoc()
	if root.Node == nil {
		root = top
	}
	ns := g.mntns()
	fs.dynMu.Lock()
	ms, e := pivotMounts(fs.dynMounts, g.rootSpot(fs.dynMounts), root, nl, ol)
	if e == 0 {
		fs.dynMounts = ms
	}
	fs.dynMu.Unlock()
	if e != 0 {
		return sErr(e)
	}
	fs.dynGen.Add(1)
	fs.chrootRefs(ns, root, top, nl)
	return 0
}

// moveMount serves mount(2) with MS_MOVE: the mount whose root src is, with
// the mounts below it, moves to target (moveTree), and the root and working
// directory of each task of the namespace in it move with it.
func (g *dguest) moveMount(srcAddr, tgtAddr uint64) int64 {
	old, e := g.lookupLoc(lxAtFdcwd, srcAddr, true)
	if e != 0 {
		return sErr(e)
	}
	at, e := g.lookupLoc(lxAtFdcwd, tgtAddr, true)
	if e != 0 {
		return sErr(e)
	}
	if old.Node == nil || at.Node == nil {
		return sErr(lxENOENT)
	}
	defer core.Hold(at.Node)()
	walked(g, "mount", at)
	if (old.Node.Kind() == core.Dir) != (at.Node.Kind() == core.Dir) {
		return sErr(lxEINVAL)
	}
	fs := g.dfs
	fs.mountMu.Lock()
	defer fs.mountMu.Unlock()
	v := g.vns()
	pt, ok := v.Locate(at)
	if !ok {
		return sErr(lxENOENT)
	}
	ns := g.mntns()
	fs.dynMu.Lock()
	oi := rootOf(fs.dynMounts, ns, old)
	ms, e := fs.dynMounts, lxEINVAL
	if oi < 0 || fs.dynMounts[oi].lock&lockMnt == 0 {
		ms, e = fs.moveTree(fs.dynMounts, g.rootSpot(fs.dynMounts), oi, pt)
	}
	var unpin func()
	moved := map[int]bool{}
	if e == 0 {
		in := map[int]bool{}
		subtree(fs.dynMounts, oi, in)
		for i := range in {
			moved[fs.dynMounts[i].id] = true
		}
		unpin = fs.dynMounts[oi].unpin
		fs.dynMounts = ms
	}
	fs.dynMu.Unlock()
	if e != 0 {
		return sErr(e)
	}
	if unpin != nil {
		unpin()
	}
	fs.dynGen.Add(1)
	fs.moveNsRefs(ns, cleanAbs(old.Path), cleanAbs(pt.Path), moved)
	return 0
}

// mount serves a guest mount(2), dispatching as Linux's path_mount: a
// remount, a bind, a propagation change, a move, else a new filesystem. A remount of
// unmodelled flags is accepted. A new filesystem is added to the vfs Namespace
// as a core.FileSystem, so paths under it resolve through the same confined
// chokepoint; it is never a direct host path.
func (g *dguest) mount(srcAddr, tgtAddr, fsAddr, flags, dataAddr uint64) int64 {
	const (
		propagation = msPrivate | msSlave | msShared | msUnbindable
		mgcMask     = 0xffff0000
		mgcVal      = 0xc0ed0000
		perMount    = 0x2 | 0x4 | 0x8 | 0x400 | 0x800 | 0x200000 | 0x1000000 | 1<<22 | 1<<29 | 1<<30
	)
	if flags&mgcMask == mgcVal {
		flags &^= mgcMask
	}
	switch {
	case flags&msRemount != 0:
		return g.remount(tgtAddr, flags, dataAddr)
	case flags&msBind == 0 && flags&propagation != 0:
		return g.changePropagation(tgtAddr, flags&^perMount)
	}
	if !g.mayMount() {
		return sErr(lxEPERM)
	}
	if flags&(msBind|msMove) == msMove {
		return g.moveMount(srcAddr, tgtAddr)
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
		// filesystem, on the same confined backend and chokepoint; MS_REC
		// takes the mounts below the source along (bindTree).
		bfs, bn := g.bindable(src)
		mfs := bind.Bind(bfs, bn)
		if p, ok := bfs.(*pnodeFS); ok && p.magic == procMagic && bn.ID() == bfs.Root().ID() {
			mfs = p // a whole proc shows each reader its own (forReader)
		}
		return g.mountOn(pt, mfs, mntSrc{bind: cleanAbs(src.Path), bindAt: src, flags: flags, rec: flags&msRec != 0}, nil, nil)
	}
	fstype, err := g.readCStr(fsAddr)
	if err != nil {
		return sErr(lxEFAULT)
	}
	g.dfs.mu.Lock()
	own := g.cred.userns
	g.dfs.mu.Unlock()
	src := mntSrc{fstype: fstype, source: "none", flags: flags, owner: own}
	if srcAddr != 0 {
		if s, err := g.readCStr(srcAddr); err == nil && s != "" {
			src.source = s
		}
	}
	switch fstype {
	case "tmpfs", "ramfs":
		// A real in-memory filesystem: volatile and separate from the rootfs, as
		// the kernel tmpfs is (writes do not land in the container's overlay upper).
		// /dev/shm is provisioned host-backed elsewhere, since it needs a real host
		// fd for MAP_SHARED; a file mmapped MAP_SHARED on this tmpfs gets ENODEV.
		data, _ := g.readCStr(dataAddr)
		return g.mountMem(pt, data, src)
	case "mqueue":
		// The caller's IPC namespace's instance, whoever mounts it, so every
		// mount of it there and mq_open show the same queues (mqueue_get_tree);
		// its owner's CAP_SYS_ADMIN mounts it (mount_capable).
		ns := g.ipc()
		if src.owner = ns.owner; !g.capableFs(capSysAdmin, src.owner) {
			return sErr(lxEPERM)
		}
		return g.mountOn(pt, ns.mq, src, ns.mq.hold(), ns.mq.hold)
	case "devpts":
		return g.mountOn(pt, newPtsFS(g.term.newInst(), newAnonDev(), target), src, nil, nil)
	case "proc", "sysfs", "cgroup2":
		// The user namespace that owns the pid, network or cgroup namespace
		// shown owns the superblock, and its CAP_SYS_ADMIN mounts it
		// (mount_capable).
		switch fstype {
		case "proc":
			src.owner = g.ps.ns.userns()
		case "sysfs":
			src.owner = g.dfs.netnsOwner(g.netns())
		default:
			src.owner = g.namespaces().cgns.userns()
		}
		if !g.capableFs(capSysAdmin, src.owner) {
			return sErr(lxEPERM)
		}
		if fstype != "cgroup2" {
			var too bool
			if src.lock, too = g.tooRevealing(fstype, flags); too {
				return sErr(lxEPERM)
			}
		}
	}
	switch fstype {
	case "proc":
		f := newPnodeFS(g.procRoot(g.ps.ns), newAnonDev(), procMagic, target)
		f.pidns = g.ps.ns
		return g.mountOn(pt, f, src, nil, nil)
	case "sysfs":
		return g.mountOn(pt, newPnodeFS(sysRoot(), devSys, sysfsMagic, target), src, nil, nil)
	case "cgroup2":
		return g.mountOn(pt, newCgroupFS(g.cgStore(), g.cgroupMountRoot(), target), src, nil, nil)
	case "overlay":
		data, _ := g.readCStr(dataAddr)
		return g.mountOverlay(pt, data, src)
	default:
		return sErr(lxENOSYS)
	}
}

// bindable is the filesystem and node a bind of src shows: those of the
// mount src is in without the read-only wrapper the mount has while it refuses
// writes, which the bind takes from the mount's flags instead (mountOn).
func (g *dguest) bindable(src namespace.Loc) (core.FileSystem, core.Node) {
	fs := g.dfs
	fs.dynMu.Lock()
	defer fs.dynMu.Unlock()
	i := mountByFS(fs.dynMounts, g.mntns(), src.FS, cleanAbs(src.Path))
	if i >= 0 && fs.dynMounts[i].rw != nil && fs.dynMounts[i].mfs == src.FS {
		return fs.dynMounts[i].rw, readonly.UnwrapNode(src.Node)
	}
	if m := mounted(src.FS); m != src.FS && src.Node.ID() == src.FS.Root().ID() {
		return m, m.Root() // a bind of a whole proc mount shows each reader its own
	}
	return src.FS, src.Node
}

// mountOverlay services `mount -t overlay` (what a container runtime's overlay
// storage driver issues to assemble a container rootfs): it unions the lowerdirs
// and the upperdir the data string names into a real copy-on-write view and
// mounts it at target. Each layer is a directory resolved through the Namespace
// like any other path (overlayLayer), so a layer named with ".." or a symlink
// stays inside the guest's own tree. lowerdir is colon-separated,
// highest-precedence first; overlayFS takes layers lowest first with the
// writable top last.
func (g *dguest) mountOverlay(pt namespace.Loc, data string, src mntSrc) int64 {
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
	return g.mountOn(pt, overlayfs.OverlayFS(layers...), src, nil, nil)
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
	return bind.Bind(core.Layer(loc.FS, loc.Node)), 0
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
func (g *dguest) mountMem(pt namespace.Loc, data string, src mntSrc) int64 {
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
	// The root belongs to the mounter's fsuid and fsgid unless uid= or gid=
	// name ids of its user namespace (shmem_parse_one).
	g.dfs.mu.Lock()
	uid, gid, ok := g.cred.fsuid, g.cred.fsgid, true
	if o.uid != nil {
		uid, ok = g.cred.userns.kid(*o.uid, false)
	}
	if o.gid != nil && ok {
		gid, ok = g.cred.userns.kid(*o.gid, true)
	}
	g.dfs.mu.Unlock()
	if !ok {
		return sErr(lxEINVAL)
	}
	if err := t.Root().SetAttr(core.AttrUpdate{Mode: &o.mode, Uid: &uid, Gid: &gid}); err != nil {
		return sErr(osErrno(err))
	}
	return g.mountOn(pt, t, src, nil, nil)
}

// remount serves a remount as Linux's do_remount and do_reconfigure_mnt: with
// MS_BIND it sets the mount's own read-only flag and per-mount flags; without,
// it reconfigures the superblock too, whose read-only flag every mount of the
// filesystem shares, and changes a tmpfs's size= and nr_inodes=.
func (g *dguest) remount(tgtAddr, flags, dataAddr uint64) int64 {
	loc, e := g.lookupLoc(lxAtFdcwd, tgtAddr, true)
	if e != 0 {
		return sErr(e)
	}
	fs := g.dfs
	fs.dynMu.Lock()
	i := g.remountTarget(fs.dynMounts, loc)
	base := loc.FS
	var m dynMount
	if i >= 0 {
		m = fs.dynMounts[i]
		if m.mfs != nil {
			base = m.raw()
		}
	}
	fs.dynMu.Unlock()
	t, tmp := base.(tmpfsFS)
	tmp = tmp && loc.Node != nil && loc.Node.ID() == t.Root().ID()
	if i < 0 && !tmp {
		return 0
	}
	if !g.mayMount() {
		return sErr(lxEPERM)
	}
	// As do_remount and do_reconfigure_mnt: no flag locked on the mount may
	// go, and reconfiguring the superblock needs CAP_SYS_ADMIN over the user
	// namespace it belongs to.
	if i >= 0 && (m.lockedChange(flags&msRdonly != 0, remountFlags(m.flags, flags)) || flags&msBind == 0 && !g.capableFs(capSysAdmin, m.owner)) {
		return sErr(lxEPERM)
	}
	if e := g.remountMount(loc, flags); e != 0 {
		return sErr(e)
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

// remountFlags is the per-mount flags a remount with flags gives a mount whose
// flags were old: those it names, with old's atime flags when it names none.
func remountFlags(old, flags uint64) uint64 {
	f := flags & msMntFlags
	if f&msAtime == 0 {
		f |= old & msAtime
	}
	return f
}

// remountTarget is the index of the mount of g's namespace, else of the root
// namespace, whose root loc is: one whose filesystem the table holds, or one a
// view makes itself at loc's path. -1 if none.
func (g *dguest) remountTarget(ms []dynMount, loc namespace.Loc) int {
	if loc.Node == nil {
		return -1
	}
	for _, ns := range []int{g.mntns(), 0} {
		if i := rootOf(ms, ns, loc); i >= 0 {
			return i
		}
		if loc.Node.ID() != loc.FS.Root().ID() {
			continue
		}
		p := cleanAbs(loc.Path)
		for i := len(ms) - 1; i >= 0; i-- {
			if m := ms[i]; m.ns == ns && m.base && m.mfs == nil && m.at == p {
				return i
			}
		}
	}
	return -1
}

// remountMount sets the read-only flag and per-mount flags of the mount whose
// root loc is, and without MS_BIND its superblock's read-only flag, on every
// mount of that filesystem in every namespace. Making the mount read-only
// fails EBUSY while a file is open for writing through it, and the superblock
// while one is through any of its mounts or a file unlinked from it is open,
// as Linux's mnt_make_readonly and sb_prepare_remount_readonly.
func (g *dguest) remountMount(loc namespace.Loc, flags uint64) lxErrno {
	fs := g.dfs
	ro := flags&msRdonly != 0
	if ro && flags&msBind == 0 && g.unlinkedOpen(loc) {
		return lxEBUSY
	}
	fs.busy.mu.Lock()
	fs.dynMu.Lock()
	ms := slices.Clone(fs.dynMounts)
	i := g.remountTarget(ms, loc)
	if i < 0 {
		fs.dynMu.Unlock()
		fs.busy.mu.Unlock()
		return 0
	}
	var busy bool
	switch {
	case !ro || ms[i].sbRO:
	case flags&msBind != 0:
		busy = !ms[i].ro && fs.busy.writingLocked(ms[i].id, 0)
	default:
		busy = fs.busy.writingLocked(0, ms[i].sb)
	}
	if busy {
		fs.dynMu.Unlock()
		fs.busy.mu.Unlock()
		return lxEBUSY
	}
	ms[i].ro, ms[i].flags = ro, remountFlags(ms[i].flags, flags)
	var moved []fsMove
	for j := range ms {
		if j != i && (flags&msBind != 0 || ms[j].sb != ms[i].sb) {
			continue
		}
		if flags&msBind == 0 {
			ms[j].sbRO = ro
			super := "rw"
			if ro {
				super = "ro"
			}
			if _, rest, ok := strings.Cut(ms[j].desc.super, ","); ok {
				super += "," + rest
			}
			ms[j].desc.super = super
		}
		if m := rewrap(ms, j); m.old != nil {
			moved = append(moved, m)
		}
	}
	ms[i].desc.opts = ms[i].opts()
	fs.dynMounts = ms
	fs.dynMu.Unlock()
	fs.busy.mu.Unlock()
	fs.dynGen.Add(1)
	if len(moved) > 0 {
		fs.rewraps.Add(1)
	}
	for _, m := range moved {
		fs.refsOnFS(m)
	}
	return 0
}

// unlinkedOpen is whether a file of the superblock of the mount whose root
// loc is is open with no name left (Linux's s_remove_count): a description
// of it, of any access, in any process or in flight.
func (g *dguest) unlinkedOpen(loc namespace.Loc) bool {
	fs := g.dfs
	fs.dynMu.Lock()
	ms := fs.dynMounts
	fs.dynMu.Unlock()
	i := g.remountTarget(ms, loc)
	if i < 0 || ms[i].sbRO {
		return false
	}
	sb := ms[i].sb
	o := &fs.ov
	o.filesMu.Lock()
	ds := make([]*dfile, 0, len(o.files))
	for d := range o.files {
		ds = append(ds, d)
	}
	o.filesMu.Unlock()
	for _, d := range ds {
		l := d.mountLoc()
		if l.FS == nil || d.ops == nil {
			continue
		}
		j := mountByFS(ms, -1, l.FS, cleanAbs(l.Path))
		if j < 0 || ms[j].sb != sb {
			continue
		}
		if st, e := d.ops.stat(g, d); e == 0 && st.nlink == 0 {
			return true
		}
	}
	return false
}

// raw is the filesystem m mounts, without the read-only wrapper it has while
// it refuses writes.
func (m dynMount) raw() core.FileSystem {
	if m.rw != nil {
		return m.rw
	}
	return m.mfs
}

// opts is the per-mount options mountinfo shows for m.
func (m dynMount) opts() string {
	r := m.raw()
	return mntOpts(m.ro || r != nil && core.IsReadOnly(r), m.flags)
}

// fsMove is a mount's filesystem changing from old to now, as its read-only
// state changes, in mount namespace ns.
type fsMove struct {
	ns       int
	old, now core.FileSystem
}

// rewrap wraps the filesystem of ms[i] read-only while the mount or its
// superblock is read-only, as Linux's mnt_is_readonly, and unwraps it once
// neither is; the mounts on it then stand on the filesystem it shows now.
// A mount whose filesystem each view makes itself is wrapped there (guestNS).
func rewrap(ms []dynMount, i int) fsMove {
	m := &ms[i]
	want := m.ro || m.sbRO
	if m.mfs == nil || (m.rw != nil) == want {
		return fsMove{}
	}
	old := m.mfs
	if want {
		m.mfs, m.rw = readonly.ReadOnly(old), old
	} else {
		m.mfs, m.rw = m.rw, nil
	}
	for j := range ms {
		if ms[j].parent == m.id && ms[j].pt.FS == old {
			ms[j].pt.FS = m.mfs
		}
	}
	return fsMove{ns: m.ns, old: old, now: m.mfs}
}

// mountFlagsOf is the per-mount flags of the mount loc was found in: the one
// its walk names, else the deepest mount at or above its path whose filesystem
// it is in, of g's
// namespace, else of another one (a descriptor passed in from there), else,
// for a filesystem each view makes itself, the one its path is in. A
// filesystem no mount shows any more is a detached mount's, whose flags went
// with it: none.
func (g *dguest) mountFlagsOf(loc namespace.Loc) uint64 {
	m, _ := g.mountOf(loc)
	return m.flags
}

// mountOf is the mount loc was found in, as mountFlagsOf finds it, and
// whether there is one.
func (g *dguest) mountOf(loc namespace.Loc) (dynMount, bool) {
	ms := g.dfs.mountsNow()
	if i := g.mountIn(ms, loc); i >= 0 {
		return ms[i], true
	}
	return dynMount{}, false
}

// fsMapped is EOVERFLOW unless the caller's fsuid and fsgid are ids of the
// user namespace the superblock of the mount loc was found in belongs to, as
// Linux's may_create needs of a new name (fsuidgid_has_mapping).
func (g *dguest) fsMapped(loc namespace.Loc) lxErrno {
	m, _ := g.mountOf(loc)
	if m.owner == nil {
		return 0
	}
	g.dfs.mu.Lock()
	defer g.dfs.mu.Unlock()
	if m.owner.view(g.cred.fsuid, false) == noID || m.owner.view(g.cred.fsgid, true) == noID {
		return lxEOVERFLOW
	}
	return 0
}

// mountIn is the index in ms of the mount loc was found in, as mountFlagsOf
// finds it; -1 for none.
func (g *dguest) mountIn(ms []dynMount, loc namespace.Loc) int {
	ns, p := g.mntns(), cleanAbs(loc.Path)
	best := walkMount(ms, ns, loc)
	if best < 0 {
		best = mountByFS(ms, ns, loc.FS, p)
	}
	if best < 0 {
		best = mountByFS(ms, -1, loc.FS, p)
	}
	if best < 0 {
		if best = mtop(ms, g.rootSpot(ms), p); best >= 0 && ms[best].mfs != nil {
			return -1
		}
	}
	return best
}

// writerMount sets the mount the writer d was opened through, and its
// superblock, in w: the one its walk found it in, or for an O_TMPFILE, its
// directory's. It reports whether that mount refuses writes now: a remount
// made it read-only after the walk. g.dfs.busy.mu held.
func (g *dguest) writerMount(d *dfile, w *writeHold) bool {
	ms := g.dfs.mountsNow()
	i := g.descMount(ms, d)
	if i < 0 {
		return false
	}
	w.mnt, w.sb = ms[i].id, ms[i].sb
	return ms[i].ro || ms[i].sbRO
}

func (fs *dfs) mountsNow() []dynMount {
	fs.dynMu.Lock()
	defer fs.dynMu.Unlock()
	return fs.dynMounts
}

// descMount is the index in ms of the mount d was opened through: the one
// its walk found it in, or for an O_TMPFILE, its directory's; -1 for none.
func (g *dguest) descMount(ms []dynMount, d *dfile) int {
	switch {
	case !d.fx.unnamed:
		if l := d.mountLoc(); l.FS != nil {
			return g.mountIn(ms, l)
		}
	case !d.fx.memfd && strings.HasPrefix(d.gp, "/"):
		return mtop(ms, g.rootSpot(ms), path.Dir(d.gp))
	}
	return -1
}

// descRO is whether the mount d was opened through refuses changes now: it
// or its superblock is read-only, though it was not when d was opened, as
// Linux's mnt_want_write_file checks the file's mount at each change.
func (g *dguest) descRO(d *dfile) bool {
	if d.reachedRO() {
		return true
	}
	ms := g.dfs.mountsNow()
	i := g.descMount(ms, d)
	return i >= 0 && (ms[i].ro || ms[i].sbRO)
}

// descOwner is the user namespace the superblock d is on belongs to.
func (g *dguest) descOwner(d *dfile) *userNs {
	ms := g.dfs.mountsNow()
	if i := g.descMount(ms, d); i >= 0 {
		return ms[i].owner
	}
	return nil
}

// heldLoc is the location l, held since a walk found it, in the filesystem
// its mount shows now: wrapped read-only while the mount or its superblock
// is read-only, unwrapped once neither is, so a change through a descriptor
// or working directory taken before a remount meets the mount's state now,
// as Linux's mnt_want_write checks the mount of a held path.
func (g *dguest) heldLoc(l namespace.Loc) namespace.Loc {
	fs := g.dfs
	if l.FS == nil || fs.rewraps.Load() == 0 {
		return l
	}
	ms := fs.mountsNow()
	i := g.mountIn(ms, l)
	if i < 0 || ms[i].mfs == nil || l.FS == ms[i].mfs || readonly.UnwrapFS(l.FS) != ms[i].raw() {
		return l
	}
	l.FS = ms[i].mfs
	if ms[i].rw != nil {
		l.Node = readonly.WrapNode(l.Node)
	} else {
		l.Node = readonly.UnwrapNode(l.Node)
	}
	return l
}

// noexecFd is noexecDesc for the descriptor fd.
func (g *dguest) noexecFd(fd uint64) bool {
	d, ok := g.ft.get(int(int32(fd)))
	return ok && g.noexecDesc(d)
}

// noexecDesc is whether the mount d's file was opened through is noexec,
// which an exec of the file and an executable mapping of it refuse.
func (g *dguest) noexecDesc(d *dfile) bool {
	l := d.mountLoc()
	return l.FS != nil && g.mountFlagsOf(l)&msNoexec != 0
}

// tmpfsOpts is what a tmpfs mount's options set: its root's mode and its
// limits, nil where an option did not name one.
type tmpfsOpts struct {
	mode          uint32
	hasMode       bool
	bytes, inodes *uint64
	uid, gid      *uint32
}

// parseTmpfs reads a tmpfs mount's mode=, uid=, gid=, size=, nr_blocks= and
// nr_inodes= options. A size is bytes with an optional k, m, g, t, p or e suffix, or a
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
		case "uid", "gid":
			n, err := strconv.ParseUint(v, 10, 32)
			if err != nil || n == uint64(noID) {
				return o, lxEINVAL
			}
			id := uint32(n)
			if k == "uid" {
				o.uid = &id
			} else {
				o.gid = &id
			}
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
	lim := quota.Options{Bytes: half, Inodes: half / quota.PageSize, Shared: fs.disk, Dev: newAnonDev()}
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
// single shared instance still reports each reader's own view. The mount
// propagates from the mount it is made in (propagate); a bind is a peer of
// its source's mount if that is shared, and fails on an unbindable one.
func (g *dguest) mountOn(at namespace.Loc, mfs core.FileSystem, src mntSrc, held func(), keep func() func()) int64 {
	fs := g.dfs
	inherit := held == nil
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
	v := g.vns()
	pt, ok := v.Locate(at)
	if !ok {
		return fail(lxENOENT)
	}
	if held == nil {
		held = func() {}
	}
	if keep == nil {
		keep = func() func() { return func() {} }
	}
	fs.dynMu.Lock()
	ms := slices.Clone(fs.dynMounts)
	ns := g.mntns()
	n := dynMount{at: cleanAbs(pt.Path), mfs: mfs, ns: ns, pt: pt, id: fs.newMntID(), root: "/", flags: src.flags & msMntFlags,
		desc: mntDesc{fstype: src.fstype, source: src.source, super: "rw"}, owner: src.owner}
	if src.bind == "" && src.flags&msRdonly != 0 {
		// A new mount made read-only, the mount and its superblock; a bind
		// ignores MS_RDONLY and keeps its source's, as Linux's do_loopback does.
		n.ro, n.sbRO, n.desc.super = true, true, "ro"
	}
	r := g.rootSpot(ms)
	s := bindSource(ms, r, src)
	if s >= 0 {
		from := ms[s]
		if from.unbindable || !src.rec && lockedBelow(ms, s, src.bind) {
			fs.dynMu.Unlock()
			return fail(lxEINVAL)
		}
		if inherit {
			held, keep = from.keep(), from.keep // a bind holds its source's superblock as the source does
		}
		rel, _ := below(src.bind, from.at)
		n.sb, n.root, n.group, n.master = from.sb, joinRel(from.root, rel), from.group, from.master
		n.desc.fstype, n.desc.source, n.desc.super, n.desc.dev = from.desc.fstype, from.desc.source, from.desc.super, from.desc.dev
		n.flags, n.ro, n.sbRO = from.flags, from.ro, from.sbRO // a bind keeps its source's per-mount flags
		n.owner, n.lock = from.owner, from.lock&^lockMnt
	}
	n.lock |= src.lock
	if n.ro || n.sbRO {
		n.mfs, n.rw = readonly.ReadOnly(mfs), mfs
	}
	n.desc.opts = n.opts()
	if n.sb == 0 {
		n.sb = n.id
	}
	if src.root != "" {
		n.root = src.root
	}
	d := targetOf(ms, r, pt)
	if d >= 0 {
		if ms[d].at == n.at {
			// On another mount's root: each view places that mount at its
			// point (a guest's own /proc is a filesystem of that view), so
			// this one stacks on it there. A mount point cannot be renamed,
			// and a rename above it waits for this mount and then carries it
			// (moveMounts).
			n.pt = namespace.Loc{Path: n.at}
		}
		n.parent = ms[d].id
		if ms[d].group != 0 && n.group == 0 {
			n.group = fs.newGroup()
		}
	}
	n.release, n.keep = held, keep
	n.pin()
	ms = append(ms, n)
	tree := []int{len(ms) - 1}
	if src.rec && s >= 0 {
		ms, tree = fs.bindTree(ms, s, src.bind, tree[0])
	}
	if d >= 0 {
		for _, t := range tree[1:] {
			if ms[d].group != 0 && ms[t].group == 0 {
				ms[t].group = fs.newGroup()
			}
		}
		ms = fs.propagate(ms, d, tree)
	}
	fs.dynMounts = ms
	fs.dynMu.Unlock()
	if _, onRoot := below(r.at, n.at); !onRoot {
		v.MountOn(n.pt, n.mfs)
	}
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
	b := &pnode{kind: pLink, perm: n.perm, target: n.target, ns: n.ns}
	if nsKind(n) == setnsNewNs && n.ns != nil {
		return g.mountMntNs(at, b)
	}
	if nsKind(n) == setnsNewIpc && n.ns != nil {
		return g.mountIPCNs(at, b)
	}
	if !isNetLink(n) {
		return g.mountOn(at, newPnodeFS(b, devNsfs, nsfsMagic, at.Path), nsSrc(b), nil, nil)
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
	return g.mountOn(at, newPnodeFS(b, devNsfs, nsfsMagic, at.Path), nsSrc(b), release, keep)
}

// mountMntNs binds the mount namespace file b onto the file at, holding the
// namespace while mounted. It binds only into a namespace older than the one
// it names, as Linux's mnt_ns_loop has it, so no chain of binds makes a
// namespace hold itself.
func (g *dguest) mountMntNs(at namespace.Loc, b *pnode) int64 {
	fs, id := g.dfs, b.ns.mnt
	if id <= g.mntns() {
		return sErr(lxEINVAL)
	}
	h := &mntHold{}
	if !h.hold(fs, id) {
		return sErr(lxENOENT)
	}
	keep := func() func() {
		k := &mntHold{}
		k.hold(fs, id)
		return k.drop
	}
	return g.mountOn(at, newPnodeFS(b, devNsfs, nsfsMagic, at.Path), nsSrc(b), h.drop, keep)
}

// mountIPCNs binds the IPC namespace file b onto the file at, holding the
// namespace while mounted.
func (g *dguest) mountIPCNs(at namespace.Loc, b *pnode) int64 {
	ns := b.ns.ipc
	h := &ipcNsHold{}
	if !h.hold(ns) {
		return sErr(lxENOENT)
	}
	keep := func() func() {
		k := &ipcNsHold{}
		k.hold(ns)
		return k.release
	}
	return g.mountOn(at, newPnodeFS(b, devNsfs, nsfsMagic, at.Path), nsSrc(b), h.release, keep)
}

// bindSource is the index of the mount a bind of src shows part of, -1 for a
// mount that is not a bind.
func bindSource(ms []dynMount, r rootSpot, src mntSrc) int {
	if src.bind == "" {
		return -1
	}
	if i := walkMount(ms, r.ns, src.bindAt); i >= 0 {
		return i
	}
	return mtop(ms, r, src.bind)
}

// nsSrc is how mountinfo shows a bind of the namespace file b.
func nsSrc(b *pnode) mntSrc {
	return mntSrc{fstype: "nsfs", source: "nsfs", root: b.target}
}

// inheritMounts gives the new mount namespace child a copy of each mount of
// its parent namespace parent, as CLONE_NEWNS copies the creator's mount
// tree. A copy is child's own mount, holding what the original holds, so it
// outlives parent's mounts, and is a peer of its original if that is shared,
// so the two namespaces then propagate to each other through it. A namespace
// made in a user namespace (userns) other than the one its parent was made in
// gets the shared ones as slaves instead, as Linux's
// CL_SHARED_TO_SLAVE: they receive from the original's group, never send to it.
func (fs *dfs) inheritMounts(parent, child int, userns *userNs) {
	fs.dynMu.Lock()
	toSlave := userns != fs.mntOwner[parent]
	if userns != nil {
		if fs.mntOwner == nil {
			fs.mntOwner = map[int]*userNs{}
		}
		fs.mntOwner[child] = userns
	}
	dm := slices.Clone(fs.dynMounts)
	ids := map[int]int{}
	for _, m := range fs.dynMounts {
		if m.ns != parent {
			continue
		}
		c := m
		c.id, c.parent, c.ns, c.release = fs.newMntID(), ids[m.parent], child, m.keep()
		c.pin()
		ids[m.id] = c.id
		if toSlave {
			if c.group != 0 {
				c.master, c.group = c.group, 0
			}
			c.lockTree()
		}
		dm = append(dm, c)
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
		m.end()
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

// relocated records that a view found the mount id on its directory at p,
// so the table names where it is now.
func (fs *dfs) relocated(id int, p string) {
	fs.dynMu.Lock()
	defer fs.dynMu.Unlock()
	var moved []dynMount
	for i, m := range fs.dynMounts {
		if m.id == id && m.at != p {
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
	var below []string
	for _, m := range fs.dynMounts {
		if m.on(gone) {
			below = append(below, m.at)
		}
	}
	kept, dropped := dropRecs(fs.dynMounts, func(_ int, m dynMount) bool {
		if m.on(gone) {
			return true
		}
		for _, b := range below {
			if _, ok := movedPath(m.at, b, b); ok {
				return true
			}
		}
		return false
	})
	if len(dropped) > 0 {
		fs.dynMounts = kept
	}
	fs.dynMu.Unlock()
	fs.released(dropped)
}

// released ends the mounts dropped from the table, and has every view
// rebuilt without them.
func (fs *dfs) released(dropped []dynMount) {
	for _, m := range dropped {
		m.end()
	}
	if len(dropped) > 0 {
		fs.dynGen.Add(1)
	}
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
	kept, dropped := dropRecs(fs.dynMounts, func(_ int, m dynMount) bool { return m.ns == ns })
	if len(dropped) > 0 {
		fs.dynMounts = kept
	}
	delete(fs.mntOwner, ns)
	fs.dynMu.Unlock()
	fs.released(dropped)
}

// umount2 removes a mount, and the copies of it a
// propagation from the mount it is on placed elsewhere (umountSet). A mount
// with mounts on it is busy unless MNT_DETACH takes them with it. A container
// runtime unmounts the old root in a loop until umount fails, so a target
// that is not a tracked mount point must report EINVAL (as the kernel does
// for a non-mount); always reporting success spins that loop forever. As
// Linux's LOOKUP_MOUNTPOINT, the target is the topmost mount stacked where
// the walk ended, one on the caller's root included.
func (g *dguest) umount2(tgtAddr, flags uint64) int64 {
	root, e := g.lookupLoc(lxAtFdcwd, tgtAddr, true)
	if e != 0 {
		return sErr(e)
	}
	walked(g, "umount", root)
	if !g.mayMount() {
		return sErr(lxEPERM)
	}
	return sErr(g.umountAt(root, flags))
}

// umountAt is umount2 of the mount the walk found root on, in g's mount
// namespace. Without MNT_DETACH, a mount that a task still uses is busy, as
// Linux's propagate_mount_busy finds it: one with an open file, a working
// directory or a root in it (mountsBusy). With MNT_DETACH it goes at once,
// and what was open in it stays usable, as after Linux's lazy unmount.
func (g *dguest) umountAt(root namespace.Loc, flags uint64) lxErrno {
	fs := g.dfs
	detach := flags&mntDetach != 0
	for {
		fs.dynMu.Lock()
		ms := fs.dynMounts
		idx := -1
		if root.Node != nil {
			if idx = rootOf(ms, g.mntns(), root); idx >= 0 {
				idx = stackTop(ms, idx)
			}
		}
		if idx >= 0 && ms[idx].base && ms[idx].at == ms[idx].home && !fs.isBind(ms[idx].mfs) {
			idx = -1 // a view's own mount where it puts it stays
		}
		switch {
		case idx < 0:
			fs.dynMu.Unlock()
			return lxEINVAL // nothing mounted here
		case ms[idx].lock&lockMnt != 0:
			fs.dynMu.Unlock()
			return lxEINVAL // a mount a less privileged namespace got may not uncover what it covers
		case !detach && hasChild(ms, ms[idx].id, nil):
			fs.dynMu.Unlock()
			return lxEBUSY
		}
		set := umountSet(ms, idx, detach)
		fs.dynMu.Unlock()
		// The tasks' tables are read without dynMu, which a task holding
		// them may take; a table that changed meanwhile is looked at again.
		if !detach && fs.mountsBusy(ms, set) {
			return lxEBUSY
		}
		fs.dynMu.Lock()
		if !sameTable(fs.dynMounts, ms) {
			fs.dynMu.Unlock()
			continue
		}
		var dropped []dynMount
		fs.dynMounts, dropped = dropRecs(ms, func(i int, _ dynMount) bool { return set[i] })
		fs.dynMu.Unlock()
		fs.released(dropped) // every view rebuilds without them, with what they covered back
		return 0
	}
}

// mountsBusy is whether a task uses one of the mounts set indexes in ms, as
// Linux's propagate_mount_busy finds a mount's references: a task's open file
// in it, or its working directory or root there.
func (fs *dfs) mountsBusy(ms []dynMount, set map[int]bool) bool {
	in := func(g *dguest, l namespace.Loc) bool {
		if l.Node == nil {
			return false
		}
		i := g.mountIn(ms, l)
		return i >= 0 && set[i]
	}
	tables := map[*ftable]bool{}
	for _, g := range fs.guests() {
		if in(g, g.cwdRef().held()) || in(g, g.rootLoc()) || g.runsFrom(ms, set) {
			return true
		}
		t := g.ft
		if t == nil || tables[t] {
			continue
		}
		tables[t] = true
		t.mu.Lock()
		open := make([]*dfile, 0, len(t.fds))
		for _, d := range t.fds {
			open = append(open, d)
		}
		t.mu.Unlock()
		for _, d := range open {
			if i := g.descMount(ms, d); i >= 0 && set[i] {
				return true
			}
		}
	}
	return false
}

// runsFrom is whether the program g runs is a file on one of the mounts set
// indexes in ms, as Linux's exe_file holds its mount.
func (g *dguest) runsFrom(ms []dynMount, set map[int]bool) bool {
	pi := g.pi
	if pi == nil {
		return false
	}
	pi.mu.Lock()
	pin, exe := pi.exePin, pi.exe
	if pin != nil {
		pin.refs.Add(1)
	}
	pi.mu.Unlock()
	i := -1
	switch {
	case pin != nil:
		i = g.descMount(ms, pin)
		pin.unref()
	case strings.HasPrefix(exe, "/"):
		i = mtop(ms, g.rootSpot(ms), path.Dir(exe))
	}
	return i >= 0 && set[i]
}

// sameTable is whether the mount table a is b, unchanged: every change
// makes a new one.
func sameTable(a, b []dynMount) bool {
	return len(a) == len(b) && (len(a) == 0 || &a[0] == &b[0])
}

// isBind is whether mfs is a Config.Mounts filesystem. dynMu held.
func (fs *dfs) isBind(mfs core.FileSystem) bool {
	return mfs != nil && slices.ContainsFunc(fs.binds, func(b dynMount) bool { return b.mfs == mfs })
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
