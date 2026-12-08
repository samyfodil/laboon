//go:build darwin || linux || windows

package sandbox

import (
	"slices"
	"strings"

	"github.com/samyfodil/laboon/filesystems/readonly"
	"github.com/samyfodil/laboon/internal/namespace"
)

// A namespace file (/proc/<pid>/ns/*, or a file one was bound onto) names
// the namespaces of the task it was taken from (nsRef); setns through it
// joins the one of its kind, and through a pidfd those of the process's that
// nstype names, all or none, as Linux's validate_nsset and commit_nsset. A
// container runtime persists a namespace by binding its file (mountNs in
// lx_mount.go), then has the container open that file and setns into it.

const (
	lxSetns = 268

	setnsNewCgroup = 0x02000000
	setnsNewUts    = 0x04000000
	setnsNewIpc    = 0x08000000
	setnsNewUser   = 0x10000000
	setnsNewPid    = 0x20000000
	setnsNewNet    = 0x40000000
	setnsNewNs     = 0x00020000
	setnsNewTime   = 0x00000080

	capSysChroot = 18
)

func init() {
	syscalls[lxSetns] = func(g *dguest, a [6]uint64) int64 { return g.setns(int64(a[0]), int64(a[1])) }
}

// nsRef is the namespaces of the task a namespace file was taken from, but
// its network namespace (pnode.netns): its mount, UTS, IPC and cgroup
// namespaces, the pid namespace the file names (the task's own, or its
// children's for pid_for_children) and its user namespace (nil is the
// initial one). The time namespace is the run's only one.
type nsRef struct {
	mnt  int
	uts  *utsState
	ipc  *ipcNS
	pid  *pidns
	cg   *cgNs
	user *userNs
}

// setns joins the namespace an open namespace file names, of the kind
// nstype names (0 for any), or the namespaces nstype names of the process a
// pidfd refers to. Anything else, or a namespace file of another kind than
// nstype, is EINVAL, as on Linux.
func (g *dguest) setns(fd, nstype int64) int64 {
	d, ok := g.ft.get(int(fd))
	if !ok {
		return sErr(lxEBADF)
	}
	const all = setnsNewCgroup | setnsNewUts | setnsNewIpc | setnsNewUser | setnsNewPid | setnsNewNet | setnsNewNs | setnsNewTime
	switch {
	case d.isNsFile():
		n := d.mem.n
		kind := nsKind(n)
		if nstype != 0 && nstype != kind || n.ns == nil {
			return sErr(lxEINVAL)
		}
		// An open network namespace file holds the namespace it named when
		// it was opened or bound, so joining through it enters that namespace
		// (how a runtime hands a container's netns to the process that runs
		// in it). One whose namespace the opener could not enter holds none,
		// and joining through it is refused.
		net, pinned := d.pinnedNetns()
		if kind == setnsNewNet && !pinned {
			return sErr(lxEPERM)
		}
		return sErr(g.joinNs(kind, *n.ns, net, 0))
	case d.pid != 0:
		if nstype == 0 || nstype&^all != 0 {
			return sErr(lxEINVAL)
		}
		return sErr(g.joinNs(nstype, nsRef{}, 0, d.pid))
	}
	return sErr(lxEINVAL)
}

// joinNs moves g into the namespaces kinds names: those of ref and network
// namespace net, or, for a pid, those of that process, its leader's as
// Linux's pidfd setns takes them. Every kind is checked before any is
// joined. Joining a mount namespace moves the root and working directory to
// its root.
func (g *dguest) joinNs(kinds int64, ref nsRef, net int32, pid int) lxErrno {
	fs := g.dfs
	var left nsLeft
	fs.mu.Lock()
	if pid != 0 {
		p := fs.procs[pid]
		if p == nil || p.g == nil || p.thread || p.ps.zombie || p.g.nsGone {
			fs.mu.Unlock()
			return lxESRCH
		}
		pn := p.g.namespaces()
		ref = nsRef{mnt: pn.mnt, uts: pn.uts, ipc: pn.ipc, pid: p.ps.ns, cg: pn.cgns, user: p.ps.cred.userns}
		net = pn.net
		if kinds&setnsNewNet != 0 && !g.mayEnterNetns(net) {
			fs.mu.Unlock()
			return lxEPERM
		}
	}
	if e := g.mayJoin(kinds, ref, net); e != 0 {
		fs.mu.Unlock()
		return e
	}
	if kinds&setnsNewUser != 0 {
		c := &g.ps.cred
		c.userns = ref.user
		c.capEff, c.capPrm, c.capBnd, c.capInh = capAll, capAll, capAll, capAll
	}
	n := g.namespaces().copied()
	if kinds&setnsNewNs != 0 {
		n.mnt = ref.mnt
	}
	if kinds&setnsNewUts != 0 {
		n.uts = ref.uts
	}
	if kinds&setnsNewIpc != 0 {
		n.ipc = ref.ipc
	}
	if kinds&setnsNewCgroup != 0 {
		n.cgns = ref.cg
	}
	if kinds&setnsNewNet != 0 {
		n.net = net
	}
	if kinds&setnsNewPid != 0 {
		n.pidChild = ref.pid
		if ref.pid == g.ps.ns {
			n.pidChild = nil
		}
	}
	g.setNsproxy(n, &left)
	fs.mu.Unlock()
	fs.nsRelease(left)
	if kinds&setnsNewIpc != 0 {
		g.leaveUndo()
		g.exitShm()
	}
	if kinds&setnsNewNs != 0 {
		fs.dynGen.Add(1)
		g.toMntnsRoot()
	}
	return 0
}

// mayJoin checks a join of the namespaces kinds names in ref as each kind's
// install does on Linux, in validate_nsset's order: a user namespace (one
// g's process is not in, g alone in its process and its root and working
// directory its own) first, whose capabilities the rest are then checked
// with: CAP_SYS_ADMIN in g's own and over the user namespace each was made
// in (network namespace net's for a network one); a mount namespace needs
// g's root and working directory its own when it is all that is joined; a
// pid namespace must be g's or one below it; a time namespace (the run's
// only one) needs g's process single-threaded. The caller holds fs.mu.
func (g *dguest) mayJoin(kinds int64, ref nsRef, net int32) lxErrno {
	c := g.ps.cred
	own := g.pfs == nil || g.pfs.users.Load() == 1
	if kinds&setnsNewUser != 0 {
		switch {
		case ref.user == c.userns, g.ps.threads > 1 || g.ps.leaderGone || !own:
			return lxEINVAL
		case !c.nsCapable(ref.user, capSysAdmin):
			return lxEPERM // CAP_SYS_ADMIN in the target
		}
		c.userns, c.capEff = ref.user, capAll
	}
	threaded := kinds&setnsNewTime != 0 && g.ps.threads > 1
	if kinds == setnsNewTime && threaded {
		return lxEUSERS // timens_install: a time namespace is joined only by a single-threaded process
	}
	if !c.capable(capSysAdmin) || kinds&setnsNewNs != 0 && !c.capable(capSysChroot) {
		return lxEPERM
	}
	if kinds&setnsNewNs != 0 {
		// As Linux's mntns_install: CAP_SYS_ADMIN over the user namespace
		// the mount namespace was made in too.
		g.dfs.dynMu.Lock()
		owner := g.dfs.mntOwner[ref.mnt]
		g.dfs.dynMu.Unlock()
		if !c.nsCapable(owner, capSysAdmin) {
			return lxEPERM
		}
	}
	if kinds&setnsNewIpc != 0 && !c.nsCapable(ref.ipc.owner, capSysAdmin) {
		return lxEPERM // ipcns_install: CAP_SYS_ADMIN over the user namespace it was made in too
	}
	if kinds&setnsNewUts != 0 && !c.nsCapable(ref.uts.userns(), capSysAdmin) ||
		kinds&setnsNewCgroup != 0 && !c.nsCapable(ref.cg.userns(), capSysAdmin) ||
		kinds&setnsNewPid != 0 && !c.nsCapable(ref.pid.userns(), capSysAdmin) ||
		kinds&setnsNewNet != 0 && !c.nsCapable(g.dfs.netnsOwner(net), capSysAdmin) {
		return lxEPERM // utsns_install, cgroupns_install, pidns_install, netns_install
	}
	if kinds == setnsNewNs && !own {
		return lxEINVAL
	}
	if kinds&setnsNewPid != 0 {
		in := false
		for p := ref.pid; p != nil && !in; p = p.parent {
			in = p == g.ps.ns
		}
		if !in {
			return lxEINVAL
		}
	}
	if threaded {
		return lxEUSERS
	}
	return 0
}

// toMntnsRoot sets g's root and working directory to the root of its mount
// namespace, the topmost mount there, as Linux's mntns_install looks it up
// with LOOKUP_DOWN: past the mounts stacked on the namespace's root mount (a
// root moved onto / with MS_MOVE).
func (g *dguest) toMntnsRoot() {
	fs := g.dfs
	ns := g.mntns()
	at := "/"
	fs.dynMu.Lock()
	ms := fs.dynMounts
	fs.dynMu.Unlock()
	top := -1
	for i, m := range ms {
		if m.ns == ns && !slices.ContainsFunc(ms, func(p dynMount) bool { return p.ns == ns && p.id == m.parent }) {
			at, top = m.at, i
			break
		}
	}
	for down := top >= 0; down; {
		down = false
		for i, m := range ms {
			if m.ns == ns && m.parent == ms[top].id && m.at == at && m.mfs != nil {
				top, down = i, true
				break
			}
		}
	}
	if top >= 0 && at == "/" && !ms[top].base {
		loc := namespace.Loc{FS: ms[top].mfs, Node: ms[top].mfs.Root(), Path: "/"}
		g.setRoot(loc)
		g.setCwd(loc)
		return
	}
	loc := namespace.Loc{Path: "/"}
	if at != "/" {
		l, err := g.vns().Resolve(at, true)
		if err != nil {
			return
		}
		loc = l
	}
	g.setRoot(loc)
	g.setCwd(loc)
}

// nsKind is the CLONE_NEW* flag of the namespace the namespace file n names.
func nsKind(n *pnode) int64 {
	kind, _, _ := strings.Cut(n.target, ":")
	return map[string]int64{
		"net": setnsNewNet, "uts": setnsNewUts, "ipc": setnsNewIpc, "pid": setnsNewPid,
		"mnt": setnsNewNs, "cgroup": setnsNewCgroup, "user": setnsNewUser, "time": setnsNewTime,
	}[kind]
}

// mayEnterNetns is whether g may take a handle that joins network namespace
// id, by opening or binding a namespace file that names it. Any namespace but
// the host network (id 0) may; that one only from inside it, so a guest that
// left the host network cannot get back to it through the namespace file of
// a process still there. A handle taken holds its namespace for whoever later
// uses it, as an fd kept across unshare or a bind made from the host network.
func (g *dguest) mayEnterNetns(id int32) bool {
	return id != 0 || g.netns() == 0
}

// pinnedNetns is the network namespace d holds, when d is an open network
// namespace file.
func (d *dfile) pinnedNetns() (int32, bool) {
	return d.netPin.id, d.netPin.fs != nil
}

// nsLink is the namespace file a walk found at loc (/proc/<pid>/ns/net and its
// siblings as a proc mount serves them, or a file one was bound onto), or nil.
func nsLink(loc namespace.Loc) *pnode {
	if pn, ok := readonly.UnwrapNode(loc.Node).(*pnodeNode); ok && isNsLink(pn.n) {
		return pn.n
	}
	return nil
}

func isNsLink(n *pnode) bool {
	if n == nil || n.kind != pLink || !magicTarget(n.target) {
		return false
	}
	kind, _, _ := strings.Cut(n.target, ":")
	switch kind {
	case "net", "uts", "ipc", "pid", "mnt", "cgroup", "user", "time":
		return true
	}
	return false
}

// isNsFile is whether d is an open namespace file.
func (d *dfile) isNsFile() bool { return d.mem != nil && isNsLink(d.mem.n) }

func isNetLink(n *pnode) bool { return strings.HasPrefix(n.target, "net:") }
