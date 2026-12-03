//go:build darwin || linux || windows

package sandbox

import (
	"strings"

	"github.com/samyfodil/laboon/internal/namespace"
)

// Namespaces are modeled as ids (lx_cred.go's unshare), so joining one through
// a descriptor only has to move the caller's id. A container runtime creates a
// network namespace, persists it by bind-mounting /proc/<pid>/ns/net onto a
// file (mountNs in lx_mount.go), then has the container open that file and
// setns into it; the net effect laboon needs is an isolated (non-host) network
// namespace for the container.

const (
	lxSetns = 268

	setnsNewCgroup = 0x02000000
	setnsNewUts    = 0x04000000
	setnsNewIpc    = 0x08000000
	setnsNewUser   = 0x10000000
	setnsNewPid    = 0x20000000
	setnsNewNet    = 0x40000000
	setnsNewNs     = 0x00020000
)

func init() {
	syscalls[lxSetns] = func(g *dguest, a [6]uint64) int64 { return g.setns(int64(a[0]), int64(a[1])) }
}

func (g *dguest) setns(fd, nstype int64) int64 {
	d, ok := g.ft.get(int(fd))
	if !ok {
		return sErr(lxEBADF)
	}
	if nstype&^int64(setnsNewCgroup|setnsNewUts|setnsNewIpc|setnsNewUser|setnsNewPid|setnsNewNet|setnsNewNs) != 0 {
		return sErr(lxEINVAL)
	}
	if nstype&setnsNewNet != 0 || nstype == 0 && d.isNetNsFile() {
		// Join a network namespace. An open network namespace file holds the
		// namespace it named when it was opened or bound, so joining through it
		// enters that namespace (how a runtime hands a container's netns to the
		// process that runs in it). One whose namespace the opener could not
		// enter holds none, and joining through it is refused. Any other
		// descriptor moves the caller into a fresh isolated namespace.
		fs := g.dfs
		ns, ok := d.pinnedNetns()
		switch {
		case ok:
		case d.isNetNsFile():
			return sErr(lxEPERM)
		default:
			fs.mu.Lock()
			ns = fs.newNetns()
			fs.mu.Unlock()
		}
		fs.setNetns(g.ps, ns)
	}
	// The other namespace kinds carry no state laboon changes here; accept the
	// join so a runtime's namespace setup proceeds.
	return 0
}

// mayEnterNetns is whether g may take a handle that joins network namespace
// id, by opening or binding a namespace file that names it. Any namespace but
// the host network (id 0) may; that one only from inside it, so a guest that
// left the host network cannot get back to it through the namespace file of
// a process still there. A handle taken holds its namespace for whoever later
// uses it, as an fd kept across unshare or a bind made from the host network.
func (g *dguest) mayEnterNetns(id int32) bool {
	return id != 0 || g.ps.netns.Load() == 0
}

// pinnedNetns is the network namespace d holds, when d is an open network
// namespace file.
func (d *dfile) pinnedNetns() (int32, bool) {
	return d.netPin.id, d.netPin.fs != nil
}

// nsLink is the namespace file a walk found at loc (/proc/<pid>/ns/net and its
// siblings as a proc mount serves them, or a file one was bound onto), or nil.
func nsLink(loc namespace.Loc) *pnode {
	if pn, ok := loc.Node.(*pnodeNode); ok && isNsLink(pn.n) {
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

// isNetNsFile is whether d is an open network namespace file.
func (d *dfile) isNetNsFile() bool { return d.isNsFile() && isNetLink(d.mem.n) }

func isNetLink(n *pnode) bool { return strings.HasPrefix(n.target, "net:") }
