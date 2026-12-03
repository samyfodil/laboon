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
	if nstype&setnsNewNet != 0 {
		// Join a network namespace. A bind-mounted namespace file pins a specific
		// one, so joining it through that file enters that same namespace (how a
		// runtime hands a container's netns to the process that runs in it);
		// joining any other namespace descriptor moves the caller into a fresh
		// isolated one (laboon has no other per-namespace network state).
		fs := g.dfs
		ns, ok := d.pinnedNetns()
		if !ok {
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

// pinnedNetns is the network namespace d holds, when d is an open bound
// network namespace file.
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
