//go:build darwin || linux || windows

package sandbox

import (
	"os"
	"slices"
	"strings"

	"github.com/samyfodil/laboon/core"
	"github.com/samyfodil/laboon/internal/namespace"
)

// Namespaces are modeled as ids, not bind-mountable nsfs files (lx_cred.go's
// unshare), so joining one through a descriptor only has to move the caller's
// id. A container runtime creates a network namespace, persists it by
// bind-mounting /proc/<pid>/ns/net (accepted in lx_mount.go), then has the
// container open that file and setns into it; the net effect laboon needs is an
// isolated (non-host) network namespace for the container.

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
		ns, ok := fs.nsBindNetns(d)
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

// nsBind is a namespace file's bind-mount: the object it is on, by its
// filesystem and identity (a bound file cannot be removed, so the identity is
// not reused while bound), and the network namespace it pins. fid is the
// identity a descriptor of the file stats with, which finds the bind from a
// descriptor with no node.
type nsBind struct {
	fs      core.FileSystem
	id, fid core.NodeID
	netns   int32
}

// on is whether b is on the object at.
func (b nsBind) on(at namespace.Loc) bool {
	return at.Node != nil && (at.FS == nil || at.FS == b.fs) && at.Node.ID() == b.id
}

// ofDesc is whether b is on the file d has open.
func (b nsBind) ofDesc(d *dfile) bool {
	if l := d.ownLoc(); l.Node != nil {
		return b.on(l)
	}
	if d.hf == nil {
		return false
	}
	fi, err := d.hf.Stat()
	return err == nil && fi.ID() == b.fid
}

// addNsBind records that a namespace file was bind-mounted onto the file at,
// pinning the given network namespace. statfs then reports nsfs there (a
// runtime checks the magic before joining it) and setns through the file
// enters that namespace.
func (fs *dfs) addNsBind(at namespace.Loc, netns int32) {
	b := nsBind{fs: at.FS, id: at.Node.ID(), fid: at.Node.ID(), netns: netns}
	if f, err := at.Node.Open(os.O_RDONLY); err == nil {
		if fi, err := f.Stat(); err == nil {
			b.fid = fi.ID()
		}
		f.Close()
	}
	fs.netHold(netns)
	fs.nsBindMu.Lock()
	var old []nsBind
	fs.nsBinds = slices.DeleteFunc(fs.nsBinds, func(o nsBind) bool {
		if o.on(at) {
			old = append(old, o)
			return true
		}
		return false
	})
	fs.nsBinds = append(fs.nsBinds, b)
	fs.nsBindMu.Unlock()
	for _, o := range old {
		o.drop(fs)
	}
}

func (b nsBind) drop(fs *dfs) { fs.netRelease(b.netns) }

// rmNsBind detaches the namespace bind-mount on the file at, if it has one.
func (fs *dfs) rmNsBind(at namespace.Loc) bool {
	fs.nsBindMu.Lock()
	var old []nsBind
	fs.nsBinds = slices.DeleteFunc(fs.nsBinds, func(o nsBind) bool {
		if o.on(at) {
			old = append(old, o)
			return true
		}
		return false
	})
	fs.nsBindMu.Unlock()
	for _, o := range old {
		o.drop(fs)
	}
	return len(old) > 0
}

// dropNsBinds lets go of every namespace file still bound as the run ends.
func (fs *dfs) dropNsBinds() {
	fs.nsBindMu.Lock()
	old := fs.nsBinds
	fs.nsBinds = nil
	fs.nsBindMu.Unlock()
	for _, b := range old {
		b.drop(fs)
	}
}

func (fs *dfs) isNsBind(at namespace.Loc) bool {
	fs.nsBindMu.Lock()
	defer fs.nsBindMu.Unlock()
	return slices.ContainsFunc(fs.nsBinds, func(b nsBind) bool { return b.on(at) })
}

// nsBindNetns returns the network namespace a bind-mounted namespace file
// pins, when d has that file open.
func (fs *dfs) nsBindNetns(d *dfile) (int32, bool) {
	fs.nsBindMu.Lock()
	defer fs.nsBindMu.Unlock()
	for _, b := range fs.nsBinds {
		if b.ofDesc(d) {
			return b.netns, true
		}
	}
	return 0, false
}

// nsFile reports whether the path at srcAddr names a namespace file
// (/proc/<pid>/ns/net and its siblings, as a proc mount serves them), the
// source of a namespace bind-mount.
func (g *dguest) nsFile(srcAddr uint64) bool {
	loc, e := g.lookupLoc(lxAtFdcwd, srcAddr, true)
	if e != 0 {
		return false
	}
	pn, ok := loc.Node.(*pnodeNode)
	if !ok || pn.n == nil {
		return false
	}
	n := pn.n
	if n.kind != pLink || !magicTarget(n.target) {
		return false
	}
	kind, _, _ := strings.Cut(n.target, ":")
	switch kind {
	case "net", "uts", "ipc", "pid", "mnt", "cgroup", "user", "time":
		return true
	}
	return false
}
