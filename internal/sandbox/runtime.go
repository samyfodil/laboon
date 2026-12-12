//go:build darwin || linux || windows

package sandbox

import (
	"errors"
	"io/fs"
	"net"
	"net/netip"
	"path"
	"syscall"

	"github.com/samyfodil/laboon/core"
	"github.com/samyfodil/laboon/internal/namespace"
)

// Reconfiguring a run while it runs: its mounts, its published ports and its
// egress policy. Each is the operation the guest or the run's start performs
// (a mount(2), Config.Publish, the egress policy), done from outside: a mount
// is made in the run's initial mount namespace, from its root, as a process
// nsenter -m puts there makes it, and propagates from there as Linux's do.

// ErrNoNet reports an egress change in a run without networking.
var ErrNoNet = errors.New("laboon: the run has no network (WithNet)")

// upFS is the run while it is up, with c.mu held; ESRCH before it starts and
// after it ends. The lock spans the caller's change, so the run's teardown
// (revoke) waits for it.
func (c *Control) upFS() (*dfs, error) {
	if c == nil || c.fs == nil {
		return nil, syscall.ESRCH
	}
	return c.fs, nil
}

// Mount mounts fsys at the guest path guest, an absolute path to an existing
// directory (a file, for a filesystem whose root is one), in the run's
// initial mount namespace, as mount(2) does there: the processes of that
// namespace see it from their next lookup, and it propagates to the mount
// namespaces that receive from the mount it is on.
func (c *Control) Mount(guest string, fsys core.FileSystem) error {
	if fsys == nil {
		return &fs.PathError{Op: "mount", Path: guest, Err: syscall.EINVAL}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	f, err := c.upFS()
	if err != nil {
		return &fs.PathError{Op: "mount", Path: guest, Err: err}
	}
	if e := f.hostMount(guest, fsys); e != 0 {
		return &fs.PathError{Op: "mount", Path: guest, Err: e.hostErr()}
	}
	return nil
}

// Unmount unmounts the mount at the guest path guest in the run's initial
// mount namespace, as umount2(2) does there: one that a process still uses (an
// open file, a working directory) or that has mounts on it is busy (EBUSY)
// unless detach, MNT_DETACH, takes it with the mounts on it at once and
// leaves what is open in it usable. A path that is not a mount point is
// EINVAL.
func (c *Control) Unmount(guest string, detach bool) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	f, err := c.upFS()
	if err != nil {
		return &fs.PathError{Op: "unmount", Path: guest, Err: err}
	}
	var flags uint64
	if detach {
		flags = mntDetach
	}
	if e := f.hostUmount(guest, flags); e != 0 {
		return &fs.PathError{Op: "unmount", Path: guest, Err: e.hostErr()}
	}
	return nil
}

// Publish serves p as Config.Publish does, from now until Unpublish or the
// run's end.
func (c *Control) Publish(p Publish) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, err := c.upFS(); err != nil {
		return err
	}
	if !c.cfg.pub.add(p) {
		return syscall.ESRCH
	}
	return nil
}

// Unpublish stops publishing on the host address at and closes its listener:
// new connections are refused, and those already relayed go on until either
// end closes them, as connections a removed DNAT rule forwarded do. It reports
// ENOENT for an address not published.
func (c *Control) Unpublish(at netip.AddrPort) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, err := c.upFS(); err != nil {
		return err
	}
	for _, p := range c.cfg.pub.list() {
		if p.Listener.Addr().(*net.TCPAddr).AddrPort() == at && c.cfg.pub.remove(p.Listener) {
			return nil
		}
	}
	return syscall.ENOENT
}

// Published is the run's published ports now, in the order published.
func (c *Control) Published() []Publish {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cfg.pub == nil {
		return nil
	}
	return c.cfg.pub.list()
}

// SetEgress replaces the run's egress allowlists (Config.AllowDomains,
// AllowCIDRs, AllowPorts) as a firewall change does: every connect and DNS
// lookup from then on is decided by the new ones, and the connections already
// made stay. An address an earlier lookup let the guest reach stays reachable
// only while its name is allowed. A CIDR that does not parse fails the change,
// which then changes nothing.
func (c *Control) SetEgress(domains, cidrs []string, ports []int) error {
	nets := make([]*net.IPNet, 0, len(cidrs))
	for _, s := range cidrs {
		_, n, err := net.ParseCIDR(s)
		if err != nil {
			return err
		}
		nets = append(nets, n)
	}
	for _, p := range ports {
		if p < 1 || p > 65535 {
			return errors.New("laboon: egress port out of range")
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	f, err := c.upFS()
	if err != nil {
		return err
	}
	if !c.cfg.Net {
		return ErrNoNet
	}
	f.egressFor(c.cfg).setPolicy(append([]string(nil), domains...), nets, append([]int(nil), ports...))
	return nil
}

// entered is a task in the run's initial mount namespace whose root and
// working directory are that namespace's root, as setns(CLONE_NEWNS) leaves
// the process nsenter -m runs: a root user from outside the run, which reads
// the run's processes as its first live task does. ESRCH once none is left.
func (fs *dfs) entered() (*dguest, lxErrno) {
	all := fs.guests()
	if len(all) == 0 {
		return nil, lxESRCH
	}
	h := all[0]
	fs.mu.Lock()
	cred := rootCreds()
	n := h.nsp.Load().copied()
	n.mnt = 0
	o := &dguest{dfs: fs, cfg: h.cfg, pid: h.pid, tgid: h.tgid, ppid: h.ppid, ft: newFtable(), pfs: newProcFs(), pi: h.pi, ps: h.ps, cred: &cred}
	fs.mu.Unlock()
	o.nsp.Store(n)
	return o, 0
}

// walkAbs is the location of the absolute guest path p as o walks it.
func (o *dguest) walkAbs(p string) (namespace.Loc, lxErrno) {
	if !path.IsAbs(p) {
		return namespace.Loc{}, lxEINVAL
	}
	if len(p) >= 4096 {
		return namespace.Loc{}, lxENAMETOOLONG
	}
	return o.walkLoc(lxAtFdcwd, p, true, false)
}

// hostMount is Control.Mount: mount(2) of fsys onto guest from entered.
func (fs *dfs) hostMount(guest string, fsys core.FileSystem) lxErrno {
	o, e := fs.entered()
	if e != 0 {
		return e
	}
	pt, e := o.walkAbs(guest)
	if e != 0 {
		return e
	}
	if pt.Node == nil {
		return lxENOENT
	}
	defer core.Hold(pt.Node)()
	src := mntSrc{fstype: fsTypeName(fsys), source: "none"}
	if core.IsReadOnly(fsys) {
		src.flags = msRdonly
	}
	persist := func() { core.Persist(fsys) }
	if r := o.mountOn(pt, fsys, src, persist, func() func() { return persist }); r < 0 {
		return lxErrno(-r)
	}
	return 0
}

// hostUmount is Control.Unmount: umount2(2) of guest from entered.
func (fs *dfs) hostUmount(guest string, flags uint64) lxErrno {
	o, e := fs.entered()
	if e != 0 {
		return e
	}
	root, e := o.walkAbs(guest)
	if e != 0 {
		return e
	}
	return o.umountAt(root, flags)
}

// hostErr is e as the host's errno, for an error returned to the embedder.
func (e lxErrno) hostErr() syscall.Errno {
	switch e {
	case lxEPERM:
		return syscall.EPERM
	case lxENOENT:
		return syscall.ENOENT
	case lxESRCH:
		return syscall.ESRCH
	case lxEACCES:
		return syscall.EACCES
	case lxEBUSY:
		return syscall.EBUSY
	case lxENOTDIR:
		return syscall.ENOTDIR
	case lxEINVAL:
		return syscall.EINVAL
	case lxENAMETOOLONG:
		return syscall.ENAMETOOLONG
	case lxELOOP:
		return syscall.ELOOP
	case lxENOMEM:
		return syscall.ENOMEM
	}
	return syscall.EIO
}
