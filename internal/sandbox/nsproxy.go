//go:build darwin || linux || windows

package sandbox

// nsproxy is the namespaces a task is in, as Linux's struct nsproxy: shared
// by the threads and children made without CLONE_NEW*, and replaced whole,
// for the calling task only, by an unshare or setns that changes one. A
// task's pid and user namespaces are its process's (pstate.ns, creds).
// Once published it is not changed; users counts the tasks that hold it.
type nsproxy struct {
	mnt      int       // mount namespace id; 0 is the root, nonzero a CLONE_NEWNS one whose mounts drop when it empties
	net      int32     // network namespace id; 0 is the host network, nonzero an isolated one
	uts      *utsState // node and domain names
	ipc      *ipcNS    // System V IPC objects
	pidChild *pidns    // where the task's children are created; nil is its own pid namespace
	cgns     *cgGroup  // the root of its cgroup namespace; nil is the hierarchy's
	users    int       // tasks holding it; under dfs.mu
}

// copied is a private copy of n for a task to change before taking it.
func (n *nsproxy) copied() *nsproxy {
	return &nsproxy{mnt: n.mnt, net: n.net, uts: n.uts, ipc: n.ipc, pidChild: n.pidChild, cgns: n.cgns}
}

// nsLeft is what dropping nsproxies leaves to do once dfs.mu is released:
// the network namespaces they held, the mount namespaces they emptied and
// the IPC namespaces they held last.
type nsLeft struct {
	nets []int32
	mnts []int
	ipcs []*ipcNS
}

// nsGet adds a task to n's users; the first makes n hold its network, mount
// and IPC namespaces. The caller holds fs.mu.
func (fs *dfs) nsGet(n *nsproxy) {
	n.users++
	if n.users > 1 {
		return
	}
	fs.netHold(n.net)
	fs.mntHold(n.mnt)
	n.ipc.get()
}

// nsPut removes a task from n's users; the last lets go of what n held,
// noted in left. The caller holds fs.mu.
func (fs *dfs) nsPut(n *nsproxy, left *nsLeft) {
	n.users--
	if n.users > 0 {
		return
	}
	left.nets = append(left.nets, n.net)
	if fs.mntPut(n.mnt) {
		left.mnts = append(left.mnts, n.mnt)
	}
	if n.ipc.drop() {
		left.ipcs = append(left.ipcs, n.ipc)
	}
}

// mntHold adds a holder to mount namespace id.
func (fs *dfs) mntHold(id int) {
	if id == 0 {
		return
	}
	fs.mntRefMu.Lock()
	if fs.mntUsers == nil {
		fs.mntUsers = map[int]int{}
	}
	fs.mntUsers[id]++
	fs.mntRefMu.Unlock()
}

// mntPut removes a holder from mount namespace id, reporting whether it was
// the last, whose leaving ends the namespace's mounts.
func (fs *dfs) mntPut(id int) bool {
	if id == 0 {
		return false
	}
	fs.mntRefMu.Lock()
	defer fs.mntRefMu.Unlock()
	fs.mntUsers[id]--
	if fs.mntUsers[id] > 0 {
		return false
	}
	delete(fs.mntUsers, id)
	return true
}

// nsRelease finishes what dropping nsproxies left: a network namespace's last
// holder lets it go, an emptied mount namespace's mounts are torn down, and
// an IPC namespace let go is freed. The caller does not hold fs.mu.
func (fs *dfs) nsRelease(left nsLeft) {
	for _, ns := range left.ipcs {
		ns.free()
	}
	for _, ns := range left.mnts {
		fs.dropMntnsMounts(ns)
	}
	for _, id := range left.nets {
		fs.netRelease(id)
	}
}

// namespaces is g's nsproxy.
func (g *dguest) namespaces() *nsproxy { return g.nsp.Load() }

// mntns is the mount namespace g is in.
func (g *dguest) mntns() int { return g.nsp.Load().mnt }

// netns is the network namespace g is in.
func (g *dguest) netns() int32 { return g.nsp.Load().net }

// setNsproxy makes n, which nothing holds yet, g's namespaces, as unshare
// and setns do for the calling task alone. A task that has exited takes no
// hold. The caller holds fs.mu and passes left to fs.nsRelease after.
func (g *dguest) setNsproxy(n *nsproxy, left *nsLeft) {
	old := g.nsp.Swap(n)
	if g.nsGone {
		return
	}
	g.dfs.nsGet(n)
	g.dfs.nsPut(old, left)
}

// leaveNs ends g's hold on its namespaces, as an exiting task's
// exit_task_namespaces; it runs once, the nsproxy staying readable. The
// caller holds fs.mu.
func (g *dguest) leaveNs(left *nsLeft) {
	if g.nsGone {
		return
	}
	g.nsGone = true
	g.dfs.nsPut(g.nsp.Load(), left)
}

// shareNs makes g's namespaces its creator's, as a clone without CLONE_NEW*.
func (g *dguest) shareNs(from *dguest) {
	fs := g.dfs
	fs.mu.Lock()
	n := from.nsp.Load()
	fs.nsGet(n)
	g.nsp.Store(n)
	fs.mu.Unlock()
}

// dropNs is leaveNs for a task that is going away.
func (g *dguest) dropNs() {
	if g.nsp.Load() == nil {
		return
	}
	fs := g.dfs
	var left nsLeft
	fs.mu.Lock()
	g.leaveNs(&left)
	fs.mu.Unlock()
	fs.nsRelease(left)
}

// mntHold is a hold on a mount namespace other than a task's, as an open or
// bound mount namespace file has: its mounts stay while it is held.
type mntHold struct {
	fs *dfs
	id int
}

// hold makes h a hold on mount namespace id, if that namespace is still live.
func (h *mntHold) hold(fs *dfs, id int) bool {
	if id != 0 {
		fs.mntRefMu.Lock()
		live := fs.mntUsers[id] > 0
		if live {
			fs.mntUsers[id]++
		}
		fs.mntRefMu.Unlock()
		if !live {
			return false
		}
	}
	h.drop()
	h.fs, h.id = fs, id
	return true
}

func (h *mntHold) drop() {
	fs := h.fs
	if fs == nil {
		return
	}
	h.fs = nil
	if fs.mntPut(h.id) {
		fs.dropMntnsMounts(h.id)
	}
}

// setNetns moves g into network namespace id.
func (g *dguest) setNetns(id int32) {
	fs := g.dfs
	var left nsLeft
	fs.mu.Lock()
	n := g.nsp.Load().copied()
	n.net = id
	g.setNsproxy(n, &left)
	fs.mu.Unlock()
	fs.nsRelease(left)
}
