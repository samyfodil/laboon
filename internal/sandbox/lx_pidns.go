//go:build darwin || linux || windows

package sandbox

import "strconv"

// PID namespaces. Every process belongs to a pid namespace; the first one
// (initNs, id 0) is the host view, where a process's namespace pid is just its
// global pid, so nothing translates there and the common single-namespace case
// is unchanged. clone(CLONE_NEWPID) puts the child in a fresh namespace where
// it is pid 1 and its descendants are numbered from 2; a process is seen with a
// different pid in each ancestor namespace (and is invisible from a sibling or
// child namespace). The global pid stays the registry key throughout; only the
// numbers the guest sees are translated, at getpid/gettid/getppid, wait, kill,
// pidfd, /proc and the credentials passed over a unix socket.
//
// All of this is read and written under dfs.mu, the lock that already guards
// the process table.

type pidns struct {
	id       int
	parent   *pidns
	owner    *userNs     // the user namespace it was made in
	next     int         // next namespace-local pid to hand out
	toLocal  map[int]int // global pid -> this namespace's pid
	toGlobal map[int]int // this namespace's pid -> global pid
}

// newInitNs is the host pid namespace: identity, so it needs no maps.
func newInitNs() *pidns { return &pidns{id: 0} }

// userns is the user namespace ns was made in.
func (ns *pidns) userns() *userNs {
	if ns == nil {
		return nil
	}
	return ns.owner
}

// child makes a new namespace nested in ns, its pids starting at 1.
func (ns *pidns) child(id int, owner *userNs) *pidns {
	return &pidns{id: id, parent: ns, owner: owner, next: 1, toLocal: map[int]int{}, toGlobal: map[int]int{}}
}

// localOf is the namespace pid of a global pid, 0 if it is not a member.
func (ns *pidns) localOf(global int) int {
	if ns.id == 0 {
		return global
	}
	return ns.toLocal[global]
}

// globalOf is the global pid of a namespace pid, 0 if there is none.
func (ns *pidns) globalOf(local int) int {
	if ns.id == 0 {
		return local
	}
	return ns.toGlobal[local]
}

// register adds a new global pid to ns and to every ancestor up to (not
// including) the host namespace, so the process has a pid in each namespace it
// is visible from. The host namespace is identity and needs no entry. The
// caller holds dfs.mu.
func (ns *pidns) register(global int) {
	for n := ns; n != nil && n.id != 0; n = n.parent {
		n.add(global)
	}
}

// deregister forgets a global pid in ns and every ancestor, the inverse of
// register, once the process or thread is gone for good. The caller holds
// dfs.mu.
func (ns *pidns) deregister(global int) {
	for n := ns; n != nil && n.id != 0; n = n.parent {
		n.drop(global)
	}
}

// add registers a global pid as a new member and returns its namespace pid.
func (ns *pidns) add(global int) int {
	if ns.id == 0 {
		return global
	}
	local := ns.next
	ns.next++
	ns.toLocal[global] = local
	ns.toGlobal[local] = global
	return local
}

// drop forgets a global pid once it is reaped, so its namespace pid is free of
// a stale mapping.
func (ns *pidns) drop(global int) {
	if ns.id == 0 {
		return
	}
	if l, ok := ns.toLocal[global]; ok {
		delete(ns.toGlobal, l)
		delete(ns.toLocal, global)
	}
}

// ancestorOf reports whether ns is at or above other in the namespace tree, so
// a process in other is visible from ns.
func (ns *pidns) ancestorOf(other *pidns) bool {
	for n := other; n != nil; n = n.parent {
		if n == ns {
			return true
		}
	}
	return false
}

// seen is ps's pid as observed from namespace ns: ps's own namespace pid when
// ns is ps's namespace, its pid in that ancestor when ns is one, else 0. The
// caller holds dfs.mu.
func (ns *pidns) seen(ps *pstate) int {
	for n := ps.ns; n != nil; n = n.parent {
		if n == ns {
			return n.localOf(ps.tgid)
		}
	}
	return 0
}

// nsPid is a global pid's value as seen from g's own namespace. In the host
// namespace it is the pid unchanged, with no lock taken; otherwise it reads the
// namespace map under dfs.mu.
func (g *dguest) nsPid(globalPid int) int {
	if g.ps.ns.id == 0 {
		return globalPid
	}
	g.dfs.mu.Lock()
	defer g.dfs.mu.Unlock()
	return g.nsPidLocked(globalPid)
}

// nsPidLocked is pid's value as seen from g's namespace. The caller holds
// dfs.mu.
func (g *dguest) nsPidLocked(globalPid int) int {
	return g.dfs.pidInLocked(g.ps.ns, globalPid)
}

// pidInLocked is a global pid's value as seen from ns, 0 when it is not
// there. The caller holds dfs.mu.
func (fs *dfs) pidInLocked(ns *pidns, globalPid int) int {
	if ps := fs.pt[globalPid]; ps != nil {
		return ns.seen(ps)
	}
	return ns.localOf(globalPid) // a bare thread id, not a thread-group leader
}

// pidIn is a global pid's value as seen from ns, 0 when it is not there.
func (g *dguest) pidIn(ns *pidns, globalPid int) int {
	if ns.id == 0 {
		return globalPid
	}
	g.dfs.mu.Lock()
	defer g.dfs.mu.Unlock()
	return g.dfs.pidInLocked(ns, globalPid)
}

// globalIn maps a pid of ns to its global pid; ok is false when ns has none.
func (g *dguest) globalIn(ns *pidns, nsPid int) (int, bool) {
	if ns.id == 0 {
		return nsPid, true
	}
	g.dfs.mu.Lock()
	defer g.dfs.mu.Unlock()
	gp := ns.globalOf(nsPid)
	return gp, gp != 0
}

// pidsIn is a global pid as each namespace from ns down to own sees it,
// tab-separated, as a status file's NSpid lists it: just ns's when own is not
// at or below ns.
func (g *dguest) pidsIn(ns, own *pidns, globalPid int) string {
	g.dfs.mu.Lock()
	defer g.dfs.mu.Unlock()
	var lv []*pidns
	for n := own; n != nil && n != ns; n = n.parent {
		lv = append(lv, n)
	}
	if !ns.ancestorOf(own) {
		lv = nil
	}
	s := strconv.Itoa(g.dfs.pidInLocked(ns, globalPid))
	for i := len(lv) - 1; i >= 0; i-- {
		s += "\t" + strconv.Itoa(g.dfs.pidInLocked(lv[i], globalPid))
	}
	return s
}

// taskPid is a task's pid as Linux's struct pid keeps it: its number in its
// own pid namespace and in each one above, which stay when the task is gone.
// The zero value is no task, 0 in every namespace.
type taskPid struct {
	ns *pidns
	nr int
	up []int // its number in ns's parent, that one's parent, and so on
}

// taskPid is g's process (tgid) or thread (pid) id as a taskPid.
func (g *dguest) taskPid(id int) taskPid {
	if ns := g.ps.ns; ns == nil || ns.id == 0 {
		return taskPid{ns: ns, nr: id}
	}
	g.dfs.mu.Lock()
	defer g.dfs.mu.Unlock()
	return g.taskPidLocked(id)
}

// taskPidLocked is taskPid with dfs.mu held.
func (g *dguest) taskPidLocked(id int) taskPid {
	ns := g.ps.ns
	if ns == nil || ns.id == 0 {
		return taskPid{ns: ns, nr: id}
	}
	p := taskPid{ns: ns, nr: ns.localOf(id)}
	for n := ns.parent; n != nil; n = n.parent {
		p.up = append(p.up, n.localOf(id))
	}
	return p
}

// in is p's number in ns, 0 when p is not visible there (pid_nr_ns).
func (p taskPid) in(ns *pidns) int {
	if p.ns == ns {
		return p.nr
	}
	if p.ns != nil {
		for i, n := 0, p.ns.parent; n != nil; i, n = i+1, n.parent {
			if n == ns {
				return p.up[i]
			}
		}
	}
	return 0
}

// toGlobalPid resolves a pid the guest named, in g's namespace, to a global
// pid; 0 if g's namespace has no such pid. The caller holds dfs.mu.
func (g *dguest) toGlobalPid(nsPid int) int {
	return g.ps.ns.globalOf(nsPid)
}

// nsToGlobal maps a positive pid or tid the guest named to the global value the
// process table keys on; ok is false when the caller's namespace has no such
// id. It takes dfs.mu, so the caller must not hold it.
func (g *dguest) nsToGlobal(nsPid int) (int, bool) {
	if g.ps.ns.id == 0 {
		return nsPid, true
	}
	g.dfs.mu.Lock()
	defer g.dfs.mu.Unlock()
	gp := g.ps.ns.globalOf(nsPid)
	return gp, gp != 0
}
