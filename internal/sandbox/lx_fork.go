//go:build darwin || linux || windows

package sandbox

import "errors"

// Process creation shared by the hosts: clone and clone3 decoded into one
// request and checked, then a thread (cloneThread), a process sharing this
// one's memory (cloneVMProc) or a fork (forkProc), each the host's own; the
// vfork hold and the end of a child process.

// cloneReq is a clone or clone3 call decoded into one shape.
type cloneReq struct {
	flags      uint64
	exitSignal int
	stack      uint64 // the child's sp; 0 keeps the parent's
	ptid, tls  uint64
	ctid       uint64
	pidfdAddr  uint64   // where CLONE_PIDFD stores the new pidfd
	cg         *cgGroup // the cgroup CLONE_INTO_CGROUP puts the child in
	slot       *taskSlot
	userns     *userNs // the user namespace CLONE_NEWUSER makes for the child
}

// nrVforkWait is the stub's pseudo-syscall that parks a vfork parent.
const nrVforkWait = 0x1_0000_0001

// nrForked is the parent stub's report, right after its fork or clone, of
// the child (macOS: a fork's host pid; 0: no child).
const nrForked = 0x1_0000_0003

// cloned answers a traced caller's report of the thread or CLONE_VM process
// it made (the stub reports only when traced): the clone event and the
// syscall-exit stop, then the result.
func (g *dguest) cloned(tid, ret int, event int) {
	if err := g.ch.wait(); err != nil || g.ch.page.nr != nrForked {
		return
	}
	if g.ch.page.args[0] == 0 { // the stub could not start the thread
		g.ch.page.ret = 0
		g.ch.reply(repResult)
		return
	}
	if event != 0 {
		g.ptraceEvent(event, uint64(tid))
	}
	g.ch.page.ret = uint64(ret)
	g.ptraceSyscallExit(int64(ret))
	g.ch.reply(repResult)
}

const (
	lxClonePidfd       = 0x1000
	lxCloneSighand     = 0x800
	lxCloneParent      = 0x8000
	lxCloneSettls      = 0x80000
	lxCloneParentSetid = 0x100000
	lxCloneNewMask     = 0x7e020000 // CLONE_NEW{NS,CGROUP,UTS,IPC,USER,PID,NET}
	lxCloneNewNs       = 0x00020000
	lxCloneNewCgroup   = 0x02000000
	lxCloneIntoCgroup  = 0x200000000
	lxCloneNewUser     = 0x10000000
	lxCloneNewPid      = 0x20000000
	lxCloneNewNet      = 0x40000000
	lxCloneNewUts      = 0x04000000
	lxCloneNewIpc      = 0x08000000
	lxCloneSysvsem     = 0x00040000
)

// cloneArgs decodes clone(flags, stack, ptid, tls, ctid).
func cloneArgs(a [6]uint64) (cloneReq, lxErrno) {
	r := cloneReq{flags: a[0] &^ 0xff, exitSignal: int(a[0] & 0xff), stack: a[1], ptid: a[2], tls: a[3], ctid: a[4]}
	if r.flags&lxClonePidfd != 0 {
		if r.flags&lxCloneParentSetid != 0 {
			return r, lxEINVAL // both would use ptid
		}
		r.pidfdAddr = a[2]
	}
	return r, 0
}

// clone3Args decodes struct clone_args {flags, pidfd, child_tid, parent_tid,
// exit_signal, stack, stack_size, tls, set_tid, set_tid_size, cgroup}.
func (g *dguest) clone3Args(addr, size uint64) (cloneReq, lxErrno) {
	const ver0, full = 64, 88
	if size < ver0 {
		return cloneReq{}, lxEINVAL
	}
	if size > 4096 { // PAGE_SIZE
		return cloneReq{}, lxE2BIG
	}
	b, err := g.readMem(addr, int(size))
	if err != nil {
		return cloneReq{}, lxEFAULT
	}
	for _, x := range b[min(size, full):] {
		if x != 0 {
			return cloneReq{}, lxE2BIG
		}
	}
	b = append(b, make([]byte, full)...)
	flags, sig, stack, ssize := le64(b), le64(b[32:]), le64(b[40:]), le64(b[48:])
	if flags&0xff != 0 || sig > 64 || le64(b[72:]) != 0 || flags>>32&^(lxCloneIntoCgroup>>32) != 0 ||
		(stack == 0) != (ssize == 0) {
		return cloneReq{}, lxEINVAL
	}
	r := cloneReq{flags: flags, exitSignal: int(sig), ptid: le64(b[24:]), tls: le64(b[56:]), ctid: le64(b[16:])}
	if flags&lxCloneIntoCgroup != 0 {
		if size < full {
			return cloneReq{}, lxEINVAL
		}
		cg, e := g.cgroupOfFd(le64(b[80:]))
		if e != 0 {
			return cloneReq{}, e
		}
		r.cg = cg
	}
	if stack != 0 {
		r.stack = stack + ssize
	}
	if flags&lxClonePidfd != 0 {
		r.pidfdAddr = le64(b[8:])
	}
	return r, 0
}

// clone creates a thread or a process. CLONE_THREAD makes a thread of this
// process; CLONE_VM without it a process sharing this one's memory (vfork,
// posix_spawn), which runs as a thread of this stub; anything else forks.
// CLONE_VFORK holds the parent until the child execs or exits. It replies to
// the guest itself; the result is for tracing.
func (g *dguest) clone(r cloneReq, cfg Config) int {
	fail := func(e lxErrno) int {
		g.ch.page.ret = errno(e)
		ptraceReturn(g, int64(g.ch.page.ret))
		g.ch.reply(repResult)
		return -1
	}
	f := r.flags
	switch {
	case r.exitSignal > 64:
		return fail(lxEINVAL)
	case f&lxCloneThread != 0 && f&lxCloneSighand == 0, f&lxCloneSighand != 0 && f&lxCloneVM == 0:
		return fail(lxEINVAL)
	case f&lxClonePidfd != 0 && f&lxCloneThread != 0:
		return fail(lxEINVAL)
	case f&lxCloneParent != 0 && g.ps.tgid == 1 && g.spawn == nil:
		return fail(lxEINVAL) // pid 1's parent is outside the run: only a program it spawns goes there
	case f&(lxCloneNewNs|lxCloneNewUser) != 0 && f&cloneFs != 0:
		return fail(lxEINVAL) // a new mount or user namespace cannot share the caller's root and cwd
	case f&(lxCloneNewUser|lxCloneNewPid) != 0 && f&(lxCloneThread|lxCloneParent) != 0:
		return fail(lxEINVAL)
	case f&lxCloneThread != 0 && g.namespaces().pidChild != nil:
		return fail(lxEINVAL) // a thread is in its creator's pid namespace, which unshare left
	case f&lxCloneNewIpc != 0 && f&lxCloneSysvsem != 0:
		return fail(lxEINVAL) // a new ipc namespace cannot share the caller's semaphore undo list
	case f&lxCloneNewMask != 0 && f&lxCloneNewUser == 0 && !g.cred.capable(capSysAdmin):
		return fail(lxEPERM)
	}
	if f&lxCloneNewUser != 0 {
		g.dfs.mu.Lock()
		u, e := g.dfs.newUserNs(g.cred.userns, g.cred, g.ps.rlim[8].cur, g.ps.rlim[rlimitMsgqueue].cur)
		g.dfs.mu.Unlock()
		if e != 0 {
			return fail(e)
		}
		r.userns = u
	}
	if r.cg != nil && f&lxCloneThread != 0 && r.cg != g.dfs.cgStore().cgOfLocked(g.ps) {
		return fail(lxEOPNOTSUPP) // a thread cannot leave its process's cgroup
	}
	slot, ok := g.dfs.reserveTask(g.ps, r.cg)
	if !ok {
		return fail(lxEAGAIN)
	}
	r.slot = slot
	defer g.dfs.cgStore().charged(slot)
	switch {
	case f&lxCloneThread != 0:
		return g.cloneThread(r, cfg)
	case f&lxCloneVM != 0:
		return g.cloneVMProc(r, cfg)
	}
	return g.forkProc(r, cfg)
}

// newNamespaces gives child, a task g cloned with flags in process ps, an
// nsproxy of its own when flags name new namespaces or g's children go to a
// pid namespace g unshared: a copy of g's with those namespaces new, whose
// children start in their own pid namespace. The caller holds fs.mu.
func (g *dguest) newNamespaces(child *dguest, flags uint64, ps *pstate) {
	fs := g.dfs
	from := g.namespaces()
	if flags&(lxCloneNewNet|lxCloneNewUts|lxCloneNewIpc|lxCloneNewNs|lxCloneNewCgroup) == 0 && from.pidChild == nil {
		return
	}
	n := from.copied()
	n.pidChild = nil
	if flags&lxCloneNewNet != 0 {
		n.net = fs.newNetns(ps.cred.userns) // empty: no host network there
	}
	if flags&lxCloneNewUts != 0 {
		n.uts = n.uts.clone(fs.nextNsID, ps.cred.userns)
		fs.nextNsID++
	}
	if flags&lxCloneNewIpc != 0 {
		n.ipc = fs.newChildIPC(ps.cred.userns, ps.cred.fsuid, ps.cred.fsgid)
	}
	if flags&lxCloneNewNs != 0 {
		fs.ensureBinds(g.cfg.Mounts)
		fs.inheritMounts(from.mnt, fs.nextNsID, ps.cred.userns)
		n.mnt = fs.nextNsID // its mounts are dropped when it empties
		fs.nextNsID++
	}
	if flags&lxCloneNewCgroup != 0 {
		n.cgns = &cgNs{root: fs.cgStore().cgOf(ps), owner: ps.cred.userns}
	}
	var left nsLeft
	child.setNsproxy(n, &left) // g still holds from: nothing is left to release
}

// threadContext gives a thread g cloned with flags what its flags make its
// own, as Linux's copy_fs and copy_namespaces: its root, working directory
// and umask without CLONE_FS, and the namespaces CLONE_NEW* names; and a copy
// of g's scheduling state, as sched_fork and copy_io.
func (g *dguest) threadContext(child *dguest, flags uint64) {
	if flags&cloneFs == 0 && g.pfs != nil {
		child.setPfs(g.pfs.clone())
	}
	fs := g.dfs
	fs.mu.Lock()
	g.newNamespaces(child, flags, g.ps)
	s := g.schedOf().forked(flags)
	child.sched = &s
	fs.mu.Unlock()
}

// vforkHold answers the parent stub's vfork pseudo-syscall once the child has
// exec'd or exited, with the vfork's result (ret, the child's pid). A tracer
// sees the vfork event (when event is it and the stub had no earlier stop to
// report it at), the vfork-done event and the syscall exit, as on Linux.
func (g *dguest) vforkHold(done chan struct{}, ret uint64, event int) {
	if err := g.ch.wait(); err != nil || g.ch.page.nr != nrVforkWait {
		return
	}
	if event != 0 {
		g.ptraceEvent(event, ret)
	}
	select {
	case <-done:
	case <-g.ch.done:
	case <-g.ch.stop:
	}
	g.ptraceEvent(ptraceEventVforkDone, ret)
	g.ch.page.ret = ret
	g.ptraceSyscallExit(int64(ret))
	g.ch.reply(repResult)
}

// errNeverRan ends the serve loop of a CLONE_VM child whose thread the stub
// failed to create.
var errNeverRan = errors.New("clone child never ran")

// sharedStub reports whether g's process is a CLONE_VM child still running as
// a thread of its parent's stub.
func (g *dguest) sharedStub() bool {
	g.dfs.mu.Lock()
	defer g.dfs.mu.Unlock()
	return g.ps.shared
}

// sharedStub reports whether process pid is a CLONE_VM child running in its
// parent's stub.
func (fs *dfs) sharedStub(pid int) bool {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	p := fs.pt[pid]
	return p != nil && p.shared
}

// endSharedThread ends the stub thread a CLONE_VM child process runs on and
// waits for its notice that it is gone, after which nothing in the stub
// touches the slot.
func (g *dguest) endSharedThread() error {
	g.ch.reply(repThreadEnd)
	for {
		if err := g.ch.wait(); err != nil {
			return err
		}
		if g.ch.page.nr == nrThreadGone {
			return nil
		}
	}
}

// cloneRefused reports whether a new thread or CLONE_VM child of g must not be
// registered: another thread's exec is retiring g's (execing), the run's
// teardown has taken its sweep of the threads (ending), or g itself has been
// told to end (its process is exiting, it was retired, or the run is ending).
// Its serve loop can still be in clone then, and a child registered after
// whatever ends the others (takeOverGroup, killAll) would never be ended,
// holding up the exec or Run. Linux's clone fails once de_thread or an exit
// has begun. The caller holds mu.
func (g *dguest) cloneRefused() bool {
	refused := g.ps.execing || g.dfs.ending || g.ch.dead()
	if cloneRefusedHook != nil {
		cloneRefusedHook(g, refused)
	}
	return refused
}

const cloneFiles = 0x00000400 // share the open-file table (same fds)
const cloneFs = 0x00000200    // share the fs state (root and cwd)
const cloneIO = 0x80000000    // share the I/O context

// childDone ends a child process whose leader's serve loop returned.
func (fs *dfs) childDone(child *dguest, code int, err error) {
	if err == errLeaderGone {
		child.release()
		fs.leaderExited(child, code)
		return
	}
	if fs.superseded(child) {
		// A thread of this process exec'd and took over as its leader.
		child.release()
		fs.mu.Lock()
		child.ps.threads--
		fs.mu.Unlock()
		return
	}
	if err != nil {
		if k := fs.sigs().killedBy(child.tgid); k != 0 {
			fs.setKillSig(child.tgid, k)
		}
	}
	fs.endProcess(child, code, err)
}

// endProcess finishes a process whose leader's serve loop has returned: once
// its stub is gone it drops its fds (closing pipe ends its parent may be
// reading) and becomes a zombie for wait4.
func (fs *dfs) endProcess(g *dguest, code int, err error) {
	if err == nil {
		fs.mu.Lock()
		ospid := g.ps.ospid
		if g.ps.shared {
			ospid = 0 // its thread is gone; the stub is its parent's
		}
		fs.mu.Unlock()
		fs.awaitStubGone(ospid)
	}
	g.release()
	if exitNotifyHook != nil {
		exitNotifyHook(g)
	}
	fs.processExit(g.ps, code, err == nil)
}

// exitNotifyHook, when set, sees each process as its exit is about to be
// reported to its parent, after its exit-time cleanup.
var exitNotifyHook func(g *dguest)

// stubStartHook, when set, is called once a run's main stub runs, before the
// run serves it (on Linux, before it registers pid 1), with kill, which kills
// that stub and returns once the run has seen it end.
var stubStartHook func(kill func())

// cloneHook, when set, sees a new thread's clone as it is about to register the
// thread, and cloneRefusedHook whether it was refused (under mu). runEndHook
// sees a run's teardown once it has ended every serve loop it knows of, before
// it waits for them to unwind, and killAllHook a killAll once it has taken its
// snapshot, before it ends what it found.
var (
	cloneHook        func(g *dguest)
	cloneRefusedHook func(g *dguest, refused bool)
	runEndHook       func()
	killAllHook      func()
)

// On darwin, where a forked process's exec starts it in a fresh stub:
// forkReportHook sees the parent's report of fork child gpid before (done
// false) and after (done true) the supervisor takes from it the child's stub,
// and execStubGoneHook sees process g's exec once its old stub is gone, before
// the new one starts.
var (
	forkReportHook   func(gpid int, done bool)
	execStubGoneHook func(g *dguest)
)

// superseded reports whether g, a process leader, was replaced by a thread
// that exec'd: the registry's entry for its pid now serves another channel.
func (fs *dfs) superseded(g *dguest) bool {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	p := fs.procs[g.pid]
	return p != nil && p.ch != g.ch
}

// cloneNamespaces places the new process ps, global pid gpid, whose first
// task is child, in the cgroup and namespaces clone asks for and gives it a
// pid in each pid namespace it is seen from. child shares g's nsproxy until
// a CLONE_NEW* flag (or a pid namespace for children g unshared) gives it
// its own. The caller holds fs.mu.
func (g *dguest) cloneNamespaces(child *dguest, ps *pstate, gpid int, r cloneReq) {
	fs := g.dfs
	flags := r.flags
	if r.cg != nil {
		ps.cg = r.cg
	}
	fs.cgStore().charged(r.slot)
	if flags&lxCloneNewUser != 0 {
		// The child is root in its new user namespace, with every capability
		// (a sandbox clones itself this way).
		ps.cred.userns = r.userns
		ps.cred.capEff, ps.cred.capPrm, ps.cred.capBnd, ps.cred.capInh = capAll, capAll, capAll, capAll
	}
	if flags&lxCloneNewPid != 0 {
		ps.ns = g.ps.ns.child(fs.nextNsID, ps.cred.userns) // where the child is pid 1
		fs.nextNsID++
	} else if pc := g.namespaces().pidChild; pc != nil {
		ps.ns = pc // a prior unshare(CLONE_NEWPID) placed the caller's children here
	}
	g.newNamespaces(child, flags, ps)
	ps.ns.register(gpid)
}
