//go:build darwin || linux || windows

package sandbox

// Glue between the process model (proc_darwin.go) and signal delivery
// (signal_darwin.go): exits notify the parent through its signal state, waits
// and execs consult it, and PR_SET_PDEATHSIG goes through real delivery.

func init() {
	childExited = func(fs *dfs, ppid, pid, sig, status int, ids uint64) {
		sr := fs.sigs()
		sr.mu.Lock()
		if p := sr.procs[pid]; p != nil {
			sr.dropMem(p.slot) // its memory no longer counts against the cap
			delete(sr.procs, pid)
			sr.countProcs()
			for _, t := range p.threads {
				delete(sr.threads, t.tid)
				t.closeWake()
			}
			sr.reapLocked(p)
		}
		parent := sr.procs[ppid]
		sr.mu.Unlock()
		if parent == nil || sig == 0 {
			return
		}
		si := sigInfo{code: cldExited, a: ids, b: uint64(uint32((status >> 8) & 0xff))}
		if status&0x7f != 0 {
			si.code, si.b = cldKilled, uint64(uint32(status&0x7f))
		}
		sr.send(parent, nil, sig, si, nil)
	}
	sigchldIgnored = func(fs *dfs, ppid int) bool {
		sr := fs.sigs()
		parent := sr.proc(ppid)
		if parent == nil {
			return false
		}
		a := sr.act(parent, sigCHLD)
		return a.handler == sigIgn || a.flags&saNoCldWait != 0
	}
	waitInterrupted = func(g *dguest) (int64, bool) {
		if g.sigIntr() {
			return restartSys, true
		}
		return 0, false
	}
	execHook = func(g *dguest) { g.sigExec() }
	procSignal = func(fs *dfs, pid, sig int, si sigInfo) {
		sr := fs.sigs()
		if p := sr.proc(pid); p != nil {
			sr.send(p, nil, sig, si, nil)
		}
	}
}

// childIDs is si_pid and si_uid of a SIGCHLD about child c to its parent
// ppid, as Linux's do_notify_parent fills them: c's pid as the parent's pid
// namespace shows it, and c's real uid as the parent's user namespace does.
// The caller holds mu.
func (fs *dfs) childIDs(ppid int, c *pstate) uint64 {
	pp := fs.pt[ppid]
	if pp == nil {
		return uint64(uint32(c.tgid))
	}
	return uint64(uint32(pp.ns.seen(c))) | uint64(pp.cred.shown(c.cred.ruid, false))<<32
}

// isZombie reports whether pid has exited but not yet been waited for.
func (fs *dfs) isZombie(pid int) bool {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	p := fs.pt[pid]
	return p != nil && p.zombie
}
