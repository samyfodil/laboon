//go:build darwin || windows

package sandbox

func init() {
	syscalls[lcShmat] = func(g *dguest, a [6]uint64) int64 { return g.ipc().shmat(g, int(int32(a[0])), int64(a[1])) }
	syscalls[lcShmAttached] = func(g *dguest, a [6]uint64) int64 { return g.ipc().attached(g, int(int32(a[0]))) }
	syscalls[lcShmGone] = func(g *dguest, a [6]uint64) int64 { return shmGone(g, a[0], int(a[1])) }
}

// shmat and shmdt are served in the stub (stub/macos/mem.zig), which maps a
// segment's file like any shared file mapping. It asks here for the file
// (lcShmat), reports the mapping made (lcShmAttached), and reports how many
// mappings an attachment has once that changes (lcShmGone): a split by a
// partial munmap or mprotect adds one as a VMA split does on Linux, and
// shmdt, munmap or a mapping over it takes them away.

// shmat returns the stub's fd for segment id's file and its size in pages.
func (ns *ipcNS) shmat(g *dguest, id int, flg int64) int64 {
	c := g.ipcCaller(ns)
	ns.mu.Lock()
	s := ns.shm[id]
	if s == nil {
		ns.mu.Unlock()
		return sErr(lxEINVAL)
	}
	if !c.may(&s.perm, shmatAccess(flg)) {
		ns.mu.Unlock()
		return sErr(lxEACCES)
	}
	s.d.refs.Add(1) // held while sending, against a concurrent IPC_RMID
	ns.mu.Unlock()
	defer s.d.unref()
	// The stub maps the segment itself, so hand it a backing it understands:
	// a stub fd (a /proc-fd pairing) on macOS, a duplicated section
	// handle on Windows. pages counts the stub's own page size.
	tok, pages, e := g.shmBack(s.d, s.size)
	if e != 0 {
		return sErr(e)
	}
	return tok | int64(pages)<<32
}

func (ns *ipcNS) attached(g *dguest, id int) int64 {
	pid := g.taskPid(g.tgid)
	ns.mu.Lock()
	s := ns.shm[id]
	if s == nil {
		ns.mu.Unlock()
		return sErr(lxEINVAL)
	}
	at := ns.attach(id, s, pid)
	ns.mu.Unlock()
	c := shmCookies.Add(1)
	g.mp.mu.Lock()
	g.mp.shm[c] = at
	g.mp.mu.Unlock()
	return int64(c)
}

func shmGone(g *dguest, c uint64, n int) int64 {
	g.mp.mu.Lock()
	at := g.mp.shm[c]
	if at == nil || n < 0 {
		g.mp.mu.Unlock()
		return 0
	}
	d := n - at.parts
	at.parts = n
	if n == 0 {
		delete(g.mp.shm, c)
	}
	g.mp.mu.Unlock()
	pid := g.taskPid(g.tgid)
	switch {
	case n == 0:
		at.close(pid, -d, true)
	case d < 0:
		at.close(pid, -d, false)
	default:
		for range d {
			at.open(pid)
		}
	}
	return 0
}

// takeShm takes the process's attachments, leaving it none.
func (m *memProc) takeShm(*dguest) map[uint64]*shmAttach {
	m.mu.Lock()
	defer m.mu.Unlock()
	ats := m.shm
	m.shm = map[uint64]*shmAttach{}
	return ats
}
