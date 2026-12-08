package sandbox

import "golang.org/x/sys/unix"

// SysV shmat and shmdt for the Linux stub, which the macOS stub serves itself:
// the supervisor maps the segment's file shared into the stub, as a
// MAP_SHARED file mapping, and keeps the attachment by address (memProc.shm)
// for shmdt, fork (forkShm), exec and exit (detachAll).

const (
	lxShmat = 196
	lxShmdt = 197

	shmRnd   = 0o20000
	shmRemap = 0o40000
)

func init() {
	syscalls[lxShmat] = func(g *dguest, a [6]uint64) int64 { return g.shmat(int(int32(a[0])), a[1], int64(int32(a[2]))) }
	syscalls[lxShmdt] = func(g *dguest, a [6]uint64) int64 { return g.shmdt(a[0]) }
}

func (g *dguest) shmat(id int, addr uint64, flg int64) int64 {
	if flg&shmRnd != 0 {
		addr &^= pageSize - 1 // SHMLBA is a page
	} else if addr%pageSize != 0 {
		return sErr(lxEINVAL)
	}
	ns := g.ipc()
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
	// Attached before it is mapped, as do_shmat counts it, so a concurrent
	// IPC_RMID leaves it; and before g.mp.mu is taken, which IPC_RMID's and
	// SETVAL's undo bookkeeping take under ns.mu.
	at := ns.attach(id, s, c.pid)
	ns.mu.Unlock()
	r := g.shmMap(at, addr, flg)
	if r < 0 {
		at.detach(c.pid)
	}
	return r
}

// shmMap maps the segment at attaches at addr, recording the attachment.
func (g *dguest) shmMap(at *shmAttach, addr uint64, flg int64) int64 {
	s := at.seg
	prot := uint64(unix.PROT_READ | unix.PROT_WRITE)
	if flg&shmRdonly != 0 {
		prot = unix.PROT_READ
	}
	if flg&shmExec != 0 {
		prot |= unix.PROT_EXEC
	}
	flags := uint64(unix.MAP_SHARED)
	switch {
	case addr != 0 && flg&shmRemap != 0:
		flags |= unix.MAP_FIXED
	case addr != 0:
		flags |= unix.MAP_FIXED_NOREPLACE
	}
	size := alignUp(s.size)
	g.mp.mu.Lock()
	defer g.mp.mu.Unlock()
	g.awaitFork()
	if addr != 0 && g.isReserved(addr, size) {
		return sErr(lxEINVAL)
	}
	r := sErr(lxENODEV)
	s.d.withMapObject(prot&unix.PROT_WRITE != 0, func(fd int) error {
		r = g.mmapShared(fd, [6]uint64{addr, size, prot, flags, 0, 0})
		return nil
	})
	if r == sErr(lxEEXIST) {
		return sErr(lxEINVAL) // the range is taken and SHM_REMAP not given
	}
	if r < 0 {
		return r
	}
	g.mp.shm[uint64(r)] = at
	return r
}

// shmdt detaches the segment attached at addr, all of it.
func (g *dguest) shmdt(addr uint64) int64 {
	g.mp.mu.Lock()
	g.awaitFork()
	at := g.mp.shm[addr]
	if at == nil {
		g.mp.mu.Unlock()
		return sErr(lxEINVAL)
	}
	delete(g.mp.shm, addr)
	g.untrack(addr, alignUp(at.seg.size))
	g.host(unix.SYS_MUNMAP, addr, alignUp(at.seg.size))
	g.mp.mu.Unlock()
	at.detach(g.taskPid(g.tgid))
	return 0
}
