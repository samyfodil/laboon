package sandbox

import (
	"encoding/binary"
	"fmt"
	"os"
	"strconv"
	"testing"
	"unsafe"
)

// shm_nattch counts each mapping of an attachment, as Linux counts its VMAs:
// a partial munmap or mprotect splits one, mremap moves or copies one, a fork
// child has its parent's, and shmdt takes only those of the attachment that
// lie where the segment mapped from its address would.
func TestShmVmas(t *testing.T) { runC(t, "shmvma.c", "ALL OK") }

// Removing a set drops every process's SEM_UNDO adjustments for it, so a
// process that keeps creating, adjusting and removing sets holds no state for
// the removed ones.
func TestSemRmidClearsUndo(t *testing.T) {
	g := &dguest{mp: newMemProc(os.Getpid()), dfs: &dfs{}, ps: &pstate{cred: rootCreds()}}
	defer dropIPC(g.dfs)
	ns := g.ipc()
	var op [6]byte
	binary.LittleEndian.PutUint16(op[2:], 1)
	binary.LittleEndian.PutUint16(op[4:], semUndo)
	addr := uint64(uintptr(unsafe.Pointer(&op[0])))
	for range 3 {
		id := ns.semget(g, 0, 1, ipcCreat|0o600)
		if id < 0 {
			t.Fatalf("semget: %d", id)
		}
		if r := ns.semop(g, int(id), addr, 1, 0); r != 0 {
			t.Fatalf("semop: %d", r)
		}
		if len(g.mp.semadj) != 1 || !ns.undo[g.mp] {
			t.Fatalf("after semop: semadj %v, undo %v", g.mp.semadj, ns.undo)
		}
		if r := ns.semctl(g, int(id), 0, ipcRmid, 0); r != 0 {
			t.Fatalf("IPC_RMID: %d", r)
		}
		if len(g.mp.semadj) != 0 || len(ns.undo) != 0 {
			t.Fatalf("after IPC_RMID: semadj %v, undo %v", g.mp.semadj, ns.undo)
		}
	}
}

// A run's IPC namespaces take their objects from one pool, so a guest that
// makes many namespaces holds no more of the supervisor than one could; a
// namespace freed gives its share back.
func TestIPCPoolShared(t *testing.T) {
	fs := &dfs{nextNsID: 1}
	g := &dguest{mp: newMemProc(os.Getpid()), dfs: fs, ps: &pstate{cred: rootCreds()}}
	defer dropIPC(fs)
	a, b := fs.newChildIPC(nil, 0, 0), fs.newChildIPC(nil, 0, 0)
	a.get()
	for a.semget(g, 0, semMsl, ipcCreat|0o600) >= 0 {
	}
	if r := b.semget(g, 0, semMsl, ipcCreat|0o600); r != sErr(lxENOSPC) {
		t.Fatalf("semget in another namespace with the pool spent: %d", r)
	}
	a.put()
	if r := b.semget(g, 0, semMsl, ipcCreat|0o600); r < 0 {
		t.Fatalf("semget after the first namespace was freed: %d", r)
	}
}

// A namespace's limits are its own to raise, but not past what the run's
// namespaces may hold together: SEMMNS raised past that ceiling stops at it
// with ENOSPC, and a message larger than the run's message pool is ENOMEM.
func TestIPCCeiling(t *testing.T) {
	fs := &dfs{nextNsID: 1}
	g := &dguest{mp: newMemProc(os.Getpid()), dfs: fs, ps: &pstate{cred: rootCreds()}}
	defer dropIPC(fs)
	ns := fs.newChildIPC(nil, 0, 0)
	ns.get()
	defer ns.put()
	if e := ns.setSysctl("sem", 4096, fmt.Sprintf("%d %d %d %d", semMsl, 4*semMns, semOpm, semMni)); e != 0 {
		t.Fatalf("set sem: %d", e)
	}
	if e := ns.setSysctl("msgmax", 4096, strconv.Itoa(2*msgPool)); e != 0 {
		t.Fatalf("set msgmax: %d", e)
	}
	n := 0
	for ns.semget(g, 0, semMsl, ipcCreat|0o600) >= 0 {
		n++
	}
	if r := ns.semget(g, 0, semMsl, ipcCreat|0o600); r != sErr(lxENOSPC) || n != semMns/semMsl {
		t.Fatalf("semget past the ceiling: %d after %d sets", r, n)
	}
	q := ns.msgget(g, 0, ipcCreat|0o600)
	if r := ns.msgsnd(g, int(q), 0, msgPool, 0); q < 0 || r != sErr(lxENOMEM) {
		t.Fatalf("msgsnd larger than the pool: queue %d, %d", q, r)
	}
}
