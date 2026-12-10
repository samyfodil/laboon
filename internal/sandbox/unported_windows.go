//go:build windows

package sandbox

import (
	"sync"
	"sync/atomic"
)

// Pieces of the unix backends the Windows backend does without: a descriptor
// handed to the stub (stubFd), the direct host read of a stdio descriptor, and
// a thread's signal wake pipe. Each stands in with the shape the shared code
// expects and fails with ENOSYS or EIO, or does nothing.

type runInfo struct{}

// memProc is a process's stub pairing: w is the stub (shared by the
// process's threads and, until it execs, a CLONE_VM child). Its SysV
// attachments and SEM_UNDO adjustments are settled when the address space
// ends (endWinProcess), not per thread, so release does nothing.
type memProc struct {
	w         *wguest
	mu        sync.Mutex
	names     map[uint64]fileName // a file mapping's id (the stub's region name) -> what /proc/<pid>/maps shows for it
	nameID    map[fileName]uint64 // names' keys, by name
	shm       map[uint64]*shmAttach
	semadj    map[semKey]map[uint16]int
	backing   map[uint64]*backingRef     // shared-futex key -> the backing the stub maps for it (sharedback.go)
	files     map[uint64]*fileHold       // shared-futex key -> the host-backed file the stub maps shared (filehold_stub.go)
	held      map[uint64]map[int64]int32 // shared-futex key -> backing page -> its mappings here holding it writable (pager_stub.go)
	hadLazy   atomic.Bool                // the stub has mapped a backing filled on demand
	stackOwed atomic.Bool                // RLIMIT_STACK changed since the stub was last told (setStackLimit)
}

func newMemProc() *memProc {
	return &memProc{names: map[uint64]fileName{}, nameID: map[fileName]uint64{}, shm: map[uint64]*shmAttach{}, semadj: map[semKey]map[uint16]int{}, backing: map[uint64]*backingRef{}, held: map[uint64]map[int64]int32{}}
}

func (m *memProc) stubFd(g *dguest, d *dfile) (int, lxErrno) { return 0, lxENOSYS }

func (m *memProc) release(g *dguest) {}

// share is called when a thread is created: threads of one process share the
// stub pairing, so the same memProc is reused.
func (m *memProc) share() *memProc { return m }

const (
	lcShmat       = 0x4c430003
	lcShmAttached = 0x4c430004
	lcShmGone     = 0x4c430005
)

type fileRegistry struct{ mu sync.Mutex }

func (r *fileRegistry) closed(d *dfile) {}

var stubFiles = &fileRegistry{}

func (g *dguest) stdioRead(d *dfile, bufAddr uint64, n, ask int64) int64 { return sErr(lxEIO) }

func (t *sigThread) wakeWrite() {}
