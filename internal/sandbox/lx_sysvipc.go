//go:build darwin || linux || windows

package sandbox

import (
	"encoding/binary"
	"fmt"
	"io"
	"maps"
	"math"
	"math/bits"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/samyfodil/laboon/filesystems/hostfs"
)

// System V IPC: shared memory, semaphores and message queues, in IPC
// namespaces as Linux has them: the run's, shared by every guest process in
// it, and the ones CLONE_NEWIPC makes. A shared memory segment is an
// unlinked host file that each attaching process maps MAP_SHARED from a host
// fd passed to its stub, so forked guests see each other's stores. Semaphores and queues live here and
// block the calling guest thread's serve goroutine.

const (
	lxMsgget     = 186
	lxMsgctl     = 187
	lxMsgrcv     = 188
	lxMsgsnd     = 189
	lxSemget     = 190
	lxSemctl     = 191
	lxSemtimedop = 192
	lxSemop      = 193
	lxShmget     = 194
	lxShmctl     = 195
)

const (
	ipcCreat  = 0o1000
	ipcExcl   = 0o2000
	ipcNowait = 0o4000
	ipc64     = 0x100

	ipcRmid = 0
	ipcSet  = 1
	ipcStat = 2
	ipcInfo = 3

	shmLock    = 11
	shmUnlock  = 12
	shmStat    = 13
	shmInfo    = 14
	shmStatAny = 15
	shmDest    = 0o1000
	shmRdonly  = 0o10000
	shmExec    = 0o100000
	shmLocked  = 0o2000
	shmMni     = 4096

	semGetpid  = 11
	semGetval  = 12
	semGetall  = 13
	semGetncnt = 14
	semGetzcnt = 15
	semSetval  = 16
	semSetall  = 17
	semStat    = 18
	semInfo    = 19
	semStatAny = 20
	semUndo    = 0x1000
	semMni     = 32000
	semMsl     = 32000
	semMns     = 1 << 20
	semOpm     = 500
	semVmx     = 32767

	msgStat    = 11
	msgInfo    = 12
	msgStatAny = 13
	msgNoerror = 0o10000
	msgExcept  = 0o20000
	msgCopy    = 0o40000
	msgMax     = 8192
	msgMnb     = 16384
	msgMni     = 32000
	msgSsz     = 16
	msgHdr     = 48 // a message's charge on top of its text, Linux's struct msg_msg

	ipcRead  = 0o444
	ipcWrite = 0o222
	ipcExec  = 0o111

	capIpcLock     = 14
	capIpcOwner    = 15
	capSysResource = 24
)

// Where Linux's default is effectively unlimited, a new namespace starts
// from these instead, and they are also what all the run's namespaces may
// hold together (ipcPool), so the supervisor's own resources stay bounded:
// shmDefault bytes of segment backing (SHMMAX and SHMALL; Linux's defaults
// before 3.16 allowed 8 GiB of segments), semMns semaphores (32 MiB of
// supervisor heap, where Linux's SEMMNI*SEMMSL would be 32 GiB) and msgPool
// bytes of queued messages, each charged msgHdr more than its text. A
// namespace's limits are its own to raise, as a container's are under a
// memory cgroup: what the pool cannot hold fails with ENOSPC, or for a
// message ENOMEM, as Linux's allocations do when refused.
const (
	shmDefault = 8 << 30
	msgPool    = 64 << 20
	ipcMni     = 32768   // IPCMNI: the most objects of a kind a namespace may have
	semOpHost  = 1 << 16 // the most operations one semop reads, whatever SEMOPM says
)

// ipcTunables are an IPC namespace's limits, which /proc/sys/kernel reads
// and sets: a new namespace starts from the defaults, never from its
// parent's (shm_init_ns, msg_init_ns, sem_init_ns). shmall counts pages of
// shmUnit bytes, the page size of the process that set it: on darwin each
// exec picks its own page size, so the default is kept in bytes and shown in
// each reader's pages.
type ipcTunables struct {
	shmMax, shmAll, shmUnit uint64
	shmMni, rmidForced      int
	msgMax, msgMnb, msgMni  int
	sem                     [4]int // SEMMSL, SEMMNS, SEMOPM, SEMMNI
}

func (fs *dfs) shmBudget() uint64 {
	if fs.ipcCap > 0 {
		return min(shmDefault, fs.ipcCap)
	}
	return shmDefault
}

func (fs *dfs) ipcDefaults() ipcTunables {
	all := fs.shmBudget()
	return ipcTunables{shmMax: all, shmAll: all, shmUnit: 1, shmMni: shmMni,
		msgMax: msgMax, msgMnb: msgMnb, msgMni: msgMni, sem: [4]int{semMsl, semMns, semOpm, semMni}}
}

// shmAllBytes is SHMALL in bytes, saturating.
func (t *ipcTunables) shmAllBytes() uint64 {
	hi, lo := bits.Mul64(t.shmAll, t.shmUnit)
	if hi != 0 {
		return math.MaxUint64
	}
	return lo
}

// shmAllIn is SHMALL in pages of page bytes.
func (t *ipcTunables) shmAllIn(page uint64) uint64 {
	if t.shmUnit == page {
		return t.shmAll
	}
	return t.shmAllBytes() / page
}

func shmPages(size, page uint64) uint64 { return (size + page - 1) / page }

// ipcUse is what IPC objects take of the supervisor: segment bytes and
// segments (each a host file), semaphores and sets, queues, and queued
// message bytes.
type ipcUse struct {
	shm                     uint64
	segs, sems, sets, queue int
	msg                     uint64
}

// ipcPool is what every IPC namespace of a run takes from together, up to
// ipcCeiling: however many namespaces a guest makes, and however it raises
// their limits, the supervisor's memory, files and descriptors their objects
// hold stay bounded.
type ipcPool struct {
	mu   sync.Mutex
	used ipcUse
}

func (fs *dfs) ipcCeiling() ipcUse {
	return ipcUse{shm: fs.shmBudget(), segs: shmMni, sems: semMns, sets: semMni, queue: msgMni, msg: msgPool}
}

// take charges u to ns's run, if ns is live and u fits under the ceiling.
func (ns *ipcNS) take(u ipcUse) bool {
	return !ns.dead && ns.fs.ipcPool.take(u, ns.fs.ipcCeiling())
}

func (ns *ipcNS) give(u ipcUse) { ns.fs.ipcPool.give(u) }

// take charges u to the pool if it fits under max.
func (p *ipcPool) take(u, max ipcUse) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := p.used
	n.shm, n.segs, n.sems, n.sets, n.queue, n.msg = n.shm+u.shm, n.segs+u.segs, n.sems+u.sems, n.sets+u.sets, n.queue+u.queue, n.msg+u.msg
	if u.shm > 0 && n.shm > max.shm || u.segs > 0 && n.segs > max.segs || u.sems > 0 && n.sems > max.sems ||
		u.sets > 0 && n.sets > max.sets || u.queue > 0 && n.queue > max.queue || u.msg > 0 && n.msg > max.msg {
		return false
	}
	p.used = n
	return true
}

func (p *ipcPool) give(u ipcUse) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.used.shm -= u.shm
	p.used.segs -= u.segs
	p.used.sems -= u.sems
	p.used.sets -= u.sets
	p.used.queue -= u.queue
	p.used.msg -= u.msg
}

// ucKey is a user of a user namespace, as Linux's struct ucounts: what
// SHM_LOCK charges.
type ucKey struct {
	ns  *userNs
	uid uint32
}

// shmLocks counts the locked segment pages charged to each user, and to the
// creator of each user namespace above that user's, as Linux's
// UCOUNT_RLIMIT_MEMLOCK counts (user_shm_lock).
type shmLocks struct {
	mu sync.Mutex
	n  map[ucKey]uint64
}

// charge charges pages to u if it stays within limit pages, and within each
// user namespace's memlock at the level above it, unless the caller holds
// CAP_IPC_LOCK in the initial user namespace (any).
func (l *shmLocks) charge(u ucKey, pages, limit uint64, any bool) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !any {
		if l.n[u]+pages > limit {
			return false
		}
		for ns := u.ns; ns != nil; ns = ns.parent {
			if l.n[ucKey{ns.parent, ns.owner}]+pages > ns.memlock {
				return false
			}
		}
	}
	if l.n == nil {
		l.n = map[ucKey]uint64{}
	}
	l.n[u] += pages
	for ns := u.ns; ns != nil; ns = ns.parent {
		l.n[ucKey{ns.parent, ns.owner}] += pages
	}
	return true
}

func (l *shmLocks) uncharge(u ucKey, pages uint64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.take(u, pages)
	for ns := u.ns; ns != nil; ns = ns.parent {
		l.take(ucKey{ns.parent, ns.owner}, pages)
	}
}

func (l *shmLocks) take(u ucKey, pages uint64) {
	if l.n[u] -= pages; l.n[u] == 0 {
		delete(l.n, u)
	}
}

// rlimPages is an RLIMIT_MEMLOCK of b bytes in pages of page bytes.
func rlimPages(b, page uint64) uint64 {
	if b == rlimInf {
		return b
	}
	return b / page
}

func init() {
	syscalls[lxShmget] = func(g *dguest, a [6]uint64) int64 { return g.ipc().shmget(g, int32(a[0]), a[1], int64(a[2])) }
	syscalls[lcShmat] = func(g *dguest, a [6]uint64) int64 { return g.ipc().shmat(g, int(int32(a[0])), int64(a[1])) }
	syscalls[lcShmAttached] = func(g *dguest, a [6]uint64) int64 { return g.ipc().attached(g, int(int32(a[0]))) }
	syscalls[lcShmGone] = func(g *dguest, a [6]uint64) int64 { return shmGone(g, a[0]) }
	syscalls[lxShmctl] = func(g *dguest, a [6]uint64) int64 { return g.ipc().shmctl(g, int(int32(a[0])), int64(a[1]), a[2]) }
	syscalls[lxSemget] = func(g *dguest, a [6]uint64) int64 {
		return g.ipc().semget(g, int32(a[0]), int64(int32(a[1])), int64(a[2]))
	}
	syscalls[lxSemop] = func(g *dguest, a [6]uint64) int64 { return g.ipc().semop(g, int(int32(a[0])), a[1], a[2], 0) }
	syscalls[lxSemtimedop] = func(g *dguest, a [6]uint64) int64 { return g.ipc().semop(g, int(int32(a[0])), a[1], a[2], a[3]) }
	syscalls[lxSemctl] = func(g *dguest, a [6]uint64) int64 {
		return g.ipc().semctl(g, int(int32(a[0])), int(int32(a[1])), int64(a[2]), a[3])
	}
	syscalls[lxMsgget] = func(g *dguest, a [6]uint64) int64 { return g.ipc().msgget(g, int32(a[0]), int64(a[1])) }
	syscalls[lxMsgsnd] = func(g *dguest, a [6]uint64) int64 {
		return g.ipc().msgsnd(g, int(int32(a[0])), a[1], int64(a[2]), int64(a[3]))
	}
	syscalls[lxMsgrcv] = func(g *dguest, a [6]uint64) int64 {
		return g.ipc().msgrcv(g, int(int32(a[0])), a[1], int64(a[2]), int64(a[3]), int64(a[4]))
	}
	syscalls[lxMsgctl] = func(g *dguest, a [6]uint64) int64 { return g.ipc().msgctl(g, int(int32(a[0])), int64(a[1]), a[2]) }
}

// ---- namespace ----------------------------------------------------------------

type ipcKind int

const (
	kShm ipcKind = iota
	kSem
	kMsg
)

type ipcNS struct {
	mu   sync.Mutex
	cond *sync.Cond // a semaphore or queue changed
	shm  map[int]*shmSeg
	sem  map[int]*semSet
	msg  map[int]*msgQueue
	keys [3]map[int32]int
	next [3]int
	// shmTot counts the bytes of every segment's pages, semUsed every
	// semaphore and msgBytes every queued message's charge, here; the run's
	// pool counts them in all namespaces.
	shmTot   uint64
	semUsed  int
	msgBytes uint64
	lim      ipcTunables
	// undo holds every process with SEM_UNDO adjustments here, which SETVAL
	// and SETALL clear.
	undo map[*memProc]bool
	dead bool // freed: its last holder let go, or the run ended

	fs    *dfs
	id    int     // 0 is the run's; a CLONE_NEWIPC one's namespace id
	owner *userNs // the user namespace it was made in, whose capabilities its checks need; nil is the initial one
	refs  atomic.Int64
}

// An IPC namespace lives while something holds it, as Linux's ipc_namespace
// count: an nsproxy in it, an open or bound namespace file of it, or a
// segment attached there. With its last holder it frees every segment, set
// and queue it has (free_ipc_ns). The run's own lives until the run ends.

func (fs *dfs) newIPCNS(id int, owner *userNs) *ipcNS {
	ns := &ipcNS{shm: map[int]*shmSeg{}, sem: map[int]*semSet{}, msg: map[int]*msgQueue{}, undo: map[*memProc]bool{},
		lim: fs.ipcDefaults(), fs: fs, id: id, owner: owner}
	for i := range ns.keys {
		ns.keys[i] = map[int32]int{}
	}
	ns.cond = sync.NewCond(&ns.mu)
	fs.ipcMu.Lock()
	if fs.ipcAll == nil {
		fs.ipcAll = map[*ipcNS]bool{}
	}
	fs.ipcAll[ns] = true
	fs.ipcMu.Unlock()
	return ns
}

// rootIPC is the run's IPC namespace, the initial user namespace's.
func (fs *dfs) rootIPC() *ipcNS {
	fs.ipcOnce.Do(func() { fs.ipcRoot = fs.newIPCNS(0, nil) })
	return fs.ipcRoot
}

// newChildIPC is a fresh IPC namespace made in user namespace owner, for
// clone or unshare CLONE_NEWIPC; the caller holds fs.mu.
func (fs *dfs) newChildIPC(owner *userNs) *ipcNS {
	ns := fs.newIPCNS(fs.nextNsID, owner)
	fs.nextNsID++
	return ns
}

func (ns *ipcNS) get() {
	if ns.id != 0 {
		ns.refs.Add(1)
	}
}

// getLive takes a hold on ns if something still holds it: a namespace a walk
// found may have ended since.
func (ns *ipcNS) getLive() bool {
	if ns.id == 0 {
		return true
	}
	for {
		n := ns.refs.Load()
		if n <= 0 {
			return false
		}
		if ns.refs.CompareAndSwap(n, n+1) {
			return true
		}
	}
}

// drop lets go of a hold, reporting whether it was the last, after which
// the caller frees ns.
func (ns *ipcNS) drop() bool {
	return ns.id != 0 && ns.refs.Add(-1) == 0
}

func (ns *ipcNS) put() {
	if ns.drop() {
		ns.free()
	}
}

// free destroys every object in ns, as its last holder goes or the run ends.
// A segment is no longer attached anywhere: an attachment holds ns.
func (ns *ipcNS) free() {
	ns.fs.ipcMu.Lock()
	delete(ns.fs.ipcAll, ns)
	ns.fs.ipcMu.Unlock()
	ns.mu.Lock()
	defer ns.mu.Unlock()
	if ns.dead {
		return
	}
	ns.dead = true
	ns.give(ipcUse{shm: ns.shmTot, segs: len(ns.shm), sems: ns.semUsed, sets: len(ns.sem), queue: len(ns.msg), msg: ns.msgBytes})
	for id, s := range ns.shm {
		delete(ns.shm, id)
		s.unlockMem(ns.fs)
		s.disown()
		s.d.unref()
	}
	for _, s := range ns.sem {
		s.removed = true
	}
	for _, q := range ns.msg {
		q.removed = true
	}
	clear(ns.sem)
	clear(ns.msg)
	for k := range ns.keys {
		clear(ns.keys[k])
	}
	ns.shmTot, ns.semUsed, ns.msgBytes = 0, 0, 0
	for m := range ns.undo {
		m.mu.Lock()
		for k := range m.semadj {
			if k.ns == ns {
				delete(m.semadj, k)
			}
		}
		m.mu.Unlock()
	}
	clear(ns.undo)
	ns.cond.Broadcast()
}

// ipc is the IPC namespace g is in.
func (g *dguest) ipc() *ipcNS {
	if n := g.nsp.Load(); n != nil {
		return n.ipc
	}
	return g.dfs.rootIPC()
}

// ipcNsHold is an open or bound namespace file's hold on the IPC namespace
// it names.
type ipcNsHold struct{ ns *ipcNS }

// hold makes h a hold on ns, if ns is still live.
func (h *ipcNsHold) hold(ns *ipcNS) bool {
	if !ns.getLive() {
		return false
	}
	h.release()
	h.ns = ns
	return true
}

func (h *ipcNsHold) release() {
	if ns := h.ns; ns != nil {
		h.ns = nil
		ns.put()
	}
}

// dropIPC releases a finished Run's namespaces and their segments.
func dropIPC(fs *dfs) {
	fs.ipcMu.Lock()
	all := make([]*ipcNS, 0, len(fs.ipcAll))
	for ns := range fs.ipcAll {
		all = append(all, ns)
	}
	fs.ipcMu.Unlock()
	for _, ns := range all {
		ns.free()
	}
}

// lookupKey finds key's object of kind k for a get call: its id, -1 to create
// one, or an error.
func (ns *ipcNS) lookupKey(k ipcKind, key int32, flg int64) (int, lxErrno) {
	if key == 0 { // IPC_PRIVATE
		return -1, 0
	}
	id, ok := ns.keys[k][key]
	if !ok {
		if flg&ipcCreat == 0 {
			return 0, lxENOENT
		}
		return -1, 0
	}
	if flg&ipcCreat != 0 && flg&ipcExcl != 0 {
		return 0, lxEEXIST
	}
	return id, 0
}

func (ns *ipcNS) newID(k ipcKind, key int32) int {
	id := ns.next[k]
	ns.next[k]++
	if key != 0 {
		ns.keys[k][key] = id
	}
	return id
}

// wait blocks on cond (ns.mu held) until it is signalled or deadline (zero:
// none) passes, which the caller checks. It reports false on teardown or a
// signal (semop, msgsnd and msgrcv then fail with EINTR, never restarted).
func (ns *ipcNS) wait(g *dguest, deadline time.Time) bool {
	if !deadline.IsZero() {
		t := time.AfterFunc(max(time.Until(deadline), 0), ns.cond.Broadcast)
		defer t.Stop()
	}
	return g.condWaitIntr(ns.cond)
}

// ipcPerm is an object's struct kern_ipc_perm: its owner's and creator's
// ids are kernel ids.
type ipcPerm struct {
	key                  int32
	uid, gid, cuid, cgid uint32
	mode                 uint32
	seq                  uint16
}

// ipcCaller is what System V IPC checks and shows of the calling process:
// its kernel ids, the capabilities it holds over the IPC namespace's owning
// user namespace (CAP_SYS_RESOURCE, and CAP_IPC_LOCK past RLIMIT_MEMLOCK,
// over the initial one, as capable()), a copy of its own user namespace,
// whose maps are written once, its pid and pid namespace, and whom SHM_LOCK
// charges (its real uid in its user namespace) up to its RLIMIT_MEMLOCK.
type ipcCaller struct {
	euid, egid, fsgid                     uint32
	groups                                []uint32
	ns                                    *userNs
	owner, admin, lock, lockAny, resource bool
	pid                                   taskPid
	pidns                                 *pidns
	user                                  ucKey
	memlock                               uint64
}

func (g *dguest) ipcCaller(ns *ipcNS) *ipcCaller {
	g.dfs.mu.Lock()
	defer g.dfs.mu.Unlock()
	c := &g.ps.cred
	r := &ipcCaller{euid: c.euid, egid: c.egid, fsgid: c.fsgid, groups: slices.Clone(c.groups),
		owner: c.nsCapable(ns.owner, capIpcOwner), admin: c.nsCapable(ns.owner, capSysAdmin),
		lock: c.nsCapable(ns.owner, capIpcLock), lockAny: c.nsCapable(nil, capIpcLock), resource: c.nsCapable(nil, capSysResource),
		pid: g.taskPidLocked(g.tgid), pidns: g.ps.ns, user: ucKey{c.userns, c.ruid}, memlock: g.ps.rlim[8].cur}
	if c.userns != nil {
		u := *c.userns
		r.ns = &u
	}
	return r
}

// newPerm is a new object's permissions, owned and created by c (ipc_addid).
func (c *ipcCaller) newPerm(key int32, flg int64) ipcPerm {
	return ipcPerm{key: key, uid: c.euid, gid: c.egid, cuid: c.euid, cgid: c.egid, mode: uint32(flg & 0o777)}
}

// may is whether c may access p for the access bits of flg, in any of its
// three classes (Linux's ipcperms; EACCES if not).
func (c *ipcCaller) may(p *ipcPerm, flg int64) bool {
	want := uint32(flg>>6|flg>>3|flg) & 7
	bits := p.mode
	switch {
	case c.euid == p.cuid || c.euid == p.uid:
		bits >>= 6
	case c.inGroup(p.cgid) || c.inGroup(p.gid):
		bits >>= 3
	}
	return want&^bits == 0 || c.owner
}

func (c *ipcCaller) inGroup(gid uint32) bool { return gid == c.fsgid || slices.Contains(c.groups, gid) }

// owns is whether c may change or remove p: its owner, its creator, or
// CAP_SYS_ADMIN (ipcctl_obtain_check; EPERM if not).
func (c *ipcCaller) owns(p *ipcPerm) bool { return c.euid == p.cuid || c.euid == p.uid || c.admin }

// put writes p as struct ipc64_perm (key, uid, gid, cuid, cgid, mode, seq,
// then padding to 48 bytes), its ids as c's user namespace shows them.
func (p ipcPerm) put(b []byte, c *ipcCaller) {
	put32(b[0:], uint32(p.key))
	put32(b[4:], c.ns.shown(p.uid, false))
	put32(b[8:], c.ns.shown(p.gid, true))
	put32(b[12:], c.ns.shown(p.cuid, false))
	put32(b[16:], c.ns.shown(p.cgid, true))
	put32(b[20:], p.mode)
	binary.LittleEndian.PutUint16(b[24:], p.seq)
}

// setPerm applies IPC_SET's uid, gid and mode from the struct ipc64_perm at
// the start of b, its ids named in c's user namespace (ipc_update_perm).
func (c *ipcCaller) setPerm(p *ipcPerm, b []byte) lxErrno {
	uid, ok := c.ns.kid(le32(b[4:]), false)
	gid, gok := c.ns.kid(le32(b[8:]), true)
	if !ok || !gok || uid == noID || gid == noID {
		return lxEINVAL
	}
	p.uid, p.gid = uid, gid
	p.mode = p.mode&^0o777 | le32(b[20:])&0o777
	return 0
}

// ctlSet is IPC_SET of p from the guest *_ds at addr, n bytes of it read
// into the returned buffer: its caller must own p, and pass check, which
// sees the buffer.
func (g *dguest) ctlSet(c *ipcCaller, p *ipcPerm, addr uint64, n int, check func([]byte) lxErrno) ([]byte, lxErrno) {
	b, err := g.readMem(addr, n)
	if err != nil {
		return nil, lxEFAULT
	}
	if !c.owns(p) {
		return nil, lxEPERM
	}
	if check != nil {
		if e := check(b); e != 0 {
			return nil, e
		}
	}
	return b, c.setPerm(p, b)
}

func now() int64 { return time.Now().Unix() }

// ---- shared memory --------------------------------------------------------------

type shmSeg struct {
	perm    ipcPerm
	id      int
	size    uint64
	charge  uint64 // its pages in its creator's page size, in bytes
	d       *dfile
	creator *dguest // the task that made it, until that task exits or leaves the namespace
	atime   int64
	dtime   int64
	ctime   int64
	cpid    taskPid
	lpid    taskPid
	nattch  int
	removed bool
	lockBy  ucKey  // whom SHM_LOCK charged, while SHM_LOCKED
	locked  uint64 // the pages it charged
}

// shmAttach is one process's attachment, for shmdt and fork/exit accounting.
// It holds the namespace the segment is in, as Linux's shm_file_data does,
// so the segment stays though the process leaves that namespace.
type shmAttach struct {
	id  int
	seg *shmSeg
	ns  *ipcNS
}

// attach records one more attachment of segment id; ns.mu is held.
func (ns *ipcNS) attach(id int, s *shmSeg, pid taskPid) *shmAttach {
	s.nattch++
	s.atime = now()
	s.lpid = pid
	ns.get()
	return &shmAttach{id: id, seg: s, ns: ns}
}

func (ns *ipcNS) shmget(g *dguest, key int32, size uint64, flg int64) int64 {
	c := g.ipcCaller(ns)
	ns.mu.Lock()
	defer ns.mu.Unlock()
	id, e := ns.lookupKey(kShm, key, flg)
	if e != 0 {
		return sErr(e)
	}
	if id >= 0 {
		if size > ns.shm[id].size {
			return sErr(lxEINVAL)
		}
		if !c.may(&ns.shm[id].perm, flg) {
			return sErr(lxEACCES)
		}
		return int64(id)
	}
	page := uint64(g.guestPageSize())
	if size < 1 || size > ns.lim.shmMax {
		return sErr(lxEINVAL)
	}
	if size > math.MaxUint64-page {
		return sErr(lxENOSPC)
	}
	charge := shmPages(size, page) * page
	if ns.shmTot+charge < ns.shmTot || ns.shmTot+charge > ns.lim.shmAllBytes() || len(ns.shm) >= min(ns.lim.shmMni, ipcMni) {
		return sErr(lxENOSPC)
	}
	use := ipcUse{shm: charge, segs: 1}
	if !ns.take(use) {
		return sErr(lxENOSPC)
	}
	f, err := os.CreateTemp(g.dfs.tmpDir, "lc-shm-")
	if err != nil {
		ns.give(use)
		return sErr(lxENOSPC)
	}
	os.Remove(f.Name())
	if err := f.Truncate(int64(pageUp(size))); err != nil {
		f.Close()
		ns.give(use)
		return sErr(lxENOSPC)
	}
	d := &dfile{f: f, gp: "SYSV", stub: -1, ops: shmOps{}}
	d.refs.Add(1)
	id = ns.newID(kShm, key)
	ns.shmTot += charge
	s := &shmSeg{perm: c.newPerm(key, flg), id: id, size: size, charge: charge, d: d, ctime: now(), cpid: c.pid, creator: g}
	ns.shm[id] = s
	g.shmMu.Lock()
	if g.shmMade == nil {
		g.shmMade = map[*shmSeg]*ipcNS{}
	}
	g.shmMade[s] = ns
	g.shmMu.Unlock()
	return int64(id)
}

// shmOps is a segment's file (Linux's shm_file): in no fd table, it lends its
// backing to shmat.
type shmOps struct{ hostStreamOps }

func (shmOps) mapObject(d *dfile, _ bool, fn func(int, io.ReaderAt) error) (bool, error) {
	return true, fn(hostFd(d.f), nil)
}

func pageUp(n uint64) uint64 { return (n + darwinPage - 1) &^ (darwinPage - 1) }

// shmat and shmdt are served in the stub (stub/macos/mem.zig), which maps a
// segment's file like any shared file mapping. It asks here for the file
// (lcShmat), reports the mapping made (lcShmAttached), and reports an
// attachment once none of it is mapped any more (lcShmGone), whether by
// shmdt, munmap or a mapping over it.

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
	// a stub fd (a /proc-fd pairing) on Linux and macOS, a duplicated section
	// handle on Windows. pages counts the stub's own page size.
	tok, pages, e := g.shmBack(s.d, s.size)
	if e != 0 {
		return sErr(e)
	}
	return tok | int64(pages)<<32
}

// shmatAccess is the access shmat with flags flg asks of a segment.
func shmatAccess(flg int64) int64 {
	m := int64(ipcRead)
	if flg&shmRdonly == 0 {
		m |= ipcWrite
	}
	if flg&shmExec != 0 {
		m |= ipcExec
	}
	return m
}

// shmCookies names attachments, unique across processes so a forked child's
// copies keep their parent's names.
var shmCookies atomic.Uint64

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

func shmGone(g *dguest, c uint64) int64 {
	g.mp.mu.Lock()
	at := g.mp.shm[c]
	delete(g.mp.shm, c)
	g.mp.mu.Unlock()
	if at != nil {
		at.detach(g.taskPid(g.tgid))
	}
	return 0
}

// detach drops the attachment, destroying its segment if it was removed and
// this was the last, and lets go of its namespace.
func (at *shmAttach) detach(pid taskPid) {
	ns, s := at.ns, at.seg
	ns.mu.Lock()
	s.nattch--
	s.dtime = now()
	s.lpid = pid
	if s.nattch == 0 && (s.removed || ns.lim.rmidForced != 0) {
		ns.removeShm(at.id, s)
	}
	ns.mu.Unlock()
	ns.put()
}

// removeShm destroys segment id with its key; ns.mu is held.
func (ns *ipcNS) removeShm(id int, s *shmSeg) {
	if ns.keys[kShm][s.perm.key] == id {
		delete(ns.keys[kShm], s.perm.key)
	}
	ns.destroyShm(id, s)
}

func (ns *ipcNS) destroyShm(id int, s *shmSeg) {
	if ns.shm[id] == s {
		delete(ns.shm, id)
		ns.shmTot -= s.charge
		ns.give(ipcUse{shm: s.charge, segs: 1})
		s.unlockMem(ns.fs)
		s.disown()
		s.d.unref()
	}
}

// unlockMem undoes SHM_LOCK's charge, if s is locked.
func (s *shmSeg) unlockMem(fs *dfs) {
	if s.perm.mode&shmLocked != 0 {
		s.perm.mode &^= shmLocked
		fs.memLock.uncharge(s.lockBy, s.locked)
	}
}

// disown takes s off its creator's list; its namespace's mu is held.
func (s *shmSeg) disown() {
	if g := s.creator; g != nil {
		s.creator = nil
		g.shmMu.Lock()
		delete(g.shmMade, s)
		g.shmMu.Unlock()
	}
}

// exitShm leaves the segments g created orphaned, destroying those attached
// nowhere in a namespace with shm_rmid_forced set, as g exits or leaves its
// IPC namespace (exit_shm).
func (g *dguest) exitShm() {
	g.shmMu.Lock()
	made := g.shmMade
	g.shmMade = nil
	g.shmMu.Unlock()
	for s, ns := range made {
		ns.mu.Lock()
		if s.creator == g {
			s.creator = nil
			if ns.lim.rmidForced != 0 && s.nattch == 0 {
				ns.removeShm(s.id, s)
			}
		}
		ns.mu.Unlock()
	}
}

// destroyOrphans destroys every segment attached nowhere whose creator has
// gone, as setting shm_rmid_forced does (shm_destroy_orphaned); ns.mu is
// held.
func (ns *ipcNS) destroyOrphans() {
	for id, s := range ns.shm {
		if s.creator == nil && s.nattch == 0 {
			ns.removeShm(id, s)
		}
	}
}

func (ns *ipcNS) shmctl(g *dguest, id int, cmd int64, buf uint64) int64 {
	cmd &^= ipc64
	c := g.ipcCaller(ns)
	ns.mu.Lock()
	defer ns.mu.Unlock()
	page := uint64(g.guestPageSize())
	switch cmd {
	case ipcInfo:
		var b [72]byte // struct shminfo64
		put64(b[0:], ns.lim.shmMax)
		put64(b[8:], 1)
		put64(b[16:], uint64(ns.lim.shmMni))
		put64(b[24:], shmMni)
		put64(b[32:], ns.lim.shmAllIn(page))
		return ns.out(g, buf, b[:], ns.maxIndex(kShm))
	case shmInfo:
		var b [48]byte // struct shm_info
		put32(b[0:], uint32(len(ns.shm)))
		put64(b[8:], shmPages(ns.shmTot, page))
		put64(b[16:], shmPages(ns.shmTot, page))
		return ns.out(g, buf, b[:], ns.maxIndex(kShm))
	}
	s := ns.shm[id]
	if s == nil {
		return sErr(lxEINVAL)
	}
	switch cmd {
	case ipcStat, shmStat, shmStatAny:
		if cmd != shmStatAny && !c.may(&s.perm, ipcRead) {
			return sErr(lxEACCES)
		}
		var b [112]byte // struct shmid64_ds
		s.perm.put(b[:], c)
		put64(b[48:], s.size)
		put64(b[56:], uint64(s.atime))
		put64(b[64:], uint64(s.dtime))
		put64(b[72:], uint64(s.ctime))
		put32(b[80:], uint32(s.cpid.in(c.pidns)))
		put32(b[84:], uint32(s.lpid.in(c.pidns)))
		put64(b[88:], uint64(s.nattch))
		ret := int64(0)
		if cmd != ipcStat {
			ret = int64(id)
		}
		return ns.out(g, buf, b[:], ret)
	case ipcSet:
		if _, e := g.ctlSet(c, &s.perm, buf, 48, nil); e != 0 {
			return sErr(e)
		}
		s.ctime = now()
		return 0
	case ipcRmid:
		if !c.owns(&s.perm) {
			return sErr(lxEPERM)
		}
		if !s.removed {
			s.removed = true
			s.perm.mode |= shmDest
			if ns.keys[kShm][s.perm.key] == id {
				delete(ns.keys[kShm], s.perm.key)
			}
			s.perm.key = 0
			if s.nattch == 0 {
				ns.destroyShm(id, s)
			}
		}
		return 0
	case shmLock, shmUnlock:
		if !c.lock {
			if c.euid != s.perm.uid && c.euid != s.perm.cuid {
				return sErr(lxEPERM)
			}
			if cmd == shmLock && c.memlock == 0 {
				return sErr(lxEPERM)
			}
		}
		if cmd == shmUnlock {
			s.unlockMem(ns.fs)
			return 0
		}
		if s.perm.mode&shmLocked == 0 {
			pages := shmPages(s.size, page)
			if !ns.fs.memLock.charge(c.user, pages, rlimPages(c.memlock, page), c.lockAny) {
				return sErr(lxENOMEM)
			}
			s.perm.mode |= shmLocked
			s.lockBy, s.locked = c.user, pages
		}
		return 0
	}
	return sErr(lxEINVAL)
}

// out writes a *_ds/info result to the guest and returns ret.
func (ns *ipcNS) out(g *dguest, addr uint64, b []byte, ret int64) int64 {
	if err := g.writeMem(addr, b); err != nil {
		return sErr(lxEFAULT)
	}
	return ret
}

func (ns *ipcNS) maxIndex(k ipcKind) int64 {
	m := int64(0)
	var ids []int
	switch k {
	case kShm:
		for id := range ns.shm {
			ids = append(ids, id)
		}
	case kSem:
		for id := range ns.sem {
			ids = append(ids, id)
		}
	case kMsg:
		for id := range ns.msg {
			ids = append(ids, id)
		}
	}
	for _, id := range ids {
		m = max(m, int64(id))
	}
	return m
}

// forkShm gives a forked child its parent's attachments (the mappings are
// inherited with the address space).
func (m *memProc) forkShm(c *memProc, g *dguest) {
	m.mu.Lock()
	ats := make(map[uint64]*shmAttach, len(m.shm))
	for a, at := range m.shm {
		ats[a] = &shmAttach{id: at.id, seg: at.seg, ns: at.ns}
	}
	m.mu.Unlock()
	if len(ats) == 0 {
		return
	}
	pid := g.taskPid(g.tgid)
	for _, at := range ats {
		at.ns.mu.Lock()
		at.seg.nattch++
		at.seg.atime = now()
		at.seg.lpid = pid
		at.ns.mu.Unlock()
		at.ns.get()
	}
	c.mu.Lock()
	c.shm = ats
	c.mu.Unlock()
}

// detachAll drops every attachment: at exit (the mappings die with the
// process) and at exec (the stub unmaps them as it resets).
func (m *memProc) detachAll(g *dguest) {
	m.mu.Lock()
	ats := m.shm
	m.shm = map[uint64]*shmAttach{}
	m.mu.Unlock()
	if len(ats) == 0 {
		return
	}
	pid := g.taskPid(g.tgid)
	for _, at := range ats {
		at.detach(pid)
	}
}

// ---- semaphores ---------------------------------------------------------------------

type semSet struct {
	perm    ipcPerm
	vals    []semVal
	otime   int64
	ctime   int64
	removed bool
}

type semVal struct {
	val  int
	pid  taskPid
	ncnt int
	zcnt int
}

func (ns *ipcNS) semget(g *dguest, key int32, nsems, flg int64) int64 {
	c := g.ipcCaller(ns)
	ns.mu.Lock()
	defer ns.mu.Unlock()
	if nsems < 0 || nsems > int64(ns.lim.sem[0]) {
		return sErr(lxEINVAL)
	}
	id, e := ns.lookupKey(kSem, key, flg)
	if e != 0 {
		return sErr(e)
	}
	if id >= 0 {
		if nsems > int64(len(ns.sem[id].vals)) {
			return sErr(lxEINVAL)
		}
		if !c.may(&ns.sem[id].perm, flg) {
			return sErr(lxEACCES)
		}
		return int64(id)
	}
	if nsems == 0 {
		return sErr(lxEINVAL)
	}
	if int64(ns.semUsed)+nsems > int64(ns.lim.sem[1]) || len(ns.sem) >= min(ns.lim.sem[3], ipcMni) ||
		!ns.take(ipcUse{sems: int(nsems), sets: 1}) {
		return sErr(lxENOSPC)
	}
	ns.semUsed += int(nsems)
	id = ns.newID(kSem, key)
	ns.sem[id] = &semSet{perm: c.newPerm(key, flg), vals: make([]semVal, nsems), ctime: now()}
	return int64(id)
}

type sembuf struct {
	num uint16
	op  int16
	flg int16
}

func (ns *ipcNS) semop(g *dguest, id int, sopsAddr, nsops, tsAddr uint64) int64 {
	if nsops == 0 {
		return sErr(lxEINVAL)
	}
	ns.mu.Lock()
	opm := ns.lim.sem[2]
	ns.mu.Unlock()
	if nsops > uint64(int64(opm)) {
		return sErr(lxE2BIG)
	}
	if nsops > semOpHost {
		return sErr(lxENOMEM)
	}
	raw, err := g.readMem(sopsAddr, int(nsops)*6)
	if err != nil {
		return sErr(lxEFAULT)
	}
	ops := make([]sembuf, nsops)
	for i := range ops {
		b := raw[i*6:]
		ops[i] = sembuf{binary.LittleEndian.Uint16(b), int16(binary.LittleEndian.Uint16(b[2:])), int16(binary.LittleEndian.Uint16(b[4:]))}
	}
	var deadline time.Time
	if tsAddr != 0 {
		ts, err := g.readMem(tsAddr, 16)
		if err != nil {
			return sErr(lxEFAULT)
		}
		sec, nsec := int64(le64(ts)), int64(le64(ts[8:]))
		if sec < 0 || nsec < 0 || nsec >= 1e9 {
			return sErr(lxEINVAL)
		}
		deadline = time.Now().Add(time.Duration(sec)*time.Second + time.Duration(nsec))
	}
	c := g.ipcCaller(ns)
	ns.mu.Lock()
	defer ns.mu.Unlock()
	s := ns.sem[id]
	if s == nil {
		return sErr(lxEINVAL)
	}
	access := int64(ipcRead)
	for _, o := range ops {
		if int(o.num) >= len(s.vals) {
			return sErr(lxEFBIG)
		}
		if o.op != 0 {
			access = ipcWrite
		}
	}
	if !c.may(&s.perm, access) {
		return sErr(lxEACCES)
	}
	for {
		if s.removed {
			return sErr(lxEIDRM)
		}
		blockOn, zero, e := s.try(ops)
		if e != 0 {
			return sErr(e)
		}
		if blockOn < 0 {
			for _, o := range ops {
				s.vals[o.num].pid = c.pid
				if o.flg&semUndo != 0 && o.op != 0 {
					g.mp.semAdjust(semKey{ns, id}, o.num, -int(o.op))
					ns.undo[g.mp] = true
				}
			}
			s.otime = now()
			ns.cond.Broadcast()
			return 0
		}
		if ops[blockOn].flg&ipcNowait != 0 || (!deadline.IsZero() && !time.Now().Before(deadline)) {
			return sErr(lxEAGAIN)
		}
		v := &s.vals[ops[blockOn].num]
		if zero {
			v.zcnt++
		} else {
			v.ncnt++
		}
		alive := ns.wait(g, deadline)
		if zero {
			v.zcnt--
		} else {
			v.ncnt--
		}
		if !alive {
			return sErr(lxEINTR)
		}
	}
}

// try applies ops atomically if all can proceed, else returns the index of
// the first that must wait (and whether it waits for zero).
func (s *semSet) try(ops []sembuf) (int, bool, lxErrno) {
	vals := make([]int, len(s.vals))
	for i, v := range s.vals {
		vals[i] = v.val
	}
	for i, o := range ops {
		switch {
		case o.op > 0:
			if vals[o.num]+int(o.op) > semVmx {
				return 0, false, lxERANGE
			}
			vals[o.num] += int(o.op)
		case o.op == 0:
			if vals[o.num] != 0 {
				return i, true, 0
			}
		default:
			if vals[o.num]+int(o.op) < 0 {
				return i, false, 0
			}
			vals[o.num] += int(o.op)
		}
	}
	for i := range s.vals {
		s.vals[i].val = vals[i]
	}
	return -1, false, 0
}

func (ns *ipcNS) semctl(g *dguest, id, num int, cmd int64, arg uint64) int64 {
	cmd &^= ipc64
	c := g.ipcCaller(ns)
	ns.mu.Lock()
	defer ns.mu.Unlock()
	if cmd == ipcInfo || cmd == semInfo {
		var b [40]byte // struct seminfo: ten ints
		t := ns.lim.sem
		info := []uint32{semMns, uint32(t[3]), uint32(t[1]), semMns, uint32(t[0]), uint32(t[2]), semOpm, 20, semVmx, semVmx}
		if cmd == semInfo {
			info[7], info[9] = uint32(len(ns.sem)), uint32(ns.semUsed)
		}
		for i, v := range info {
			put32(b[i*4:], v)
		}
		return ns.out(g, arg, b[:], ns.maxIndex(kSem))
	}
	s := ns.sem[id]
	if s == nil {
		return sErr(lxEINVAL)
	}
	val := func() (*semVal, lxErrno) {
		if num < 0 || num >= len(s.vals) {
			return nil, lxEINVAL
		}
		return &s.vals[num], 0
	}
	switch cmd {
	case ipcStat, semStat, semGetval, semGetpid, semGetncnt, semGetzcnt, semGetall:
		if !c.may(&s.perm, ipcRead) {
			return sErr(lxEACCES)
		}
	case semSetall:
		if !c.may(&s.perm, ipcWrite) {
			return sErr(lxEACCES)
		}
	case ipcRmid:
		if !c.owns(&s.perm) {
			return sErr(lxEPERM)
		}
	}
	switch cmd {
	case ipcStat, semStat, semStatAny:
		abi := g.abi()
		b := make([]byte, abi.semdsLen) // struct semid64_ds, its layout per architecture
		s.perm.put(b, c)
		put64(b[48:], uint64(s.otime))
		put64(b[abi.semdsCtime:], uint64(s.ctime))
		put64(b[abi.semdsNsems:], uint64(len(s.vals)))
		ret := int64(0)
		if cmd != ipcStat {
			ret = int64(id)
		}
		return ns.out(g, arg, b[:], ret)
	case ipcSet:
		if _, e := g.ctlSet(c, &s.perm, arg, 48, nil); e != 0 {
			return sErr(e)
		}
		s.ctime = now()
		return 0
	case ipcRmid:
		s.removed = true
		delete(ns.sem, id)
		ns.semUsed -= len(s.vals)
		ns.give(ipcUse{sems: len(s.vals), sets: 1})
		ns.clearUndo(id, -1)
		if ns.keys[kSem][s.perm.key] == id {
			delete(ns.keys[kSem], s.perm.key)
		}
		ns.cond.Broadcast()
		return 0
	case semGetval, semGetpid, semGetncnt, semGetzcnt:
		v, e := val()
		if e != 0 {
			return sErr(e)
		}
		switch cmd {
		case semGetval:
			return int64(v.val)
		case semGetpid:
			return int64(v.pid.in(c.pidns))
		case semGetncnt:
			return int64(v.ncnt)
		}
		return int64(v.zcnt)
	case semSetval:
		v, e := val()
		if e != 0 {
			return sErr(e)
		}
		x := int(int32(arg))
		if x < 0 || x > semVmx {
			return sErr(lxERANGE)
		}
		if !c.may(&s.perm, ipcWrite) {
			return sErr(lxEACCES)
		}
		v.val = x
		v.pid = c.pid
		ns.clearUndo(id, num)
		s.ctime = now()
		ns.cond.Broadcast()
		return 0
	case semGetall:
		b := make([]byte, 2*len(s.vals))
		for i, v := range s.vals {
			binary.LittleEndian.PutUint16(b[i*2:], uint16(v.val))
		}
		return ns.out(g, arg, b, 0)
	case semSetall:
		b, err := g.readMem(arg, 2*len(s.vals))
		if err != nil {
			return sErr(lxEFAULT)
		}
		for i := range s.vals {
			if binary.LittleEndian.Uint16(b[i*2:]) > semVmx {
				return sErr(lxERANGE)
			}
		}
		for i := range s.vals {
			s.vals[i].val = int(binary.LittleEndian.Uint16(b[i*2:]))
			s.vals[i].pid = c.pid
		}
		ns.clearUndo(id, -1)
		s.ctime = now()
		ns.cond.Broadcast()
		return 0
	}
	return sErr(lxEINVAL)
}

// semKey names a set for SEM_UNDO: a process's adjustments are applied in
// the namespace they were made in.
type semKey struct {
	ns *ipcNS
	id int
}

// clearUndo forgets SEM_UNDO adjustments for one semaphore (num) or the whole
// set (-1), as SETVAL, SETALL and IPC_RMID do on Linux. A process left with
// none here leaves ns.undo, since only a process with adjustments undoes them
// at exit. ns.mu is held.
func (ns *ipcNS) clearUndo(id, num int) {
	k := semKey{ns, id}
	for m := range ns.undo {
		m.mu.Lock()
		if adj := m.semadj[k]; adj != nil {
			if num >= 0 {
				delete(adj, uint16(num))
			}
			if num < 0 || len(adj) == 0 {
				delete(m.semadj, k)
			}
		}
		if !m.undoIn(ns) {
			delete(ns.undo, m)
		}
		m.mu.Unlock()
	}
}

// undoIn is whether m has adjustments in ns; m.mu is held.
func (m *memProc) undoIn(ns *ipcNS) bool {
	for k := range m.semadj {
		if k.ns == ns {
			return true
		}
	}
	return false
}

func (m *memProc) semAdjust(k semKey, num uint16, by int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.semadj[k] == nil {
		m.semadj[k] = map[uint16]int{}
	}
	m.semadj[k][num] += by
}

// undoSems applies a process's SEM_UNDO adjustments, each in its set's
// namespace, as it exits (exit_sem), or as it leaves its undo list behind
// by unsharing it or its IPC namespace.
func (m *memProc) undoSems(g *dguest) {
	m.mu.Lock()
	adj := m.semadj
	m.semadj = map[semKey]map[uint16]int{}
	m.mu.Unlock()
	if len(adj) == 0 {
		return
	}
	pid := g.taskPid(g.tgid)
	byNs := map[*ipcNS]map[int]map[uint16]int{}
	for k, nums := range adj {
		if byNs[k.ns] == nil {
			byNs[k.ns] = map[int]map[uint16]int{}
		}
		byNs[k.ns][k.id] = nums
	}
	for ns, sets := range byNs {
		ns.mu.Lock()
		delete(ns.undo, m)
		for id, nums := range sets {
			s := ns.sem[id]
			if s == nil {
				continue
			}
			for num, by := range nums {
				v := &s.vals[num]
				v.val = min(max(v.val+by, 0), semVmx)
				v.pid = pid
			}
		}
		ns.cond.Broadcast()
		ns.mu.Unlock()
	}
}

// leaveUndo is unshare or setns letting go of the calling task's undo list,
// as Linux's exit_sem: the list's last user applies it. Its process's
// threads share it, and so does a CLONE_VM child running in its parent's
// stub, so a task among others leaves it to them.
func (g *dguest) leaveUndo() {
	g.dfs.mu.Lock()
	alone := g.ps.threads <= 1 && !g.ps.leaderGone && !g.ps.shared
	g.dfs.mu.Unlock()
	if alone {
		g.mp.undoSems(g)
	}
}

// moveUndo hands m's SEM_UNDO adjustments to nm, under each namespace's
// lock in turn, so a SETVAL there clears them in one or the other.
func (m *memProc) moveUndo(nm *memProc) {
	m.mu.Lock()
	in := map[*ipcNS]bool{}
	for k := range m.semadj {
		in[k.ns] = true
	}
	m.mu.Unlock()
	for ns := range in {
		ns.mu.Lock()
		m.mu.Lock()
		nm.mu.Lock()
		for k, nums := range m.semadj {
			if k.ns == ns {
				nm.semadj[k] = nums
				delete(m.semadj, k)
			}
		}
		if nm.undoIn(ns) {
			ns.undo[nm] = true
		}
		nm.mu.Unlock()
		m.mu.Unlock()
		delete(ns.undo, m)
		ns.mu.Unlock()
	}
}

// ---- message queues ---------------------------------------------------------------------

type msgQueue struct {
	perm    ipcPerm
	msgs    []ipcMsg
	cbytes  uint64
	qbytes  uint64
	stime   int64
	rtime   int64
	ctime   int64
	lspid   taskPid
	lrpid   taskPid
	removed bool
}

type ipcMsg struct {
	typ  int64
	text []byte
}

func (ns *ipcNS) msgget(g *dguest, key int32, flg int64) int64 {
	c := g.ipcCaller(ns)
	ns.mu.Lock()
	defer ns.mu.Unlock()
	id, e := ns.lookupKey(kMsg, key, flg)
	if e != 0 {
		return sErr(e)
	}
	if id >= 0 {
		if !c.may(&ns.msg[id].perm, flg) {
			return sErr(lxEACCES)
		}
		return int64(id)
	}
	if len(ns.msg) >= min(ns.lim.msgMni, ipcMni) || !ns.take(ipcUse{queue: 1}) {
		return sErr(lxENOSPC)
	}
	id = ns.newID(kMsg, key)
	ns.msg[id] = &msgQueue{perm: c.newPerm(key, flg), qbytes: uint64(ns.lim.msgMnb), ctime: now()}
	return int64(id)
}

func (ns *ipcNS) msgsnd(g *dguest, id int, addr uint64, size, flg int64) int64 {
	ns.mu.Lock()
	most := ns.lim.msgMax
	ns.mu.Unlock()
	if size < 0 || size > int64(most) {
		return sErr(lxEINVAL)
	}
	if size+msgHdr > msgPool {
		return sErr(lxENOMEM)
	}
	b, err := g.readMem(addr, 8+int(size))
	if err != nil {
		return sErr(lxEFAULT)
	}
	m := ipcMsg{typ: int64(le64(b)), text: b[8:]}
	if m.typ < 1 {
		return sErr(lxEINVAL)
	}
	c := g.ipcCaller(ns)
	ns.mu.Lock()
	defer ns.mu.Unlock()
	q := ns.msg[id]
	if q == nil {
		return sErr(lxEINVAL)
	}
	for {
		if !c.may(&q.perm, ipcWrite) {
			return sErr(lxEACCES)
		}
		if q.removed {
			return sErr(lxEIDRM)
		}
		if q.cbytes+uint64(size) <= q.qbytes && uint64(len(q.msgs)) < q.qbytes {
			if !ns.take(ipcUse{msg: uint64(size) + msgHdr}) {
				return sErr(lxENOMEM)
			}
			q.msgs = append(q.msgs, m)
			q.cbytes += uint64(size)
			ns.msgBytes += uint64(size) + msgHdr
			q.stime = now()
			q.lspid = c.pid
			ns.cond.Broadcast()
			return 0
		}
		if flg&ipcNowait != 0 {
			return sErr(lxEAGAIN)
		}
		if !ns.wait(g, time.Time{}) {
			return sErr(lxEINTR)
		}
	}
}

func (ns *ipcNS) msgrcv(g *dguest, id int, addr uint64, size, typ, flg int64) int64 {
	if size < 0 {
		return sErr(lxEINVAL)
	}
	if flg&msgCopy != 0 {
		return sErr(lxENOSYS)
	}
	c := g.ipcCaller(ns)
	// A message sent while the receiver waits is handed to its thread, which
	// msg_lrpid then names (pipelined_send).
	waiter := c.pid
	if g.pid != g.tgid {
		waiter = g.taskPid(g.pid)
	}
	waited := false
	ns.mu.Lock()
	defer ns.mu.Unlock()
	q := ns.msg[id]
	if q == nil {
		return sErr(lxEINVAL)
	}
	for {
		if !c.may(&q.perm, ipcRead) {
			return sErr(lxEACCES)
		}
		if q.removed {
			return sErr(lxEIDRM)
		}
		if i := q.pick(typ, flg&msgExcept != 0); i >= 0 {
			m := q.msgs[i]
			text := m.text
			if int64(len(text)) > size {
				if flg&msgNoerror == 0 {
					return sErr(lxE2BIG)
				}
				text = text[:size]
			}
			out := make([]byte, 8+len(text))
			put64(out, uint64(m.typ))
			copy(out[8:], text)
			if err := g.writeMem(addr, out); err != nil {
				return sErr(lxEFAULT)
			}
			q.msgs = append(q.msgs[:i], q.msgs[i+1:]...)
			q.cbytes -= uint64(len(m.text))
			ns.msgBytes -= uint64(len(m.text)) + msgHdr
			ns.give(ipcUse{msg: uint64(len(m.text)) + msgHdr})
			q.rtime = now()
			q.lrpid = c.pid
			if waited {
				q.lrpid = waiter
			}
			ns.cond.Broadcast()
			return int64(len(text))
		}
		if flg&ipcNowait != 0 {
			return sErr(lxENOMSG)
		}
		if !ns.wait(g, time.Time{}) {
			return sErr(lxEINTR)
		}
		waited = true
	}
}

// pick returns the index of the message msgrcv takes for typ, or -1.
func (q *msgQueue) pick(typ int64, except bool) int {
	best := -1
	for i, m := range q.msgs {
		switch {
		case typ == 0:
			return i
		case typ > 0 && !except && m.typ == typ, typ > 0 && except && m.typ != typ:
			return i
		case typ < 0 && m.typ <= -typ && (best < 0 || m.typ < q.msgs[best].typ):
			best = i
		}
	}
	return best
}

func (ns *ipcNS) msgctl(g *dguest, id int, cmd int64, buf uint64) int64 {
	cmd &^= ipc64
	c := g.ipcCaller(ns)
	ns.mu.Lock()
	defer ns.mu.Unlock()
	if cmd == ipcInfo || cmd == msgInfo {
		var b [32]byte // struct msginfo
		info := []uint32{msgPool / 1024, msgMnb, uint32(ns.lim.msgMax), uint32(ns.lim.msgMnb), uint32(ns.lim.msgMni), msgSsz, msgMnb, 0}
		if cmd == msgInfo {
			var n, bytes int
			for _, q := range ns.msg {
				n += len(q.msgs)
				bytes += int(q.cbytes)
			}
			info[0], info[1], info[6] = uint32(len(ns.msg)), uint32(n), uint32(bytes)
		}
		for i, v := range info[:7] {
			put32(b[i*4:], v)
		}
		binary.LittleEndian.PutUint16(b[28:], 0xffff)
		return ns.out(g, buf, b[:], ns.maxIndex(kMsg))
	}
	q := ns.msg[id]
	if q == nil {
		return sErr(lxEINVAL)
	}
	switch cmd {
	case ipcStat, msgStat, msgStatAny:
		if cmd != msgStatAny && !c.may(&q.perm, ipcRead) {
			return sErr(lxEACCES)
		}
		var b [120]byte // struct msqid64_ds
		q.perm.put(b[:], c)
		put64(b[48:], uint64(q.stime))
		put64(b[56:], uint64(q.rtime))
		put64(b[64:], uint64(q.ctime))
		put64(b[72:], q.cbytes)
		put64(b[80:], uint64(len(q.msgs)))
		put64(b[88:], q.qbytes)
		put32(b[96:], uint32(q.lspid.in(c.pidns)))
		put32(b[100:], uint32(q.lrpid.in(c.pidns)))
		ret := int64(0)
		if cmd != ipcStat {
			ret = int64(id)
		}
		return ns.out(g, buf, b[:], ret)
	case ipcSet:
		b, e := g.ctlSet(c, &q.perm, buf, 96, func(b []byte) lxErrno {
			if le64(b[88:]) > uint64(ns.lim.msgMnb) && !c.resource {
				return lxEPERM
			}
			return 0
		})
		if e != 0 {
			return sErr(e)
		}
		q.qbytes = le64(b[88:])
		q.ctime = now()
		ns.cond.Broadcast()
		return 0
	case ipcRmid:
		if !c.owns(&q.perm) {
			return sErr(lxEPERM)
		}
		q.removed = true
		delete(ns.msg, id)
		ns.msgBytes -= q.cbytes + uint64(len(q.msgs))*msgHdr
		ns.give(ipcUse{queue: 1, msg: q.cbytes + uint64(len(q.msgs))*msgHdr})
		if ns.keys[kMsg][q.perm.key] == id {
			delete(ns.keys[kMsg], q.perm.key)
		}
		ns.cond.Broadcast()
		return 0
	}
	return sErr(lxEINVAL)
}

// ---- /proc/sys/kernel ---------------------------------------------------------------------

// ipcSysctls are /proc/sys/kernel's IPC files as g finds them: the limits of
// g's IPC namespace, read and set there by whoever later reads or writes the
// file, as Linux looks a sysctl's namespace up at the walk.
func (g *dguest) ipcSysctls() []pchild {
	ns := g.ipc()
	var kids []pchild
	for _, name := range []string{"shmmax", "shmall", "shmmni", "shm_rmid_forced", "sem", "msgmax", "msgmnb", "msgmni"} {
		kids = append(kids, pchild{name, &pnode{kind: pFile, perm: 0o644, write: true,
			attr: func() (uint32, uint32, uint32) {
				uid, gid := ns.root()
				return uid, gid, 0o644
			},
			mayOpen: func(o *dguest, write bool) lxErrno {
				if write && !ns.byRoot(o) {
					return lxEACCES
				}
				return 0
			},
			gen: func(r *dguest) []byte { return ns.sysctl(name, uint64(r.guestPageSize())) },
			put: func(w *dguest, _ *opener, b []byte) lxErrno {
				if !ns.byRoot(w) {
					return lxEPERM
				}
				return ns.setSysctl(name, uint64(w.guestPageSize()), string(b))
			}}})
	}
	return kids
}

// root is the kernel uid and gid of root in the user namespace owning ns,
// global root's where it maps none (ipc_set_ownership): its sysctls' owner.
func (ns *ipcNS) root() (uid, gid uint32) {
	ns.fs.mu.Lock()
	defer ns.fs.mu.Unlock()
	uid, _ = ns.owner.kid(0, false)
	gid, _ = ns.owner.kid(0, true)
	return uid, gid
}

// byRoot is whether g may write ns's sysctls: only their owner may, the
// files being mode 0644 and no capability overriding that (ipc_permissions).
func (ns *ipcNS) byRoot(g *dguest) bool {
	uid, _ := ns.root()
	g.dfs.mu.Lock()
	defer g.dfs.mu.Unlock()
	return g.ps.cred.euid == uid
}

func (ns *ipcNS) sysctl(name string, page uint64) []byte {
	ns.mu.Lock()
	defer ns.mu.Unlock()
	t := &ns.lim
	var s string
	switch name {
	case "shmmax":
		s = strconv.FormatUint(t.shmMax, 10)
	case "shmall":
		s = strconv.FormatUint(t.shmAllIn(page), 10)
	case "sem":
		s = fmt.Sprintf("%d\t%d\t%d\t%d", t.sem[0], t.sem[1], t.sem[2], t.sem[3])
	default:
		v, _, _ := t.ints(name)
		s = strconv.Itoa(*v[0])
	}
	return []byte(s + "\n")
}

// ints are the int sysctl name's values in t and the range each may take.
func (t *ipcTunables) ints(name string) (v []*int, lo, hi int64) {
	switch name {
	case "shmmni":
		return []*int{&t.shmMni}, 0, ipcMni
	case "shm_rmid_forced":
		return []*int{&t.rmidForced}, 0, 1
	case "msgmax":
		return []*int{&t.msgMax}, 0, math.MaxInt32
	case "msgmnb":
		return []*int{&t.msgMnb}, 0, math.MaxInt32
	case "msgmni":
		return []*int{&t.msgMni}, 0, ipcMni
	}
	return []*int{&t.sem[0], &t.sem[1], &t.sem[2], &t.sem[3]}, math.MinInt32, math.MaxInt32
}

// setSysctl takes a write of text to sysctl name, by a process of page-byte
// pages, as proc_doulongvec_minmax and proc_dointvec_minmax parse it: each
// value in turn, up to the first bad one (EINVAL).
func (ns *ipcNS) setSysctl(name string, page uint64, text string) lxErrno {
	f := strings.Fields(text)
	if len(f) == 0 {
		return lxEINVAL
	}
	ns.mu.Lock()
	defer ns.mu.Unlock()
	t := &ns.lim
	switch name {
	case "shmmax", "shmall":
		v, err := strconv.ParseUint(f[0], 10, 64)
		if err != nil {
			return lxEINVAL
		}
		if name == "shmmax" {
			t.shmMax = v
		} else {
			t.shmAll, t.shmUnit = v, page
		}
		return 0
	}
	vals, lo, hi := t.ints(name)
	semmni := t.sem[3]
	var e lxErrno
	for i, p := range vals[:min(len(f), len(vals))] {
		x, err := strconv.ParseInt(f[i], 10, 64)
		if err != nil || x < lo || x > hi {
			e = lxEINVAL
			break
		}
		*p = int(x)
	}
	if name == "sem" {
		// SEMMNI past IPCMNI is ERANGE, and any failure leaves SEMMNI as it
		// was (proc_ipc_sem_dointvec).
		if e == 0 && (t.sem[3] < 0 || t.sem[3] > ipcMni) {
			e = lxERANGE
		}
		if e != 0 {
			t.sem[3] = semmni
		}
	}
	if e == 0 && name == "shm_rmid_forced" && t.rmidForced != 0 {
		ns.destroyOrphans()
	}
	return e
}

// ---- /proc/sysvipc ---------------------------------------------------------------------

var sysvipcHeads = [...]string{
	"       key      shmid perms                  size  cpid  lpid nattch   uid   gid  cuid  cgid      atime      dtime      ctime                   rss                  swap\n",
	"       key      semid perms      nsems   uid   gid  cuid  cgid      otime      ctime\n",
	"       key      msqid perms      cbytes       qnum lspid lrpid   uid   gid  cuid  cgid      stime      rtime      ctime\n",
}

// sysvipcKids are /proc/sysvipc's files. Each shows the objects of the IPC
// namespace its opener was in, which the open file holds, their pids in the
// opener's pid namespace and their ids in the opener's user namespace
// (sysvipc_proc_open, sysvipc_*_proc_show).
func sysvipcKids() []pchild {
	var kids []pchild
	for k, name := range []string{"shm", "sem", "msg"} {
		kids = append(kids, pchild{name, &pnode{kind: pFile, perm: 0o444,
			open: func(g *dguest, d *dfile) func(*dguest) []byte {
				ns, pidns, users := g.ipc(), g.ps.ns, d.mem.by.ucred.userns
				d.ipcPin.hold(ns)
				return func(r *dguest) []byte { return ns.show(ipcKind(k), pidns, users, uint64(r.guestPageSize())) }
			}}})
	}
	return kids
}

// show is kind k's /proc/sysvipc file, as a reader in pid namespace pidns
// and user namespace users, of page-byte pages, sees it.
func (ns *ipcNS) show(k ipcKind, pidns *pidns, users *userNs, page uint64) []byte {
	var u *userNs
	if users != nil {
		ns.fs.mu.Lock()
		c := *users
		ns.fs.mu.Unlock()
		u = &c
	}
	ns.mu.Lock()
	defer ns.mu.Unlock()
	b := []byte(sysvipcHeads[k])
	ids := func(p *ipcPerm) string {
		return fmt.Sprintf("%5d %5d %5d %5d", u.shown(p.uid, false), u.shown(p.gid, true), u.shown(p.cuid, false), u.shown(p.cgid, true))
	}
	switch k {
	case kShm:
		for _, id := range slices.Sorted(maps.Keys(ns.shm)) {
			s := ns.shm[id]
			rss := min(shmResident(s.d.f), shmPages(s.size, page)*page)
			b = fmt.Appendf(b, "%10d %10d  %4o %21d %5d %5d  %5d %s %10d %10d %10d %21d %21d\n", s.perm.key, id, s.perm.mode, s.size,
				s.cpid.in(pidns), s.lpid.in(pidns), s.nattch, ids(&s.perm), s.atime, s.dtime, s.ctime, rss, 0)
		}
	case kSem:
		for _, id := range slices.Sorted(maps.Keys(ns.sem)) {
			s := ns.sem[id]
			b = fmt.Appendf(b, "%10d %10d  %4o %10d %s %10d %10d\n", s.perm.key, id, s.perm.mode, len(s.vals), ids(&s.perm), s.otime, s.ctime)
		}
	case kMsg:
		for _, id := range slices.Sorted(maps.Keys(ns.msg)) {
			q := ns.msg[id]
			b = fmt.Appendf(b, "%10d %10d  %4o  %10d %10d %5d %5d %s %10d %10d %10d\n", q.perm.key, id, q.perm.mode, q.cbytes, len(q.msgs),
				q.lspid.in(pidns), q.lrpid.in(pidns), ids(&q.perm), q.stime, q.rtime, q.ctime)
		}
	}
	return b
}

// shmResident is the bytes of a segment's backing file the host holds, as
// Linux counts a segment's resident pages.
func shmResident(f *os.File) uint64 {
	fi, err := hostfs.FileStat(f)
	if err != nil {
		return 0
	}
	st, ok := hostfs.StatOf(fi)
	if !ok {
		return 0
	}
	return uint64(st.Blocks()) * 512
}
