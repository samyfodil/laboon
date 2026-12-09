//go:build darwin || linux || windows

package sandbox

import (
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/samyfodil/laboon/core"
	"github.com/samyfodil/laboon/internal/namespace"
)

// POSIX message queues as Linux's ipc/mqueue.c has them. Each IPC namespace
// has one mqueue filesystem instance (mq_init_ns), with an anonymous device
// of its own: mq_open and mq_unlink act in the caller's namespace's, and
// every mount -t mqueue made in a namespace shows that namespace's, so a
// queue is the same object by either route. The instance outlives its
// namespace while something mounts it.

const (
	lxMqOpen         = 180
	lxMqUnlink       = 181
	lxMqTimedsend    = 182
	lxMqTimedreceive = 183
	lxMqNotify       = 184
	lxMqGetsetattr   = 185

	mqPrioMax        = 32768
	mqHardMsgMax     = 65536
	mqHardMsgsizeMax = 16 << 20
	mqMinMsgsizeMax  = 128
	mqDirentSize     = 20
	mqFilentSize     = 80
	mqTreeNode       = 48 // sizeof(struct posix_msg_tree_node)
	mqDefaultQueues  = 256
	mqDefaultMsg     = 10
	mqDefaultMsgsize = 8192
	mqPoolQueues     = 1 << 16 // the most queues every namespace of a run holds together

	siMesgq           = -3
	sigevThread       = 2
	mqNotifyCookieLen = 32
	mqNotifyWokenup   = 1
	mqNotifyRemoved   = 2
)

func init() {
	syscalls[lxMqOpen] = func(g *dguest, a [6]uint64) int64 { return g.mqOpen(a[0], int64(int32(a[1])), uint32(a[2]), a[3]) }
	syscalls[lxMqUnlink] = func(g *dguest, a [6]uint64) int64 { return g.mqUnlink(a[0]) }
	syscalls[lxMqTimedsend] = func(g *dguest, a [6]uint64) int64 { return g.mqSend(int64(int32(a[0])), a[1], a[2], a[3], a[4]) }
	syscalls[lxMqTimedreceive] = func(g *dguest, a [6]uint64) int64 { return g.mqReceive(int64(int32(a[0])), a[1], a[2], a[3], a[4]) }
	syscalls[lxMqNotify] = func(g *dguest, a [6]uint64) int64 { return g.mqNotify(int64(int32(a[0])), a[1]) }
	syscalls[lxMqGetsetattr] = func(g *dguest, a [6]uint64) int64 { return g.mqGetsetattr(int64(int32(a[0])), a[1], a[2]) }
}

// mqFS is an IPC namespace's mqueue filesystem instance: its root directory
// and its queues. Its lock guards them all.
type mqFS struct {
	mu   sync.Mutex
	cond *sync.Cond // a waiter was handed its message, or a deadline came
	ns   *ipcNS     // nil once the namespace is gone
	run  *dfs
	dev  uint64
	refs int // the namespace's hold and each mount's
	root *mqInode
	ents map[string]*mqInode
	live map[uint64]*mqInode // every queue not yet freed, by inode number
	ino  uint64
	n    int // the namespace's queues (mq_queues_count)
}

type mqInode struct {
	fs                  *mqFS
	ino                 uint64
	mode, uid, gid      uint32
	size                int64
	nlink               uint64
	atime, mtime, ctime int64
	q                   *mqQueue // nil for the root
}

type mqQueue struct {
	maxmsg, msgsize int64
	msgs            []*mqMsg // highest priority first, oldest first within one
	qsize           uint64
	opens           int
	charge          uint64 // the bytes charged to user's RLIMIT_MSGQUEUE
	user            ucKey
	senders, recvrs []*mqWait
	note            *mqNote
	wq              waitQueue
	gone            bool
}

type mqMsg struct {
	prio uint32
	b    []byte
}

// mqWait is a sender or receiver blocked on a queue, in arrival order: a
// receiver is handed a message straight from a sender, a sender's message
// goes in as a receive makes room, and either then returns.
type mqWait struct {
	msg   *mqMsg
	ready bool
}

// mqNote is a queue's notification registration: its process, as that
// process's pid and user namespaces show the sender, and what to do.
type mqNote struct {
	tgid   int
	pidns  *pidns
	userns *userNs
	execs  uint64
	how    int32
	signo  int
	value  uint64
	sock   *dfile
	cookie []byte
}

func newMqFS(ns *ipcNS, uid, gid uint32) *mqFS {
	m := &mqFS{ns: ns, run: ns.fs, dev: newAnonDev(), refs: 1, ents: map[string]*mqInode{}, live: map[uint64]*mqInode{}}
	m.cond = sync.NewCond(&m.mu)
	now := time.Now().UnixNano()
	m.root = &mqInode{fs: m, ino: m.nextIno(), mode: 0o1777, uid: uid, gid: gid, size: 2 * mqDirentSize, nlink: 2,
		atime: now, mtime: now, ctime: now}
	return m
}

func (m *mqFS) nextIno() uint64 {
	m.ino++
	return m.ino
}

// mqOf is the mqueue instance fsys is a mount of, nil for any other
// filesystem.
func mqOf(fsys core.FileSystem) *mqFS {
	for fsys != nil {
		if m, ok := fsys.(*mqFS); ok {
			return m
		}
		u, ok := fsys.(interface{ Unwrap() core.FileSystem })
		if !ok {
			return nil
		}
		fsys = u.Unwrap()
	}
	return nil
}

func (m *mqFS) fsType() uint64 { return mqueueMagic }

func (m *mqFS) StatFS(core.Node) (core.StatFS, error) {
	return core.StatFS{Bsize: 4096, Type: mqueueMagic}, nil
}

func (m *mqFS) Root() core.Node { return m.root }

func (m *mqFS) Lookup(dir core.Node, name string) (core.Node, error) {
	d, ok := dir.(*mqInode)
	if !ok || d.q != nil {
		return nil, core.ErrNotDir
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if n := m.ents[name]; n != nil {
		return n, nil
	}
	return nil, &fs.PathError{Op: "lookup", Path: name, Err: fs.ErrNotExist}
}

func (m *mqFS) ReadDir(dir core.Node) ([]core.Dirent, error) {
	if d, ok := dir.(*mqInode); !ok || d.q != nil {
		return nil, core.ErrNotDir
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]core.Dirent, 0, len(m.ents))
	for name, n := range m.ents {
		out = append(out, core.Dirent{Name: name, Kind: core.Reg, Ino: n.ino})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Ino < out[j].Ino })
	return out, nil
}

// Create is the guest's, which the sandbox makes with its credentials
// (dguest.create); a directory, a link or a special has no inode operation
// here.
func (m *mqFS) Create(core.Node, string, core.CreateSpec) (core.Node, error) {
	return nil, lxErr(lxEPERM)
}

func (m *mqFS) Link(core.Node, string, core.Node) (core.Node, error) { return nil, lxErr(lxEPERM) }

// Tmpfile fails as mqueue's directories have no ->tmpfile.
func (m *mqFS) Tmpfile(core.Node, core.CreateSpec) (core.Node, core.File, error) {
	return nil, nil, lxErr(lxEOPNOTSUPP)
}

func (m *mqFS) Rename(core.Node, string, core.Node, string) error { return lxErr(lxEPERM) }

// Remove is mqueue_unlink: the directory shrinks and the queue goes with its
// last open description.
func (m *mqFS) Remove(dir core.Node, name string, isDir bool) error {
	m.mu.Lock()
	n := m.ents[name]
	if n == nil {
		m.mu.Unlock()
		return &fs.PathError{Op: "unlink", Path: name, Err: fs.ErrNotExist}
	}
	if isDir {
		m.mu.Unlock()
		return core.ErrNotDir
	}
	act := m.unlinkLocked(name, n)
	m.mu.Unlock()
	act()
	return nil
}

func (m *mqFS) unlinkLocked(name string, n *mqInode) func() {
	delete(m.ents, name)
	now := time.Now().UnixNano()
	m.root.size -= mqDirentSize
	m.root.atime, m.root.mtime, m.root.ctime = now, now, now
	n.nlink = 0
	n.ctime = now
	if n.q.opens == 0 {
		return m.evictLocked(n)
	}
	return func() {}
}

// evictLocked frees queue n, unlinked and no longer open: its messages, its
// charge and its count in the namespace. The returned func finishes outside
// the lock.
func (m *mqFS) evictLocked(n *mqInode) func() {
	q := n.q
	if q.gone {
		return func() {}
	}
	q.gone = true
	delete(m.live, n.ino)
	var bytes uint64
	for _, msg := range q.msgs {
		bytes += uint64(len(msg.b)) + msgHdr
	}
	q.msgs, q.qsize = nil, 0
	if m.ns != nil {
		m.n--
	}
	note := q.note
	q.note = nil
	return func() {
		m.run.ipcPool.give(ipcUse{mqs: 1, msg: bytes})
		m.run.msgQueue.uncharge(q.user, q.charge)
		note.drop()
	}
}

// hold is a mount's hold on the instance.
func (m *mqFS) hold() func() {
	m.mu.Lock()
	m.refs++
	m.mu.Unlock()
	return m.release
}

// release lets go of a hold; with the last, the instance's queues go as
// each is no longer open (kill_litter_super).
func (m *mqFS) release() {
	m.mu.Lock()
	m.refs--
	var acts []func()
	if m.refs == 0 {
		for name, n := range m.ents {
			acts = append(acts, m.unlinkLocked(name, n))
		}
	}
	m.mu.Unlock()
	for _, a := range acts {
		a()
	}
}

// nsGone detaches the instance from its namespace, which is freed: a create
// in it now fails (EACCES), and the namespace's hold goes.
func (m *mqFS) nsGone() {
	m.mu.Lock()
	had := m.ns != nil
	m.ns = nil
	m.mu.Unlock()
	if had {
		m.release()
	}
}

func (n *mqInode) ID() core.NodeID { return core.NodeID{Dev: n.fs.dev, Ino: n.ino} }

func (n *mqInode) Kind() core.Kind {
	if n.q == nil {
		return core.Dir
	}
	return core.Reg
}

func (n *mqInode) Stat() (core.Attr, error) {
	n.fs.mu.Lock()
	defer n.fs.mu.Unlock()
	return n.attrLocked(), nil
}

func (n *mqInode) attrLocked() core.Attr {
	return core.Attr{Kind: n.Kind(), Mode: n.mode, Uid: n.uid, Gid: n.gid, Size: n.size, Nlink: n.nlink, Blksize: 4096,
		Atime: n.atime, Mtime: n.mtime, Ctime: n.ctime}
}

func (n *mqInode) SetAttr(u core.AttrUpdate) error {
	if u.Fcaps != nil {
		return core.ErrXattrUnsupported
	}
	n.fs.mu.Lock()
	defer n.fs.mu.Unlock()
	if u.Mode != nil {
		n.mode = *u.Mode & 0o7777
	}
	if u.Uid != nil {
		n.uid = *u.Uid
	}
	if u.Gid != nil {
		n.gid = *u.Gid
	}
	if u.Atime != nil {
		n.atime = *u.Atime
	}
	if u.Mtime != nil {
		n.mtime = *u.Mtime
	}
	n.ctime = time.Now().UnixNano()
	return nil
}

func (n *mqInode) Readlink() (string, error) { return "", lxErr(lxEINVAL) }

// Open is an open description of queue n.
func (n *mqInode) Open(flags int) (core.File, error) {
	if n.q == nil {
		return nil, core.ErrNoHostFile
	}
	m := n.fs
	m.mu.Lock()
	defer m.mu.Unlock()
	if n.q.gone {
		return nil, &fs.PathError{Op: "open", Path: "mqueue", Err: fs.ErrNotExist}
	}
	n.q.opens++
	if flags&os.O_TRUNC != 0 {
		n.size = 0
	}
	return &mqFile{n: n}, nil
}

// mqFile is an open queue: its bytes are its status line (mqueue_read_file,
// served by mqOps), it cannot be written, and its size is the inode's.
type mqFile struct {
	n    *mqInode
	once sync.Once
}

func (f *mqFile) ReadAt(p []byte, off int64) (int, error) { return 0, io.EOF }

func (f *mqFile) WriteAt([]byte, int64) (int, error) { return 0, lxErr(lxEINVAL) }

func (f *mqFile) Truncate(size int64) error {
	m := f.n.fs
	m.mu.Lock()
	defer m.mu.Unlock()
	f.n.size = size
	now := time.Now().UnixNano()
	f.n.mtime, f.n.ctime = now, now
	return nil
}

func (f *mqFile) SetAttr(u core.AttrUpdate) error { return f.n.SetAttr(u) }

func (f *mqFile) Stat() (core.Info, error) {
	m := f.n.fs
	m.mu.Lock()
	defer m.mu.Unlock()
	return core.FileInfo("mqueue", f.n.attrLocked(), f.n.ID()), nil
}

func (f *mqFile) Close() error {
	f.once.Do(func() {
		m := f.n.fs
		m.mu.Lock()
		f.n.q.opens--
		act := func() {}
		if f.n.q.opens == 0 && f.n.nlink == 0 {
			act = m.evictLocked(f.n)
		}
		m.mu.Unlock()
		act()
	})
	return nil
}

// mqInodeOf is the queue loc names, nil for any other file: found by its
// identity, whatever a read-only mount wraps it in.
func mqInodeOf(loc namespace.Loc) *mqInode {
	m := mqOf(loc.FS)
	if m == nil || loc.Node == nil {
		return nil
	}
	id := loc.Node.ID()
	if id.Dev != m.dev {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.live[id.Ino]
}

// ---- creating a queue ---------------------------------------------------------------

// mqCaller is what a queue's creation checks of the calling process.
type mqCaller struct {
	resource bool // CAP_SYS_RESOURCE in the initial user namespace
	user     ucKey
	rlimit   uint64
	fsuid    uint32
	fsgid    uint32
}

func (g *dguest) mqCaller() mqCaller {
	g.dfs.mu.Lock()
	defer g.dfs.mu.Unlock()
	c := g.cred
	return mqCaller{resource: c.nsCapable(nil, capSysResource), user: ucKey{c.userns, c.ruid}, rlimit: g.ps.rlim[rlimitMsgqueue].cur,
		fsuid: c.fsuid, fsgid: c.fsgid}
}

// create is mqueue_create_attr: queue name in the instance, of perm, with
// attr's limits or the namespace's defaults.
func (m *mqFS) create(c mqCaller, name string, perm uint32, attr *[2]int64) (*mqInode, lxErrno) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ns := m.ns
	if ns == nil {
		return nil, lxEACCES
	}
	if m.ents[name] != nil {
		return nil, lxEEXIST
	}
	ns.mu.Lock()
	lim := ns.lim
	ns.mu.Unlock()
	if m.n >= lim.mqQueuesMax && !c.resource {
		return nil, lxENOSPC
	}
	maxmsg, msgsize := int64(min(lim.mqMsgMax, lim.mqMsgDefault)), int64(min(lim.mqMsgsizeMax, lim.mqMsgsizeDefault))
	if attr != nil {
		maxmsg, msgsize = attr[0], attr[1]
	}
	if maxmsg <= 0 || msgsize <= 0 {
		return nil, lxEINVAL
	}
	if c.resource {
		if maxmsg > mqHardMsgMax || msgsize > mqHardMsgsizeMax {
			return nil, lxEINVAL
		}
	} else if maxmsg > int64(lim.mqMsgMax) || msgsize > int64(lim.mqMsgsizeMax) {
		return nil, lxEINVAL
	}
	bytes := uint64(maxmsg)*uint64(msgsize) + uint64(maxmsg)*msgHdr + uint64(min(maxmsg, mqPrioMax))*mqTreeNode
	if !m.run.ipcPool.take(ipcUse{mqs: 1}, m.run.ipcCeiling()) {
		return nil, lxENOSPC
	}
	if !m.run.msgQueue.charge(c.user, bytes, c.rlimit, false, func(u *userNs) uint64 { return u.msgqueue }) {
		m.run.ipcPool.give(ipcUse{mqs: 1})
		return nil, lxEMFILE
	}
	m.n++
	now := time.Now().UnixNano()
	n := &mqInode{fs: m, ino: m.nextIno(), mode: perm & 0o7777, uid: c.fsuid, gid: c.fsgid, size: mqFilentSize, nlink: 1,
		atime: now, mtime: now, ctime: now,
		q: &mqQueue{maxmsg: maxmsg, msgsize: msgsize, charge: bytes, user: c.user}}
	m.ents[name] = n
	m.live[n.ino] = n
	m.root.size += mqDirentSize
	m.root.atime, m.root.mtime, m.root.ctime = now, now, now
	return n, 0
}

// mqCreate is a create of name in a mount of the instance, as open(O_CREAT)
// or mknod make one there: a queue with the namespace's defaults; nothing
// else can be made.
func (g *dguest) mqCreate(m *mqFS, ploc namespace.Loc, name string, spec core.CreateSpec) (core.Node, error) {
	if core.IsReadOnly(ploc.FS) {
		return nil, lxErr(lxEROFS)
	}
	if spec.Kind != core.Reg {
		return nil, lxErr(lxEPERM)
	}
	c := g.mqCaller()
	c.fsuid, c.fsgid = spec.Uid, spec.Gid
	n, e := m.create(c, name, spec.Mode, nil)
	if e != 0 {
		return nil, lxErr(e)
	}
	return n, nil
}

// ---- the syscalls -----------------------------------------------------------------

// mqName is a queue name mq_open or mq_unlink was given, as getname and
// lookup_one_len take it.
func (g *dguest) mqName(addr uint64) (string, lxErrno) {
	name, err := g.readCStr(addr)
	switch {
	case err != nil:
		return "", lxEFAULT
	case name == "":
		return "", lxENOENT
	case len(name) >= 4096:
		return "", lxENAMETOOLONG
	case name == "." || name == ".." || strings.ContainsRune(name, '/'):
		return "", lxEACCES
	case len(name) > 255:
		return "", lxENAMETOOLONG
	}
	return name, 0
}

// mqRoot is the caller's namespace's instance.
func (g *dguest) mqRoot() *mqFS { return g.ipc().mq }

func (g *dguest) mqDac(n *mqInode, want int) bool {
	c, ok := g.fsCred()
	if !ok {
		return true
	}
	a, _ := n.Stat()
	return g.dacFile(&c, core.FileInfo("mqueue", a, n.ID()), want)
}

func (g *dguest) mqOpen(nameAddr uint64, oflag int64, mode uint32, attrAddr uint64) int64 {
	var attr *[2]int64
	if attrAddr != 0 {
		b, err := g.readMem(attrAddr, 64)
		if err != nil {
			return sErr(lxEFAULT)
		}
		attr = &[2]int64{int64(le64(b[8:])), int64(le64(b[16:]))}
	}
	name, e := g.mqName(nameAddr)
	if e != 0 {
		return sErr(e)
	}
	m := g.mqRoot()
	n, _ := m.Lookup(m.root, name)
	var q *mqInode
	if n == nil {
		if oflag&lxOCreat == 0 {
			return sErr(lxENOENT)
		}
		if !g.mqDac(m.root, mayWrite|mayExec) {
			return sErr(lxEACCES)
		}
		g.ensurePfs()
		c := g.mqCaller()
		var ce lxErrno
		if q, ce = m.create(c, name, mode&^g.pfs.umask.Load(), attr); ce != 0 {
			return sErr(ce)
		}
	} else {
		q = n.(*mqInode)
		if oflag&(lxOCreat|lxOExcl) == lxOCreat|lxOExcl {
			return sErr(lxEEXIST)
		}
		acc := map[int64]int{lxORdonly: mayRead, lxOWronly: mayWrite, lxORdwr: mayRead | mayWrite}
		want, ok := acc[oflag&lxOAccmod]
		if !ok {
			return sErr(lxEINVAL)
		}
		if !g.mqDac(q, want) {
			return sErr(lxEACCES)
		}
	}
	nf, err := q.Open(0)
	if err != nil {
		return sErr(osErrno(err))
	}
	d, e := g.describe(namespace.Loc{FS: m, Node: q, Path: "/" + name}, nf, "/"+name)
	if e != 0 {
		return sErr(e)
	}
	d.fx.unnamed = true
	return g.installD(d, oflag&(lxOAccmod|lxONonblock)|lxOCloexec)
}

func (g *dguest) mqUnlink(nameAddr uint64) int64 {
	name, e := g.mqName(nameAddr)
	if e != 0 {
		return sErr(e)
	}
	m := g.mqRoot()
	n, _ := m.Lookup(m.root, name)
	if n == nil {
		return sErr(lxENOENT)
	}
	q := n.(*mqInode)
	c, ok := g.fsCred()
	if ok {
		if !g.mqDac(m.root, mayWrite|mayExec) {
			return sErr(lxEACCES)
		}
		ra, _ := m.root.Stat()
		qa, _ := q.Stat()
		if !dacStickyOK(c.wrt(qa.Uid, qa.Gid), ra.Uid, ra.Mode, qa.Uid) {
			return sErr(lxEPERM)
		}
	}
	m.mu.Lock()
	if m.ents[name] != q {
		m.mu.Unlock()
		return sErr(lxENOENT)
	}
	act := m.unlinkLocked(name, q)
	m.mu.Unlock()
	act()
	return 0
}

// mqDesc is the queue description fd names: EBADF for any other file, and
// for one not open for the access a send (write) or receive needs.
func (g *dguest) mqDesc(fd int64, access int) (*dfile, lxErrno) {
	d, ok := g.ft.get(int(fd))
	if !ok || d.mq == nil || d.fx.opath {
		return nil, lxEBADF
	}
	switch {
	case access == mayWrite && !d.accessOK(true), access == mayRead && !d.accessOK(false):
		return nil, lxEBADF
	}
	return d, 0
}

// mqDeadline is an absolute CLOCK_REALTIME timeout as a deadline; zero for
// none (addr 0).
func (g *dguest) mqDeadline(addr uint64) (deadline, lxErrno) {
	if addr == 0 {
		return 0, 0
	}
	b, err := g.readMem(addr, 16)
	if err != nil {
		return 0, lxEFAULT
	}
	sec, nsec := int64(le64(b)), int64(le64(b[8:]))
	if sec < 0 || nsec < 0 || nsec >= 1e9 {
		return 0, lxEINVAL
	}
	if sec > math.MaxInt64/int64(time.Second)-1 {
		return deadline(math.MaxInt64), 0
	}
	return deadlineIn(time.Duration(sec)*time.Second + time.Duration(nsec) - clockNow(0)), 0
}

// wait blocks g until a waiter is handed its message, the deadline comes or
// a signal does (false).
func (m *mqFS) wait(g *dguest, dl deadline) bool {
	if dl != 0 {
		t := time.AfterFunc(max(dl.left(), 0), func() {
			m.mu.Lock()
			m.cond.Broadcast()
			m.mu.Unlock()
		})
		defer t.Stop()
	}
	return g.condWaitIntr(m.cond)
}

// sleep is wq_sleep: w, queued on q, waits for its hand-off, else gives up
// at the deadline (ETIMEDOUT) or a signal (ERESTARTSYS). m.mu held.
func (m *mqFS) sleep(g *dguest, list *[]*mqWait, w *mqWait, dl deadline) lxErrno {
	*list = append(*list, w)
	for {
		if dl.passed() {
			break
		}
		alive := m.wait(g, dl)
		if w.ready {
			return 0
		}
		if !alive {
			*list = slices.DeleteFunc(*list, func(x *mqWait) bool { return x == w })
			return errRestart
		}
	}
	if w.ready {
		return 0
	}
	*list = slices.DeleteFunc(*list, func(x *mqWait) bool { return x == w })
	return lxETIMEDOUT
}

// insert queues msg behind every message of its priority or higher
// (msg_insert), charging its bytes to the run.
func (m *mqFS) insert(q *mqQueue, msg *mqMsg) bool {
	if !m.run.ipcPool.take(ipcUse{msg: uint64(len(msg.b)) + msgHdr}, m.run.ipcCeiling()) {
		return false
	}
	i := sort.Search(len(q.msgs), func(i int) bool { return q.msgs[i].prio < msg.prio })
	q.msgs = slices.Insert(q.msgs, i, msg)
	q.qsize += uint64(len(msg.b))
	return true
}

func (m *mqFS) take(q *mqQueue) *mqMsg {
	msg := q.msgs[0]
	q.msgs = q.msgs[1:]
	q.qsize -= uint64(len(msg.b))
	m.run.ipcPool.give(ipcUse{msg: uint64(len(msg.b)) + msgHdr})
	return msg
}

func (n *mqInode) touch() {
	now := time.Now().UnixNano()
	n.atime, n.mtime, n.ctime = now, now, now
}

func (g *dguest) mqSend(fd int64, msgAddr, msgLen, prio, tsAddr uint64) int64 {
	dl, e := g.mqDeadline(tsAddr)
	if e != 0 {
		return sErr(e)
	}
	if prio >= mqPrioMax {
		return sErr(lxEINVAL)
	}
	d, e := g.mqDesc(fd, mayWrite)
	if e != 0 {
		return sErr(e)
	}
	n := d.mq
	q, m := n.q, n.fs
	if int64(msgLen) > q.msgsize || int64(msgLen) < 0 {
		return sErr(lxEMSGSIZE)
	}
	b := make([]byte, msgLen)
	if msgLen > 0 {
		if err := g.getBuf(msgAddr, b); err != nil {
			return sErr(lxEFAULT)
		}
	}
	msg := &mqMsg{prio: uint32(prio), b: b}
	m.mu.Lock()
	if int64(len(q.msgs)) == q.maxmsg {
		if d.nonblock.Load() {
			m.mu.Unlock()
			return sErr(lxEAGAIN)
		}
		e := m.sleep(g, &q.senders, &mqWait{msg: msg}, dl)
		m.mu.Unlock()
		return sErr(e)
	}
	var fire *mqNote
	if len(q.recvrs) > 0 {
		r := q.recvrs[0]
		q.recvrs = q.recvrs[1:]
		r.msg, r.ready = msg, true
		m.cond.Broadcast()
	} else {
		if !m.insert(q, msg) {
			m.mu.Unlock()
			return sErr(lxENOMEM)
		}
		if q.note != nil && len(q.msgs) == 1 {
			fire, q.note = q.note, nil
		}
	}
	n.touch()
	m.mu.Unlock()
	q.wq.wakeAll(^uint16(0))
	if fire != nil {
		g.mqFire(fire)
	}
	return 0
}

func (g *dguest) mqReceive(fd int64, msgAddr, msgLen, prioAddr, tsAddr uint64) int64 {
	dl, e := g.mqDeadline(tsAddr)
	if e != 0 {
		return sErr(e)
	}
	d, e := g.mqDesc(fd, mayRead)
	if e != 0 {
		return sErr(e)
	}
	n := d.mq
	q, m := n.q, n.fs
	if int64(msgLen) < q.msgsize {
		return sErr(lxEMSGSIZE)
	}
	var msg *mqMsg
	m.mu.Lock()
	if len(q.msgs) == 0 {
		if d.nonblock.Load() {
			m.mu.Unlock()
			return sErr(lxEAGAIN)
		}
		w := &mqWait{}
		if e := m.sleep(g, &q.recvrs, w, dl); e != 0 {
			m.mu.Unlock()
			return sErr(e)
		}
		msg = w.msg
	} else {
		msg = m.take(q)
		n.touch()
		if len(q.senders) > 0 && m.insert(q, q.senders[0].msg) {
			q.senders[0].ready = true
			q.senders = q.senders[1:]
			m.cond.Broadcast()
		}
	}
	m.mu.Unlock()
	q.wq.wakeAll(^uint16(0))
	if prioAddr != 0 {
		var p [4]byte
		put32(p[:], msg.prio)
		if g.writeMem(prioAddr, p[:]) != nil {
			return sErr(lxEFAULT)
		}
	}
	if len(msg.b) > 0 && g.writeMem(msgAddr, msg.b) != nil {
		return sErr(lxEFAULT)
	}
	return int64(len(msg.b))
}

func (g *dguest) mqGetsetattr(fd int64, newAddr, oldAddr uint64) int64 {
	var flags int64
	if newAddr != 0 {
		b, err := g.readMem(newAddr, 64)
		if err != nil {
			return sErr(lxEFAULT)
		}
		flags = int64(le64(b))
		if flags&^lxONonblock != 0 {
			return sErr(lxEINVAL)
		}
	}
	d, ok := g.ft.get(int(fd))
	if !ok || d.mq == nil || d.fx.opath {
		return sErr(lxEBADF)
	}
	m := d.mq.fs
	q := d.mq.q
	var old [64]byte
	m.mu.Lock()
	if d.nonblock.Load() {
		put64(old[0:], lxONonblock)
	}
	put64(old[8:], uint64(q.maxmsg))
	put64(old[16:], uint64(q.msgsize))
	put64(old[24:], uint64(len(q.msgs)))
	if newAddr != 0 {
		d.nonblock.Store(flags&lxONonblock != 0)
	}
	m.mu.Unlock()
	if oldAddr != 0 && g.writeMem(oldAddr, old[:]) != nil {
		return sErr(lxEFAULT)
	}
	return 0
}

func (g *dguest) mqNotify(fd int64, sevAddr uint64) int64 {
	var note *mqNote
	if sevAddr != 0 {
		b, err := g.readMem(sevAddr, 64)
		if err != nil {
			return sErr(lxEFAULT)
		}
		note = &mqNote{value: le64(b), signo: int(int32(le32(b[8:]))), how: int32(le32(b[12:]))}
		switch note.how {
		case sigevNone:
		case sigevSignal:
			if !validSig(note.signo) {
				return sErr(lxEINVAL)
			}
		case sigevThread:
			cookie, err := g.readMem(note.value, mqNotifyCookieLen)
			if err != nil {
				return sErr(lxEFAULT)
			}
			note.cookie = slices.Clone(cookie)
			sd, ok := g.ft.get(note.signo)
			if !ok {
				return sErr(lxEBADF)
			}
			if sd.sk == nil {
				return sErr(lxENOTSOCK)
			}
			if !netlinkSock(sd) {
				return sErr(lxEINVAL)
			}
			sd.refs.Add(1)
			note.sock = sd
		default:
			return sErr(lxEINVAL)
		}
	}
	d, ok := g.ft.get(int(fd))
	if !ok || d.mq == nil || d.fx.opath {
		note.drop()
		return sErr(lxEBADF)
	}
	n := d.mq
	m := n.fs
	if note != nil {
		g.dfs.mu.Lock()
		note.tgid, note.pidns, note.userns, note.execs = g.tgid, g.ps.ns, g.cred.userns, g.ps.execs
		g.dfs.mu.Unlock()
	}
	var drop *mqNote
	m.mu.Lock()
	switch {
	case note == nil:
		if n.q.note != nil && n.q.note.tgid == g.tgid {
			drop, n.q.note = n.q.note, nil
			n.atime, n.ctime = time.Now().UnixNano(), time.Now().UnixNano()
		}
	case n.q.note != nil:
		drop = note
		m.mu.Unlock()
		drop.drop()
		return sErr(lxEBUSY)
	default:
		n.q.note = note
		n.atime, n.ctime = time.Now().UnixNano(), time.Now().UnixNano()
	}
	m.mu.Unlock()
	drop.removed()
	return 0
}

// removed is remove_notification's: a SIGEV_THREAD registration's socket
// is told, and let go.
func (n *mqNote) removed() {
	if n == nil {
		return
	}
	if n.sock != nil {
		n.cookie[mqNotifyCookieLen-1] = mqNotifyRemoved
		netlinkDeliver(n.sock, n.cookie)
	}
	n.drop()
}

func (n *mqNote) drop() {
	if n != nil && n.sock != nil {
		n.sock.unref()
		n.sock = nil
	}
}

// mqFire is __do_notify: the registration, taken off its queue, signals its
// process, as the sender g shows there, unless that process has since
// exec'd; or wakes its SIGEV_THREAD socket.
func (g *dguest) mqFire(n *mqNote) {
	defer n.drop()
	switch n.how {
	case sigevSignal:
		if n.signo == 0 {
			return
		}
		fs := g.dfs
		fs.mu.Lock()
		dp := fs.procs[n.tgid]
		same := dp != nil && dp.ps != nil && dp.ps.execs == n.execs
		pid := g.taskPidLocked(g.tgid).in(n.pidns)
		uid := n.userns.shown(g.cred.ruid, false)
		fs.mu.Unlock()
		if !same {
			return
		}
		sr := fs.sigs()
		if p := sr.proc(n.tgid); p != nil {
			sr.send(p, nil, n.signo, sigInfo{code: siMesgq, a: uint64(uint32(pid)) | uint64(uid)<<32, b: n.value}, nil)
		}
	case sigevThread:
		n.cookie[mqNotifyCookieLen-1] = mqNotifyWokenup
		netlinkDeliver(n.sock, n.cookie)
	}
}

// mqFlush is mqueue_flush_file, run as g's process closes a description of
// queue d: its registration there goes.
func (g *dguest) mqFlush(d *dfile) {
	if d == nil || d.mq == nil {
		return
	}
	m := d.mq.fs
	var drop *mqNote
	m.mu.Lock()
	if q := d.mq.q; q.note != nil && q.note.tgid == g.tgid {
		drop, q.note = q.note, nil
	}
	m.mu.Unlock()
	drop.removed()
}

// ---- the open description -------------------------------------------------------------

// mqOps is an open queue (mqueue_file_operations): a read is of its status
// line, a write fails, poll reports room and messages, and it cannot be
// mapped, synced or allocated.
type mqOps struct {
	regOps
	noMap
}

func (o mqOps) mapObject(d *dfile, write bool, fn func(int, io.ReaderAt) error) (bool, error) {
	return o.noMap.mapObject(d, write, fn)
}

// status is the queue's status line as g reads it (mqueue_read_file).
func (g *dguest) mqStatus(n *mqInode) []byte {
	m := n.fs
	m.mu.Lock()
	q := n.q
	qsize := q.qsize
	var how, signo, tgid int
	if note := q.note; note != nil {
		how, tgid = int(note.how), note.tgid
		if note.how == sigevSignal {
			signo = note.signo
		}
	}
	m.mu.Unlock()
	pid := 0
	if tgid != 0 {
		g.dfs.mu.Lock()
		pid = tgid
		if ns := g.ps.ns; ns != nil {
			pid = ns.localOf(tgid)
		}
		g.dfs.mu.Unlock()
	}
	return fmt.Appendf(nil, "QSIZE:%-10d NOTIFY:%-5d SIGNO:%-5d NOTIFY_PID:%-6d\n", qsize, how, signo, pid)
}

func (g *dguest) mqRead(d *dfile, v [][2]uint64, off int64) int64 {
	if !d.accessOK(false) {
		return sErr(lxEBADF)
	}
	b := g.mqStatus(d.mq)
	if off >= int64(len(b)) {
		return 0
	}
	b = b[off:]
	b = b[:min(len(b), iovTotal(v))]
	if e := g.scatter(v, 0, b); e != 0 {
		return sErr(e)
	}
	if len(b) > 0 {
		m := d.mq.fs
		m.mu.Lock()
		now := time.Now().UnixNano()
		d.mq.atime, d.mq.ctime = now, now
		m.mu.Unlock()
	}
	return int64(len(b))
}

func (mqOps) read(g *dguest, d *dfile, v [][2]uint64, _ int64) int64 {
	if badLen(v) {
		return sErr(lxEINVAL)
	}
	d.fmu.Lock()
	defer d.fmu.Unlock()
	r := g.mqRead(d, v, d.fpos)
	if r > 0 {
		d.fpos += r
	}
	return r
}

func (mqOps) pread(g *dguest, d *dfile, v [][2]uint64, off int64) int64 {
	if badLen(v) || off < 0 {
		return sErr(lxEINVAL)
	}
	return g.mqRead(d, v, off)
}

func (mqOps) write(g *dguest, d *dfile, v [][2]uint64) int64 {
	if !d.accessOK(true) {
		return sErr(lxEBADF)
	}
	return sErr(lxEINVAL)
}

func (o mqOps) pwrite(g *dguest, d *dfile, v [][2]uint64, off int64) int64 {
	return o.write(g, d, v)
}

func (mqOps) poll(g *dguest, d *dfile, w *waiter) (uint16, pollKind) {
	q, m := d.mq.q, d.mq.fs
	queue(&q.wq, w)
	m.mu.Lock()
	defer m.mu.Unlock()
	var r uint16
	if len(q.msgs) > 0 {
		r |= lxPollIn | lxPollRdnorm
	}
	if int64(len(q.msgs)) < q.maxmsg {
		r |= lxPollOut | lxPollWrnorm
	}
	return r, pollQueue
}

func (mqOps) fallocate(g *dguest, d *dfile, mode, off, n int64) int64 {
	if off < 0 || n <= 0 {
		return sErr(lxEINVAL)
	}
	if !d.accessOK(true) {
		return sErr(lxEBADF)
	}
	return sErr(lxEOPNOTSUPP)
}

func (mqOps) fsync(*dguest, *dfile, bool) int64 { return sErr(lxEINVAL) }

// ---- /proc/sys/fs/mqueue ------------------------------------------------------------

var mqSysctlNames = []string{"queues_max", "msg_max", "msgsize_max", "msg_default", "msgsize_default"}

// mqSysctls are /proc/sys/fs/mqueue's files as g finds them: the limits of
// g's IPC namespace. As its kernel files are, they are the root's of the user
// namespace owning it, and only that root may write them (mq_permissions).
func (g *dguest) mqSysctls() []pchild {
	ns := g.ipc()
	var kids []pchild
	for _, name := range mqSysctlNames {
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
			gen: func(*dguest) []byte {
				ns.mu.Lock()
				defer ns.mu.Unlock()
				v, _, _ := ns.lim.mqInt(name)
				return []byte(strconv.Itoa(*v) + "\n")
			},
			put: func(w *dguest, _ *opener, b []byte) lxErrno {
				if !ns.byRoot(w) {
					return lxEPERM
				}
				f := strings.Fields(string(b))
				if len(f) == 0 {
					return lxEINVAL
				}
				x, err := strconv.ParseInt(f[0], 10, 32)
				ns.mu.Lock()
				defer ns.mu.Unlock()
				v, lo, hi := ns.lim.mqInt(name)
				if err != nil || x < lo || x > hi {
					return lxEINVAL
				}
				*v = int(x)
				return 0
			}}})
	}
	return kids
}

// mqInt is mqueue sysctl name's value in t and the range it may take.
func (t *ipcTunables) mqInt(name string) (v *int, lo, hi int64) {
	switch name {
	case "queues_max":
		return &t.mqQueuesMax, math.MinInt32, math.MaxInt32
	case "msg_max":
		return &t.mqMsgMax, 1, mqHardMsgMax
	case "msgsize_max":
		return &t.mqMsgsizeMax, mqMinMsgsizeMax, mqHardMsgsizeMax
	case "msg_default":
		return &t.mqMsgDefault, 1, mqHardMsgMax
	}
	return &t.mqMsgsizeDefault, mqMinMsgsizeMax, mqHardMsgsizeMax
}
