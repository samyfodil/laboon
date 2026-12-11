//go:build darwin || linux || windows

package hostfs

import (
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"unsafe"

	"github.com/samyfodil/laboon/core"
)

// handleHost is a HostFS that reaches objects through descriptors it pins: a
// lookup is one name below an already pinned directory that follows no
// symlink, and every later operation on the object goes through its handle,
// so a name swapped between a lookup and the operation after it cannot
// redirect the operation to another object.
type handleHost interface {
	rootFd() (int, bool)
	// closeRoot closes the root's descriptor; a later use opens it again.
	closeRoot()
	// openChild pins the object name names in dir: its descriptor, or -1 for
	// an object the host pins no descriptor of (a darwin non-directory).
	openChild(dir *hostHandle, name string) (int, os.FileInfo, error)
	statH(h *hostHandle) (os.FileInfo, error)
	readlinkH(h *hostHandle) (string, error)
	openH(h *hostHandle, flags int) (*os.File, error)
	chmodH(h *hostHandle, mode uint32) error
	utimesH(h *hostHandle, atime, mtime syscall.Timespec) error
	statfsH(h *hostHandle) (core.StatFS, error)
	readDirH(dir *hostHandle) ([]os.FileInfo, error)
	makeAt(dir *hostHandle, name string, spec core.CreateSpec, perm uint32) error
	unlinkAt(dir *hostHandle, name string, isDir bool) error
	renameAt(from *hostHandle, fname string, to *hostHandle, tname string, exchange bool) error
	linkAt(target, dir *hostHandle, name string) error
	// cloneAt makes name in dir a file of mode perm sharing src's blocks, or
	// fails errors.ErrUnsupported having made nothing where the volume cannot.
	cloneAt(src, dir *hostHandle, name string, perm uint32) error
	idAt(dir *hostHandle, name string) (core.NodeID, bool)
}

// hlink is one name of an object: name in the directory parent.
type hlink struct {
	parent *hostHandle
	name   string
}

// hostHandle is one host object as laboon reached it: a node of the tree of
// names a HostDirFS has looked up, as a dentry is. Every handle but a root
// keeps the name it was reached by, which laboon's own renames move, so the
// object can be reached again by one name in its directory's handle.
//
// A handle pins its object by a descriptor while anything uses it. Past the
// budget, the descriptor of one nothing references (no hold, no operation in
// flight) may be closed; its next use reopens its name in its directory and
// accepts only the same object, so a node never acts on another object.
type hostHandle struct {
	hh   handleHost
	fd   int // the object's descriptor while refs >= 0; -1 for an object reached by name
	id   core.NodeID
	kind core.Kind
	link atomic.Pointer[hlink] // nil for a root
	// gone is set once laboon removed the name, or the name is known to reach
	// another object: a closed descriptor is then never reopened.
	gone atomic.Bool
	// removed is set once laboon removed the name h was reached by.
	removed atomic.Bool
	refs    atomic.Int32  // holds plus operations in flight; -1 while the descriptor is closed
	used    atomic.Bool   // reached since the eviction sweep last passed it
	nodes   atomic.Int32  // the nodes that name it
	seen    atomic.Uint64 // 1 + the trusted tree's epoch its name was last confirmed in
	perm    bool          // a backend's root, never closed here
	fdless  bool          // the host keeps no descriptor of it (a darwin non-directory): idle at no references
	mu      sync.Mutex    // orders a reopen against a close
	idx     int           // position in handles.all, -1 when not there; under handles.mu

	kmu  sync.RWMutex
	kids map[string]*hostHandle // the looked-up names in a directory, under kmu

	// up is, for a directory laboon removed while something referenced it,
	// the directory it was removed from, referenced until h's last reference
	// goes, as a Linux dentry pins its parent.
	up atomic.Pointer[hostHandle]

	// pin is, while pins holds of an object the host pins no descriptor of
	// are kept, a descriptor of it opened through its checked name, so it is
	// reached after its name is removed; under mu.
	pin  *os.File
	pins int
}

// A pinner is a handleHost where a held object needs a descriptor of its own.
type pinner interface {
	pinH(h *hostHandle)
	// pinFileH is pinH taking the descriptor from f, open on h's object.
	pinFileH(h *hostHandle, f *os.File)
	unpinH(h *hostHandle)
}

// acquire references h for one use, reopening its object when its descriptor
// was closed; it fails ENOENT once the object cannot be reached again.
func (h *hostHandle) acquire() error {
	if h.tryRef() {
		return nil
	}
	return h.reopen()
}

// tryRef references h if its descriptor is open, without reopening it.
func (h *hostHandle) tryRef() bool {
	for {
		r := h.refs.Load()
		if r < 0 {
			return false
		}
		if h.refs.CompareAndSwap(r, r+1) {
			h.used.Store(true)
			return true
		}
	}
}

func (h *hostHandle) unref() {
	if h.refs.Add(-1) == 0 && h.up.Load() != nil {
		h.dropUp()
	}
}

// keepUp has h, a directory laboon just removed from d (which the caller
// references), keep d referenced while anything references h.
func (h *hostHandle) keepUp(d *hostHandle) {
	if h.kind != core.Dir || !h.tryRef() {
		return
	}
	if d.tryRef() && !h.up.CompareAndSwap(nil, d) {
		d.unref()
	}
	h.unref()
}

// dropUp releases the directory a removed h kept, once nothing references h,
// and closes h's descriptor.
func (h *hostHandle) dropUp() {
	h.closeIdle()
	if h.refs.Load() > 0 {
		return
	}
	if d := h.up.Swap(nil); d != nil {
		d.unref()
	}
}

// reopen gives h, whose descriptor was closed, its object's descriptor again
// through its name, referenced once, or fails ENOENT where the name no longer
// reaches the object.
func (h *hostHandle) reopen() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.tryRef() {
		return nil
	}
	l := h.link.Load()
	if l == nil || h.gone.Load() {
		return syscall.ENOENT
	}
	if err := l.parent.acquire(); err != nil {
		return err
	}
	fd, fi, err := h.hh.openChild(l.parent, l.name)
	l.parent.unref()
	if err != nil {
		return err
	}
	if fileID(fi) != h.id {
		if fd >= 0 {
			closeHandleFd(fd)
		}
		h.gone.Store(true)
		return syscall.ENOENT
	}
	h.install(fd)
	return nil
}

// install gives h the descriptor fd, referenced once; h.mu is held and h has
// none.
func (h *hostHandle) install(fd int) {
	h.fd = fd
	h.used.Store(true)
	h.refs.Store(1)
	if fd >= 0 {
		handles.add(h)
	}
}

// adopt gives h the descriptor fd of its own object, just opened for a
// lookup, if h has none, and references h once; fd is closed when h kept its
// own.
func (h *hostHandle) adopt(fd int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.tryRef() {
		if fd >= 0 {
			closeHandleFd(fd)
		}
		return
	}
	h.install(fd)
}

// named is the name h is reached by, its directory referenced for the use:
// the way an object with no descriptor of its own (darwin), or one opened
// without the host's /proc (Linux), is reached.
func (h *hostHandle) named() (*hostHandle, string, error) {
	l := h.link.Load()
	if l == nil || h.gone.Load() {
		return nil, "", syscall.ENOENT
	}
	if err := l.parent.acquire(); err != nil {
		return nil, "", err
	}
	return l.parent, l.name, nil
}

// path is the names from the root to h as laboon last moved them; false once
// one of them was removed.
func (h *hostHandle) path() (string, bool) {
	var names []string
	for c := h; ; {
		l := c.link.Load()
		if l == nil {
			break
		}
		if c.gone.Load() {
			return "", false
		}
		names = append(names, l.name)
		c = l.parent
	}
	for i, j := 0, len(names)-1; i < j; i, j = i+1, j-1 {
		names[i], names[j] = names[j], names[i]
	}
	return strings.Join(names, "/"), true
}

// child is the handle of name in the directory d, which the caller has
// referenced, itself referenced once. epoch, for a tree nothing but laboon
// changes, counts the times it was told otherwise (OwnedDir.Touch): within
// one, a name looked up before still reaches what it did. Otherwise a handle
// is kept only while the name still reaches its object, which its open
// descriptor keeps from being reused.
func (d *hostHandle) child(name string, epoch *atomic.Uint64) (*hostHandle, error) {
	d.kmu.RLock()
	k := d.kids[name]
	ok := false
	switch {
	case k == nil:
	case epoch != nil && k.seen.Load() == epoch.Load()+1:
		ok = k.acquire() == nil
	case k.tryRef():
		if id, found := d.hh.idAt(d, name); found && id == k.id {
			ok = true
			k.stamp(epoch)
		} else {
			k.unref()
		}
	}
	d.kmu.RUnlock()
	if ok {
		return k, nil
	}
	d.kmu.Lock()
	defer d.kmu.Unlock()
	return d.lookupLocked(name, epoch)
}

func (h *hostHandle) stamp(epoch *atomic.Uint64) {
	if epoch != nil {
		h.seen.Store(epoch.Load() + 1)
	}
}

// lookupLocked looks name up in d under d.kmu, keeping one handle per name.
func (d *hostHandle) lookupLocked(name string, epoch *atomic.Uint64) (*hostHandle, error) {
	fd, fi, err := d.hh.openChild(d, name)
	if err != nil {
		if k := d.kids[name]; k != nil {
			d.dropKidLocked(name, k)
		}
		return nil, err
	}
	return d.insertLocked(name, fd, fi, epoch), nil
}

// insertLocked is the handle of name in d, which fd (described by fi) was
// just opened on, under d.kmu, referenced once: the one d keeps for the name
// when it is of the same object, else a new one in its place.
func (d *hostHandle) insertLocked(name string, fd int, fi os.FileInfo, epoch *atomic.Uint64) *hostHandle {
	k := d.kids[name]
	if k != nil && k.id == fileID(fi) && !k.gone.Load() {
		k.adopt(fd)
		k.stamp(epoch)
		return k
	}
	if k != nil {
		d.dropKidLocked(name, k)
	}
	k = d.newKidLocked(name, fd, fi, epoch, fd < 0)
	k.refs.Store(1)
	k.used.Store(true)
	if fd >= 0 {
		handles.add(k)
	}
	return k
}

func (d *hostHandle) newKidLocked(name string, fd int, fi os.FileInfo, epoch *atomic.Uint64, fdless bool) *hostHandle {
	k := &hostHandle{hh: d.hh, fd: fd, id: fileID(fi), kind: HostKind(fi), idx: -1, fdless: fdless}
	k.link.Store(&hlink{parent: d, name: name})
	k.stamp(epoch)
	if d.kids == nil {
		d.kids = map[string]*hostHandle{}
	}
	d.kids[name] = k
	return k
}

// A namedStater is a handleHost that stats a name in a directory without
// opening it.
type namedStater interface {
	statAt(dir *hostHandle, name string) (os.FileInfo, error)
}

// leaf is the handle of name in the directory d, which the caller has
// referenced, for a tree nothing but laboon changes (epoch): referenced once
// when its descriptor is open, else left unpinned, as an evicted handle is,
// so a name that is only looked up and stated costs no descriptor. Its next
// use that needs one reopens it by name, accepting only the same object. An
// unpinned handle is returned counted as named, which keeps it in the tree
// until the caller's node names it (walkDone).
func (d *hostHandle) leaf(ns namedStater, name string, epoch *atomic.Uint64) (*hostHandle, bool, error) {
	d.kmu.RLock()
	if k := d.kids[name]; k != nil && k.seen.Load() == epoch.Load()+1 && !k.gone.Load() {
		refd := k.tryRef()
		if !refd {
			k.nodes.Add(1)
		}
		d.kmu.RUnlock()
		return k, refd, nil
	}
	d.kmu.RUnlock()
	d.kmu.Lock()
	defer d.kmu.Unlock()
	k := d.kids[name]
	fi, err := ns.statAt(d, name)
	if err != nil {
		if k != nil {
			d.dropKidLocked(name, k)
		}
		return nil, false, err
	}
	if k != nil && k.id == fileID(fi) && !k.gone.Load() {
		k.stamp(epoch)
		if k.tryRef() {
			return k, true, nil
		}
	} else {
		if k != nil {
			d.dropKidLocked(name, k)
		}
		k = d.newKidLocked(name, -1, fi, epoch, false)
		k.refs.Store(-1)
	}
	k.nodes.Add(1)
	return k, false, nil
}

// walkDone ends a walk's hold on the handle it returned once a node names it:
// its reference, or the count leaf keeps on one left unpinned.
func walkDone(h *hostHandle, refd bool) {
	if refd {
		h.unref()
	} else {
		unnamed(h)
	}
}

// statUnpinned stats h, whose descriptor is closed, by its name without
// pinning it, if that name still reaches it; nil otherwise. A symlink, whose
// target is read through its descriptor, is not stated here.
func (f *HostDirFS) statUnpinned(h *hostHandle) os.FileInfo {
	ns, ok := f.hh.(namedStater)
	if !ok || h.kind == core.Symlink {
		return nil
	}
	dir, name, err := h.named()
	if err != nil {
		return nil
	}
	fi, err := ns.statAt(dir, name)
	dir.unref()
	if err != nil || fileID(fi) != h.id {
		return nil
	}
	return fi
}

// deepOpener is a handleHost that pins the object a whole relative path
// names in one walk that follows no symlink and stays below the directory.
type deepOpener interface {
	openDeep(dir *hostHandle, rel string) (int, os.FileInfo, error)
}

// deepH is walkH for a tree others change too, on a host that walks a whole
// path in one call: the object rel names is found as of now by that one
// walk, and kept under the directory laboon looked up for its parent once
// that directory is checked to hold it. done is false when that directory is
// not known, or is no longer the one holding it.
func (f *HostDirFS) deepH(d *hostHandle, rel string) (h *hostHandle, done bool, err error) {
	do, ok := f.hh.(deepOpener)
	i := strings.LastIndexByte(rel, '/')
	if !ok || i < 0 {
		return nil, false, nil
	}
	p := d
	for dir := rel[:i]; dir != ""; {
		name := dir
		if j := strings.IndexByte(dir, '/'); j >= 0 {
			name, dir = dir[:j], dir[j+1:]
		} else {
			dir = ""
		}
		p.kmu.RLock()
		k := p.kids[name]
		p.kmu.RUnlock()
		if k == nil {
			return nil, false, nil
		}
		p = k
	}
	if !p.tryRef() {
		return nil, false, nil
	}
	defer p.unref()
	leaf := rel[i+1:]
	l := makingLockH(p, leaf)
	l.RLock()
	defer l.RUnlock()
	fd, fi, err := do.openDeep(d, rel)
	if err != nil {
		return nil, true, err
	}
	p.kmu.Lock()
	defer p.kmu.Unlock()
	if id, ok := f.hh.idAt(p, leaf); !ok || id != fileID(fi) {
		closeHandleFd(fd)
		return nil, false, nil
	}
	return p.insertLocked(leaf, fd, fi, nil), true, nil
}

// dropKidLocked takes k off the name it had in d, which no longer reaches it:
// its descriptor, if idle, is closed, so a removed object's storage goes as
// on Linux once nothing uses it, and it is never reopened by that name.
func (d *hostHandle) dropKidLocked(name string, k *hostHandle) {
	if d.kids[name] == k {
		delete(d.kids, name)
	}
	k.gone.Store(true)
	k.closeIdle()
}

// closeIdle closes h's descriptor if nothing references it.
func (h *hostHandle) closeIdle() {
	h.mu.Lock()
	closed := h.fd >= 0 && !h.perm && h.refs.CompareAndSwap(0, -1)
	if closed {
		closeHandleFd(h.fd)
		h.fd = -1
	}
	h.mu.Unlock()
	if closed {
		handles.forget(h)
	}
}

// moved records that laboon renamed from in the directory fd to to in td
// (exchanging the two names when exchange is set), both directories' kmu
// held: the moved handle takes its new name, and one renamed over is gone.
func moved(fd *hostHandle, from string, td *hostHandle, to string, exchange bool) {
	m, r := fd.kids[from], td.kids[to]
	delete(fd.kids, from)
	delete(td.kids, to)
	if m != nil {
		m.link.Store(&hlink{parent: td, name: to})
		if td.kids == nil {
			td.kids = map[string]*hostHandle{}
		}
		td.kids[to] = m
	}
	if r == nil {
		return
	}
	if exchange {
		r.link.Store(&hlink{parent: fd, name: from})
		if fd.kids == nil {
			fd.kids = map[string]*hostHandle{}
		}
		fd.kids[from] = r
		return
	}
	r.removed.Store(true)
	r.keepUp(td)
	r.gone.Store(true)
	r.closeIdle()
}

// lockPair write-locks the kmu of a and b, once when they are one handle, in
// a fixed order so two renames never wait on each other.
func lockPair(a, b *hostHandle) func() {
	if a == b {
		a.kmu.Lock()
		return a.kmu.Unlock
	}
	if uintptr(unsafe.Pointer(a)) > uintptr(unsafe.Pointer(b)) {
		a, b = b, a
	}
	a.kmu.Lock()
	b.kmu.Lock()
	return func() { b.kmu.Unlock(); a.kmu.Unlock() }
}

// handleTable bounds the descriptors pinned for unreferenced handles. A
// handle that something references (a hold or an operation in flight) is
// never closed; past the budget, unreferenced ones are closed least recently
// reached first.
type handleTable struct {
	mu   sync.Mutex
	all  []*hostHandle // the handles holding a descriptor
	hand int
	max  int // budget, from the descriptor limit
	next int // table size that triggers the next sweep
}

var handles handleTable

func (t *handleTable) add(h *hostHandle) {
	t.mu.Lock()
	if t.max == 0 {
		t.max = handleBudget()
		t.next = t.max
	}
	h.idx = len(t.all)
	t.all = append(t.all, h)
	var unnamed []*hostHandle
	if len(t.all) > t.next {
		unnamed = t.evict()
		t.next = max(t.max, len(t.all)+t.max/4)
	}
	t.mu.Unlock()
	if len(unnamed) > 0 {
		// The caller may hold a directory's kmu, which prune takes.
		go pruneAll(unnamed)
	}
}

func pruneAll(hs []*hostHandle) {
	for _, h := range hs {
		prune(h)
	}
}

// evict is a clock sweep closing unreferenced handles until the table is
// within budget or every handle has been passed twice. A handle being
// reopened or closed elsewhere is passed over. It returns the closed handles
// no node names, which may leave the tree.
func (t *handleTable) evict() (unnamed []*hostHandle) {
	for scanned := 0; len(t.all) > t.max && scanned < 2*len(t.all); scanned++ {
		if t.hand >= len(t.all) {
			t.hand = 0
		}
		h := t.all[t.hand]
		if h.used.Swap(false) || !h.mu.TryLock() {
			t.hand++
			continue
		}
		if !h.refs.CompareAndSwap(0, -1) {
			h.mu.Unlock()
			t.hand++
			continue
		}
		closeHandleFd(h.fd)
		h.fd = -1
		t.removeLocked(h)
		h.mu.Unlock()
		if h.nodes.Load() == 0 {
			unnamed = append(unnamed, h)
		}
	}
	return unnamed
}

func (t *handleTable) removeLocked(h *hostHandle) {
	if h.idx < 0 || h.idx >= len(t.all) || t.all[h.idx] != h {
		return
	}
	last := t.all[len(t.all)-1]
	t.all[h.idx], last.idx = last, h.idx
	t.all = t.all[:len(t.all)-1]
	h.idx = -1
}

func (t *handleTable) forget(h *hostHandle) {
	t.mu.Lock()
	t.removeLocked(h)
	t.mu.Unlock()
}

// release closes the descriptors of hh's idle handles and takes them out of
// the table.
func (t *handleTable) release(hh handleHost) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for i := 0; i < len(t.all); {
		h := t.all[i]
		if h.hh != hh || !h.mu.TryLock() {
			i++
			continue
		}
		if !h.refs.CompareAndSwap(0, -1) {
			h.mu.Unlock()
			i++
			continue
		}
		closeHandleFd(h.fd)
		h.fd = -1
		t.removeLocked(h) // the last handle takes its place at i
		h.mu.Unlock()
	}
}

// open reports the number of descriptors the table pins.
func (t *handleTable) open() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.all)
}

// handleBudget is how many descriptors unheld nodes may pin: a quarter of
// the process's descriptor limit, leaving the rest to open files, the guest's
// descriptors and the plumbing.
func handleBudget() int {
	return min(max(nofileLimit()/4, 64), 1<<13)
}

func fileID(fi os.FileInfo) core.NodeID {
	dev, ino := HostDevIno(fi)
	return core.NodeID{Dev: dev, Ino: ino}
}

// nodeRef is the handle a HostNode and its clones reach their object by. A
// handle no node names, whose descriptor is closed and that has no looked-up
// names below it, leaves the tree.
type nodeRef struct{ h *hostHandle }

func refTo(h *hostHandle) *nodeRef {
	r := &nodeRef{h: h}
	if !h.perm {
		h.nodes.Add(1)
		runtime.AddCleanup(r, unnamed, h)
	}
	return r
}

func unnamed(h *hostHandle) {
	if h.nodes.Add(-1) == 0 {
		prune(h)
	}
}

// prune takes h, and then each directory left empty above it, out of the
// tree once nothing can reach it again: no node names it, its descriptor is
// closed and no name below it was looked up.
func prune(h *hostHandle) {
	for h != nil && !h.perm {
		l := h.link.Load()
		if l == nil {
			return
		}
		d := l.parent
		d.kmu.Lock()
		// A rename holding h's names, which waits on d, keeps h where it is.
		idle := h.kmu.TryRLock()
		if idle {
			r := h.refs.Load()
			idle = h.nodes.Load() == 0 && (r < 0 || h.fdless && r == 0) && len(h.kids) == 0
			h.kmu.RUnlock()
		}
		if !idle || d.kids[l.name] != h || h.link.Load() != l {
			d.kmu.Unlock()
			return
		}
		delete(d.kids, l.name)
		d.kmu.Unlock()
		h = d
	}
}

// handle is n's handle, referenced for one operation; the caller unrefs it.
func (n *HostNode) handle() (*hostHandle, error) {
	h := n.ref.h
	if err := h.acquire(); err != nil {
		return nil, core.NotExist("lookup", n.p)
	}
	return h, nil
}

// Hold pins n's object until the release.
func (n *HostNode) Hold() func() {
	if n.ref == nil {
		release := n.fs.held.hold(n)
		if n.fs.ir != nil && n.kind == core.Dir {
			n.Stat() // records what the directory is, in case another program destroys it
		}
		return release
	}
	h, err := n.handle()
	if err != nil {
		return func() {}
	}
	p, _ := n.fs.hh.(pinner)
	if p != nil {
		p.pinH(h)
	}
	return holdRelease(h, p)
}

// pinFrom holds n's object as Hold does until the release, taking what the
// hold needs from f, a descriptor of the object open for writing when write
// is set, rather than reaching the object again, which once its names are
// gone may no longer be possible.
func (n *HostNode) pinFrom(f *os.File, write bool) func() {
	if n.ref == nil {
		return n.fs.held.holdFile(n, f, write)
	}
	h := n.ref.h
	if !h.adoptFrom(f) {
		return func() {}
	}
	p, _ := n.fs.hh.(pinner)
	if p != nil {
		p.pinFileH(h, f)
	}
	return holdRelease(h, p)
}

// adoptFrom references h, giving it a descriptor of f's where its own was
// closed; false when f is not of h's object.
func (h *hostHandle) adoptFrom(f *os.File) bool {
	if h.tryRef() {
		return true
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.tryRef() {
		return true
	}
	st, err := FstatOf(f)
	if err != nil || (core.NodeID{Dev: st.dev, Ino: st.ino}) != h.id {
		return false
	}
	fd, err := dupHandleFd(f)
	if err != nil {
		return false
	}
	h.install(fd)
	return true
}

// holdRelease releases a hold of h, referenced and pinned by p where set.
func holdRelease(h *hostHandle, p pinner) func() {
	var once sync.Once
	return func() {
		once.Do(func() {
			if p != nil {
				p.unpinH(h)
			}
			h.unref()
		})
	}
}

func (f *HostDirFS) rootHandle() (*hostHandle, bool) {
	if h := f.rootH.Load(); h != nil {
		return h, true
	}
	fd, ok := f.hh.rootFd()
	if !ok {
		return nil, false
	}
	h := &hostHandle{hh: f.hh, fd: fd, perm: true, kind: core.Dir, idx: -1}
	h.refs.Store(1)
	fi, err := f.hh.statH(h)
	if err != nil {
		return nil, false
	}
	h.id = fileID(fi)
	if !f.rootH.CompareAndSwap(nil, h) {
		h = f.rootH.Load()
	}
	return h, true
}

// trusted is, for a tree nothing but this filesystem changes, the epoch a
// name it looked up still reaches what it did within; nil for any other,
// and for one whose host reaches a directory by several spellings, where a
// change made through one leaves the names looked up through another.
func (f *HostDirFS) trusted() *atomic.Uint64 {
	if f.gens == nil || !f.gens.exact {
		return nil
	}
	return &f.gens.epoch
}

// walkH looks the plain names rel up one at a time below the directory
// handle d; the handle it returns is referenced once where refd is set, and
// otherwise is a trusted tree's last name left unpinned (leaf).
func (f *HostDirFS) walkH(d *hostHandle, rel string) (h *hostHandle, refd bool, err error) {
	epoch := f.trusted()
	if epoch == nil {
		if h, done, err := f.deepH(d, rel); done {
			return h, err == nil, err
		}
	}
	ns, _ := f.hh.(namedStater)
	if err := d.acquire(); err != nil {
		return nil, false, err
	}
	cur, refd := d, true
	for rel != "" && rel != "." {
		name := rel
		if i := strings.IndexByte(rel, '/'); i >= 0 {
			name, rel = rel[:i], rel[i+1:]
		} else {
			rel = ""
		}
		if cur.kind != core.Dir {
			cur.unref()
			return nil, false, syscall.ENOTDIR
		}
		l := makingLockH(cur, name)
		l.RLock()
		var k *hostHandle
		if rel == "" && epoch != nil && ns != nil {
			k, refd, err = cur.leaf(ns, name, epoch)
		} else {
			k, err = cur.child(name, epoch)
		}
		l.RUnlock()
		cur.unref()
		if err != nil {
			return nil, false, err
		}
		cur = k
	}
	return cur, refd, nil
}

// makingLockH holds a lookup of name in the directory d back while a create
// of it runs (HostDirFS.making).
func makingLockH(d *hostHandle, name string) *sync.RWMutex {
	h := uint32(2166136261) ^ uint32(uintptr(unsafe.Pointer(d))>>4)
	for i := 0; i < len(name); i++ {
		h = (h ^ uint32(name[i])) * 16777619
	}
	return &makingH[h%uint32(len(makingH))]
}

var makingH [256]sync.RWMutex

func (f *HostDirFS) handleNode(p string, h *hostHandle) *HostNode {
	return &HostNode{fs: f, p: p, kind: h.kind, id: h.id, ref: refTo(h)}
}

// at is the current path of n below its root, as laboon's own renames moved
// it: the key its directory's names are versioned by. false once its name
// was removed.
func (n *HostNode) at() (string, bool) {
	if n.ref == nil {
		return n.p, true
	}
	return n.ref.h.path()
}
