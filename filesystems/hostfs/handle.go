//go:build darwin || linux || windows

package hostfs

import (
	"os"
	"sync"
	"sync/atomic"
	"syscall"

	"github.com/samyfodil/laboon/core"
)

// handleHost is a HostFS that reaches objects through descriptors it pins: a
// lookup is one walk below an already pinned directory that follows no
// symlink, and every later operation on the object goes through its handle,
// so a name swapped between a lookup and the operation after it cannot
// redirect the operation to another object.
type handleHost interface {
	rootFd() (int, bool)
	lookupH(dir *hostHandle, rel string) (*hostHandle, os.FileInfo, error)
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
	idAt(dir *hostHandle, name string) (core.NodeID, bool)
}

// hostHandle pins one host object for the HostNodes that name it.
type hostHandle struct {
	fd int // the object's descriptor, or -1 where it is reached by parent and name
	id core.NodeID
	// parent and name are the non-directory's name in its directory's handle,
	// which this handle holds: the only way to reach an object the host pins
	// no descriptor of (darwin), and the way to open one without the host's
	// /proc (Linux).
	parent *hostHandle
	name   string
	refs   atomic.Int32 // holds plus operations in flight; -1 once closed
	used   atomic.Bool  // reached since the eviction sweep last passed it
	idx    int          // position in handles.all, under handles.mu
}

// acquire references h for one use; false once h is closed.
func (h *hostHandle) acquire() bool {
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

func (h *hostHandle) unref() { h.refs.Add(-1) }

// permHandle is a handle the backend owns (its root), never closed here.
func permHandle(fd int) *hostHandle {
	h := &hostHandle{fd: fd}
	h.refs.Store(1)
	return h
}

// handleTable bounds the descriptors pinned for unheld nodes. A handle that
// something references (a hold or an operation in flight) is never closed;
// past the budget, unreferenced handles are closed least recently reached
// first, and a node that still names one looks its name up fresh.
type handleTable struct {
	mu   sync.Mutex
	all  []*hostHandle
	byID map[core.NodeID][]*hostHandle
	hand int
	max  int // budget, from the descriptor limit
	next int // table size that triggers the next sweep
}

var handles handleTable

// newHandle tracks the descriptor fd of the object id as a handle referenced
// once, for the operation that made it.
func newHandle(fd int, id core.NodeID) *hostHandle {
	h := &hostHandle{fd: fd, id: id}
	h.refs.Store(1)
	h.used.Store(true)
	handles.add(h)
	return h
}

// newNamedHandle is a handle of the object id named name in the directory
// handle parent, which the caller has referenced, pinned by fd or by nothing
// (-1); the new handle holds the directory for as long as it lives.
func newNamedHandle(fd int, parent *hostHandle, name string, id core.NodeID) *hostHandle {
	parent.refs.Add(1)
	h := &hostHandle{fd: fd, id: id, parent: parent, name: name}
	h.refs.Store(1)
	h.used.Store(true)
	handles.add(h)
	return h
}

func (t *handleTable) add(h *hostHandle) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.max == 0 {
		t.max = handleBudget()
		t.next = t.max
		t.byID = map[core.NodeID][]*hostHandle{}
	}
	h.idx = len(t.all)
	t.all = append(t.all, h)
	t.byID[h.id] = append(t.byID[h.id], h)
	if len(t.all) > t.next {
		t.evict()
		t.next = max(t.max, len(t.all)+t.max/4)
	}
}

// evict is a clock sweep closing unreferenced handles until the table is
// within budget or every handle has been passed twice.
func (t *handleTable) evict() {
	for scanned := 0; len(t.all) > t.max && scanned < 2*len(t.all); scanned++ {
		if t.hand >= len(t.all) {
			t.hand = 0
		}
		h := t.all[t.hand]
		if h.used.Swap(false) || !h.refs.CompareAndSwap(0, -1) {
			t.hand++
			continue
		}
		t.remove(h)
	}
}

// remove closes h, which the caller marked closed, and forgets it.
func (t *handleTable) remove(h *hostHandle) {
	last := t.all[len(t.all)-1]
	t.all[h.idx], last.idx = last, h.idx
	t.all = t.all[:len(t.all)-1]
	same := t.byID[h.id]
	for i, o := range same {
		if o == h {
			same[i] = same[len(same)-1]
			same = same[:len(same)-1]
			break
		}
	}
	if len(same) == 0 {
		delete(t.byID, h.id)
	} else {
		t.byID[h.id] = same
	}
	if h.fd >= 0 {
		closeHandleFd(h.fd)
	}
	if h.parent != nil {
		h.parent.unref()
	}
}

// unpinned closes the unreferenced handles of the object id, which lost a
// name: one that has lost its last stays allocated on the host while a
// descriptor pins it, where Linux frees it once nothing uses it. A handle is
// matched by identity only while open, when its object cannot be reused.
func (t *handleTable) unpinned(id core.NodeID) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, h := range append([]*hostHandle(nil), t.byID[id]...) {
		if h.refs.CompareAndSwap(0, -1) {
			t.remove(h)
		}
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

// nodeRef is the handle a HostNode and its clones reach their object by.
type nodeRef struct{ h atomic.Pointer[hostHandle] }

func refTo(h *hostHandle) *nodeRef {
	r := &nodeRef{}
	r.h.Store(h)
	return r
}

// handle is n's handle, referenced for one operation; the caller unrefs it.
// A handle closed while nothing held it is replaced by a fresh lookup of n's
// name. A name that now leads to another object fails: the node is the
// object its lookup found, and it never acts on another.
func (n *HostNode) handle() (*hostHandle, error) {
	for {
		h := n.ref.h.Load()
		if h.acquire() {
			return h, nil
		}
		nh, _, err := n.fs.lookupFromRoot(n.p)
		if err != nil {
			return nil, err
		}
		if nh.id != n.id {
			nh.unref()
			return nil, core.NotExist("lookup", n.p)
		}
		if n.ref.h.CompareAndSwap(h, nh) {
			return nh, nil
		}
		nh.unref()
	}
}

// Hold pins n's object until the release.
func (n *HostNode) Hold() func() {
	if n.ref == nil {
		return func() {}
	}
	h, err := n.handle()
	if err != nil {
		return func() {}
	}
	var once sync.Once
	return func() { once.Do(h.unref) }
}

func (f *HostDirFS) rootHandle() (*hostHandle, bool) {
	if h := f.rootH.Load(); h != nil {
		return h, true
	}
	fd, ok := f.hh.rootFd()
	if !ok {
		return nil, false
	}
	h := permHandle(fd)
	if !f.rootH.CompareAndSwap(nil, h) {
		h = f.rootH.Load()
	}
	return h, true
}

// lookupFromRoot looks p, plain names from the root, up through the root's
// handle; the handle it returns is referenced once.
func (f *HostDirFS) lookupFromRoot(p string) (*hostHandle, os.FileInfo, error) {
	r, ok := f.rootHandle()
	if !ok {
		return nil, nil, core.NotExist("lookup", p)
	}
	return f.hh.lookupH(r, p)
}

func (f *HostDirFS) handleNode(p string, h *hostHandle, fi os.FileInfo) *HostNode {
	n := f.nodeOf(p, fi)
	n.ref = refTo(h)
	return n
}
