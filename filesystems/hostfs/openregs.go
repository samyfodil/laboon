//go:build darwin || linux || windows

package hostfs

import (
	"sync"
	"sync/atomic"

	"github.com/samyfodil/laboon/core"
)

// openRegs counts, by object, the regular files open through a filesystem's
// nodes, where a node reaches an object no name reaches any more only through
// a pin descriptor opened while a name still did: a host handle that cannot
// reopen its object from a descriptor (a pinner), or a node bound to its
// path. Before laboon removes or replaces a name of such an object, the
// object is pinned, until its last open file is closed, so an open of a
// /proc/<pid>/fd link to one of its files reaches it with any access its
// permissions allow, as on Linux. Nothing is pinned for a file whose names
// stay.
type openRegs struct {
	n  atomic.Int32
	mu sync.Mutex
	m  map[core.NodeID]*openReg
}

// openReg is one object's count of open files, and its pin's release once
// one of its names was removed.
type openReg struct {
	o     *openRegs
	id    core.NodeID
	files int
	rel   func()
}

// pinsByID is whether f's nodes reach an object no name reaches only through
// a pin taken while a name did.
func (f *HostDirFS) pinsByID() bool {
	if f.hh == nil {
		return true
	}
	_, ok := f.hh.(pinner)
	return ok
}

// add counts a file opened on id.
func (o *openRegs) add(id core.NodeID) *openReg {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.m == nil {
		o.m = map[core.NodeID]*openReg{}
	}
	r := o.m[id]
	if r == nil {
		r = &openReg{o: o, id: id}
		o.m[id] = r
		o.n.Add(1)
	}
	r.files++
	return r
}

// again counts another file open on r's object.
func (r *openReg) again() *openReg {
	r.o.mu.Lock()
	r.files++
	r.o.mu.Unlock()
	return r
}

// done counts a file of r's object closed; the last one releases its pin.
func (r *openReg) done() {
	o := r.o
	o.mu.Lock()
	r.files--
	var rel func()
	if r.files == 0 {
		rel, r.rel = r.rel, nil
		delete(o.m, r.id)
		o.n.Add(-1)
	}
	o.mu.Unlock()
	if rel != nil {
		rel()
	}
}

// unpinned is whether a file is open on id, with no pin yet.
func (o *openRegs) unpinned(id core.NodeID) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	r := o.m[id]
	return r != nil && r.rel == nil
}

// keep gives id's open files the pin rel releases, unless they have one or
// are gone.
func (o *openRegs) keep(id core.NodeID, rel func()) {
	o.mu.Lock()
	r := o.m[id]
	if r != nil && r.rel == nil {
		r.rel, rel = rel, nil
	}
	o.mu.Unlock()
	if rel != nil {
		rel()
	}
}

// pinOpen pins the regular file name in dir names before that name is
// removed or replaced, when a file is open on it (openRegs).
func (f *HostDirFS) pinOpen(dir *HostNode, name string) {
	if f.opens.n.Load() == 0 {
		return
	}
	c, err := f.Lookup(dir, name)
	if err != nil {
		return
	}
	n, ok := c.(*HostNode)
	if !ok || n.kind != core.Reg || !f.opens.unpinned(n.id) {
		return
	}
	f.opens.keep(n.id, n.Hold())
}
