//go:build darwin || linux || windows

package hostfs

import (
	"os"
	"sync"
	"sync/atomic"

	"github.com/samyfodil/laboon/core"
)

// heldPins are, for a filesystem whose nodes reach their objects by path,
// the objects a node holds, one per object, as every node of it is one
// inode. A held regular file keeps a descriptor opened through the name the
// holding node's lookup checked, so it is reached after its name is renamed,
// removed or taken by another object. A held directory is kept by identity
// where an open descriptor would stop a directory above it from being
// renamed (holdDirOpen unset); it gets a descriptor as laboon removes it, so
// the dead directory is still reached.
type heldPins struct {
	n  atomic.Int32
	mu sync.Mutex
	m  map[core.NodeID]*heldPin
}

type heldPin struct {
	f     *os.File // nil for a directory kept by identity
	write bool
	refs  int
	last  *core.Attr // a directory kept by identity: its attributes when last seen

	// up is, for a directory laboon removed, the directory it was removed
	// from, held (upRel) until the pin goes.
	up    *HostNode
	upRel func()
}

// hold pins n's object until the release.
func (p *heldPins) hold(n *HostNode) func() {
	return p.holdWith(n, n.openPin)
}

// holdFile pins n's object, which f has open (for writing when write is set),
// until the release, as hold does, or, where its name no longer reaches it,
// with a descriptor of f's.
func (p *heldPins) holdFile(n *HostNode, f *os.File, write bool) func() {
	if n.kind != core.Reg {
		return func() {}
	}
	return p.holdWith(n, func() (*os.File, bool) {
		if d, w := n.openPin(); d != nil {
			return d, w
		}
		d, err := dupOf(f)
		if err != nil {
			return nil, false
		}
		return d, write
	})
}

// holdWith pins n's object until the release, taking a descriptor of it from
// open where it needs one.
func (p *heldPins) holdWith(n *HostNode, open func() (*os.File, bool)) func() {
	if n.kind != core.Reg && n.kind != core.Dir {
		return func() {}
	}
	var f *os.File
	var write bool
	p.mu.Lock()
	pin := p.m[n.id]
	p.mu.Unlock()
	if pin == nil && (n.kind == core.Reg || holdDirOpen) {
		if f, write = open(); f == nil {
			return func() {}
		}
	}
	p.mu.Lock()
	if pin = p.m[n.id]; pin == nil {
		if p.m == nil {
			p.m = map[core.NodeID]*heldPin{}
		}
		pin = &heldPin{f: f, write: write}
		p.m[n.id] = pin
		p.n.Add(1)
		f = nil
	}
	pin.refs++
	p.mu.Unlock()
	if f != nil {
		f.Close()
	}
	var once sync.Once
	return func() { once.Do(func() { p.release(n.id, pin) }) }
}

func (p *heldPins) release(id core.NodeID, pin *heldPin) {
	p.mu.Lock()
	pin.refs--
	last := pin.refs == 0
	if last {
		delete(p.m, id)
		p.n.Add(-1)
	}
	p.mu.Unlock()
	if last && pin.f != nil {
		pin.f.Close()
	}
	if last && pin.upRel != nil {
		pin.upRel()
	}
}

// file runs use on id's pin descriptor while it is kept; false when id is
// not held by a descriptor.
func (p *heldPins) file(id core.NodeID, use func(f *os.File)) bool {
	if p.n.Load() == 0 {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	pin := p.m[id]
	if pin == nil || pin.f == nil {
		return false
	}
	use(pin.f)
	return true
}

// seen records a, the attributes of id, a directory kept by identity, when
// held.
func (p *heldPins) seen(id core.NodeID, a core.Attr) {
	if p.n.Load() == 0 {
		return
	}
	p.mu.Lock()
	if pin := p.m[id]; pin != nil && pin.f == nil {
		pin.last = &a
	}
	p.mu.Unlock()
}

// lost is, for id, a held directory kept by identity that the host destroyed
// (it was removed by another program, so no descriptor kept it), its
// attributes when last seen with no names left, as Linux reports an unlinked
// directory a process still holds.
func (p *heldPins) lost(id core.NodeID) (core.Attr, bool) {
	if p.n.Load() == 0 {
		return core.Attr{}, false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	pin := p.m[id]
	if pin == nil || pin.last == nil {
		return core.Attr{}, false
	}
	a := *pin.last
	a.Nlink = 0
	return a, true
}

// holds is whether id is held.
func (p *heldPins) holds(id core.NodeID) bool {
	if p.n.Load() == 0 {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.m[id] != nil
}

// dup is a new descriptor of id's pin for an open with flags, which the
// pin's own access must cover; nil when id is not held by a descriptor.
func (p *heldPins) dup(id core.NodeID, flags int) (f *os.File, err error) {
	p.file(id, func(pf *os.File) {
		if flags&(os.O_WRONLY|os.O_RDWR) != 0 && !p.m[id].write {
			err = core.Errno(13)
			return
		}
		f, err = dupOf(pf)
	})
	return f, err
}

// stat is id's attributes through its pin, false when id is not held by a
// descriptor.
func (p *heldPins) stat(id core.NodeID) (a core.Attr, ok bool) {
	p.file(id, func(pf *os.File) {
		st, err := FstatOf(pf)
		if err != nil {
			return
		}
		a, ok = attrFromHostStat(st), true
		if unlinkedPin(pf) {
			a.Nlink = 0
		}
	})
	return a, ok
}

// open opens n's object with flags through its name, checked to reach it
// before anything (a truncation) acts on what was opened, or, where the name
// no longer reaches a held object, through its pin. A name that reaches
// another object fails ErrStale, for the caller to look it up again.
func (p *heldPins) open(n *HostNode, flags int) (*os.File, error) {
	f, err := n.fs.h.hOpen(n.fs.npath(n), flags&^os.O_TRUNC, 0)
	if err == nil {
		if n.opened(f) {
			if flags&os.O_TRUNC != 0 && flags&(os.O_WRONLY|os.O_RDWR) != 0 {
				if err = n.truncate(f, flags); err != nil {
					f.Close()
					return nil, err
				}
			}
			return f, nil
		}
		f.Close()
		err = core.Stale("open", n.p)
	}
	if !p.holds(n.id) {
		return nil, err
	}
	g, gerr := p.dup(n.id, flags)
	if g == nil && gerr == nil {
		return nil, err
	}
	if gerr == nil && flags&os.O_TRUNC != 0 && flags&(os.O_WRONLY|os.O_RDWR) != 0 {
		if gerr = g.Truncate(0); gerr != nil {
			g.Close()
		}
	}
	if gerr != nil {
		return nil, gerr
	}
	return g, nil
}

// opened is whether f is n's object.
func (n *HostNode) opened(f *os.File) bool {
	st, err := FstatOf(f)
	return err == nil && (core.NodeID{Dev: st.dev, Ino: st.ino}) == n.id
}

// truncate empties n's object, open as f with flags: through f, or, for an
// append-only f (which Windows cannot truncate through), through a second
// open of the name checked to reach the same object.
func (n *HostNode) truncate(f *os.File, flags int) error {
	if flags&os.O_APPEND == 0 {
		return f.Truncate(0)
	}
	w, err := n.fs.h.hOpen(n.fs.npath(n), os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	defer w.Close()
	if !n.opened(w) {
		return core.Stale("open", n.p)
	}
	return w.Truncate(0)
}

// replaceDir removes the directory rel, reached at tp (through r where set),
// that a rename of the directory at fp onto it replaces, when it is held by
// identity, as removeDir does, for the rename to take its name; false when
// the rename removes no held directory.
func (p *heldPins) replaceDir(f *HostDirFS, fp, tp, rel string, r *idRel, up *HostNode) (bool, error) {
	if holdDirOpen || p.n.Load() == 0 {
		return false, nil
	}
	tfi, err := f.h.hLstat(tp)
	if err != nil || HostKind(tfi) != core.Dir || !p.holds(fileID(tfi)) {
		return false, nil
	}
	ffi, err := f.h.hLstat(fp)
	if err != nil || HostKind(ffi) != core.Dir || fileID(ffi) == fileID(tfi) {
		return false, nil
	}
	return true, p.removeDir(f, rel, tp, r, up)
}

// removeDir removes the directory rel, reached at hp (through r where set),
// from the directory up. Held by identity, it keeps a descriptor once it is
// gone, and holds up as the directory ".." from it goes to, as a Linux
// dentry pins its parent.
func (p *heldPins) removeDir(f *HostDirFS, rel, hp string, r *idRel, up *HostNode) error {
	if holdDirOpen || p.n.Load() == 0 {
		return f.h.hUnlink(hp, true)
	}
	fi, err := f.h.hLstat(hp)
	if err != nil {
		return f.h.hUnlink(hp, true)
	}
	id := fileID(fi)
	if !p.holds(id) {
		return f.h.hUnlink(hp, true)
	}
	n := &HostNode{fs: f, p: rel, kind: core.Dir, id: id, via: r}
	d, _ := n.openPin()
	p.mu.Lock()
	pin := p.m[id]
	if pin != nil && pin.f == nil && d != nil {
		pin.f, d = d, nil
	}
	p.mu.Unlock()
	if d != nil {
		d.Close()
	}
	err = f.h.hUnlink(hp, true)
	p.mu.Lock()
	if pin != nil && pin.f != nil && !unlinkedPin(pin.f) {
		d, pin.f = pin.f, nil
	}
	p.mu.Unlock()
	if d != nil {
		d.Close()
	}
	if pin != nil && err == nil {
		rel := up.Hold()
		p.mu.Lock()
		if p.m[id] == pin && pin.up == nil {
			pin.up, pin.upRel, rel = up, rel, nil
		}
		p.mu.Unlock()
		if rel != nil {
			rel()
		}
	}
	return err
}

// upOf is the directory laboon removed the held directory id from.
func (p *heldPins) upOf(id core.NodeID) (*HostNode, bool) {
	if p.n.Load() == 0 {
		return nil, false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	pin := p.m[id]
	if pin == nil || pin.up == nil {
		return nil, false
	}
	return pin.up, true
}

// openPin opens n's object through its name, a regular file read-write where
// the host lets it, else read-only, and only if the name still reaches n's
// object.
func (n *HostNode) openPin() (*os.File, bool) {
	accs := []int{os.O_RDWR, os.O_RDONLY}
	if n.kind == core.Dir {
		accs = accs[1:]
	}
	for _, acc := range accs {
		f, err := n.fs.h.hOpen(n.fs.npath(n), acc, 0)
		if err != nil {
			continue
		}
		if st, err := FstatOf(f); err != nil || (core.NodeID{Dev: st.dev, Ino: st.ino}) != n.id {
			f.Close()
			return nil, false
		}
		return f, acc == os.O_RDWR
	}
	return nil, false
}
