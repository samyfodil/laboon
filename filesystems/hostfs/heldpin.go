//go:build darwin || linux || windows

package hostfs

import (
	"os"
	"sync"
	"sync/atomic"

	"github.com/samyfodil/laboon/core"
)

// heldPins are, for a filesystem whose nodes reach their objects by path,
// the objects a node holds: a descriptor of each, opened through the name
// the holding node's lookup checked, so a held object is reached after its
// name is renamed, removed or taken by another object. One per object, as
// every node of it is one inode.
type heldPins struct {
	n  atomic.Int32
	mu sync.Mutex
	m  map[core.NodeID]*heldPin
}

type heldPin struct {
	f     *os.File
	write bool
	refs  int
}

// hold pins n's object until the release.
func (p *heldPins) hold(n *HostNode) func() {
	if n.kind != core.Reg {
		return func() {}
	}
	p.mu.Lock()
	pin := p.m[n.id]
	p.mu.Unlock()
	if pin == nil {
		f, write := n.openPin()
		if f == nil {
			return func() {}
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
	} else {
		p.mu.Lock()
		if p.m[n.id] != pin {
			p.mu.Unlock()
			return p.hold(n)
		}
		pin.refs++
		p.mu.Unlock()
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
	if last {
		pin.f.Close()
	}
}

// dup is a new descriptor of id's pin for an open with flags, which the
// pin's own access must cover; nil when id is not held.
func (p *heldPins) dup(id core.NodeID, flags int) (*os.File, error) {
	if p.n.Load() == 0 {
		return nil, nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	pin := p.m[id]
	if pin == nil {
		return nil, nil
	}
	if flags&(os.O_WRONLY|os.O_RDWR) != 0 && !pin.write {
		return nil, core.Errno(13)
	}
	return dupOf(pin.f)
}

// open opens n's object with flags through its name or, where the name no
// longer reaches a held object, through its pin.
func (p *heldPins) open(n *HostNode, flags int) (*os.File, error) {
	if p.n.Load() == 0 || !p.holds(n.id) {
		return n.fs.h.hOpen(n.fs.hp(n.p), flags, 0)
	}
	f, err := n.fs.h.hOpen(n.fs.hp(n.p), flags&^os.O_TRUNC, 0)
	if err == nil {
		if st, serr := FstatOf(f); serr == nil && (core.NodeID{Dev: st.dev, Ino: st.ino}) == n.id {
			if flags&os.O_TRUNC != 0 && flags&(os.O_WRONLY|os.O_RDWR) != 0 {
				if err = f.Truncate(0); err != nil {
					f.Close()
					return nil, err
				}
			}
			return f, nil
		}
		f.Close()
	}
	g, gerr := p.dup(n.id, flags)
	if g == nil && gerr == nil {
		if err == nil {
			err = core.NotExist("open", n.p)
		}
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

func (p *heldPins) holds(id core.NodeID) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.m[id] != nil
}

// stat is id's attributes through its pin, false when id is not held.
func (p *heldPins) stat(id core.NodeID) (core.Attr, bool) {
	if p.n.Load() == 0 {
		return core.Attr{}, false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	pin := p.m[id]
	if pin == nil {
		return core.Attr{}, false
	}
	st, err := FstatOf(pin.f)
	if err != nil {
		return core.Attr{}, false
	}
	a := attrFromHostStat(st)
	if unlinkedPin(pin.f) {
		a.Nlink = 0
	}
	return a, true
}

// openPin opens n's object through its name, read-write where the host lets
// it, else read-only, and only if the name still reaches n's object.
func (n *HostNode) openPin() (*os.File, bool) {
	for _, acc := range []int{os.O_RDWR, os.O_RDONLY} {
		f, err := n.fs.h.hOpen(n.fs.hp(n.p), acc, 0)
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
