package hostfs

import (
	"path"

	"github.com/samyfodil/laboon/core"
)

// sockHost is a HostFS that binds and reaches host sockets by a short,
// confined address for a path in its tree.
type sockHost interface {
	hBindSock(p string, bind func(addr string) error) error
	hReachSock(p string, op func(addr string) error) error
}

// sockHandleHost binds a socket in a directory, and reaches one, by its
// handle, wherever it is now.
type sockHandleHost interface {
	bindSockH(d *hostHandle, name string, bind func(addr string) error) error
	reachSockH(h *hostHandle, op func(addr string) error) error
}

func (f *HostDirFS) BindSocket(dir core.Node, name string, bind func(addr string) error) (core.Node, error) {
	s, ok := f.h.(sockHost)
	if !ok {
		return nil, core.ErrSocketUnsupported
	}
	dn := dir.(*HostNode)
	defer f.changing(dn)()
	if sh, ok := f.hh.(sockHandleHost); ok && dn.ref != nil {
		d, err := dn.handle()
		if err != nil {
			return nil, err
		}
		defer d.unref()
		if err := sh.bindSockH(d, name, bind); err != nil {
			return nil, err
		}
		return f.childNode(dn, name)
	}
	at, ok := dn.at()
	if !ok {
		return nil, core.NotExist("bind", path.Join(dn.p, name))
	}
	hp, r := f.hp(path.Join(at, name)), (*idRel)(nil)
	if dn.ref == nil {
		hp, r = f.cpath(dn, name)
	}
	if err := s.hBindSock(hp, bind); err != nil {
		return nil, err
	}
	if dn.ref != nil {
		return f.childNode(dn, name)
	}
	return f.nodeVia(path.Join(at, name), r)
}

func (f *HostDirFS) ReachSocket(n core.Node, op func(addr string) error) error {
	s, ok := f.h.(sockHost)
	if !ok {
		return core.ErrSocketUnsupported
	}
	if sh, ok := f.hh.(sockHandleHost); ok && n.(*HostNode).ref != nil {
		h, err := n.(*HostNode).handle()
		if err != nil {
			return err
		}
		defer h.unref()
		return sh.reachSockH(h, op)
	}
	hn := n.(*HostNode)
	at, ok := hn.at()
	if !ok {
		return core.NotExist("connect", hn.p)
	}
	if hn.ref == nil {
		return s.hReachSock(f.npath(hn), op)
	}
	return s.hReachSock(f.hp(at), op)
}
