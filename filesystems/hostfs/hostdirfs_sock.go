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

func (f *HostDirFS) BindSocket(dir core.Node, name string, bind func(addr string) error) (core.Node, error) {
	s, ok := f.h.(sockHost)
	if !ok {
		return nil, core.ErrSocketUnsupported
	}
	dn := dir.(*HostNode)
	defer f.changing(dn)()
	at, ok := dn.at()
	if !ok {
		return nil, core.NotExist("bind", path.Join(dn.p, name))
	}
	if err := s.hBindSock(f.hp(path.Join(at, name)), bind); err != nil {
		return nil, err
	}
	if dn.ref != nil {
		return f.childNode(dn, name)
	}
	return f.node(path.Join(at, name))
}

func (f *HostDirFS) ReachSocket(n core.Node, op func(addr string) error) error {
	s, ok := f.h.(sockHost)
	if !ok {
		return core.ErrSocketUnsupported
	}
	at, ok := n.(*HostNode).at()
	if !ok {
		return core.NotExist("connect", n.(*HostNode).p)
	}
	return s.hReachSock(f.hp(at), op)
}
