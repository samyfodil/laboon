package readonly

import (
	"errors"
	"syscall"

	. "github.com/samyfodil/laboon/core"
)

// ReadOnly wraps fs so every change fails with EROFS — a namespace mutation
// (create, link, remove, rename), and a node's or an open file's attributes,
// content or extended attributes — while lookups and reads pass through.
func ReadOnly(fs FileSystem) FileSystem { return &readOnlyFS{FileSystem: fs} }

type readOnlyFS struct{ FileSystem }

func (*readOnlyFS) ReadOnlyMount() {}

// Unwrap is the filesystem it makes read-only.
func (r *readOnlyFS) Unwrap() FileSystem { return r.FileSystem }

// Persist persists the filesystem it makes read-only.
func (r *readOnlyFS) Persist() error { return Persist(r.FileSystem) }

// UnwrapNode is the node a node of a read-only filesystem reads through to,
// n itself for any other.
func UnwrapNode(n Node) Node { return unwrap(n) }

// WrapNode is n as a read-only filesystem shows it.
func WrapNode(n Node) Node { return wrap(n) }

// UnwrapFS is the filesystem fs makes read-only, fs itself when it is not a
// read-only wrapper.
func UnwrapFS(fs FileSystem) FileSystem {
	if r, ok := fs.(*readOnlyFS); ok {
		return r.FileSystem
	}
	return fs
}

func (r *readOnlyFS) Root() Node { return wrap(r.FileSystem.Root()) }

func (r *readOnlyFS) Lookup(dir Node, name string) (Node, error) {
	n, err := r.FileSystem.Lookup(unwrap(dir), name)
	if err != nil {
		return nil, err
	}
	return wrap(n), nil
}

func (r *readOnlyFS) ReadDir(dir Node) ([]Dirent, error) { return r.FileSystem.ReadDir(unwrap(dir)) }

// StatFS reports the wrapped filesystem's statfs, when it has one.
func (r *readOnlyFS) StatFS(n Node) (StatFS, error) {
	s, ok := r.FileSystem.(StatFSer)
	if !ok {
		return StatFS{}, errors.ErrUnsupported
	}
	return s.StatFS(unwrap(n))
}

func (*readOnlyFS) Create(Node, string, CreateSpec) (Node, error) { return nil, syscall.EROFS }
func (*readOnlyFS) Link(Node, string, Node) (Node, error)         { return nil, syscall.EROFS }
func (*readOnlyFS) Remove(Node, string, bool) error               { return syscall.EROFS }
func (*readOnlyFS) Rename(Node, string, Node, string) error       { return syscall.EROFS }

func (*readOnlyFS) RenameExchange(Node, string, Node, string) error { return syscall.EROFS }

// BindSocket refuses a new name; ReachSocket passes through, so a host socket
// under a read-only bind (an X server's) stays reachable.
func (r *readOnlyFS) BindSocket(Node, string, func(string) error) (Node, error) {
	return nil, syscall.EROFS
}

// LookupPath passes through when the wrapped filesystem can look a path up
// in one step.
func (r *readOnlyFS) LookupPath(dir Node, rel string) (Node, error) {
	if l, ok := r.FileSystem.(PathLooker); ok {
		n, err := l.LookupPath(unwrap(dir), rel)
		if err != nil {
			return nil, err
		}
		return wrap(n), nil
	}
	return nil, ErrStepwise
}

func (r *readOnlyFS) ReachSocket(n Node, op func(addr string) error) error {
	s, ok := r.FileSystem.(SocketFS)
	if !ok {
		return ErrSocketUnsupported
	}
	return s.ReachSocket(unwrap(n), op)
}
