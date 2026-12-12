package readonly

import (
	"errors"
	"syscall"

	. "github.com/samyfodil/laboon/core"
	"github.com/samyfodil/laboon/filesystems/internal/pass"
)

// ReadOnly wraps fs so every change fails with EROFS — a namespace mutation
// (create, link, remove, rename), and a node's or an open file's attributes,
// content or extended attributes — while lookups and reads pass through.
// It passes on every optional capability of fs, its nodes and its files that
// reads or reaches what is there; one that makes or changes something (a
// clone among them) is refused with EROFS, a writable mapping with EACCES,
// and a union's layer is named read-only. A file's Allocator, Appender and
// AppendSetter are not passed on: they act only on a file open for writing,
// which it never opens.
func ReadOnly(fs FileSystem) FileSystem {
	return pass.Wrap(&readOnlyFS{FileSystem: fs}, fs, true, true)
}

type readOnlyFS struct{ FileSystem }

// Unwrap is the filesystem it makes read-only.
func (r *readOnlyFS) Unwrap() FileSystem { return r.FileSystem }

// UnwrapNode is the node a node of a read-only filesystem reads through to,
// n itself for any other.
func UnwrapNode(n Node) Node { return unwrap(n) }

// WrapNode is n as a read-only filesystem shows it.
func WrapNode(n Node) Node { return wrap(n) }

// UnwrapFS is the filesystem fs makes read-only, fs itself when it is not a
// read-only wrapper.
func UnwrapFS(fs FileSystem) FileSystem {
	if r, ok := pass.Base(fs).(*readOnlyFS); ok {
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

func (*readOnlyFS) Tmpfile(Node, CreateSpec) (Node, File, error) { return nil, nil, syscall.EROFS }

func (*readOnlyFS) WriteFile(Node, string, CreateSpec, []byte) (Node, error) {
	return nil, syscall.EROFS
}

func (*readOnlyFS) CloneFile(Node, string, CreateSpec, Node) (Node, error) {
	return nil, syscall.EROFS
}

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

// Layer is the layer of a union holding n, read-only.
func (r *readOnlyFS) Layer(n Node) (FileSystem, Node) {
	l, ok := r.FileSystem.(Layered)
	if !ok {
		return nil, nil
	}
	lf, ln := l.Layer(unwrap(n))
	if lf == nil {
		return nil, nil
	}
	return ReadOnly(lf), wrap(ln)
}

func (r *readOnlyFS) Persist() error { return Persist(r.FileSystem) }

func (r *readOnlyFS) Confined() bool {
	c, ok := r.FileSystem.(Confined)
	return ok && c.Confined()
}

func (r *readOnlyFS) LooseNames() bool {
	l, ok := r.FileSystem.(LooseNames)
	return ok && l.LooseNames()
}

func (r *readOnlyFS) Same(a, b Node) bool {
	s, ok := r.FileSystem.(Samer)
	return ok && s.Same(unwrap(a), unwrap(b))
}

func (r *readOnlyFS) Locate(n Node) (string, bool) {
	l, ok := r.FileSystem.(Locator)
	if !ok {
		return "", false
	}
	return l.Locate(unwrap(n))
}

func (r *readOnlyFS) Parent(n Node) (Node, bool) {
	p, ok := r.FileSystem.(Parenter)
	if !ok {
		return nil, false
	}
	pn, ok := p.Parent(unwrap(n))
	if !ok {
		return nil, false
	}
	return wrap(pn), true
}
