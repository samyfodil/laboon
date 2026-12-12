package bind

import (
	"errors"
	"runtime"
	"strings"
	"syscall"

	. "github.com/samyfodil/laboon/core"
	"github.com/samyfodil/laboon/filesystems/internal/pass"
)

// Bind presents the subtree rooted at root (a node of fs) as its own
// FileSystem, for a bind mount. Its root is root and every operation under it
// runs on fs with fs's own nodes — the nodes are forwarded unwrapped, so a
// backend that checks a node's concrete type (the overlay's hardlink) still
// sees its own. It is mounted in a Namespace like any other FileSystem, so a
// path under the bind resolves through the same walk and policy hook.
type bindFS struct {
	fs   FileSystem
	root Node
}

// Bind makes a FileSystem presenting fs's subtree at root. A bind of a
// read-only filesystem is read-only, as a bind mount keeps its source's
// MNT_READONLY. The bind holds root for as long as it lives, as a mount pins
// its root dentry: it stays the directory it was bound from, whatever is
// renamed onto or away from that directory's name.
//
// It passes on every optional capability fs has. A bind's root is another
// directory than fs's, so where fs versions its directories, the bind's
// versions move on a change anywhere in fs.
func Bind(fs FileSystem, root Node) FileSystem {
	b := &bindFS{fs: fs, root: root}
	runtime.AddCleanup(b, func(release func()) { release() }, Hold(root))
	return pass.Wrap(b, fs, IsReadOnly(fs), false)
}

func (b *bindFS) Root() Node                                 { return b.root }
func (b *bindFS) Lookup(dir Node, name string) (Node, error) { return b.fs.Lookup(dir, name) }
func (b *bindFS) ReadDir(dir Node) ([]Dirent, error)         { return b.fs.ReadDir(dir) }
func (b *bindFS) Create(dir Node, name string, spec CreateSpec) (Node, error) {
	return b.fs.Create(dir, name, spec)
}
func (b *bindFS) Link(dir Node, name string, target Node) (Node, error) {
	return b.fs.Link(dir, name, target)
}
func (b *bindFS) Remove(dir Node, name string, isDir bool) error {
	return b.fs.Remove(dir, name, isDir)
}
func (b *bindFS) Rename(fromDir Node, from string, toDir Node, to string) error {
	return b.fs.Rename(fromDir, from, toDir, to)
}

// Unwrap is the filesystem the bind presents a subtree of.
func (b *bindFS) Unwrap() FileSystem { return b.fs }

// The optional capabilities forward to fs, answering as an absent capability
// would when fs lacks one.

func (b *bindFS) StatFS(n Node) (StatFS, error) {
	s, ok := b.fs.(StatFSer)
	if !ok {
		return StatFS{}, errors.ErrUnsupported
	}
	return s.StatFS(n)
}

func (b *bindFS) Tmpfile(dir Node, spec CreateSpec) (Node, File, error) {
	return Tmpfile(b.fs, dir, spec)
}

func (b *bindFS) WriteFile(dir Node, name string, spec CreateSpec, data []byte) (Node, error) {
	return WriteFile(b.fs, dir, name, spec, data)
}

func (b *bindFS) CloneFile(dir Node, name string, spec CreateSpec, src Node) (Node, error) {
	return CloneFile(b.fs, dir, name, spec, src)
}

func (b *bindFS) LookupPath(dir Node, rel string) (Node, error) {
	l, ok := b.fs.(PathLooker)
	if !ok {
		return nil, ErrStepwise
	}
	return l.LookupPath(dir, rel)
}

func (b *bindFS) Layer(n Node) (FileSystem, Node) {
	l, ok := b.fs.(Layered)
	if !ok {
		return nil, nil
	}
	return l.Layer(n)
}

func (b *bindFS) Persist() error { return Persist(b.fs) }

func (b *bindFS) Confined() bool {
	c, ok := b.fs.(Confined)
	return ok && c.Confined()
}

func (b *bindFS) LooseNames() bool {
	l, ok := b.fs.(LooseNames)
	return ok && l.LooseNames()
}

func (b *bindFS) RenameExchange(fromDir Node, from string, toDir Node, to string) error {
	x, ok := b.fs.(ExchangeRenamer)
	if !ok {
		return syscall.EINVAL
	}
	return x.RenameExchange(fromDir, from, toDir, to)
}

func (b *bindFS) BindSocket(dir Node, name string, bind func(addr string) error) (Node, error) {
	s, ok := b.fs.(SocketFS)
	if !ok {
		return nil, ErrSocketUnsupported
	}
	return s.BindSocket(dir, name, bind)
}

func (b *bindFS) ReachSocket(n Node, op func(addr string) error) error {
	s, ok := b.fs.(SocketFS)
	if !ok {
		return ErrSocketUnsupported
	}
	return s.ReachSocket(n, op)
}

func (b *bindFS) Same(x, y Node) bool {
	s, ok := b.fs.(Samer)
	return ok && s.Same(x, y)
}

// Locate is where fs finds n now, below the bind's root.
func (b *bindFS) Locate(n Node) (string, bool) {
	l, ok := b.fs.(Locator)
	if !ok {
		return "", false
	}
	p, ok := l.Locate(n)
	if !ok {
		return "", false
	}
	r, ok := l.Locate(b.root)
	switch {
	case !ok:
		return "", false
	case r == "":
		return p, true
	case p == r:
		return "", true
	case strings.HasPrefix(p, r+"/"):
		return p[len(r)+1:], true
	}
	return "", false
}

// Parent is the directory fs says n was last in; false for the bind's root.
func (b *bindFS) Parent(n Node) (Node, bool) {
	p, ok := b.fs.(Parenter)
	if !ok || n.ID() == b.root.ID() {
		return nil, false
	}
	return p.Parent(n)
}
