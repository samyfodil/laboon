package harden

import (
	"errors"
	"syscall"

	. "github.com/samyfodil/laboon/core"
	"github.com/samyfodil/laboon/filesystems/internal/pass"
)

// HardenFS wraps fs and removes capabilities an embedder does not want a mounted
// filesystem to carry, each denied with EPERM and the rest passing through. It
// composes with the other wrappers (ReadOnly, the backends), so a mount can be
// assembled from independent, orthogonal properties:
//
//	HardenFS(NewMemFS(), WithNoSymLink(), WithNoDevice(), WithNoSocket())
//
// WithConfinedLinks additionally makes symlinks resolve relative to this
// filesystem's own root rather than the namespace root (see Confined), so a
// symlink inside the instance cannot name a path outside it.
//
// It passes on every optional capability fs has, each held to the same
// checks: a socket bound, or a file written in bulk or cloned, is denied as
// its Create is, and the layer a union names is hardened alike.
func HardenFS(fs FileSystem, opts ...HardenOption) FileSystem {
	h := &hardenFS{FileSystem: fs}
	for _, o := range opts {
		o(h)
	}
	return h.wrap()
}

func (h *hardenFS) wrap() FileSystem {
	return pass.Wrap(h, h.FileSystem, IsReadOnly(h.FileSystem), true)
}

// A HardenOption turns off one capability of a HardenFS.
type HardenOption func(*hardenFS)

// WithNoHardLink denies hardlink creation (link → EPERM).
func WithNoHardLink() HardenOption { return func(h *hardenFS) { h.noHardLink = true } }

// WithNoSymLink denies symlink creation (symlink → EPERM).
func WithNoSymLink() HardenOption { return func(h *hardenFS) { h.noSymLink = true } }

// WithNoDevice denies device-node creation (mknod of a char/block device → EPERM).
func WithNoDevice() HardenOption { return func(h *hardenFS) { h.noDevice = true } }

// WithNoSocket denies filesystem-socket creation (mknod of a socket → EPERM).
func WithNoSocket() HardenOption { return func(h *hardenFS) { h.noSocket = true } }

// WithNoFifo denies named-pipe creation (mknod of a fifo → EPERM).
func WithNoFifo() HardenOption { return func(h *hardenFS) { h.noFifo = true } }

// WithConfinedLinks makes the resolver treat this filesystem as a symlink
// confinement boundary (see Confined).
func WithConfinedLinks() HardenOption { return func(h *hardenFS) { h.confined = true } }

type hardenFS struct {
	FileSystem
	noHardLink bool
	noSymLink  bool
	noDevice   bool
	noSocket   bool
	noFifo     bool
	confined   bool
}

// denied is whether an object of kind k may not be made.
func (h *hardenFS) denied(k Kind) bool {
	switch k {
	case Symlink:
		return h.noSymLink
	case Chardev, Blockdev:
		return h.noDevice
	case Socket:
		return h.noSocket
	case Fifo:
		return h.noFifo
	}
	return false
}

func (h *hardenFS) Create(dir Node, name string, spec CreateSpec) (Node, error) {
	if h.denied(spec.Kind) {
		return nil, syscall.EPERM
	}
	return h.FileSystem.Create(dir, name, spec)
}

func (h *hardenFS) WriteFile(dir Node, name string, spec CreateSpec, data []byte) (Node, error) {
	if h.denied(spec.Kind) {
		return nil, syscall.EPERM
	}
	return WriteFile(h.FileSystem, dir, name, spec, data)
}

func (h *hardenFS) CloneFile(dir Node, name string, spec CreateSpec, src Node) (Node, error) {
	if h.denied(spec.Kind) {
		return nil, syscall.EPERM
	}
	return CloneFile(h.FileSystem, dir, name, spec, src)
}

func (h *hardenFS) BindSocket(dir Node, name string, bind func(addr string) error) (Node, error) {
	if h.noSocket {
		return nil, syscall.EPERM
	}
	s, ok := h.FileSystem.(SocketFS)
	if !ok {
		return nil, ErrSocketUnsupported
	}
	return s.BindSocket(dir, name, bind)
}

func (h *hardenFS) ReachSocket(n Node, op func(addr string) error) error {
	s, ok := h.FileSystem.(SocketFS)
	if !ok {
		return ErrSocketUnsupported
	}
	return s.ReachSocket(n, op)
}

// Layer is the layer of a union holding n, hardened as h is.
func (h *hardenFS) Layer(n Node) (FileSystem, Node) {
	l, ok := h.FileSystem.(Layered)
	if !ok {
		return nil, nil
	}
	lf, ln := l.Layer(n)
	if lf == nil {
		return nil, nil
	}
	lh := *h
	lh.FileSystem = lf
	return lh.wrap(), ln
}

func (h *hardenFS) Link(dir Node, name string, target Node) (Node, error) {
	if h.noHardLink {
		return nil, syscall.EPERM
	}
	return h.FileSystem.Link(dir, name, target)
}

func (h *hardenFS) Tmpfile(dir Node, spec CreateSpec) (Node, File, error) {
	return Tmpfile(h.FileSystem, dir, spec)
}

// Confined reports whether the resolver should treat this filesystem as a
// symlink boundary: a symlink read from it resolves relative to the filesystem's
// own mount point, so an absolute target restarts at that root (not the
// namespace root) and "../" cannot climb above it. Navigation into and out of
// the mount by path is unaffected — only symlink targets are confined. This is a
// hardening choice an embedder opts into (WithConfinedLinks); a guest tmpfs is
// deliberately not confined, so it keeps exact Linux symlink semantics.
func (h *hardenFS) Confined() bool {
	c, ok := h.FileSystem.(Confined)
	return h.confined || ok && c.Confined()
}

// Unwrap is the filesystem it hardens.
func (h *hardenFS) Unwrap() FileSystem { return h.FileSystem }

func (h *hardenFS) RenameExchange(fromDir Node, from string, toDir Node, to string) error {
	x, ok := h.FileSystem.(ExchangeRenamer)
	if !ok {
		return syscall.EINVAL
	}
	return x.RenameExchange(fromDir, from, toDir, to)
}

func (h *hardenFS) LookupPath(dir Node, rel string) (Node, error) {
	l, ok := h.FileSystem.(PathLooker)
	if !ok {
		return nil, ErrStepwise
	}
	return l.LookupPath(dir, rel)
}

func (h *hardenFS) StatFS(n Node) (StatFS, error) {
	s, ok := h.FileSystem.(StatFSer)
	if !ok {
		return StatFS{}, errors.ErrUnsupported
	}
	return s.StatFS(n)
}

func (h *hardenFS) Persist() error { return Persist(h.FileSystem) }

func (h *hardenFS) LooseNames() bool {
	l, ok := h.FileSystem.(LooseNames)
	return ok && l.LooseNames()
}

func (h *hardenFS) Same(a, b Node) bool {
	s, ok := h.FileSystem.(Samer)
	return ok && s.Same(a, b)
}

func (h *hardenFS) Locate(n Node) (string, bool) {
	l, ok := h.FileSystem.(Locator)
	if !ok {
		return "", false
	}
	return l.Locate(n)
}

func (h *hardenFS) Parent(n Node) (Node, bool) {
	p, ok := h.FileSystem.(Parenter)
	if !ok {
		return nil, false
	}
	return p.Parent(n)
}
