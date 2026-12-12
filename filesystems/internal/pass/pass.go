// Package pass gives a wrapper filesystem the marks of the one it wraps. Most
// optional capabilities a wrapper passes on as methods that answer as an
// absent capability does when the wrapped filesystem lacks one. A mark is
// told by whether a type has it, so the wrapper has to be of a type that has
// it exactly when the wrapped filesystem does: being generational and owning
// its names (the resolver caches walks by them) and being read-only.
package pass

import "github.com/samyfodil/laboon/core"

// FS is a wrapper filesystem with every optional capability passed on.
type FS interface {
	core.WriteFileSystem
	core.ExchangeRenamer
	core.Confined
	core.LooseNames
	core.PathLooker
	core.Layered
	core.Persister
	core.Tmpfiler
	core.SocketFS
	core.StatFSer
	core.Parenter
	core.Locator
	core.Samer
	core.FileCloner
	Unwrap() core.FileSystem
}

// Wrap is base, a wrapper of inner, marked read-only when ro, and generational
// and owning its names as inner is. dirs is whether base's directories are
// inner's, at the same paths from the root; when they are not (a bind's root is
// another directory), a change anywhere in inner moves every directory's
// version.
func Wrap(base FS, inner core.FileSystem, ro, dirs bool) core.FileSystem {
	g, ok := inner.(core.Generational)
	if !ok {
		if ro {
			return &roFS{base}
		}
		return base
	}
	gf := genFS{FS: base, g: g}
	if d, ok := inner.(core.DirGenerational); ok && dirs {
		gf.d = d
	}
	_, owned := inner.(core.OwnedNames)
	switch {
	case owned && ro:
		return &roOwnedFS{ownedFS{gf}}
	case owned:
		return &ownedFS{gf}
	case ro:
		return &roGenFS{gf}
	}
	return &gf
}

// Base is the wrapper fs is made from, fs itself when Wrap did not make it.
func Base(fs core.FileSystem) core.FileSystem {
	switch w := fs.(type) {
	case *roFS:
		return w.FS
	case *genFS:
		return w.FS
	case *ownedFS:
		return w.FS
	case *roGenFS:
		return w.FS
	case *roOwnedFS:
		return w.FS
	}
	return fs
}

// genFS is generational as the filesystem it wraps is. Without that
// filesystem's directory versions, each directory's is its whole generation.
type genFS struct {
	FS
	g core.Generational
	d core.DirGenerational
}

func (f *genFS) Gen() uint64 { return f.g.Gen() }
func (f *genFS) Touch()      { f.g.Touch() }

func (f *genFS) Epoch() uint64 {
	if f.d == nil {
		return f.g.Gen()
	}
	return f.d.Epoch()
}

func (f *genFS) DirGen(dir string) uint64 {
	if f.d == nil {
		return f.g.Gen()
	}
	return f.d.DirGen(dir)
}

type ownedFS struct{ genFS }

func (*ownedFS) OwnsNames() {}

type roFS struct{ FS }

func (*roFS) ReadOnlyMount() {}

type roGenFS struct{ genFS }

func (*roGenFS) ReadOnlyMount() {}

type roOwnedFS struct{ ownedFS }

func (*roOwnedFS) ReadOnlyMount() {}
