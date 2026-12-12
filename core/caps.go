package core

import "errors"

// This file holds the optional capability interfaces a FileSystem or Node may
// implement. They live in core so a consumer (the resolver, the sandbox) can
// type-assert for them without importing any concrete filesystem, and a
// filesystem in another package can satisfy them with exported methods.

// ErrNoHostFile is returned by Open for a node with no byte content to open as a
// host file (a directory, a special node).
var ErrNoHostFile = errors.New("vfs: node has no host file")

// ExchangeRenamer is a FileSystem that can swap two entries atomically
// (RENAME_EXCHANGE). Both names must exist.
type ExchangeRenamer interface {
	RenameExchange(fromDir Node, from string, toDir Node, to string) error
}

// Confined is a FileSystem that confines its symlinks to its own mount point: an
// absolute target restarts there and "../" cannot climb out. The resolver asks
// this to decide a symlink's floor.
type Confined interface {
	Confined() bool
}

// Generational is a FileSystem that reports a monotonic counter bumped on every
// mutation and lets an outside mutator bump it, so the resolver's path cache can
// tell when a cached walk is still valid. A copy-on-write union implements it;
// an immutable or simple filesystem need not.
type Generational interface {
	Gen() uint64
	Touch()
}

// DirGenerational is a Generational FileSystem that also places its mutations:
// DirGen(dir) moves whenever a name in the directory dir (a path from the
// root, "" or "/" for the root) may resolve differently, and Epoch moves on a
// Touch, a mutation it cannot place. A counter may be shared by several
// directories, which only makes it move more often.
type DirGenerational interface {
	Generational
	Epoch() uint64
	DirGen(dir string) uint64
}

// ChangingGen is what DirGen reports while a change to the directory's names
// is under way: a walk that looks then may see the names before or after it,
// so its version must match no version read later.
const ChangingGen = ^uint64(0)

// LooseNames is a FileSystem that tells whether its host may reach one
// directory by several paths (a case- or normalization-insensitive volume), so
// a change to a directory's names cannot be filed under the path it was made
// through.
type LooseNames interface {
	LooseNames() bool
}

// OwnedNames is a Generational FileSystem whose names nothing but its own
// methods changes (a run-private tmpfs), so its generation covers every change a
// walk through it could see wherever it is mounted, and the resolver may cache a
// walk that crosses into it. A filesystem whose tree also changes beside it (a
// host bind, a union over another filesystem's directories) must not claim it.
type OwnedNames interface {
	Generational
	OwnsNames()
}

// ErrStepwise is what a PathLooker returns when it cannot answer a lookup in
// one step, so the resolver looks the path up a component at a time instead.
var ErrStepwise = errors.New("vfs: look the path up a component at a time")

// PathLooker is a FileSystem that can look up a relative path of several plain
// names below dir in one step. It follows no symlink anywhere on the way, the
// last component's included. It returns the node, a not-exist error only when
// every component but the last is a directory and the last is absent, or
// ErrStepwise for anything else (a symlink or a non-directory on the way, an
// error it cannot place), which the resolver answers by walking the path itself.
type PathLooker interface {
	LookupPath(dir Node, rel string) (Node, error)
}

// Cloner is a Node that can return an independent copy of itself, so a resolver
// cache never hands out a node another caller might mutate in place (a copy-up
// rewrites a union node's layer and owner). A node that cannot be cloned safely
// does not implement it, and such results are not cached.
type Cloner interface {
	CloneNode() Node
}

// ReadOnlyFS marks a FileSystem whose namespace is immutable, so a caller can
// refuse a write-mode open before attempting it. A filesystem that is read-only
// of itself implements it directly; the readonly wrapper adds it to any other.
type ReadOnlyFS interface{ ReadOnlyMount() }

// IsReadOnly reports whether fs is marked read-only.
func IsReadOnly(fs FileSystem) bool { _, ok := fs.(ReadOnlyFS); return ok }

// Layered is a union FileSystem that can name the layer holding one of its
// nodes: that layer's own filesystem and node, with the union's conventions
// (whiteout and opaque markers) left as written. A union assembled over a
// directory of this one (a guest's overlay mount) reads its layers there, so the
// markers it writes stay visible to it. A wrapper over a filesystem that is not
// a union answers a nil FileSystem.
type Layered interface {
	Layer(n Node) (FileSystem, Node)
}

// Layer is the layer holding n where fs is a union that names one, else fs and n.
func Layer(fs FileSystem, n Node) (FileSystem, Node) {
	if l, ok := fs.(Layered); ok {
		if lf, ln := l.Layer(n); lf != nil {
			return lf, ln
		}
	}
	return fs, n
}

// Persister is a FileSystem that holds in memory metadata its durable store
// lags behind: a writable layer's guest owners, modes and node kinds its host
// files cannot carry. Persist brings the store up to date, so a kept tree
// reloads them; a union persists its writable top.
type Persister interface{ Persist() error }

// Persist persists fs when it holds anything to persist.
func Persist(fs FileSystem) error {
	if p, ok := fs.(Persister); ok {
		return p.Persist()
	}
	return nil
}

// InPlacer is a Node that can tell whether its content may be written where it
// lies. A union's node held in a layer below its writable top answers false: a
// write goes to a copy (copy-up), never to that layer's file.
type InPlacer interface{ InPlace() bool }

// WritableInPlace reports whether n's content may be written where it lies.
func WritableInPlace(n Node) bool { p, ok := n.(InPlacer); return !ok || p.InPlace() }

// MagicLinker is a symlink Node whose target names an object rather than a
// path under the reader's root, as procfs's fd, cwd and exe links do. When
// isPath, the target is a path in the namespace and resolves there whatever
// root the reader has; otherwise (a "net:[4026531840]" token) the link resolves
// to itself, or to its LinkedObject.
type MagicLinker interface {
	MagicLink() (target string, isPath bool)
}

// An ObjectLinker is a MagicLinker whose token names an object with a node of
// its own, as a namespace link names its nsfs file: a walk following the link
// ends at that node, while one that does not follow it stays on the link.
type ObjectLinker interface {
	LinkedObject() Node
}

// A Tmpfiler is a FileSystem that makes a regular file with no name, as
// Linux's O_TMPFILE does: an object on the filesystem of dir, opened
// read-write, that Link can give names to. Until its first name it can be
// linked; once a name it was given is gone again, it cannot. A FileSystem that
// cannot make one fails errors.ErrUnsupported.
type Tmpfiler interface {
	Tmpfile(dir Node, spec CreateSpec) (Node, File, error)
}

// Tmpfile makes an unnamed file in dir of fs where fs can (Tmpfiler), else
// fails errors.ErrUnsupported.
func Tmpfile(fs FileSystem, dir Node, spec CreateSpec) (Node, File, error) {
	t, ok := fs.(Tmpfiler)
	if !ok {
		return nil, nil, errors.ErrUnsupported
	}
	return t.Tmpfile(dir, spec)
}

// A FileCloner is a FileSystem that can make a regular file share the blocks
// of another, as Linux's FICLONE, darwin's clonefile and ReFS's block cloning
// do: CloneFile makes name in dir from spec, a regular file, with the content
// of src, a regular file of this filesystem, without copying it. Where the
// volume cannot share blocks it fails errors.ErrUnsupported and makes nothing,
// for the caller to copy the content itself.
type FileCloner interface {
	CloneFile(dir Node, name string, spec CreateSpec, src Node) (Node, error)
}

// CloneFile clones src to name in dir where fs can (FileCloner), else fails
// errors.ErrUnsupported.
func CloneFile(fs FileSystem, dir Node, name string, spec CreateSpec, src Node) (Node, error) {
	c, ok := fs.(FileCloner)
	if !ok {
		return nil, errors.ErrUnsupported
	}
	return c.CloneFile(dir, name, spec, src)
}
