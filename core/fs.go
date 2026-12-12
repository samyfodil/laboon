package core

import (
	"io"
	"os"
	"time"
)

// This file is the vfs abstraction's contract, modeled on the Linux VFS: names,
// objects, mounts and open files are separate concerns. A FileSystem owns
// objects and the operations on them, addressed by a parent node and a single
// name component. A Namespace (namespace.go) owns the mount tree and the
// resolver that walks multi-component paths, follows symlinks and crosses mount
// points, so a FileSystem never sees a path. Metadata and content belong to the
// backend that owns the node, keyed by the node's own identity, so they follow
// a rename or a hardlink. The copy-on-write overlay is one implementation
// (overlayfs.go); a synthetic or read-only filesystem is another, and the
// OCI image format is a consumer of these primitives, built on top, not inside.

// NodeID is a backend-local object identity — the host inode for a disk-backed
// filesystem — unique within one FileSystem instance. The resolver and callers
// treat it as opaque; it exists so two names for one object (a hardlink) are
// known to be the same object.
type NodeID struct{ Dev, Ino uint64 }

// A File is an open handle to a regular file's content. Offsets are the caller's
// to track; the handle holds the backing resources until Close. A memory mapping
// is served by the host above this interface: it reads the content through ReadAt
// into a descriptor of its own and maps that, so any backing — host, in-memory,
// network — is mappable without the File doing anything mmap-specific.
type File interface {
	io.ReaderAt
	io.WriterAt
	Truncate(size int64) error
	// SetAttr applies the changes in u to the open object, the fd-level twin of
	// Node.SetAttr: it acts on the handle, not a re-resolved path, so it follows
	// the inode across a rename or unlink and the sandbox never reaches past the
	// File to a raw descriptor to change host metadata itself. A backend with a
	// writable-upper discipline (the overlay) copies up as needed; a read-only
	// backend reports it cannot. A nil field is left unchanged.
	SetAttr(u AttrUpdate) error
	Close() error
	// Stat reports the open handle's attributes — fstat on this File, not a
	// re-resolution of any path, so it stays correct after the file is renamed or
	// unlinked, and so identity comes from the opened object, never a pre-open
	// lookup. The result is an Info: an os.FileInfo (so existing mode/size checks
	// keep working) that also exposes the backend-agnostic Attr and NodeID a guest
	// stat is built from. A host-backed File does the fstat, platform
	// normalization and override application inside its backend; an in-memory or
	// synthetic one builds the Info from its node with FileInfo. The sandbox
	// answers the guest's fstat through this and never reaches past the File to a
	// raw descriptor to interpret host metadata itself.
	Stat() (Info, error)
}

// MapObject is the host object a Mapper's content is mapped from: a descriptor
// on unix, a handle on Windows. It is valid only inside the WithMapping call
// that hands it out, and the backend keeps owning it.
type MapObject uintptr

// A Mapper is a File the host can map itself, Linux's per-filesystem ->mmap:
// WithMapping calls fn with the object backing the file, which the caller
// passes straight to the mapping it makes and never keeps past fn. write asks
// for an object a shared writable mapping may be made from; a backend that
// cannot be written refuses it (EACCES). A File without Mapper is mapped by
// the host above this interface, from its ReadAt.
type Mapper interface {
	WithMapping(write bool, fn func(obj MapObject) error) error
}

// A FifoStreamer is an open FIFO whose bytes pass through a host FIFO, where
// processes outside the sandbox meet the guest as they do at a host AF_UNIX
// socket (SocketFS). Stream hands the caller its own descriptor of this open
// end, which the caller's FIFO reads, writes, polls and closes as a pipe end's.
// Any other open file refuses it (errors.ErrUnsupported).
type FifoStreamer interface {
	Stream() (*os.File, error)
}

// A HoleSeeker is a File that knows where its holes are (lseek SEEK_DATA and
// SEEK_HOLE): the next data or hole at or after off, ENXIO at or past the end.
// A File without it is all data, its end the only hole.
type HoleSeeker interface {
	SeekData(off int64) (int64, error)
	SeekHole(off int64) (int64, error)
}

// An Allocator is a File whose storage can be reserved and released
// (fallocate): Allocate reserves [off, off+n), growing the file unless
// keepSize; PunchHole deallocates [off, off+n) without changing the size, the
// range reading as zeros after.
type Allocator interface {
	Allocate(off, n int64, keepSize bool) error
	PunchHole(off, n int64) error
}

// A Syncer is a File whose writes can be flushed to stable storage: Sync is
// fsync, DataSync fdatasync.
type Syncer interface {
	Sync() error
	DataSync() error
}

// An AppendSetter is a File whose append mode lives on the open object, as
// F_SETFL O_APPEND changes it, so writers outside the sandbox see each of its
// appends land at the end.
type AppendSetter interface {
	SetAppend(on bool) error
}

// An Appender is a File that can write at its end atomically, as an O_APPEND
// write does, even against writers outside this process. Append returns the
// file's end after the write. A File without it is appended to at its Stat size.
type Appender interface {
	Append(p []byte) (n int, end int64, err error)
}

// An OffsetHolder is a File whose file offset belongs to the open object, not
// to the one holding it: a description handed in from outside the sandbox (the
// caller's redirected stdio), which other processes hold and move as well. The
// sandbox reads, writes and seeks at that offset instead of keeping one of its
// own, so what it writes moves the offset everyone else sees, as a child's
// write does on Linux. Each call is one operation on the object, atomic against
// its other holders as read(2), write(2) and lseek(2) are.
type OffsetHolder interface {
	ReadSeq(p []byte) (int, error)
	WriteSeq(p []byte) (int, error)
	SeekSeq(off int64, whence int) (int64, error)
}

// Info is the result of File.Stat and the single shape a guest stat is built
// from. It is an os.FileInfo, so code that only needs mode/size/modtime is
// unchanged, and it carries the full backend-agnostic Attr and the object's
// NodeID (dev/ino) as typed accessors, so a consumer never type-asserts Sys or
// reaches into a backend. Mode/Size/ModTime agree with Attr.
type Info interface {
	os.FileInfo
	// Attr is the full metadata snapshot.
	Attr() Attr
	// ID is the identity (dev/ino) of the object this Info describes, taken from
	// the opened object for a File.Stat.
	ID() NodeID
}

// FileInfo builds an Info from a node's identity and attributes, so any backend
// returns the standard shape from File.Stat without holding a host file. Sys
// reports the Attr it was built from.
func FileInfo(name string, a Attr, id NodeID) Info { return fileInfo{name, a, id} }

type fileInfo struct {
	name string
	a    Attr
	id   NodeID
}

func (f fileInfo) Name() string       { return f.name }
func (f fileInfo) Size() int64        { return f.a.Size }
func (f fileInfo) IsDir() bool        { return f.a.Kind == Dir }
func (f fileInfo) ModTime() time.Time { return time.Unix(0, f.a.Mtime) }
func (f fileInfo) Sys() any           { return f.a }
func (f fileInfo) Attr() Attr         { return f.a }
func (f fileInfo) ID() NodeID         { return f.id }

func (f fileInfo) Mode() os.FileMode {
	m := os.FileMode(f.a.Mode & 0o777)
	switch f.a.Kind {
	case Dir:
		m |= os.ModeDir
	case Symlink:
		m |= os.ModeSymlink
	case Fifo:
		m |= os.ModeNamedPipe
	case Socket:
		m |= os.ModeSocket
	case Chardev:
		m |= os.ModeDevice | os.ModeCharDevice
	case Blockdev:
		m |= os.ModeDevice
	}
	if f.a.Mode&0o4000 != 0 {
		m |= os.ModeSetuid
	}
	if f.a.Mode&0o2000 != 0 {
		m |= os.ModeSetgid
	}
	if f.a.Mode&0o1000 != 0 {
		m |= os.ModeSticky
	}
	return m
}

// CreateSpec describes an object to create. Kind selects the object type; the
// remaining fields apply to the kinds that use them (Target for a symlink, Rdev
// for a device, Mode/Uid/Gid for all).
type CreateSpec struct {
	Kind     Kind
	Mode     uint32
	Uid, Gid uint32
	Target   string
	Rdev     uint64
}

// AttrUpdate is the set of attribute changes SetAttr applies; a nil field is
// left unchanged. Mode is the guest permission bits (07777). Atime/Mtime are
// unix nanoseconds. Owner and mode a backend cannot hold on the host are kept
// by the overlay's MetaStore instead.
type AttrUpdate struct {
	Mode     *uint32
	Uid, Gid *uint32
	Atime    *int64
	Mtime    *int64
	Fcaps    *Fcaps // a zero Magic removes them
}

// A Node is a filesystem object, identified independently of the names that
// reach it. Operations that change the object act through the node; operations
// that change a directory's contents act through the owning FileSystem with the
// parent node and a name.
type Node interface {
	// ID is the node's identity within its filesystem, stable across its names.
	ID() NodeID
	// Kind is the object type.
	Kind() Kind
	// Stat returns the node's current attributes.
	Stat() (Attr, error)
	// SetAttr applies the changes in u the backend can represent; a nil field is
	// left unchanged.
	SetAttr(u AttrUpdate) error
	// Readlink returns a symlink's target.
	Readlink() (string, error)
	// Open opens a regular file's content, honoring the access in flags
	// (os.O_RDONLY/O_WRONLY/O_RDWR and the modifiers the backend supports).
	Open(flags int) (File, error)
}

// A Holder is a Node whose filesystem pins the object it names: while the node
// is held, every operation through it acts on that object, whatever is renamed
// onto or away from its name, and the filesystem keeps the object reachable. A
// node kept past the call that found it (an O_PATH descriptor, a working or root
// directory, a mountpoint) is held, and its release is called exactly once when
// the keeper lets it go. An unheld node is valid for the operation at hand; a
// filesystem may drop what pins it afterwards and look its name up fresh.
type Holder interface {
	Hold() (release func())
}

// Hold holds n when its filesystem pins objects and returns the release, which
// does nothing for a node that needs no holding.
func Hold(n Node) (release func()) {
	if h, ok := n.(Holder); ok {
		return h.Hold()
	}
	return func() {}
}

// A Follower is a node its filesystem keeps current with its object's renames
// and copy-up while it is followed, as it does a held node, without holding
// what backs the object: a File open on it does that. Its release is called
// exactly once.
type Follower interface {
	Follow() (release func())
}

// Follow follows n when its filesystem tracks the nodes of open files, and
// returns the release, which does nothing for a node that needs none.
func Follow(n Node) (release func()) {
	if f, ok := n.(Follower); ok {
		return f.Follow()
	}
	return func() {}
}

// A NodePinner is a File that keeps the node it was opened through reaching
// the object it has open, through its own descriptor: until the release, the
// node opens and stats that object after its names are renamed, removed or
// given to another object, as a held node does, without opening the object
// again.
type NodePinner interface {
	PinNode() (release func())
}

// PinNode pins the node f was opened through when f can, and returns the
// release, which does nothing for a File that needs no pin.
func PinNode(f File) (release func()) {
	if p, ok := f.(NodePinner); ok {
		return p.PinNode()
	}
	return func() {}
}

// A Parenter is a FileSystem that knows the directory a directory was last
// in, as a Linux dentry's d_parent: the one its last rename through the
// filesystem put it in, kept once the directory is removed. false for the
// root, or where the filesystem does not know.
type Parenter interface {
	Parent(n Node) (Node, bool)
}

// A PathBound node reaches its object through the path it was found at, not
// the object itself (a host filesystem that keeps no descriptor of it): an
// operation on it acts on whatever that path names now.
type PathBound interface {
	PathBound() bool
}

// IsPathBound is whether n is a PathBound node bound to its path.
func IsPathBound(n Node) bool {
	b, ok := n.(PathBound)
	return ok && b.PathBound()
}

// A Locator is a FileSystem that finds where a held directory is now, whoever
// renamed it or a directory above it: its path below the filesystem's root
// ("" for the root), false once it is removed or no longer below the root.
type Locator interface {
	Locate(n Node) (string, bool)
}

// A Samer is a FileSystem that knows when two of its nodes with different IDs
// reach one object: an overlay's node kept from before a copy-up, and one
// found where only the copy is.
type Samer interface {
	Same(a, b Node) bool
}

// A FileSystem owns a tree of objects and the single-component operations on
// them. The Namespace resolver supplies an already-resolved parent Node and one
// name; a FileSystem never resolves a multi-component path or a symlink itself.
type FileSystem interface {
	// Root is the filesystem's root directory node.
	Root() Node
	// Lookup returns the child named name in directory dir, or an error that
	// unwraps to fs.ErrNotExist when absent. It does not follow a final symlink.
	Lookup(dir Node, name string) (Node, error)
	// ReadDir lists dir's entries (without "." or "..").
	ReadDir(dir Node) ([]Dirent, error)
	// Create makes a new object named name in dir and returns its node.
	Create(dir Node, name string, spec CreateSpec) (Node, error)
	// Link adds a hardlink named name in dir to the existing node target.
	Link(dir Node, name string, target Node) (Node, error)
	// Remove unlinks name from dir; isDir selects a directory (rmdir) vs other.
	Remove(dir Node, name string, isDir bool) error
	// Rename moves from under fromDir to to under toDir.
	Rename(fromDir Node, from string, toDir Node, to string) error
}

// WriteFileSystem is implemented by a FileSystem whose regular-file content can
// be written in bulk, used by importers that have a layer's bytes in hand.
type WriteFileSystem interface {
	FileSystem
	WriteFile(dir Node, name string, spec CreateSpec, data []byte) (Node, error)
}

// WriteFile makes name in dir from spec with data as its content: through fs's
// own WriteFile where fs is a WriteFileSystem, else with Create and a write to
// the new file.
func WriteFile(fs FileSystem, dir Node, name string, spec CreateSpec, data []byte) (Node, error) {
	if w, ok := fs.(WriteFileSystem); ok {
		return w.WriteFile(dir, name, spec, data)
	}
	n, err := fs.Create(dir, name, spec)
	if err != nil || len(data) == 0 {
		return n, err
	}
	f, err := n.Open(os.O_WRONLY | os.O_TRUNC)
	if err != nil {
		return nil, err
	}
	if _, err := f.WriteAt(data, 0); err != nil {
		f.Close()
		return nil, err
	}
	return n, f.Close()
}

// Dirent is one entry of a merged directory listing. Ino is the entry's inode
// number (0 if the backend does not supply one), so a getdents reply can carry
// d_ino without a stat per entry.
type Dirent struct {
	Name string
	Kind Kind
	Ino  uint64
}
