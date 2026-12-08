//go:build darwin || linux || windows

package sandbox

import (
	"io/fs"
	"strings"
	"syscall"

	"github.com/samyfodil/laboon/core"
	"github.com/samyfodil/laboon/internal/namespace"
)

// The kernel-internal mounts of objects no filesystem the guest names holds,
// by the ids Linux 6.8 gives them at boot: below every id mountinfo shows
// (newMntID), and in no mount namespace.
const (
	mntShm    = 0 // memfd's
	mntNsfs   = 3
	mntSockfs = 9
	mntPipefs = 15
	mntAnon   = 16
)

var internalMounts = map[int]*namespace.Mount{}

func init() {
	for id, magic := range map[int]uint64{mntShm: tmpfsMagic, mntNsfs: nsfsMagic, mntSockfs: sockfsMagic, mntPipefs: pipefsMagic, mntAnon: anonInodeMagic} {
		internalMounts[id] = &namespace.Mount{FS: heldFS{magic}, ID: id, Path: "/"}
	}
}

// heldFS holds the objects walks through /proc/<pid>/fd links reach where no
// name does; magic is the statfs type of the internal filesystem it stands
// for. It names nothing.
type heldFS struct{ magic uint64 }

func (f heldFS) Root() core.Node { return heldRoot{} }

func (heldFS) Lookup(dir core.Node, name string) (core.Node, error) {
	return nil, &fs.PathError{Op: "lookup", Path: name, Err: fs.ErrNotExist}
}
func (heldFS) ReadDir(core.Node) ([]core.Dirent, error) { return nil, nil }
func (heldFS) Create(core.Node, string, core.CreateSpec) (core.Node, error) {
	return nil, pseudoROFS("create")
}
func (heldFS) Link(core.Node, string, core.Node) (core.Node, error) { return nil, pseudoROFS("link") }
func (heldFS) Remove(core.Node, string, bool) error                 { return pseudoROFS("remove") }
func (heldFS) Rename(core.Node, string, core.Node, string) error    { return pseudoROFS("rename") }

func (f heldFS) StatFS(n core.Node) (core.StatFS, error) {
	if h, ok := n.(*heldNode); ok && h.live() {
		return h.g.fdStatfs(h.d)
	}
	return core.StatFS{Bsize: 4096, Type: f.magic}, nil
}

type heldRoot struct{}

func (heldRoot) ID() core.NodeID { return core.NodeID{} }
func (heldRoot) Kind() core.Kind { return core.Dir }
func (heldRoot) Stat() (core.Attr, error) {
	return core.Attr{Kind: core.Dir, Mode: 0o500, Nlink: 2}, nil
}
func (heldRoot) SetAttr(core.AttrUpdate) error { return pseudoROFS("setattr") }
func (heldRoot) Readlink() (string, error)     { return "", lxErr(lxEINVAL) }
func (heldRoot) Open(int) (core.File, error)   { return nil, errPseudoOpen }

// heldNode is the open object of the description d where a walk through its
// /proc/<pid>/fd link lands when no name reaches it (a pipe, a socket, an
// anonymous inode, a file unlinked or out of every mount namespace), as
// Linux's lands on the file's own path: its attributes are d's fstat as g
// reads it, and an open of it is a reopen of d (pseudoNode).
type heldNode struct {
	g      *dguest
	d      *dfile
	target string // what its link read as
}

// live is whether d is still open: the node does not keep it open, as an
// O_PATH descriptor of a pipe does not keep its end open.
func (n *heldNode) live() bool { return n.d.refs.Load() > 0 }

func (n *heldNode) stat() (lxStat, error) {
	if !n.live() {
		return lxStat{}, lxErr(lxENOENT)
	}
	s, e := n.g.fdStatOf(n.d)
	if e != 0 {
		return lxStat{}, lxErr(e)
	}
	return s, nil
}

func (n *heldNode) ID() core.NodeID {
	s, _ := n.stat()
	return core.NodeID{Dev: s.dev, Ino: s.ino}
}

func (n *heldNode) Kind() core.Kind {
	s, _ := n.stat()
	return kindOfMode(s.mode)
}

func (n *heldNode) Stat() (core.Attr, error) {
	s, err := n.stat()
	if err != nil {
		return core.Attr{}, err
	}
	ns := func(t syscall.Timespec) int64 { return t.Nano() }
	return core.Attr{
		Kind: kindOfMode(s.mode), Mode: s.mode & 0o7777, Uid: s.uid, Gid: s.gid,
		Nlink: uint64(s.nlink), Size: s.size, Blocks: s.blocks, Blksize: int64(s.blksize), Rdev: s.rdev,
		Atime: ns(s.atime), Mtime: ns(s.mtime), Ctime: ns(s.ctime), Btime: ns(s.btime),
	}, nil
}

func (n *heldNode) SetAttr(u core.AttrUpdate) error {
	if !n.live() {
		return lxErr(lxENOENT)
	}
	if e := n.g.inPlaceSetAttr(n.d, u); e != 0 {
		return lxErr(e)
	}
	return nil
}

func (n *heldNode) Readlink() (string, error)   { return "", lxErr(lxEINVAL) }
func (n *heldNode) Open(int) (core.File, error) { return nil, errPseudoOpen }

func kindOfMode(mode uint32) core.Kind {
	switch mode & lxSIFMT {
	case 0x4000:
		return core.Dir
	case 0xa000:
		return core.Symlink
	case lxSIFCHR:
		return core.Chardev
	case 0x6000:
		return core.Blockdev
	case lxSIFIFO:
		return core.Fifo
	case lxSIFSCK:
		return core.Socket
	}
	return core.Reg
}

// objLoc is where a walk through g's link to d, which reads as target,
// lands: d's object, on the mount its file is on (fileMount).
func (g *dguest) objLoc(d *dfile, target string) namespace.Loc {
	m := g.fileMount(d, target)
	p := d.name()
	if !strings.HasPrefix(p, "/") {
		p = target
	}
	return namespace.Loc{FS: m.FS, Node: &heldNode{g: g, d: d, target: target}, Path: p, Mnt: m}
}

// mount is the mount d's object was opened through, nil for one of no
// filesystem the guest names.
func (d *dfile) mount() *namespace.Mount {
	for _, m := range [...]*namespace.Mount{d.vmnt, d.spec.Mnt, d.path.Mnt, d.dirMnt} {
		if m != nil {
			return m
		}
	}
	return nil
}

// nsLink is the namespace link d has open by its nsfs name (a /proc/<pid>/ns
// file), nil for any other description: one opened through a bind mount of
// the link, whose root it is, reads as the path of that mount, as Linux's
// d_path uses nsfs's name only off a mount's root.
func (d *dfile) nsLink() *pnode {
	l := d.spec
	if d.fx.opath {
		l = d.path
	}
	n, _ := pseudoNode(l.Node)
	if d.mem != nil {
		n = d.mem.n
	}
	if !isNsLink(n) || l.Mnt != nil && l.Node != nil && l.Node.ID() == l.Mnt.FS.Root().ID() {
		return nil
	}
	return n
}

// mntID is the id of the mount d's file is on, as Linux's fdinfo shows it
// (real_mount(file->f_path.mnt)->mnt_id): fileMount's, or for an O_PATH
// descriptor of a held object, that object's.
func (g *dguest) mntID(d *dfile) int {
	if h, ok := d.path.Node.(*heldNode); ok {
		if !h.live() {
			return d.path.Mnt.ID
		}
		return g.mntID(h.d)
	}
	return g.fileMount(d, g.fdTarget(d)).ID
}

// locMntID is the id of the mount of the object at loc, as mountinfo shows it.
func (g *dguest) locMntID(loc namespace.Loc) int {
	if loc.Mnt == nil {
		l, err := g.vns().Resolve(loc.Path, false)
		if err != nil || l.Mnt == nil {
			return 0
		}
		loc = l
	}
	return loc.Mnt.ID
}

// fileMount is the mount of d's file, whose link reads as target: nsfs for a
// namespace link, the mount d was opened through, else by its kind a memfd's
// shm, a pipe's pipefs, a socket's sockfs, for a path (stdio) the mount g's
// walk finds it on, or anon_inodefs.
func (g *dguest) fileMount(d *dfile, target string) *namespace.Mount {
	if d.nsLink() != nil {
		return internalMounts[mntNsfs]
	}
	if m := d.mount(); m != nil {
		return m
	}
	id := mntAnon
	switch {
	case d.fx.memfd:
		id = mntShm
	case strings.HasPrefix(target, "pipe:"):
		id = mntPipefs
	case strings.HasPrefix(target, "socket:"):
		id = mntSockfs
	case strings.HasPrefix(target, "/"):
		if loc, err := g.vns().Resolve(strings.TrimSuffix(target, " (deleted)"), false); err == nil && loc.Mnt != nil {
			return loc.Mnt
		}
	}
	return internalMounts[id]
}
