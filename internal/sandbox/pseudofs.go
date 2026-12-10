//go:build darwin || linux || windows

package sandbox

import (
	"io/fs"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/samyfodil/laboon/core"
	"github.com/samyfodil/laboon/internal/namespace"
)

// pnodeFS exposes a synthetic pnode tree (/proc, /sys, /dev) as a core.FileSystem
// so the Namespace resolves those paths like any other mount. It serves
// RESOLUTION only — Lookup/ReadDir/Stat/Readlink over the pnode structure, which
// is reader-independent metadata. A pseudo file's content (generated on read,
// applied on write), device opens and fd objects are richer than core.File, so
// Open is left to the sandbox's pseudoOpen with the reading guest, the way exec
// and bind resolve through the Namespace but act in the sandbox. The tree itself
// is a per-reader view (pid-namespace-relative), so each guest mounts its own.
type pnodeFS struct {
	root  *pnode
	dev   uint64   // the mount's device number (devProc/devSys/devDevtmp)
	base  string   // the mount's guest path ("/proc"), for inode hashing
	magic uint64   // f_type statfs reports (PROC_SUPER_MAGIC, ...)
	born  int64    // when it was made: its nodes' times, as an inode's are its instantiation's
	cg    string   // a cgroup2 mount's root cgroup, its path under cgRoot
	of    *pnodeFS // a reader's view: the mounted instance it shows (forReader, baseOf)
	pidns *pidns   // a proc's: the pid namespace it was mounted in (the run's first for a base mount), which it shows
	pts   *ptsInst // a devpts's instance
}

func newPnodeFS(root *pnode, dev, magic uint64, base string) *pnodeFS {
	return &pnodeFS{root: root, dev: dev, base: base, magic: magic, born: time.Now().UnixNano()}
}

// forReader is how a mounted filesystem shows to g: a mount(2) proc instance
// as g reads it (self, the links' paths), in the pid namespace it was mounted
// in.
func forReader(f core.FileSystem, g *dguest) core.FileSystem {
	p, ok := f.(*pnodeFS)
	if !ok || p.magic != procMagic || p.of != nil {
		return f
	}
	v := *p
	v.root, v.of = g.procRoot(p.pidns), p
	return &v
}

// newPtsFS is a mount of the devpts instance in, on device dev, at base.
func newPtsFS(in *ptsInst, dev uint64, base string) *pnodeFS {
	f := newPnodeFS(ptsDir(in), dev, devptsMagic, base)
	f.pts = in
	return f
}

// ptsOf is the devpts instance fsys is a mount of, nil for any other
// filesystem.
func ptsOf(fsys core.FileSystem) *ptsInst {
	for fsys != nil {
		if p, ok := fsys.(*pnodeFS); ok {
			return p.pts
		}
		u, ok := fsys.(interface{ Unwrap() core.FileSystem })
		if !ok {
			return nil
		}
		fsys = u.Unwrap()
	}
	return nil
}

// mounted is the mounted filesystem f shows: the instance a reader's view is of.
func mounted(f core.FileSystem) core.FileSystem {
	switch p := f.(type) {
	case *pnodeFS:
		if p.of != nil {
			return p.of
		}
	case *devFS:
		if p.of != nil {
			return p.of
		}
	}
	return f
}

// statfs f_type of the synthetic and volatile filesystems.
const (
	procMagic   = 0x9fa0
	sysfsMagic  = 0x62656572
	cgroupMagic = 0x63677270
	tmpfsMagic  = 0x01021994
	devptsMagic = 0x1cd1
	mqueueMagic = 0x19800202
	nsfsMagic   = 0x6e736673
)

func (f *pnodeFS) fsType() uint64 { return f.magic }

// StatFS is simple_statfs's: the type and the page size, no counts.
func (f *pnodeFS) StatFS(core.Node) (core.StatFS, error) {
	return core.StatFS{Bsize: 4096, Type: f.magic}, nil
}

// cgroupFS is a cgroup2 mount's root cgroup, if f is one.
func cgroupFS(f core.FileSystem) (string, bool) {
	p, ok := f.(*pnodeFS)
	if !ok || p.magic != cgroupMagic {
		return "", false
	}
	return p.cg, true
}

// newCgroupFS is a cgroup2 mount at base showing the hierarchy from the
// cgroup at cg.
func newCgroupFS(s *cgStore, cg, base string) *pnodeFS {
	f := newPnodeFS(s.dirNode(cg), devCgroup, cgroupMagic, base)
	f.cg = cg
	return f
}

// pnodeNode is a pnode reached at a path. Its identity is the path's, kept
// here: one pnode can be reached by several paths (a shared cgroup directory
// under each cgroup2 mount) and from several threads at once.
type pnodeNode struct {
	fs  *pnodeFS
	p   string // guest path
	n   *pnode
	id  core.NodeID
	obj bool // a namespace link followed: the nsfs file it names
}

// errPseudoOpen marks a pseudo node whose open the sandbox must perform (its
// file semantics exceed core.File).
var errPseudoOpen = &fs.PathError{Op: "open", Path: "pseudo", Err: fs.ErrInvalid}

func pkindToVfs(k pkind) core.Kind {
	switch k {
	case pDir:
		return core.Dir
	case pLink, pFdObj:
		return core.Symlink
	case pDev:
		return core.Chardev
	}
	return core.Reg
}

// node is n reached at p; on nsfs (a bind of a namespace file) a namespace
// link is the file it names.
func (f *pnodeFS) node(p string, n *pnode) *pnodeNode {
	if f.magic == nsfsMagic && isNsLink(n) {
		return nsObject(f, p, n)
	}
	return &pnodeNode{fs: f, p: p, n: n, id: pnodeID(f.dev, p, n)}
}

// nsObject is the nsfs file the namespace link n names: its inode is the
// namespace's, the number its link reads.
func nsObject(f *pnodeFS, p string, n *pnode) *pnodeNode {
	_, num, _ := strings.Cut(strings.TrimSuffix(n.target, "]"), ":[")
	ino, err := strconv.ParseUint(num, 10, 64)
	if err != nil {
		ino = pino(n.target)
	}
	return &pnodeNode{fs: f, p: p, n: n, id: core.NodeID{Dev: devNsfs, Ino: ino}, obj: true}
}

// pnodeID is the identity of n reached at p: a magic link to an open object's
// is its target's; a namespace link is a proc inode like any other, the file
// it names nsfs's (nsObject).
func pnodeID(dev uint64, p string, n *pnode) core.NodeID {
	if n.kind == pLink && magicTarget(n.target) && !isNsLink(n) {
		p = n.target
	}
	return core.NodeID{Dev: dev, Ino: pino(p)}
}

// LinkedObject is where a walk following a namespace link ends: the nsfs
// file it names.
func (n *pnodeNode) LinkedObject() core.Node {
	if n.obj || !isNsLink(n.n) {
		return n
	}
	return nsObject(n.fs, n.p, n.n)
}

func (f *pnodeFS) Root() core.Node { return f.node(f.base, f.root) }

func (f *pnodeFS) Lookup(dir core.Node, name string) (core.Node, error) {
	d := dir.(*pnodeNode)
	if d.n.kind != pDir {
		return nil, &fs.PathError{Op: "lookup", Path: path.Join(d.p, name), Err: fs.ErrNotExist}
	}
	c := d.n.child(name)
	if c == nil {
		return nil, &fs.PathError{Op: "lookup", Path: path.Join(d.p, name), Err: fs.ErrNotExist}
	}
	return f.node(path.Join(d.p, name), c), nil
}

func (f *pnodeFS) ReadDir(dir core.Node) ([]core.Dirent, error) {
	d := dir.(*pnodeNode)
	if d.n.kind != pDir || d.n.kids == nil {
		return nil, nil
	}
	if d.n.gone != nil && d.n.gone() {
		return nil, &fs.PathError{Op: "readdir", Path: d.p, Err: fs.ErrNotExist}
	}
	cs := d.n.kids()
	out := make([]core.Dirent, 0, len(cs))
	for _, c := range cs {
		out = append(out, core.Dirent{Name: c.name, Kind: pkindToVfs(c.n.kind), Ino: pino(path.Join(d.p, c.name))})
	}
	return out, nil
}

func pseudoROFS(op string) error { return &fs.PathError{Op: op, Path: "pseudo", Err: fs.ErrPermission} }

func (f *pnodeFS) Create(core.Node, string, core.CreateSpec) (core.Node, error) {
	return nil, pseudoROFS("create")
}
func (f *pnodeFS) Link(core.Node, string, core.Node) (core.Node, error) {
	return nil, pseudoROFS("link")
}
func (f *pnodeFS) Remove(core.Node, string, bool) error              { return pseudoROFS("remove") }
func (f *pnodeFS) Rename(core.Node, string, core.Node, string) error { return pseudoROFS("rename") }

func (n *pnodeNode) ID() core.NodeID { return n.id }
func (n *pnodeNode) Kind() core.Kind {
	if n.obj {
		return core.Reg
	}
	return pkindToVfs(n.n.kind)
}

func (n *pnodeNode) Stat() (core.Attr, error) {
	if n.fs == nil {
		return pnodeAttr(n.n, 0), nil
	}
	if n.obj {
		return core.Attr{Kind: core.Reg, Mode: 0o444, Nlink: 1, Atime: n.fs.born, Mtime: n.fs.born, Ctime: n.fs.born}, nil
	}
	a := pnodeAttr(n.n, n.fs.born)
	if n.fs.magic == procMagic || n.fs.magic == devptsMagic {
		a.Blksize = 1024 // their superblocks' block size
	}
	return a, nil
}

// pnodeAttr is n's attributes; its times are born.
func pnodeAttr(n *pnode, born int64) core.Attr {
	uid, gid, perm := n.owner()
	a := core.Attr{
		Kind:  pkindToVfs(n.kind),
		Mode:  perm & 0o7777,
		Uid:   uid,
		Gid:   gid,
		Nlink: 1,
		Rdev:  n.rdev,
		Atime: born, Mtime: born, Ctime: born,
	}
	if n.kind == pDir && n.nlink != nil {
		a.Nlink = uint64(n.nlink())
	}
	if n.kind == pLink || n.kind == pFdObj {
		a.Target = n.target
		a.Size = n.lsize
		if n.lsize < 0 {
			a.Size = int64(len(n.target))
		}
	}
	return a
}

// SetAttr refuses a mode change, as proc_setattr does; an owner change is
// kept by a node that keeps its owner (cgroupfs), and an owner or time change
// is otherwise accepted and not kept.
func (n *pnodeNode) SetAttr(u core.AttrUpdate) error {
	if u.Fcaps != nil {
		return core.ErrXattrUnsupported
	}
	if u.Mode != nil {
		return lxErr(lxEPERM)
	}
	if n.n.chown != nil && (u.Uid != nil || u.Gid != nil) {
		uid, gid, _ := n.n.owner()
		if u.Uid != nil {
			uid = *u.Uid
		}
		if u.Gid != nil {
			gid = *u.Gid
		}
		return n.n.chown(uid, gid)
	}
	return nil
}

func (n *pnodeNode) Readlink() (string, error) {
	if n.n.kind == pLink && n.n.target == "" {
		return "", &fs.PathError{Op: "readlink", Path: n.p, Err: fs.ErrNotExist}
	}
	return n.n.target, nil
}
func (n *pnodeNode) Open(int) (core.File, error) { return nil, errPseudoOpen }

// Jump is where a walk through a link to a held object continues.
func (n *pnodeNode) Jump() (namespace.Loc, bool) {
	if n.n.jump == nil {
		return namespace.Loc{}, false
	}
	if n.n.pin {
		n.n.fd.pinVn()
	}
	return *n.n.jump, true
}

// MagicLink makes procfs's links magic: an fd object or a "net:[id]" token
// resolves to the link itself, an absolute target names its object by its full
// path whatever the reader's root.
func (n *pnodeNode) MagicLink() (string, bool) {
	return n.n.target, n.n.kind == pLink && !magicTarget(n.n.target)
}

// devFS is the /dev mount: a union of the synthetic device nodes (null, zero,
// pts, ...) over the overlay's own /dev (console, shm, whatever the guest made
// there). A synthetic name wins; every other name comes from the overlay. Like
// the other pseudo mounts it serves resolution; a synthetic node's Open returns
// the pseudo sentinel, while an overlay node opens normally.
type devFS struct {
	syn   *pnode          // synthetic /dev root (per-guest: pts needs the guest)
	ovFS  core.FileSystem // the overlay, for Lookup/ReadDir/Create under /dev
	ovDev core.Node       // the overlay's own /dev node (nil if it has none)
	dev   uint64          // devDevtmp, for synthetic node identity
	born  int64           // when it was made: its synthetic nodes' times
	of    *devFS          // the base /dev instance this guest's view shows (mounted)
}

type devNodeU struct {
	fs  *devFS
	p   string
	syn *pnode    // set when this node is a synthetic device
	ov  core.Node // set when it comes from the overlay
	id  core.NodeID
}

func (f *devFS) synNode(p string, n *pnode) *devNodeU {
	return &devNodeU{fs: f, p: p, syn: n, id: pnodeID(f.dev, p, n)}
}

func (f *devFS) fsType() uint64 { return tmpfsMagic }

// StatFS is devtmpfs's: a tmpfs of half the memory, in pages and in inodes.
func (f *devFS) StatFS(core.Node) (core.StatFS, error) {
	n := memStats().total / 2 / 4096
	ents, err := f.ReadDir(f.Root())
	if err != nil {
		return core.StatFS{}, err
	}
	used := min(n, uint64(len(ents))+1)
	return core.StatFS{Bsize: 4096, Blocks: n, Bfree: n, Bavail: n, Files: n, Ffree: n - used, Type: tmpfsMagic}, nil
}

func (f *devFS) Root() core.Node {
	return &devNodeU{fs: f, p: "/dev", syn: f.syn, ov: f.ovDev, id: pnodeID(f.dev, "/dev", f.syn)}
}

func (f *devFS) Lookup(dir core.Node, name string) (core.Node, error) {
	d := dir.(*devNodeU)
	if d.syn != nil && d.syn.kind == pDir {
		if c := d.syn.child(name); c != nil {
			return f.synNode(path.Join(d.p, name), c), nil
		}
	}
	if d.ov != nil {
		if c, err := f.ovFS.Lookup(d.ov, name); err == nil {
			return &devNodeU{fs: f, p: path.Join(d.p, name), ov: c}, nil
		}
	}
	return nil, &fs.PathError{Op: "lookup", Path: path.Join(d.p, name), Err: fs.ErrNotExist}
}

func (f *devFS) ReadDir(dir core.Node) ([]core.Dirent, error) {
	d := dir.(*devNodeU)
	seen := map[string]bool{}
	var out []core.Dirent
	if d.syn != nil && d.syn.kids != nil {
		for _, c := range d.syn.kids() {
			seen[c.name] = true
			out = append(out, core.Dirent{Name: c.name, Kind: pkindToVfs(c.n.kind), Ino: pino(path.Join(d.p, c.name))})
		}
	}
	if d.ov != nil {
		ents, _ := f.ovFS.ReadDir(d.ov)
		for _, e := range ents {
			if !seen[e.Name] {
				out = append(out, e)
			}
		}
	}
	return out, nil
}

func (f *devFS) Create(dir core.Node, name string, spec core.CreateSpec) (core.Node, error) {
	d := dir.(*devNodeU)
	if d.ov != nil { // a new /dev entry lands in the overlay, not the synthetic set
		return f.ovFS.Create(d.ov, name, spec)
	}
	return nil, pseudoROFS("create")
}
func (f *devFS) Link(dir core.Node, name string, t core.Node) (core.Node, error) {
	d := dir.(*devNodeU)
	if d.ov != nil {
		if tu, ok := t.(*devNodeU); ok && tu.ov != nil {
			t = tu.ov // the overlay links its own node, not the /dev wrapper
		}
		n, err := f.ovFS.Link(d.ov, name, t)
		if err != nil {
			return nil, err
		}
		return &devNodeU{fs: f, p: path.Join(d.p, name), ov: n}, nil
	}
	return nil, pseudoROFS("link")
}
func (f *devFS) Remove(dir core.Node, name string, isDir bool) error {
	d := dir.(*devNodeU)
	if d.syn != nil && d.syn.child(name) != nil {
		return pseudoROFS("remove") // a synthetic device cannot be removed
	}
	if d.ov != nil {
		return f.ovFS.Remove(d.ov, name, isDir)
	}
	return pseudoROFS("remove")
}
func (f *devFS) Rename(fromDir core.Node, from string, toDir core.Node, to string) error {
	fd, td := fromDir.(*devNodeU), toDir.(*devNodeU)
	if fd.ov != nil && td.ov != nil {
		return f.ovFS.Rename(fd.ov, from, td.ov, to)
	}
	return pseudoROFS("rename")
}

// BindSocket and ReachSocket pass a socket under /dev (a syslog /dev/log) to
// the overlay, which holds every non-synthetic name there.
func (f *devFS) BindSocket(dir core.Node, name string, bind func(addr string) error) (core.Node, error) {
	d := dir.(*devNodeU)
	s, ok := f.ovFS.(core.SocketFS)
	if d.ov == nil || !ok {
		return nil, core.ErrSocketUnsupported
	}
	n, err := s.BindSocket(d.ov, name, bind)
	if err != nil {
		return nil, err
	}
	return &devNodeU{fs: f, p: path.Join(d.p, name), ov: n}, nil
}

func (f *devFS) ReachSocket(n core.Node, op func(addr string) error) error {
	u := n.(*devNodeU)
	s, ok := f.ovFS.(core.SocketFS)
	if u.ov == nil || !ok {
		return core.ErrSocketUnsupported
	}
	return s.ReachSocket(u.ov, op)
}

func (n *devNodeU) ID() core.NodeID {
	if n.syn != nil {
		return n.id
	}
	return n.ov.ID()
}
func (n *devNodeU) Kind() core.Kind {
	if n.syn != nil {
		return pkindToVfs(n.syn.kind)
	}
	return n.ov.Kind()
}
func (n *devNodeU) Stat() (core.Attr, error) {
	if n.syn != nil {
		a := pnodeAttr(n.syn, n.fs.born)
		a.Btime = n.fs.born
		return a, nil
	}
	return n.ov.Stat()
}
func (n *devNodeU) SetAttr(u core.AttrUpdate) error {
	if n.ov != nil {
		return n.ov.SetAttr(u)
	}
	if u.Fcaps != nil {
		return core.ErrXattrUnsupported
	}
	// A synthetic device (null, zero, ...) has fixed identity, but root may
	// chown and chmod it — a container runtime does this to the std streams it
	// points at /dev/null. Accept the change as a virtualized no-op rather than
	// refusing it with EPERM.
	return nil
}
func (n *devNodeU) Readlink() (string, error) {
	if n.syn != nil {
		return n.syn.target, nil
	}
	return n.ov.Readlink()
}
func (n *devNodeU) Open(flags int) (core.File, error) {
	if n.syn != nil {
		return nil, errPseudoOpen // a synthetic device opens via pseudoOpen
	}
	return n.ov.Open(flags)
}
