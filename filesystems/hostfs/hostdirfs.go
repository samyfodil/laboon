//go:build darwin || linux || windows

package hostfs

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"

	"github.com/samyfodil/laboon/core"
)

// HostDirFS presents a host directory tree as a core.FileSystem, doing its I/O
// through the sandbox's platform host access (LinuxFS/DarwinFS/WinFS). It is how
// the guest's real root enters the homogeneous vfs namespace — a filesystem
// mounted on /, uniform with the overlay, proc and the rest — while the platform
// specifics (WinFS reparse symlinks, darwin O_NOFOLLOW_ANY, the confined openat2)
// stay inside this backend, not threaded through the generic vfs layer.
type HostDirFS struct {
	root    string // host directory this filesystem is rooted at
	h       HostFS // platform host operations
	confine bool   // the guest can mutate this tree (the writable upper): reach an
	// object through an fd opened without following a symlink, defeating a
	// dir→symlink swap. A read-only lower (or the rootless host) needs no such care.
	// meta holds the device-node kind and number the host placeholder cannot
	// carry, for a standalone mount (a guest tmpfs); nil when this backend is an
	// overlay layer, whose own MetaStore records it instead.
	meta *core.MetaStore
	// sidecar is set once the tree's guest metadata is read from its sidecar
	// (LoadSidecar); Persist writes it back there. A host bind keeps none.
	sidecar bool
	baseMu  sync.Mutex
	base    map[string]*core.Override // the sidecar as loaded or last persisted
	// keepLinks is set for a tree shared with the host (Dir): no symlink the
	// guest makes or moves there leads host code out of it (unmoor.go).
	keepLinks bool
	// making holds a lookup of a name back while a create of it runs: the host
	// object exists before its guest metadata is recorded, and until then it
	// would read as root's. One lock per path hash.
	making [64]sync.RWMutex
	gens   *dirGens                 // set for an OwnedDir
	rootN  atomic.Pointer[HostNode] // the root, once it is known to stay one object
	hh     handleHost               // set when nodes pin their objects
	rootH  atomic.Pointer[hostHandle]
	held   heldPins // set where nodes reach their objects by path
	ir     idRooted // set where the host reaches a directory by its identity
	opens  openRegs // the regular files open on each object, where removing a name pins it
	tmps   tmpObjs  // the unnamed files made here still open
}

// dirGens versions an owned tree's names: one counter per directory path hash,
// bumped once a change to the names in that directory is done. Where the host
// reaches one directory by several paths (exact unset), a change cannot be
// filed under every path that reaches its directory, and each directory's
// version is the whole tree's.
type dirGens struct {
	epoch, mut atomic.Uint64
	exact      bool
	dirs       [1024]atomic.Uint64
	// busy counts the changes under way, per dirs counter and in all.
	busy    [1024]atomic.Int32
	busyAll atomic.Int32
}

func dirHash(p string) uint32 {
	p = strings.TrimLeft(p, "/")
	h := uint32(2166136261)
	for i := 0; i < len(p); i++ {
		h = (h ^ uint32(p[i])) * 16777619
	}
	return h % 1024
}

// changing records a change to the names in the directories dirs before it
// is made, and returns the call that records it made: a walk that ran while
// it was under way holds neither version.
func (f *HostDirFS) changing(dirs ...*HostNode) func() {
	if f.gens == nil {
		return func() {}
	}
	var slots []uint32
	if f.gens.exact {
		for _, d := range dirs {
			if p, ok := d.at(); ok {
				slots = append(slots, dirHash(p))
				f.gens.busy[dirHash(p)].Add(1)
			}
		}
	}
	f.gens.busyAll.Add(1)
	f.changed(dirs...)
	return func() {
		f.changed(dirs...)
		for _, s := range slots {
			f.gens.busy[s].Add(-1)
		}
		f.gens.busyAll.Add(-1)
	}
}

// changed records a finished change to the names in each of the directories
// dirs of an owned tree, filed under each one's current path.
func (f *HostDirFS) changed(dirs ...*HostNode) {
	if f.gens == nil {
		return
	}
	if f.gens.exact {
		for _, d := range dirs {
			if p, ok := d.at(); ok {
				f.gens.dirs[dirHash(p)].Add(1)
			}
		}
	}
	f.gens.mut.Add(1)
}

// OwnedDir is a HostDirFS over a run-private directory that nothing but it
// changes, as a tmpfs's backing is. It versions each directory's names, so a
// resolver may keep the walks through it until a change it made moves them.
type OwnedDir struct{ *HostDirFS }

// NewOwnedDir is a confined, writable OwnedDir rooted at the host directory
// root, which must hold no symlink in its own path.
func NewOwnedDir(root string) OwnedDir { return newOwnedDir(root, namesExact(root)) }

func newOwnedDir(root string, exact bool) OwnedDir {
	d := NewHostDirFS(root, NewRawHostFS(root))
	d.SetConfine(true)
	d.gens = &dirGens{exact: exact}
	return OwnedDir{d}
}

func (d OwnedDir) Gen() uint64   { return d.gens.mut.Load() }
func (d OwnedDir) Epoch() uint64 { return d.gens.epoch.Load() }
func (OwnedDir) OwnsNames()      {}

func (d OwnedDir) LooseNames() bool { return !d.gens.exact }

func (d OwnedDir) Touch() {
	d.gens.epoch.Add(1)
	d.gens.mut.Add(1)
}

// DirGen is the version of the names in dir, a path from the root ("" or "/"
// for the root).
func (d OwnedDir) DirGen(dir string) uint64 {
	if !d.gens.exact {
		v := d.gens.mut.Load()
		if d.gens.busyAll.Load() != 0 {
			return core.ChangingGen
		}
		return v
	}
	v := d.gens.dirs[dirHash(dir)].Load()
	if d.gens.busy[dirHash(dir)].Load() != 0 {
		return core.ChangingGen
	}
	return v
}

func (f *HostDirFS) makingLock(p string) *sync.RWMutex {
	h := uint32(2166136261)
	for i := 0; i < len(p); i++ {
		h = (h ^ uint32(p[i])) * 16777619
	}
	return &f.making[h%uint32(len(f.making))]
}

func NewHostDirFS(root string, h HostFS) *HostDirFS {
	f := &HostDirFS{root: root, h: h, meta: core.NewMetaStore()}
	if hh, ok := h.(handleHost); ok && root != "" {
		f.hh = hh
	}
	if ir, ok := h.(idRooted); ok && root != "" && f.hh == nil {
		f.ir = ir
	}
	return f
}

func (f *HostDirFS) LooseNames() bool { return !namesExact(f.root) }

// Release closes the descriptors f holds of its tree: its root's, which only
// the collector would close otherwise, and those of the names it looked up,
// which the process-wide handle table would keep until its budget evicts
// them. It is for a tree nothing reaches through f again, such as a run's
// layers once the run is over.
func (f *HostDirFS) Release() {
	if f.hh != nil {
		handles.release(f.hh)
		f.rootN.Store(nil)
		f.rootH.Store(nil)
	}
	if c, ok := f.h.(rootCloser); ok {
		c.closeRoot()
	}
}

// A rootCloser is a HostFS that holds its root's descriptor.
type rootCloser interface{ closeRoot() }

// Dir presents the host directory root as a confined, writable FileSystem backed
// by the live sandbox host layer: symlink resolution stays inside the subtree
// (a dir→symlink swap cannot escape it), guest owner/mode/special-node metadata
// a host file cannot hold lives in a store, and an AF_UNIX connect under it
// reaches the host socket there (how an X server is shared). Mount it with
// WithMount: at "/" it is the guest root (the host tree as a read-only image
// with an ephemeral writable upper), elsewhere a writable host bind. Wrap it with
// ReadOnly for a read-only bind.
func Dir(root string) core.FileSystem {
	// Resolve the root's own symlinks: the confined backend opens every path
	// below it with no-symlink resolution, which refuses a root whose own
	// components include a symlink (/tmp on macOS, a /data->/mnt bind). A root
	// that does not exist yet is left as-is; the open fails later either way.
	if r, err := filepath.EvalSymlinks(root); err == nil {
		root = r
	}
	h := NewRawHostFS(root)
	if k, ok := h.(interface{ keepLinks() }); ok {
		k.keepLinks()
	}
	d := NewHostDirFS(root, h)
	d.keepLinks = true
	d.SetConfine(true)
	return d
}

// RootfsDir is Dir over a root laboon laid out itself, such as a build stage's
// root or an image's: what its host files cannot hold (a symlink kept as a
// placeholder file, a guest mode or owner) is read from the root's sidecar,
// and from the <root>.lcmeta of an image unpacked for NTFS, as for a guest
// root. The sidecar, which the guest's changes go to, wins.
func RootfsDir(root string) core.FileSystem {
	d := Dir(root).(*HostDirFS)
	id := d.sidecarIDs()
	rootEntries(root, func(p string, o core.Override) { d.applyMeta(id, p, o) })
	d.LoadSidecar()
	return d
}

// RootDir is the host directory f is rooted at, which the sandbox recovers to
// set up a host-directory guest root (its ephemeral upper and darwin exec).
func (f *HostDirFS) RootDir() string { return f.root }

// hp is the host path of the backend-relative guest path p. It goes through the
// platform HostPath so names NTFS cannot hold are escaped (winfs); on unix
// HostPath is a plain join.
func (f *HostDirFS) hp(p string) string { return HostPath(f.root, p) }

// A HostNode is one host object. Where the backend pins objects (ref set), it
// reaches the object through its handle and p only names it; otherwise p is
// how every operation reaches it.
type HostNode struct {
	fs   *HostDirFS
	p    string // clean, no leading slash ("" is the root)
	kind core.Kind
	id   core.NodeID
	ref  *nodeRef
	via  *idRel // where a path-bound node was found below a held directory
}

// idStater is a HostFS that answers a lookup's lstat, which reads only the
// kind and the device and inode, from a cache.
type idStater interface {
	hLstatID(p string) (os.FileInfo, error)
}

func (f *HostDirFS) node(p string) (core.Node, error) { return f.nodeVia(p, nil) }

// nodeVia is the node at p, reached through r where it is set.
func (f *HostDirFS) nodeVia(p string, r *idRel) (core.Node, error) {
	p = path.Clean("/" + p)[1:]
	if f.hh != nil {
		r, ok := f.rootHandle()
		if !ok {
			return nil, core.NotExist("lookup", p)
		}
		h, refd, err := f.walkH(r, p)
		if err != nil {
			return nil, lookupErr(p, err)
		}
		defer walkDone(h, refd)
		return f.handleNode(p, h), nil
	}
	lstat := f.h.hLstat
	if c, ok := f.h.(idStater); ok {
		lstat = c.hLstatID
	}
	fi, err := lstat(f.relPath(r, p))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
			return nil, core.NotExist("lookup", p)
		}
		return nil, core.MaybeNotExist("lookup", p, err)
	}
	n := f.nodeOf(p, fi)
	n.via = r
	return n, nil
}

func lookupErr(p string, err error) error {
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
		return core.NotExist("lookup", p)
	}
	return core.MaybeNotExist("lookup", p, err)
}

// childNode looks name, or plain names rel, up below the directory node dir
// through dir's handle.
func (f *HostDirFS) childNode(dir *HostNode, rel string) (*HostNode, error) {
	d, err := dir.handle()
	if err != nil {
		return nil, err
	}
	h, refd, err := f.walkH(d, rel)
	d.unref()
	if err != nil {
		return nil, err
	}
	defer walkDone(h, refd)
	at, ok := dir.at()
	if !ok {
		at = dir.p
	}
	return f.handleNode(path.Join(at, rel), h), nil
}

func (f *HostDirFS) nodeOf(p string, fi os.FileInfo) *HostNode {
	dev, ino := HostDevIno(fi)
	return &HostNode{fs: f, p: p, kind: HostKind(fi), id: core.NodeID{Dev: dev, Ino: ino}}
}

// heldRoot is a HostFS that reaches its root through a descriptor it holds,
// so the root it reaches is one object for as long as it lives.
type heldRoot interface{ rootHeld() bool }

func (f *HostDirFS) Root() core.Node {
	if r := f.rootN.Load(); r != nil {
		return r
	}
	if f.hh != nil {
		r, ok := f.rootHandle()
		if !ok {
			return nil
		}
		n := f.handleNode("", r)
		f.rootN.Store(n)
		return n
	}
	h, ok := f.h.(heldRoot)
	held := ok && h.rootHeld()
	n, err := f.node("")
	if err != nil {
		return nil
	}
	if held {
		f.rootN.Store(n.(*HostNode))
	}
	return n
}

// beneathStater is a HostFS whose lstat follows no symlink anywhere on the
// path, so one call looks a whole path up.
type beneathStater interface {
	hLstatBeneath(p string) (os.FileInfo, error)
}

// LookupPath looks up rel, plain names below dir, with one host lstat that
// refuses a symlink on the way.
func (f *HostDirFS) LookupPath(dir core.Node, rel string) (core.Node, error) {
	if first, _, _ := strings.Cut(rel, "/"); hiddenAt(dir.(*HostNode), first) {
		return nil, core.ErrStepwise
	}
	if dn := dir.(*HostNode); dn.ref != nil {
		return f.lookupPathH(dn, rel)
	}
	b, ok := f.h.(beneathStater)
	if !ok || f.relOf(dir.(*HostNode)) != nil {
		return nil, core.ErrStepwise
	}
	p := rel
	if d := dir.(*HostNode).p; d != "" {
		p = d + "/" + rel
	}
	l := f.makingLock(p)
	l.RLock()
	defer l.RUnlock()
	fi, err := b.hLstatBeneath(f.hp(p))
	if err == nil {
		return f.nodeOf(p, fi), nil
	}
	if !errors.Is(err, syscall.ENOENT) {
		return nil, core.ErrStepwise
	}
	// The last name is the one missing when its directory is there.
	if i := strings.LastIndexByte(rel, '/'); i >= 0 {
		pfi, err := b.hLstatBeneath(f.hp(p[:len(p)-len(rel)+i]))
		if err != nil || HostKind(pfi) != core.Dir {
			return nil, core.ErrStepwise
		}
	}
	return nil, core.NotExist("lookup", p)
}

func (f *HostDirFS) lookupPathH(dir *HostNode, rel string) (core.Node, error) {
	n, err := f.childNode(dir, rel)
	if err == nil {
		return n, nil
	}
	if !errors.Is(err, syscall.ENOENT) {
		return nil, core.ErrStepwise
	}
	if i := strings.LastIndexByte(rel, '/'); i >= 0 {
		pn, err := f.childNode(dir, rel[:i])
		if err != nil || pn.kind != core.Dir {
			return nil, core.ErrStepwise
		}
	}
	return nil, core.NotExist("lookup", path.Join(dir.p, rel))
}

// StatFS reports the statfs of the host filesystem backing n (its own directory,
// or its parent when n is not one, since the host call opens a directory).
func (f *HostDirFS) StatFS(n core.Node) (core.StatFS, error) {
	hn := n.(*HostNode)
	if hn.ref != nil {
		h, err := hn.handle()
		if err != nil {
			return core.StatFS{}, err
		}
		defer h.unref()
		return f.hh.statfsH(h)
	}
	p, r := hn.p, f.relOf(hn)
	if hn.kind != core.Dir {
		if p = path.Dir(p); p == "." {
			p = ""
		}
		if r != nil {
			r = &idRel{dir: r.dir, rel: path.Dir(r.rel)}
			if r.rel == "." {
				r.rel = ""
			}
		}
	}
	s, err := f.h.hStatfs(f.relPath(r, p))
	if err != nil {
		return core.StatFS{}, err
	}
	return s, nil
}

func (f *HostDirFS) Lookup(dir core.Node, name string) (core.Node, error) {
	dn := dir.(*HostNode)
	p := path.Join(dn.p, name)
	if hiddenAt(dn, name) {
		return nil, core.NotExist("lookup", p)
	}
	if dn.ref != nil {
		n, err := f.childNode(dn, name)
		if err != nil {
			return nil, lookupErr(p, err)
		}
		return n, nil
	}
	l := f.makingLock(p)
	l.RLock()
	defer l.RUnlock()
	return f.nodeVia(p, f.childRel(dn, name))
}

func (f *HostDirFS) ReadDir(dir core.Node) ([]core.Dirent, error) {
	var infos []os.FileInfo
	var err error
	if dn := dir.(*HostNode); dn.ref != nil {
		var d *hostHandle
		if d, err = dn.handle(); err != nil {
			return nil, err
		}
		infos, err = f.hh.readDirH(d)
		d.unref()
	} else {
		var unlinked bool
		if f.held.file(dn.id, func(pf *os.File) { unlinked = unlinkedPin(pf) }) && unlinked {
			return []core.Dirent{}, nil
		}
		infos, err = f.h.hReadDir(f.npath(dn))
	}
	if err != nil {
		return nil, err
	}
	out := make([]core.Dirent, 0, len(infos))
	for _, fi := range infos {
		if hiddenAt(dir.(*HostNode), fi.Name()) {
			continue
		}
		_, ino := HostDevIno(fi)
		out = append(out, core.Dirent{Name: fi.Name(), Kind: HostKind(fi), Ino: ino})
	}
	return out, nil
}

func (f *HostDirFS) Create(dir core.Node, name string, spec core.CreateSpec) (core.Node, error) {
	defer f.changing(dir.(*HostNode))()
	p := path.Join(dir.(*HostNode).p, name)
	hm := uint32(core.HostMode(spec.Mode, spec.Kind == core.Dir)) // keep the host file owner-writable
	if dn := dir.(*HostNode); dn.ref != nil {
		return f.createH(dn, name, p, spec, hm)
	}
	l := f.makingLock(p)
	l.Lock()
	defer l.Unlock()
	hp, r := f.cpath(dir.(*HostNode), name)
	var err error
	switch spec.Kind {
	case core.Dir:
		err = f.h.hMkdir(hp, hm)
	case core.Symlink:
		err = f.h.hSymlink(spec.Target, hp)
	case core.Fifo:
		err = f.h.hMkfifo(hp, hm)
	case core.Socket:
		err = f.h.hMksock(hp, hm)
	default:
		// A regular file, or a device's placeholder (an unprivileged host cannot
		// mknod one), made the same way so its mode reads back alike; record
		// keeps the device's kind and number.
		var file *os.File
		if file, err = f.h.hOpen(hp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, os.FileMode(hm&0o777)); file != nil {
			file.Close()
		}
	}
	if err != nil {
		return nil, err
	}
	n, err := f.nodeVia(p, r)
	if err == nil {
		f.record(n.ID(), spec)
	}
	return n, err
}

func (f *HostDirFS) createH(dir *HostNode, name, p string, spec core.CreateSpec, hm uint32) (core.Node, error) {
	d, err := dir.handle()
	if err != nil {
		return nil, err
	}
	defer d.unref()
	l := makingLockH(d, name)
	l.Lock()
	defer l.Unlock()
	h, err := f.inDir(d, func() error { return f.hh.makeAt(d, name, spec, hm) }, name)
	if err != nil {
		return nil, err
	}
	defer h.unref()
	n := f.handleNode(f.childPath(dir, name), h)
	f.record(n.ID(), spec)
	return n, nil
}

// inDir runs op, which makes name in the directory d, with d's names held
// still, and looks the new name up in the same hold.
func (f *HostDirFS) inDir(d *hostHandle, op func() error, name string) (*hostHandle, error) {
	d.kmu.Lock()
	defer d.kmu.Unlock()
	if err := op(); err != nil {
		return nil, err
	}
	return d.lookupLocked(name, f.trusted())
}

func (f *HostDirFS) childPath(dir *HostNode, name string) string {
	at, ok := dir.at()
	if !ok {
		at = dir.p
	}
	return path.Join(at, name)
}

// record keeps, for the new node, the guest metadata a host file cannot hold: a
// non-root owner, a sub-floor mode, and a device node's kind/number.
func (f *HostDirFS) record(id core.NodeID, spec core.CreateSpec) {
	if f.meta == nil {
		return
	}
	sub := spec.Kind != core.Symlink && uint32(core.HostMode(spec.Mode, spec.Kind == core.Dir))&0o7777 != spec.Mode&0o7777
	dev := spec.Kind == core.Chardev || spec.Kind == core.Blockdev
	owner := spec.Uid != 0 || spec.Gid != 0
	if !sub && !dev && !owner {
		f.meta.Delete(id)
		return
	}
	f.meta.Update(id, func(o *core.Override) {
		o.Mode, o.HasMode = spec.Mode&0o7777, sub
		o.Uid, o.Gid, o.HasOwner = spec.Uid, spec.Gid, owner
		if dev {
			o.Special, o.Kind, o.Rdev = true, spec.Kind, spec.Rdev
		} else {
			o.Special, o.Kind, o.Rdev = false, 0, 0
		}
	})
}

func (f *HostDirFS) Link(dir core.Node, name string, target core.Node) (core.Node, error) {
	dn, tn := dir.(*HostNode), target.(*HostNode)
	tn, err := f.unmoorLink(tn, dn)
	if err != nil {
		return nil, err
	}
	defer f.changing(dn)()
	linked, err := f.tmps.link(tn)
	if err != nil {
		return nil, err
	}
	p := path.Join(dn.p, name)
	var n core.Node
	if dn.ref != nil && tn.ref != nil {
		n, err = f.linkH(dn, tn, name, p)
	} else {
		hp, r := f.cpath(dn, name)
		if err = f.h.hLink(f.npath(tn), hp); err == nil {
			n, err = f.nodeVia(p, r)
		}
	}
	if err == nil {
		linked()
	}
	return n, err
}

func (f *HostDirFS) linkH(dir, target *HostNode, name, p string) (core.Node, error) {
	d, err := dir.handle()
	if err != nil {
		return nil, err
	}
	defer d.unref()
	t, err := target.handle()
	if err != nil {
		return nil, err
	}
	h, err := f.inDir(d, func() error { return f.hh.linkAt(t, d, name) }, name)
	t.unref()
	if err != nil {
		return nil, err
	}
	defer h.unref()
	return f.handleNode(f.childPath(dir, name), h), nil
}

// CloneFile makes name in dir from spec sharing the blocks of src, a regular
// file of f: FICLONE on Linux, clonefile on darwin, block cloning on ReFS. It
// fails errors.ErrUnsupported, having made nothing, where the volume cannot
// share them (ext4, NTFS).
func (f *HostDirFS) CloneFile(dir core.Node, name string, spec core.CreateSpec, src core.Node) (core.Node, error) {
	dn := dir.(*HostNode)
	sn, ok := src.(*HostNode)
	if !ok || sn.fs != f {
		return nil, core.ErrCrossDevice
	}
	if spec.Kind != core.Reg || sn.kind != core.Reg {
		return nil, syscall.EINVAL
	}
	defer f.changing(dn)()
	p := path.Join(dn.p, name)
	hm := uint32(core.HostMode(spec.Mode, false))
	var n core.Node
	var err error
	if dn.ref != nil && sn.ref != nil {
		n, err = f.cloneH(dn, sn, name, p, hm)
	} else {
		l := f.makingLock(p)
		l.Lock()
		defer l.Unlock()
		hp, r := f.cpath(dn, name)
		if err = f.h.hClone(f.npath(sn), hp, hm); err == nil {
			n, err = f.nodeVia(p, r)
		}
	}
	if err != nil {
		return nil, err
	}
	f.record(n.ID(), spec)
	return n, nil
}

func (f *HostDirFS) cloneH(dir, src *HostNode, name, p string, hm uint32) (core.Node, error) {
	d, err := dir.handle()
	if err != nil {
		return nil, err
	}
	defer d.unref()
	s, err := src.handle()
	if err != nil {
		return nil, err
	}
	defer s.unref()
	l := makingLockH(d, name)
	l.Lock()
	defer l.Unlock()
	h, err := f.inDir(d, func() error { return f.hh.cloneAt(s, d, name, hm) }, name)
	if err != nil {
		return nil, err
	}
	defer h.unref()
	return f.handleNode(f.childPath(dir, name), h), nil
}

func (f *HostDirFS) Remove(dir core.Node, name string, isDir bool) error {
	dn := dir.(*HostNode)
	if hiddenAt(dn, name) {
		return core.NotExist("remove", name)
	}
	return f.remove(dn, name, isDir)
}

func (f *HostDirFS) remove(dn *HostNode, name string, isDir bool) error {
	if !isDir {
		f.pinOpen(dn, name)
	}
	defer f.changing(dn)()
	if dn.ref != nil {
		d, err := dn.handle()
		if err != nil {
			return err
		}
		defer d.unref()
		d.kmu.Lock()
		defer d.kmu.Unlock()
		if err := f.hh.unlinkAt(d, name, isDir); err != nil {
			return err
		}
		if k := d.kids[name]; k != nil {
			k.removed.Store(true)
			k.keepUp(d)
			d.dropKidLocked(name, k)
		}
		return nil
	}
	hp, r := f.cpath(dn, name)
	if isDir {
		return f.held.removeDir(f, path.Join(dn.p, name), hp, r, dn)
	}
	return f.h.hUnlink(hp, isDir)
}

func (f *HostDirFS) Rename(fromDir core.Node, from string, toDir core.Node, to string) error {
	return f.rename(fromDir.(*HostNode), from, toDir.(*HostNode), to, false)
}

func (f *HostDirFS) RenameExchange(fromDir core.Node, from string, toDir core.Node, to string) error {
	return f.rename(fromDir.(*HostNode), from, toDir.(*HostNode), to, true)
}

func (f *HostDirFS) rename(fd *HostNode, from string, td *HostNode, to string, exchange bool) error {
	if hiddenAt(fd, from) || hiddenAt(td, to) && exchange {
		return core.NotExist("rename", from)
	}
	if err := f.unmoor(fd, from, td); err != nil {
		return err
	}
	if exchange {
		if err := f.unmoor(td, to, fd); err != nil {
			return err
		}
	}
	return f.move(fd, from, td, to, exchange)
}

func (f *HostDirFS) move(fd *HostNode, from string, td *HostNode, to string, exchange bool) error {
	if !exchange {
		f.pinOpen(td, to)
	}
	defer f.changing(fd, td)()
	if fd.ref == nil || td.ref == nil {
		fp, _ := f.cpath(fd, from)
		tp, r := f.cpath(td, to)
		if !exchange {
			if ok, err := f.held.replaceDir(f, fp, tp, path.Join(td.p, to), r, td); ok && err != nil {
				return err
			}
		}
		return f.h.hRename(fp, tp, exchange)
	}
	fh, err := fd.handle()
	if err != nil {
		return err
	}
	defer fh.unref()
	th, err := td.handle()
	if err != nil {
		return err
	}
	defer th.unref()
	defer lockPair(fh, th)()
	if err := f.hh.renameAt(fh, from, th, to, exchange); err != nil {
		return err
	}
	moved(fh, from, th, to, exchange)
	return nil
}

func (n *HostNode) ID() core.NodeID { return n.id }

// PathBound is whether n keeps no handle of its object (a filesystem with no
// handle host), so its operations go by its path.
func (n *HostNode) PathBound() bool { return n.ref == nil }

// CloneNode is a copy of n, which nothing changes once made.
func (n *HostNode) CloneNode() core.Node { c := *n; return &c }

func (n *HostNode) Kind() core.Kind {
	if n.fs.meta != nil {
		if o, ok := n.fs.meta.Get(n.id); ok && o.Special {
			return o.Kind
		}
	}
	return n.kind
}

func (n *HostNode) Stat() (core.Attr, error) {
	if n.ref != nil {
		return n.statH()
	}
	hp := n.fs.npath(n)
	fi, err := n.fs.h.hLstat(hp)
	if err != nil || fileID(fi) != n.id {
		if a, ok := n.fs.held.stat(n.id); ok {
			applyMeta(&a, n.fs.meta, n.id)
			return a, nil
		}
		if a, ok := n.fs.held.lost(n.id); ok && err != nil {
			return a, nil
		}
	}
	if err != nil {
		return core.Attr{}, err
	}
	a := core.Attr{Kind: HostKind(fi), Mode: uint32(fi.Mode().Perm())}
	if st, ok := StatOf(fi); ok {
		a = attrFromHostStat(st)
	}
	if a.Kind == core.Symlink {
		a.Target, _ = n.fs.h.hReadlink(hp)
		a.Size = int64(len(a.Target))
	}
	applyMeta(&a, n.fs.meta, n.id)
	n.fs.tmps.nlink(&a, n.id)
	if n.fs.ir != nil && n.kind == core.Dir {
		n.fs.held.seen(n.id, a)
	}
	return a, nil
}

func (n *HostNode) statH() (core.Attr, error) {
	h := n.ref.h
	var fi os.FileInfo
	refd := h.tryRef()
	if !refd {
		fi = n.fs.statUnpinned(h)
	}
	if fi == nil {
		if !refd {
			if err := h.acquire(); err != nil {
				return core.Attr{}, core.NotExist("lookup", n.p)
			}
		}
		defer h.unref()
		var err error
		if fi, err = n.fs.hh.statH(h); err != nil {
			return core.Attr{}, err
		}
	}
	st, _ := StatOf(fi)
	a := attrFromHostStat(st)
	if a.Kind == core.Symlink {
		a.Target, _ = n.fs.hh.readlinkH(h)
		a.Size = int64(len(a.Target))
	}
	if a.Kind == core.Dir && h.removed.Load() {
		a.Nlink = 0 // a host may keep counting a removed directory's own names
	}
	applyMeta(&a, n.fs.meta, n.id)
	n.fs.tmps.nlink(&a, n.id)
	return a, nil
}

// attrFromHostStat maps a normalized host stat to a backend-agnostic Attr (guest
// overrides are a separate step, applyMeta). Kind comes from the S_IFMT bits so
// the fstat path, which has no lstat FileInfo, classifies the object the same
// way the lstat path does. A symlink's mode is 0777, as Linux has no other
// (Darwin keeps the umask it was made under).
func attrFromHostStat(st HostStat) core.Attr {
	mode := st.mode & 0o7777 // perm + setuid/setgid/sticky, which Perm() drops
	if kindOfMode(st.mode) == core.Symlink {
		mode = 0o777
	}
	return core.Attr{
		Kind:    kindOfMode(st.mode),
		Mode:    mode,
		Uid:     st.uid,
		Gid:     st.gid,
		Rdev:    st.rdev,
		Size:    st.size,
		Nlink:   uint64(max(st.nlink, nlinkFloor)),
		Blocks:  st.blocks,
		Blksize: int64(st.blksize),
		Atime:   TsNano(st.atime),
		Mtime:   TsNano(st.mtime),
		Ctime:   TsNano(st.ctime),
		Btime:   TsNano(st.btime),
	}
}

func kindOfMode(m uint32) core.Kind {
	switch m & 0o170000 {
	case 0o040000:
		return core.Dir
	case 0o120000:
		return core.Symlink
	case 0o010000:
		return core.Fifo
	case 0o140000:
		return core.Socket
	case 0o020000:
		return core.Chardev
	case 0o060000:
		return core.Blockdev
	}
	return core.Reg
}

// applyMeta overlays the guest owner, sub-floor mode and special-node kind the
// host file cannot itself carry, from the backend's per-inode store keyed by id.
// When a MetaStore is present the backend is a guest's vfs layer: the host file's
// own uid/gid are the unprivileged supervisor's, never the guest's view, so the
// guest owner is the recorded override or root (0) when none — never the raw host
// owner that attrFromHostStat read. A standalone backend (no MetaStore) keeps the
// host owner and mode as they are.
func applyMeta(a *core.Attr, meta *core.MetaStore, id core.NodeID) {
	if meta == nil {
		return
	}
	a.Uid, a.Gid = 0, 0
	if o, ok := meta.Get(id); ok {
		applyOverride(a, &o)
	}
}

// applyOverride sets in a the guest metadata o records.
func applyOverride(a *core.Attr, o *core.Override) {
	if o.HasMode {
		a.Mode = o.Mode
	}
	if o.HasOwner {
		a.Uid, a.Gid = o.Uid, o.Gid
	}
	if o.Special {
		a.Kind, a.Rdev = o.Kind, o.Rdev
	}
	a.Fcaps = o.Fcaps
}

func (n *HostNode) SetAttr(u core.AttrUpdate) error {
	hp := n.fs.npath(n)
	var h *hostHandle
	if n.ref != nil {
		var err error
		if h, err = n.handle(); err != nil {
			return err
		}
		defer h.unref()
	}
	if u.Mode != nil {
		hm := uint32(core.HostMode(*u.Mode, n.kind == core.Dir))
		var err error
		if h != nil {
			err = n.fs.hh.chmodH(h, hm)
		} else {
			err = n.fs.h.hChmod(hp, hm)
		}
		if err != nil {
			return err
		}
		if n.fs.meta != nil {
			sub := hm&0o7777 != *u.Mode&0o7777
			n.fs.meta.Update(n.id, func(o *core.Override) {
				if sub {
					o.Mode, o.HasMode = *u.Mode&0o7777, true
				} else {
					o.HasMode = false
				}
			})
		}
	}
	// A non-root guest owner the host cannot hold is recorded in the leaf's own
	// store, not applied to the host file.
	if (u.Uid != nil || u.Gid != nil) && n.fs.meta != nil {
		n.fs.meta.Update(n.id, func(o *core.Override) {
			if u.Uid != nil {
				o.Uid = *u.Uid
			}
			if u.Gid != nil {
				o.Gid = *u.Gid
			}
			o.HasOwner = o.Uid != 0 || o.Gid != 0
		})
	}
	if u.Fcaps != nil {
		if n.fs.meta == nil {
			return core.ErrXattrUnsupported
		}
		n.fs.meta.Update(n.id, func(o *core.Override) { o.Fcaps = *u.Fcaps })
	}
	if u.Atime != nil || u.Mtime != nil {
		at, mt := u.Atime, u.Mtime
		if at == nil || mt == nil {
			// Keep the unspecified time at its current value — the real atime for
			// atime (ModTime is only mtime, so it cannot fill an omitted atime).
			var fi os.FileInfo
			var err error
			if h != nil {
				fi, err = n.fs.hh.statH(h)
			} else {
				fi, err = n.fs.h.hLstat(hp)
			}
			if err != nil {
				return err
			}
			ca, cm := fi.ModTime().UnixNano(), fi.ModTime().UnixNano()
			if st, ok := StatOf(fi); ok {
				ca, cm = TsNano(st.atime), TsNano(st.mtime)
			}
			if at == nil {
				at = &ca
			}
			if mt == nil {
				mt = &cm
			}
		}
		if h != nil {
			return n.fs.hh.utimesH(h, syscall.NsecToTimespec(*at), syscall.NsecToTimespec(*mt))
		}
		return n.fs.h.hUtimes(hp, syscall.NsecToTimespec(*at), syscall.NsecToTimespec(*mt))
	}
	return nil
}

func (n *HostNode) Readlink() (string, error) {
	if n.ref != nil {
		h, err := n.handle()
		if err != nil {
			return "", err
		}
		defer h.unref()
		return n.fs.hh.readlinkH(h)
	}
	return n.fs.h.hReadlink(n.fs.npath(n))
}

func (n *HostNode) Open(flags int) (core.File, error) {
	var f *os.File
	var err error
	if n.ref != nil {
		var h *hostHandle
		if h, err = n.handle(); err != nil {
			return nil, err
		}
		f, err = n.fs.hh.openH(h, flags)
		h.unref()
	} else if n.kind == core.Dir && n.fs.ir != nil && flags&(os.O_WRONLY|os.O_RDWR|os.O_CREATE) == 0 {
		return n.fs.openIDDir(n)
	} else {
		f, err = n.fs.held.open(n, flags)
	}
	if err != nil {
		return nil, err
	}
	hf := hostFile{File: f, meta: n.fs.meta, name: n.p}
	if n.kind == core.Reg {
		hf.node, hf.write = n, flags&(os.O_WRONLY|os.O_RDWR) != 0
		if n.fs.pinsByID() || n.fs.tmps.get(n.id) != nil {
			hf.reg = n.fs.opens.add(n.id)
		}
	}
	return hf, nil
}

// hostFile is a host file opened through a Node, as a core.File. The descriptor
// is kept unexported so a caller reaches it only through the File interface
// (Stat is fstat on the handle) and never by asserting the concrete type past
// the interface. A mapping takes the host object through WithMapping, for that
// one call (core.Mapper). meta is
// the backend's guest-metadata authority, for Stat's overrides. node is the
// regular file's node it was opened through, opened for writing when write
// is set; reg counts it open on its object where that may need a pin.
type hostFile struct {
	*os.File
	meta  *core.MetaStore
	name  string
	node  *HostNode
	write bool
	reg   *openReg
}

// PinNode keeps the node h was opened through reaching h's object, through
// h's own descriptor, until the release (core.NodePinner).
func (h hostFile) PinNode() func() {
	if h.node == nil {
		return func() {}
	}
	return h.node.pinFrom(h.File, h.write)
}

// Stat is the open handle's attributes in Linux terms, as a core.Info: an fstat
// on the descriptor, platform-normalized, with the backend's guest overrides
// applied. Identity (dev/ino) comes from the opened object, so it stays correct
// after a rename or unlink. This is never the raw os.File.Stat an embedded
// *os.File would promote — that is not a Linux stat on darwin or windows.
func (h hostFile) Stat() (core.Info, error) {
	st, err := FstatOf(h.File)
	if err != nil {
		return nil, err
	}
	a := attrFromHostStat(st)
	if a.Nlink <= 1 && unlinkedPin(h.File) {
		a.Nlink = 0
	}
	id := core.NodeID{Dev: st.dev, Ino: st.ino}
	applyMeta(&a, h.meta, id)
	if h.node != nil {
		h.node.fs.tmps.nlink(&a, id)
	}
	return core.FileInfo(h.name, a, id), nil
}

// SetAttr changes the open file's metadata on the descriptor itself — the
// fd-level twin of HostNode.SetAttr (which works by path). The mode goes on the
// host file to the owner-rw floor; bits the host cannot hold and a non-root owner
// are recorded in the shared MetaStore under the open object's identity, the same
// key Stat reads back. A standalone backend (no MetaStore) keeps only what the
// host file itself can hold.
func (h hostFile) SetAttr(u core.AttrUpdate) error {
	st, err := FstatOf(h.File)
	if err != nil {
		return err
	}
	id := core.NodeID{Dev: st.Dev(), Ino: st.Ino()}
	if u.Mode != nil {
		hm := uint32(core.HostMode(*u.Mode, st.Mode()&lxSIFMT == lxSIFDIR))
		if err := FchmodOf(h.File, hm); err != nil {
			return err
		}
		if h.meta != nil {
			sub := hm&0o7777 != *u.Mode&0o7777
			h.meta.Update(id, func(o *core.Override) {
				if sub {
					o.Mode, o.HasMode = *u.Mode&0o7777, true
				} else {
					o.HasMode = false
				}
			})
		}
	}
	if (u.Uid != nil || u.Gid != nil) && h.meta != nil {
		h.meta.Update(id, func(o *core.Override) {
			if u.Uid != nil {
				o.Uid = *u.Uid
			}
			if u.Gid != nil {
				o.Gid = *u.Gid
			}
			o.HasOwner = o.Uid != 0 || o.Gid != 0
		})
	}
	if u.Fcaps != nil {
		if h.meta == nil {
			return core.ErrXattrUnsupported
		}
		h.meta.Update(id, func(o *core.Override) { o.Fcaps = *u.Fcaps })
	}
	if u.Atime != nil || u.Mtime != nil {
		ats, mts := st.Atime(), st.Mtime()
		if u.Atime != nil {
			ats = syscall.NsecToTimespec(*u.Atime)
		}
		if u.Mtime != nil {
			mts = syscall.NsecToTimespec(*u.Mtime)
		}
		return FutimesOf(h.File, ats, mts)
	}
	return nil
}

// Append writes p at the end of the file. On a descriptor opened (or set by
// F_SETFL) O_APPEND the host appends atomically; the seek to the end first
// serves one that is not. The kernel offset it moves is laboon's alone: guest
// reads and writes are positional.
func (h hostFile) Append(p []byte) (int, int64, error) {
	if _, err := h.File.Seek(0, io.SeekEnd); err != nil {
		return 0, 0, err
	}
	n, err := h.File.Write(p)
	end, serr := h.File.Seek(0, io.SeekCurrent)
	if err == nil {
		err = serr
	}
	return n, end, err
}

// Dup is a second handle on the same open file, for another description of it
// (a reopen through /proc/<pid>/fd of a file whose name is gone). Offsets are
// the caller's, so the two share no position.
func (h hostFile) Dup() (core.File, error) {
	f, err := dupOf(h.File)
	if err != nil {
		return nil, err
	}
	d := hostFile{File: f, meta: h.meta, name: h.name, node: h.node, write: h.write}
	if h.reg != nil {
		d.reg = h.reg.again()
	}
	return d, nil
}

// Close closes the descriptor, and counts the file closed for its object's
// pin (openRegs).
func (h hostFile) Close() error {
	err := h.File.Close()
	if h.reg != nil && !errors.Is(err, os.ErrClosed) {
		h.reg.done()
	}
	return err
}

// Inherited is f, a regular file opened outside the sandbox (a caller's
// redirected stdio), as a core.File that owns it. It is a core.OffsetHolder: its
// offset is f's open file description's, shared with every other holder of
// it. Its metadata is the host's alone.
func Inherited(f *os.File) core.File { return inheritedFile{hostFile{File: f, name: f.Name()}} }

// Adopt is f, a host file of the supervisor's own (a reopened pin, an
// anonymous file it made), as a core.File that owns it, read positionally and
// mapped from f itself. Its metadata is the host's alone.
func Adopt(f *os.File) core.File { return hostFile{File: f, name: f.Name()} }

type inheritedFile struct{ hostFile }

func (h inheritedFile) WriteAt(p []byte, off int64) (int, error) { return writeAtFd(h.File, p, off) }

// Dup is a new description of h's file (a reopen through /proc/<pid>/fd), with
// an offset and flags of its own where the host can open it again.
func (h inheritedFile) Dup() (core.File, error) {
	f, err := reopenOf(h.File)
	if err != nil {
		return nil, err
	}
	return reopenedFile{hostFile{File: f, name: h.name}}, nil
}

// reopenedFile is a second description of an inherited file.
type reopenedFile struct{ hostFile }

func (h reopenedFile) WriteAt(p []byte, off int64) (int, error) { return writeAtFd(h.File, p, off) }

func (h inheritedFile) ReadSeq(p []byte) (int, error)  { return h.File.Read(p) }
func (h inheritedFile) WriteSeq(p []byte) (int, error) { return h.File.Write(p) }
func (h inheritedFile) SeekSeq(off int64, whence int) (int64, error) {
	return h.File.Seek(off, whence)
}

// StatFS is fstatfs on the open object's own descriptor.
func (h hostFile) StatFS() (core.StatFS, error) { return FstatfsOf(h.File) }

func HostKind(fi os.FileInfo) core.Kind {
	switch m := fi.Mode(); {
	case m.IsDir():
		return core.Dir
	case m&os.ModeSymlink != 0:
		return core.Symlink
	case m&os.ModeNamedPipe != 0:
		return core.Fifo
	case m&os.ModeSocket != 0:
		return core.Socket
	case m&os.ModeCharDevice != 0:
		return core.Chardev
	case m&os.ModeDevice != 0:
		return core.Blockdev
	}
	return core.Reg
}

// SetMeta makes store the backend's guest-metadata authority (shared with the
// sandbox so one store serves both leaf and live ops). SetConfine marks the
// tree guest-mutable, so objects are reached through an fd opened without
// following a symlink.
func (f *HostDirFS) SetMeta(store *core.MetaStore) { f.meta = store }
func (f *HostDirFS) SetConfine(b bool)             { f.confine = b }

// A rootMetaHost is a HostFS that keeps a root's metadata beside it, as the
// Windows host keeps an image's <root>.lcmeta: hRootMeta loads it into the
// host's own tables, as for a run's root, and hands over its owners.
type rootMetaHost interface {
	hRootMeta(root string, own func(id core.NodeID, uid, gid uint32))
}

// LoadSidecar reads the metadata sidecar at the root of f's tree (the owners,
// modes and special kinds an image's host files cannot hold) into f's store,
// keyed by each file's identity as f's own nodes report it.
func (f *HostDirFS) LoadSidecar() {
	f.sidecar = true
	f.loadSidecar()
	if r, ok := f.h.(rootMetaHost); ok {
		r.hRootMeta(f.root, func(id core.NodeID, uid, gid uint32) {
			f.meta.Update(id, func(o *core.Override) { o.Uid, o.Gid, o.HasOwner = uid, gid, true })
		})
	}
}

func (f *HostDirFS) loadSidecar() {
	h, err := f.h.hOpen(f.hp(core.MetaFileName), os.O_RDONLY, 0)
	if err != nil {
		return
	}
	b, err := io.ReadAll(h)
	h.Close()
	if err != nil {
		return
	}
	f.baseMu.Lock()
	f.base = decodeMeta(b)
	f.baseMu.Unlock()
	id := f.sidecarIDs()
	core.DecodeMeta(b, func(p string, o core.Override) { f.applyMeta(id, p, o) })
}

// applyMeta keeps o, read from a sidecar, for the file at guest path p.
func (f *HostDirFS) applyMeta(id func(string) (core.NodeID, bool), p string, o core.Override) {
	n, ok := id(p)
	if !ok {
		return
	}
	if o.Special && o.Kind == core.Symlink {
		// A placeholder holding a symlink's target, where the host keeps no
		// symlinks: the host backend types it, and serves it as one.
		if t, ok := f.h.(interface{ hTypeSymlink(core.NodeID) }); ok {
			t.hTypeSymlink(n)
			o.Special, o.Kind = false, 0
		}
	}
	if !o.Empty() {
		f.meta.Update(n, func(d *core.Override) { *d = o })
	}
}

// idLister is a HostFS that finds the identities of many names in a tree more
// cheaply than a lookup each: the function it returns answers from one host
// directory listing per directory, for a pass over a tree that does not change
// under it. A name it does not answer for is looked up.
type idLister interface {
	hIDs() func(hp string) (core.NodeID, bool)
}

// sidecarIDs is how LoadSidecar finds the identity of each path its sidecar
// names, as f's nodes report it.
func (f *HostDirFS) sidecarIDs() func(p string) (core.NodeID, bool) {
	lookup := func(p string) (core.NodeID, bool) {
		n, err := f.node(p)
		if err != nil {
			return core.NodeID{}, false
		}
		return n.ID(), true
	}
	l, ok := f.h.(idLister)
	if !ok {
		return lookup
	}
	listed := l.hIDs()
	return func(p string) (core.NodeID, bool) {
		if q := path.Clean("/" + p)[1:]; q != "" {
			if id, ok := listed(f.hp(q)); ok {
				return id, true
			}
		}
		return lookup(p)
	}
}

// Persist writes to the tree's sidecar what f's metadata store holds for its
// files, so a kept writable layer reloads the guest owners, modes and special
// kinds its host files cannot hold. Only a tree that keeps its metadata in a
// sidecar (LoadSidecar) has one written.
func (f *HostDirFS) Persist() error {
	if f.meta == nil || !f.sidecar {
		return nil
	}
	l, err := NewLayer(f.root)
	if err != nil {
		return err
	}
	if err := l.Persist(f.meta); err != nil {
		return err
	}
	f.baseMu.Lock()
	defer f.baseMu.Unlock()
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.saveFrom(f.base); err != nil {
		return err
	}
	f.base = l.base
	return nil
}

// ImageDir is the host directory fs presents as it is, when fs is a host
// directory backend (Dir); ok is false for any other.
func ImageDir(fs core.FileSystem) (string, bool) {
	if hd, ok := fs.(*HostDirFS); ok {
		return hd.root, true
	}
	return "", false
}

// Persist records in the layer's sidecar what store holds for each file of its
// tree, keyed by the file's identity, so a kept layer carries the guest owners,
// modes and fifos past the run.
func (l *Layer) Persist(store *core.MetaStore) error {
	ids := newLayerIdents(l.dir)
	defer ids.close()
	return filepath.WalkDir(l.dir, func(hp string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(l.dir, hp)
		if err != nil || rel == "." {
			return err
		}
		if core.Internal(filepath.Base(hp)) {
			return nil
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return nil
		}
		gp := "/" + filepath.ToSlash(rel)
		dev, ino := ids.pathDevIno(hp, fi)
		o, ok := store.Get(core.NodeID{Dev: dev, Ino: ino})
		if t, typed := ids.hostTyped(hp); typed && !(ok && o.Special) {
			perm := t & 0o7777
			if ok && o.HasMode {
				perm = o.Mode
			}
			switch t & 0o170000 {
			case 0o120000:
				l.mu.Lock()
				l.markSymlinkLocked(gp)
				l.mu.Unlock()
			case 0o010000:
				l.Special(gp, core.Fifo, 0, perm)
			case 0o140000:
				l.Special(gp, core.Socket, 0, perm)
			default:
				l.SetMode(gp, perm)
			}
		} else if ok && o.Special && o.Kind != core.Symlink && fi.Mode().IsRegular() {
			perm := uint32(fi.Mode().Perm())
			if typed {
				perm = t & 0o7777
			}
			if o.HasMode {
				perm = o.Mode
			}
			l.Special(gp, o.Kind, o.Rdev, perm)
		} else if fi.Mode()&os.ModeNamedPipe != 0 {
			perm := uint32(fi.Mode().Perm())
			if ok && o.HasMode {
				perm = o.Mode
			}
			l.Special(gp, core.Fifo, 0, perm)
		} else if ok && o.HasMode {
			l.SetMode(gp, o.Mode)
		}
		if ok && o.HasOwner {
			l.SetOwner(gp, o.Uid, o.Gid)
		}
		if ok && o.Fcaps.Magic != 0 {
			l.SetFcaps(gp, o.Fcaps)
		}
		return nil
	})
}
