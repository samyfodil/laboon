package overlayfs

import (
	"io"
	"io/fs"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	. "github.com/samyfodil/laboon/core"
)

// overlay is a copy-on-write union of FileSystems: reads merge the layers (the
// top-most wins), a write copies the path up into the top layer, and a removed
// lower path is hidden by a .wh. whiteout marker written in the top. It is a
// FileSystem itself, so it composes uniformly beside any other backend. It owns
// only the union convention (whiteout/opaque, copy-up); it holds no metadata of
// its own and reaches nothing on the host. A layer that must carry guest
// metadata a host file cannot hold (a non-root owner, a sub-floor mode, a
// special kind) does so inside itself and reports it from Stat, so copy-up just
// passes the full CreateSpec down and the destination layer is authoritative.
type overlay struct {
	layers []FileSystem  // lowest first; the last is the writable top
	mutGen atomic.Uint64 // bumped on every mutation
	epoch  atomic.Uint64 // bumped on a Touch, a change made outside the overlay's methods
	// dirGens versions each directory's names, one counter per path hash; a
	// change to the names in a directory bumps its counter once it is done.
	dirGens [1024]atomic.Uint64
	// busy counts the changes under way, per dirGens counter and in all.
	busy    [1024]atomic.Int32
	busyAll atomic.Int32
	loose   bool // a layer reaches one directory by several paths
	// making serializes the materialization of one overlay path in the top layer,
	// so two threads in a CLONE_FILES group copying the same shared path up do not
	// race to create it twice. One lock per path hash.
	making [256]sync.RWMutex
	// held are the nodes a keeper holds, by identity: a copy-up made through
	// any node of the object reaches them, as every name of it on Linux shares
	// one overlay inode.
	heldMu sync.Mutex
	held   map[NodeID][]*heldNode
	heldAt heldTree // the same nodes by where they are now, for a rename
}

// OverlayFS unions layers (lowest first, writable top last) into a copy-on-write
// FileSystem. It takes the layers at construction and composes them; it keeps no
// metadata store and touches no host state.
func OverlayFS(layers ...FileSystem) FileSystem {
	f := &overlay{layers: layers}
	for _, L := range layers {
		if l, ok := L.(LooseNames); ok && l.LooseNames() {
			f.loose = true
		}
	}
	return f
}

func (f *overlay) makingLock(p string) *sync.RWMutex {
	return &f.making[pathHash(p)%uint32(len(f.making))]
}

func pathHash(p string) uint32 {
	p = strings.TrimLeft(p, "/")
	if p == "." {
		p = ""
	}
	h := uint32(2166136261)
	for i := 0; i < len(p); i++ {
		h = (h ^ uint32(p[i])) * 16777619
	}
	return h
}

// Touch records a change the overlay cannot place, so every cached path
// resolution taken before now is stale. Gen moves on every change.
func (f *overlay) Touch() {
	f.epoch.Add(1)
	f.mutGen.Add(1)
}
func (f *overlay) Gen() uint64   { return f.mutGen.Load() }
func (f *overlay) Epoch() uint64 { return f.epoch.Load() }

// DirGen is the whole tree's version when a layer reaches one directory by
// several paths, as a change cannot be filed under each of them.
func (f *overlay) DirGen(dir string) uint64 {
	if f.loose {
		v := f.mutGen.Load()
		if f.busyAll.Load() != 0 {
			return ChangingGen
		}
		return v
	}
	i := pathHash(dir) % uint32(len(f.dirGens))
	v := f.dirGens[i].Load()
	if f.busy[i].Load() != 0 {
		return ChangingGen
	}
	return v
}

// changed records a finished change to the names in each of dirs.
func (f *overlay) changed(dirs ...string) {
	for _, d := range dirs {
		f.dirGens[pathHash(d)%uint32(len(f.dirGens))].Add(1)
	}
	f.mutGen.Add(1)
}

func (f *overlay) top() FileSystem { return f.layers[len(f.layers)-1] }

// Layer is the layer that owns n and n's node there.
func (f *overlay) Layer(n Node) (FileSystem, Node) {
	ls := n.(*overlayNode).ls()
	return f.layers[ls.owner], ls.nodes[ls.owner]
}

// overlayNode carries, for its overlay path, the backing node in each layer (nil
// where absent); the owner is the top-most layer that has it.
type overlayNode struct {
	fs   *overlay
	p    atomic.Pointer[string]      // where it is now: a rename through the overlay moves a held node's along
	gone atomic.Bool                 // a held directory since removed: it has no names, and no names below it
	up   atomic.Pointer[overlayNode] // a gone directory's: the directory it was removed from
	set  atomic.Pointer[layerSet]
	kind Kind
}

// layerSet is a node's backing nodes and owner. It is never changed once
// stored: a copy-up or rename stores a new one (under heldMu), so a reader
// loads one consistent set without a lock.
type layerSet struct {
	nodes []Node
	owner int
}

func (f *overlay) node(p string, nodes []Node, owner int, kind Kind) *overlayNode {
	n := &overlayNode{fs: f, kind: kind}
	n.p.Store(&p)
	n.set.Store(&layerSet{nodes: nodes, owner: owner})
	return n
}

func (n *overlayNode) path() string  { return *n.p.Load() }
func (n *overlayNode) ls() *layerSet { return n.set.Load() }
func (ls *layerSet) own() Node       { return ls.nodes[ls.owner] }

// with is the set with tn at layer i, owning it when owner is set.
func (ls *layerSet) with(i int, tn Node, owner bool) *layerSet {
	c := &layerSet{nodes: slices.Clone(ls.nodes), owner: ls.owner}
	c.nodes[i] = tn
	if owner {
		c.owner = i
	}
	return c
}

// dirTop is the directory d in the top layer: the object d holds there, or,
// for a directory no layer above the lowest has yet, its copy made at d's
// path (which no rename can have moved: a rename copies its tree up first).
func (f *overlay) dirTop(d *overlayNode) (Node, error) {
	if t := f.topOf(d); t != nil {
		return t, nil
	}
	return f.topDir(d.path())
}

// child is the node name reaches in the directory d after a change made it.
func (f *overlay) child(d *overlayNode, name string) (Node, error) {
	if f.topOf(d) != nil {
		return f.Lookup(d, name)
	}
	return f.resolve(join(d.path(), name))
}

// changing records a change to the names in the directories ds before it is
// made, and returns the call that records it made: a walk that ran while it
// was under way holds neither version.
func (f *overlay) changing(ds ...*overlayNode) func() {
	slots := make([]uint32, len(ds))
	for i, d := range ds {
		slots[i] = pathHash(d.path()) % uint32(len(f.dirGens))
		f.busy[slots[i]].Add(1)
	}
	f.busyAll.Add(1)
	f.changedIn(ds...)
	return func() {
		f.changedIn(ds...)
		for _, s := range slots {
			f.busy[s].Add(-1)
		}
		f.busyAll.Add(-1)
	}
}

// changedIn is changed for the directories ds where they are now.
func (f *overlay) changedIn(ds ...*overlayNode) {
	for _, d := range ds {
		f.changed(d.path())
	}
}

// moved follows a rename of from to to (and to to from, for an exchange) in
// the path of every held node at or below them. The rename happened in the
// top layer, so a held node's top node that goes by its path (a host layer
// that keeps no descriptor of its object) is found again at the new one.
func (f *overlay) moved(from, to string, exchange bool) {
	from, to = clean(from), clean(to)
	top := len(f.layers) - 1
	f.heldMu.Lock()
	defer f.heldMu.Unlock()
	hs := f.heldAt.under(from, nil)
	if exchange {
		hs = f.heldAt.under(to, hs)
	}
	seen := map[*heldNode]bool{}
	to2 := map[*overlayNode]string{}
	for _, h := range hs {
		if seen[h] {
			continue
		}
		seen[h] = true
		p := h.n.path()
		np, ok := to2[h.n]
		if !ok {
			if np, ok = under(p, from, to); !ok && exchange {
				np, ok = under(p, to, from)
			}
			if !ok {
				continue
			}
			to2[h.n] = np
		}
		f.heldAt.del(p, h)
		f.heldAt.add(np, h)
	}
	for n, np := range to2 {
		n.p.Store(&np)
		ls := n.ls()
		if tn := ls.nodes[top]; tn != nil && IsPathBound(tn) {
			if c, err := layerPath(f.top(), np); err == nil && c.ID() == tn.ID() {
				n.set.Store(ls.with(top, c, false))
			}
		}
	}
}

// removed marks every held node of the directory n, which a remove or a
// rename onto its name in the directory up ended, as gone.
func (f *overlay) removed(n, up *overlayNode) {
	f.heldMu.Lock()
	defer f.heldMu.Unlock()
	for _, h := range f.held[n.ID()] {
		h.n.up.Store(up)
		h.n.gone.Store(true)
	}
}

// Parent is the directory a held directory n was removed from, once it is
// gone; a live one is found where it is (Locate).
func (f *overlay) Parent(n Node) (Node, bool) {
	on, ok := n.(*overlayNode)
	if !ok || !on.gone.Load() {
		return nil, false
	}
	up := on.up.Load()
	return up, up != nil
}

// layerPath is the node at the cleaned path p in L, one component at a time.
func layerPath(L FileSystem, p string) (Node, error) {
	n := L.Root()
	for _, c := range strings.Split(p, "/") {
		if c == "" {
			continue
		}
		var err error
		if n, err = L.Lookup(n, c); err != nil {
			return nil, err
		}
	}
	return n, nil
}

// under maps p from below a to below b.
func under(p, a, b string) (string, bool) {
	switch {
	case p == a:
		return b, true
	case strings.HasPrefix(p, a+"/"):
		return b + p[len(a):], true
	}
	return "", false
}

func (f *overlay) Root() Node {
	nodes := make([]Node, len(f.layers))
	for i, L := range f.layers {
		nodes[i] = L.Root()
	}
	return f.node("", nodes, len(f.layers)-1, Dir)
}

func (f *overlay) Lookup(dir Node, name string) (Node, error) {
	d := dir.(*overlayNode)
	if d.gone.Load() {
		return nil, NotExist("lookup", path.Join(d.path(), name))
	}
	dls := d.ls()
	nodes := make([]Node, len(f.layers))
	owner := -1
	var doubt error // a layer's lookup that could not tell whether the name is there
	for i := len(f.layers) - 1; i >= 0; i-- {
		dn := dls.nodes[i]
		if dn == nil {
			continue
		}
		L := f.layers[i]
		// The whiteout/opaque probes only matter to stop the descent to lower
		// layers, so they are pointless where no lower layer holds the
		// directory, the bottom layer's included.
		lower := slices.ContainsFunc(dls.nodes[:i], func(n Node) bool { return n != nil })
		var whited, opaque bool
		var err error
		if lower {
			if whited, err = probe(L, dn, WhiteoutPrefix+name); err != nil {
				doubt = err
			}
		}
		if c, err := L.Lookup(dn, name); err == nil {
			nodes[i] = c
			if owner < 0 {
				owner = i
			}
		} else if !DefinitelyNotExist(err) {
			doubt = err
		}
		if !whited && lower {
			if opaque, err = probe(L, dn, OpaqueMarker); err != nil {
				doubt = err
			}
		}
		if whited || opaque {
			break
		}
	}
	if owner < 0 {
		if doubt != nil {
			return nil, MaybeNotExist("lookup", path.Join(d.path(), name), doubt)
		}
		return nil, NotExist("lookup", path.Join(d.path(), name))
	}
	return f.node(path.Join(d.path(), name), nodes, owner, nodes[owner].Kind()), nil
}

func (f *overlay) ReadDir(dir Node) ([]Dirent, error) {
	d := dir.(*overlayNode)
	if d.gone.Load() {
		return nil, nil
	}
	dls := d.ls()
	seen := map[string]bool{}
	whited := map[string]bool{}
	var out []Dirent
	for i := len(f.layers) - 1; i >= 0; i-- {
		dn := dls.nodes[i]
		if dn == nil {
			continue
		}
		ents, err := f.layers[i].ReadDir(dn)
		if err != nil {
			continue
		}
		opaque := false
		for _, e := range ents {
			if e.Name == OpaqueMarker {
				opaque = true
			} else if strings.HasPrefix(e.Name, WhiteoutPrefix) {
				whited[e.Name[len(WhiteoutPrefix):]] = true
			}
		}
		for _, e := range ents {
			if Internal(e.Name) || seen[e.Name] || whited[e.Name] {
				continue
			}
			seen[e.Name] = true
			out = append(out, e)
		}
		if opaque {
			break
		}
	}
	return out, nil
}

// topDir ensures the directory at overlay path p exists in the top layer,
// copying ancestors up from the layer that provides them, and returns its node.
func (f *overlay) topDir(p string) (Node, error) {
	if p == "" || p == "." || p == "/" {
		return f.top().Root(), nil
	}
	if n, ok := layerNode(f.top(), p); ok {
		return n, nil
	}
	parent := path.Dir(p)
	if parent == "." {
		parent = ""
	}
	pn, err := f.topDir(parent)
	if err != nil {
		return nil, err
	}
	a := Attr{Kind: Dir, Mode: 0o755}
	sn, serr := f.resolve(p)
	if serr == nil {
		if sa, e := sn.Stat(); e == nil {
			a = sa
		}
	}
	l := f.makingLock(p)
	l.Lock()
	c, err := f.top().Create(pn, path.Base(p), CreateSpec{Kind: Dir, Mode: a.Mode, Uid: a.Uid, Gid: a.Gid})
	if err != nil {
		l.Unlock()
		// Another goroutine copying the same shared parent up may have created it
		// first (concurrent writes under a CLONE_FILES thread group); take theirs.
		if n, ok := layerNode(f.top(), p); ok {
			return n, nil
		}
		return nil, err
	}
	l.Unlock()
	if serr == nil {
		f.setTop(sn, c)
	}
	f.changed(parent)
	return c, nil
}

// copyUp makes the overlay path p present and writable in the top layer: a
// lower-only object is copied up with its contents and metadata. Only a real
// copy changes what the path resolves to (its node gains a top layer), so only
// that bumps the generation.
func (f *overlay) copyUp(n *overlayNode) (Node, error) {
	if tn := f.topOf(n); tn != nil {
		return tn, nil // already in the top
	}
	p := n.path()
	if cur, err := f.resolve(p); err != nil || cur.ID() != n.ID() {
		// The name no longer reaches the object (its lower name was removed or
		// replaced), and the copy is made at the name: Linux fails it with
		// EEXIST on the whiteout or object in its place.
		return nil, &fs.PathError{Op: "copyup", Path: p, Err: Errno(17)}
	}
	defer f.changed(path.Dir(p))
	src := n.ls().own()
	a, err := src.Stat()
	if err != nil {
		return nil, err
	}
	pdir, err := f.topDir(path.Dir(p))
	if err != nil {
		return nil, err
	}
	base := path.Base(p)
	l := f.makingLock(p)
	l.Lock()
	defer l.Unlock()
	if tn, ok := layerNode(f.top(), p); ok {
		f.setTop(n, tn)
		return tn, nil
	}
	var tn Node
	switch a.Kind {
	case Dir:
		tn, err = f.top().Create(pdir, base, CreateSpec{Kind: Dir, Mode: a.Mode, Uid: a.Uid, Gid: a.Gid})
	case Symlink:
		tn, err = f.top().Create(pdir, base, CreateSpec{Kind: Symlink, Target: a.Target, Mode: a.Mode, Uid: a.Uid, Gid: a.Gid})
	case Reg:
		tn, err = f.copyUpReg(pdir, base, a, src)
	default:
		tn, err = f.top().Create(pdir, base, CreateSpec{Kind: a.Kind, Rdev: a.Rdev, Mode: a.Mode, Uid: a.Uid, Gid: a.Gid})
	}
	if err != nil {
		return nil, err
	}
	// Preserve the source's times on the copy (a content write set them to now);
	// a symlink's own times are not meaningful to set.
	if a.Kind != Symlink && (a.Atime != 0 || a.Mtime != 0) {
		tn.SetAttr(AttrUpdate{Atime: &a.Atime, Mtime: &a.Mtime})
	}
	if a.Fcaps.Magic != 0 {
		if err := tn.SetAttr(AttrUpdate{Fcaps: &a.Fcaps}); err != nil {
			return nil, err
		}
	}
	f.setTop(n, tn)
	return tn, nil
}

// Locate is where n is now: where the top layer finds its copy there, else
// the path renames through the overlay moved a held n to.
func (f *overlay) Locate(n Node) (string, bool) {
	on, ok := n.(*overlayNode)
	if !ok || on.gone.Load() {
		return "", false
	}
	if tn := f.topOf(on); tn != nil {
		if l, ok := f.top().(Locator); ok {
			if p, ok := l.Locate(tn); ok {
				return p, true
			}
		}
	}
	return on.path(), true
}

// Same is whether a and b reach one object: one with a node kept from before
// its copy-up, which keeps the ID of its lower object, and one found where
// only the copy is, which has the copy's.
func (f *overlay) Same(a, b Node) bool {
	x, ok := a.(*overlayNode)
	y, ok2 := b.(*overlayNode)
	if !ok || !ok2 {
		return false
	}
	tx, ty := f.topOf(x), f.topOf(y)
	return x.ID() == y.ID() || tx != nil && ty != nil && tx.ID() == ty.ID()
}

// topOf is n's node in the top layer, nil while it has none.
func (f *overlay) topOf(n *overlayNode) Node {
	return n.ls().nodes[len(f.layers)-1]
}

// topOnly is whether n is in no layer below the top, so nothing below it is
// either: a lookup searches only the layers its directory is in.
func (f *overlay) topOnly(n *overlayNode) bool {
	for _, b := range n.ls().nodes[:len(f.layers)-1] {
		if b != nil {
			return false
		}
	}
	return true
}

// setTop gives n, and every held node of the same object, its copy tn in the
// top layer.
func (f *overlay) setTop(n *overlayNode, tn Node) {
	top := len(f.layers) - 1
	f.heldMu.Lock()
	defer f.heldMu.Unlock()
	n.set.Store(n.ls().with(top, tn, true))
	for _, h := range f.held[n.ID()] {
		if ls := h.n.ls(); ls.nodes[top] == nil {
			h.n.set.Store(ls.with(top, tn, true))
			h.rel = append(h.rel, Hold(tn))
		} else if h.n == n {
			h.rel = append(h.rel, Hold(tn))
		}
	}
}

// copyUpReg copies a regular file up into the top layer, streaming its contents
// in fixed chunks so a large file is not buffered whole, and propagating read
// and write errors instead of silently truncating.
func (f *overlay) copyUpReg(pdir Node, name string, a Attr, src Node) (Node, error) {
	r, err := src.Open(os.O_RDONLY)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	tn, err := f.top().Create(pdir, name, CreateSpec{Kind: Reg, Mode: a.Mode, Uid: a.Uid, Gid: a.Gid})
	if err != nil {
		return nil, err
	}
	w, err := tn.Open(os.O_WRONLY | os.O_TRUNC)
	if err != nil {
		return nil, err
	}
	buf := make([]byte, 1<<20)
	for off := int64(0); ; {
		n, rerr := r.ReadAt(buf, off)
		if n > 0 {
			if _, werr := w.WriteAt(buf[:n], off); werr != nil {
				w.Close()
				return nil, werr
			}
			off += int64(n)
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			w.Close()
			return nil, rerr
		}
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return tn, nil
}

func (f *overlay) writeTop(pdir Node, name string, spec CreateSpec, data []byte) (Node, error) {
	if w, ok := f.top().(WriteFileSystem); ok {
		return w.WriteFile(pdir, name, spec, data)
	}
	n, err := f.top().Create(pdir, name, spec)
	if err != nil {
		return nil, err
	}
	if len(data) > 0 {
		wf, err := n.Open(os.O_WRONLY | os.O_TRUNC)
		if err != nil {
			return nil, err
		}
		_, err = wf.WriteAt(data, 0)
		wf.Close()
		if err != nil {
			return nil, err
		}
	}
	return n, nil
}

// unwhiteout removes a .wh.name marker from the top directory node, if present.
func (f *overlay) unwhiteout(topDir Node, name string) {
	if c, err := f.top().Lookup(topDir, WhiteoutPrefix+name); err == nil {
		f.top().Remove(topDir, WhiteoutPrefix+name, c.Kind() == Dir)
	}
}

func (f *overlay) Create(dir Node, name string, spec CreateSpec) (Node, error) {
	d := dir.(*overlayNode)
	defer f.changing(d)()
	topDir, err := f.dirTop(d)
	if err != nil {
		return nil, err
	}
	whited := present(f.top(), topDir, WhiteoutPrefix+name)
	f.unwhiteout(topDir, name)
	p := join(d.path(), name)
	l := f.makingLock(p)
	l.Lock()
	var c Node
	if spec.Kind == Reg {
		c, err = f.writeTop(topDir, name, spec, nil)
	} else {
		c, err = f.top().Create(topDir, name, spec)
	}
	if err != nil {
		l.Unlock()
		return nil, err
	}
	if whited && spec.Kind == Dir {
		// A directory recreated over a whiteout is opaque: the lower layer's
		// entries at this path were removed and must stay hidden.
		f.top().Create(c, OpaqueMarker, CreateSpec{Kind: Reg})
	}
	l.Unlock()
	return f.child(d, name)
}

// Tmpfile makes an unnamed file in the top layer, with dir copied up there,
// as Linux's ovl_tmpfile.
func (f *overlay) Tmpfile(dir Node, spec CreateSpec) (Node, File, error) {
	d := dir.(*overlayNode)
	topDir, err := f.dirTop(d)
	if err != nil {
		return nil, nil, err
	}
	tn, tf, err := Tmpfile(f.top(), topDir, spec)
	if err != nil {
		return nil, nil, err
	}
	nodes := make([]Node, len(f.layers))
	nodes[len(nodes)-1] = tn
	return f.node(join(d.path(), "#"+strconv.FormatUint(tn.ID().Ino, 10)), nodes, len(nodes)-1, Reg), tf, nil
}

func (f *overlay) WriteFile(dir Node, name string, spec CreateSpec, data []byte) (Node, error) {
	d := dir.(*overlayNode)
	defer f.changing(d)()
	topDir, err := f.dirTop(d)
	if err != nil {
		return nil, err
	}
	f.unwhiteout(topDir, name)
	p := join(d.path(), name)
	l := f.makingLock(p)
	l.Lock()
	spec.Kind = Reg
	if _, err := f.writeTop(topDir, name, spec, data); err != nil {
		l.Unlock()
		return nil, err
	}
	l.Unlock()
	return f.child(d, name)
}

func (f *overlay) Link(dir Node, name string, target Node) (Node, error) {
	t, ok := target.(*overlayNode)
	d, okd := dir.(*overlayNode)
	if !ok || !okd {
		return nil, ErrCrossDevice // a node from another filesystem (a mount)
	}
	defer f.changing(d)()
	tn, err := f.copyUp(t)
	if err != nil {
		return nil, err
	}
	topDir, err := f.dirTop(d)
	if err != nil {
		return nil, err
	}
	f.unwhiteout(topDir, name)
	if _, err := f.top().Link(topDir, name, tn); err != nil {
		return nil, err
	}
	return f.child(d, name)
}

func (f *overlay) Remove(dir Node, name string, isDir bool) (err error) {
	d := dir.(*overlayNode)
	defer f.changing(d)()
	child, err := f.Lookup(dir, name)
	if err != nil {
		return err
	}
	c := child.(*overlayNode)
	if isDir {
		defer func() {
			if err == nil {
				f.removed(c, d)
			}
		}()
	}
	cls := c.ls()
	top := len(f.layers) - 1
	if cls.nodes[top] != nil {
		if topDir := f.topOf(d); topDir != nil {
			if isDir {
				// The merged dir is empty, but its top copy can still hold whiteout
				// and opaque markers for lower entries now hidden, so a plain rmdir
				// would fail; drop the top dir and everything in it (RemoveAll).
				if err := f.dropTopDir(topDir, name); err != nil {
					return err
				}
			} else {
				f.top().Remove(topDir, name, false)
			}
		}
	}
	// A lower layer still shows it: hide it with a whiteout in the top.
	lowerShows := false
	for i := 0; i < top; i++ {
		if cls.nodes[i] != nil {
			lowerShows = true
		}
	}
	if lowerShows {
		topDir, err := f.dirTop(d)
		if err != nil {
			return err
		}
		if _, err := f.top().Create(topDir, WhiteoutPrefix+name, CreateSpec{Kind: Reg}); err != nil {
			return err
		}
	}
	return nil
}

// dropTopDir removes name (a directory) and everything under it from the top
// layer (RemoveAll), so a top copy holding only whiteout/opaque markers can be
// rmdir'd.
func (f *overlay) dropTopDir(parent Node, name string) error {
	L := f.top()
	dn, err := L.Lookup(parent, name)
	if err != nil {
		return nil // nothing in the top layer
	}
	ents, _ := L.ReadDir(dn)
	for _, e := range ents {
		if e.Kind == Dir {
			if err := f.dropTopDir(dn, e.Name); err != nil {
				return err
			}
		} else if err := L.Remove(dn, e.Name, false); err != nil {
			return err
		}
	}
	return L.Remove(parent, name, true)
}

// deepCopyUp copies n up into the top layer, and for a directory recursively
// copies its merged children up first, so a merged directory is fully
// materialized in the top layer before it is renamed.
func (f *overlay) deepCopyUp(n *overlayNode) error {
	if _, err := f.copyUp(n); err != nil {
		return err
	}
	if n.kind != Dir || f.topOnly(n) {
		return nil
	}
	ents, err := f.ReadDir(n)
	if err != nil {
		return err
	}
	for _, e := range ents {
		c, err := f.Lookup(n, e.Name)
		if err != nil {
			return err
		}
		if err := f.deepCopyUp(c.(*overlayNode)); err != nil {
			return err
		}
	}
	return nil
}

func (f *overlay) Rename(fromDir Node, from string, toDir Node, to string) (err error) {
	fd, td := fromDir.(*overlayNode), toDir.(*overlayNode)
	defer f.changing(fd, td)()
	src, err := f.Lookup(fromDir, from)
	if err != nil {
		return err
	}
	if err := f.deepCopyUp(src.(*overlayNode)); err != nil {
		return err
	}
	if dst, lerr := f.Lookup(toDir, to); lerr == nil && dst.Kind() == Dir && dst.ID() != src.ID() {
		defer func() {
			if err == nil {
				f.removed(dst.(*overlayNode), td)
			}
		}()
	}
	fTop, err := f.dirTop(fd)
	if err != nil {
		return err
	}
	tTop, err := f.dirTop(td)
	if err != nil {
		return err
	}
	f.unwhiteout(tTop, to)
	if err := f.top().Rename(fTop, from, tTop, to); err != nil {
		return err
	}
	f.moved(join(fd.path(), from), join(td.path(), to), false)
	// Hide the old name if a lower layer still shows it.
	for i := 0; i < len(f.layers)-1; i++ {
		if src.(*overlayNode).ls().nodes[i] != nil {
			f.top().Create(fTop, WhiteoutPrefix+from, CreateSpec{Kind: Reg})
			break
		}
	}
	return nil
}

// RenameExchange swaps from and to atomically. Both are deep-copied up so a
// merged directory is fully materialized in the top, then the top layer swaps
// them; no whiteout is needed, since each path keeps a top entry that shadows
// its lower.
func (f *overlay) RenameExchange(fromDir Node, from string, toDir Node, to string) error {
	fd, td := fromDir.(*overlayNode), toDir.(*overlayNode)
	defer f.changing(fd, td)()
	src, err := f.Lookup(fromDir, from)
	if err != nil {
		return err
	}
	dst, err := f.Lookup(toDir, to)
	if err != nil {
		return err
	}
	if err := f.deepCopyUp(src.(*overlayNode)); err != nil {
		return err
	}
	if err := f.deepCopyUp(dst.(*overlayNode)); err != nil {
		return err
	}
	fTop, err := f.dirTop(fd)
	if err != nil {
		return err
	}
	tTop, err := f.dirTop(td)
	if err != nil {
		return err
	}
	xr, ok := f.top().(ExchangeRenamer)
	if !ok {
		return &fs.PathError{Op: "renameexchange", Path: from, Err: fs.ErrInvalid}
	}
	if err := xr.RenameExchange(fTop, from, tTop, to); err != nil {
		return err
	}
	f.moved(join(fd.path(), from), join(td.path(), to), true)
	return nil
}

func (f *overlay) resolve(p string) (*overlayNode, error) {
	n := f.Root()
	p = clean(p)
	if p == "" {
		return n.(*overlayNode), nil
	}
	for _, name := range strings.Split(p, "/") {
		c, err := f.Lookup(n, name)
		if err != nil {
			return nil, err
		}
		n = c
	}
	return n.(*overlayNode), nil
}

// StatFS reports the top layer's filesystem for every node, as Linux's
// overlayfs reports its upper's: the space a write would take is there.
func (f *overlay) StatFS(n Node) (StatFS, error) {
	on := n.(*overlayNode)
	sf, ok := f.top().(StatFSer)
	if !ok {
		return StatFS{}, &fs.PathError{Op: "statfs", Path: on.path(), Err: fs.ErrInvalid}
	}
	return sf.StatFS(f.top().Root())
}

// Getxattr/Listxattr read from the layer that owns n; Setxattr/Removexattr copy
// n up first so the change lands in the writable top.
func (n *overlayNode) Getxattr(name string) ([]byte, error) {
	xn, ok := n.ls().own().(XattrNode)
	if !ok {
		return nil, ErrXattrUnsupported
	}
	return xn.Getxattr(name)
}

func (n *overlayNode) Listxattr() ([]byte, error) {
	xn, ok := n.ls().own().(XattrNode)
	if !ok {
		return nil, ErrXattrUnsupported
	}
	return xn.Listxattr()
}

func (n *overlayNode) Setxattr(name string, value []byte, flags int) error {
	tn, err := n.fs.copyUp(n)
	if err != nil {
		return err
	}
	xn, ok := tn.(XattrNode)
	if !ok {
		return ErrXattrUnsupported
	}
	return xn.Setxattr(name, value, flags)
}

func (n *overlayNode) Removexattr(name string) error {
	tn, err := n.fs.copyUp(n)
	if err != nil {
		return err
	}
	xn, ok := tn.(XattrNode)
	if !ok {
		return ErrXattrUnsupported
	}
	return xn.Removexattr(name)
}

// PathBound is whether a layer reaches n's object only by its path.
func (n *overlayNode) PathBound() bool {
	for _, b := range n.ls().nodes {
		if b != nil && IsPathBound(b) {
			return true
		}
	}
	return false
}

// ID is the node's lowest layer's identity, not the owner's: a copy-up adds a
// top node but the lowest (origin) id never changes, so a consumer keying on it
// (a file lock, a directory pin) sees one identity across copy-up and needs no
// separate origin map.
func (n *overlayNode) ID() NodeID {
	ls := n.ls()
	for _, b := range ls.nodes {
		if b != nil {
			return b.ID()
		}
	}
	return ls.own().ID()
}
func (n *overlayNode) Kind() Kind { return n.kind }

// merged is whether more than one layer holds the set's node.
func (ls *layerSet) merged() bool {
	c := 0
	for _, l := range ls.nodes {
		if l != nil {
			c++
		}
	}
	return c > 1
}

func (n *overlayNode) Stat() (Attr, error) {
	ls := n.ls()
	a, err := ls.own().Stat()
	if err != nil {
		return Attr{}, err
	}
	switch {
	case n.gone.Load():
		a.Nlink = 0
	case a.Kind == Dir && ls.merged():
		// A merged directory's link count is unknown (entries come from several
		// layers), so report 1, as Linux overlayfs does.
		a.Nlink = 1
	}
	return a, nil
}

// SetAttr changes no name, so beyond its copy-up it leaves cached resolutions
// valid: they hold the node, whose attributes are read live.
func (n *overlayNode) SetAttr(u AttrUpdate) error {
	tn, err := n.fs.copyUp(n)
	if err != nil {
		return err
	}
	return tn.SetAttr(u)
}

func (n *overlayNode) Readlink() (string, error) { return n.ls().own().Readlink() }

func (n *overlayNode) Open(flags int) (File, error) {
	// Only a regular file's content is copied up on a writable open. A special
	// node (fifo, device, socket) is opened in place.
	if flags&(os.O_WRONLY|os.O_RDWR) != 0 && n.kind == Reg {
		tn, err := n.fs.copyUp(n)
		if err != nil {
			return nil, err
		}
		return tn.Open(flags)
	}
	f, err := n.ls().own().Open(flags)
	if err != nil || n.kind != Dir {
		return f, err
	}
	if _, ok := f.(Mapper); !ok {
		return f, nil
	}
	return unionDir{File: f, n: n}, nil
}

// unionDir is an open directory of the union: it stats as n, and a change
// through it copies n up first, as one through any of its names does. A held
// n follows its copy-up, so the handle stays the directory's.
type unionDir struct {
	File
	n *overlayNode
}

func (d unionDir) Stat() (Info, error) {
	a, err := d.n.Stat()
	if err != nil {
		return nil, err
	}
	return FileInfo(path.Base(d.n.path()), a, d.n.ID()), nil
}

func (d unionDir) SetAttr(u AttrUpdate) error { return d.n.SetAttr(u) }

func (d unionDir) WithMapping(write bool, fn func(MapObject) error) error {
	return d.File.(Mapper).WithMapping(write, fn)
}

func (d unionDir) Sync() error {
	if s, ok := d.File.(interface{ Sync() error }); ok {
		return s.Sync()
	}
	return nil
}

// InPlace reports whether n lies in the top layer, itself writable there.
func (n *overlayNode) InPlace() bool {
	ls := n.ls()
	return ls.owner == len(n.fs.layers)-1 && WritableInPlace(ls.own())
}

// Hold holds the object in each layer that backs n, and keeps n current
// with the object's copy-up and renames until the release.
func (n *overlayNode) Hold() func() { return n.track(true) }

// Follow keeps n current with the object's copy-up and renames until the
// release, holding only a copy made after it: the File open on n holds what
// it was opened on.
func (n *overlayNode) Follow() func() { return n.track(false) }

func (n *overlayNode) track(hold bool) func() {
	f := n.fs
	id := n.ID()
	h := &heldNode{n: n}
	f.heldMu.Lock()
	for _, b := range n.ls().nodes {
		if hold && b != nil {
			h.rel = append(h.rel, Hold(b))
		}
	}
	if f.held == nil {
		f.held = map[NodeID][]*heldNode{}
	}
	f.held[id] = append(f.held[id], h)
	f.heldAt.add(n.path(), h)
	f.heldMu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			f.heldMu.Lock()
			f.heldAt.del(n.path(), h)
			hs := f.held[id]
			for i, x := range hs {
				if x == h {
					hs = append(hs[:i:i], hs[i+1:]...)
					break
				}
			}
			if len(hs) == 0 {
				delete(f.held, id)
			} else {
				f.held[id] = hs
			}
			f.heldMu.Unlock()
			for _, r := range h.rel {
				r()
			}
		})
	}
}

// heldNode is a held node and the releases of what it holds in its layers.
type heldNode struct {
	n   *overlayNode
	rel []func()
}

// CloneNode returns an independent copy, so a resolver cache hit never shares a
// node that copy-up may rewrite in place.
func (n *overlayNode) CloneNode() Node {
	c := &overlayNode{fs: n.fs, kind: n.kind}
	c.p.Store(n.p.Load())
	c.gone.Store(n.gone.Load())
	c.set.Store(n.ls())
	return c
}
