package namespace

import (
	"errors"
	"io/fs"
	"path"
	"slices"
	"strings"
	"sync"

	. "github.com/samyfodil/laboon/core"
)

// A Namespace is the mount tree and the path resolver over it. It is the one
// place that turns a multi-component path into a node: it walks the path one
// component at a time, follows symlinks, crosses mount points and stays confined
// to its root, so no FileSystem implementation has to. This mirrors the Linux
// split between the mount namespace and the individual filesystems.
type Namespace struct {
	root   FileSystem
	mounts map[string]FileSystem // clean absolute mount point ("/x/y") -> filesystem
	policy Policy

	// Path resolution is a hot path (every stat/open walks every component
	// through both overlay layers). When the root reports a mutation generation
	// (generational), cache the walked location per path and reuse it while the
	// generation is unchanged. A change to the root's name space bumps the
	// generation and so invalidates every entry; Mount clears the cache since
	// mounts are not part of the overlay's generation. A root that versions
	// each directory (DirGenerational) narrows this: genOf is then its epoch,
	// and an entry also holds the version of every directory its walk looked
	// in. A walk may cross into a mounted filesystem that owns its names
	// (OwnedNames) and stay cacheable, holding that filesystem's versions too.
	genOf   func() uint64 // nil if the root does not report a generation
	touch   func()        // bumps the root's generation, for Invalidate
	rootSrc *genSrc
	srcs    map[string]*genSrc // mount point -> its versions, for a mount that owns its names
	cacheMu sync.Mutex
	cache   resolveCache

	// held is the directory each mount on a filesystem that changes beside
	// the namespace (a host bind) is on, by mount point, and heldFS those
	// mount points by that filesystem. A walk finds such a mount on its
	// directory wherever that is now, and calls moved when it is no longer
	// at its mount point.
	held   map[string]Loc
	heldFS map[FileSystem][]string
	moved  func()
}

// genSrc is a filesystem whose versions a cached walk can depend on: the root,
// or a filesystem that owns its names mounted at mp.
type genSrc struct {
	mp     string              // "" for the root
	whole  func() uint64       // the version of the whole filesystem; unused for the root, whose epoch is an entry's gen
	dirGen func(string) uint64 // nil if the filesystem versions only the whole
}

// dirStamp is a version a walk read before it looked: of the names in the
// namespace directory dir, or with whole of all of src.
type dirStamp struct {
	src   *genSrc
	dir   string
	gen   uint64
	whole bool
}

func (s *dirStamp) current() uint64 {
	if s.whole {
		return s.src.whole()
	}
	return s.src.dirGen(s.dir[len(s.src.mp):])
}

// resolveKey names a cached answer. followLast is set only for a walk that
// followed a symlink in its final component: any other answer is the same
// whether the last symlink is followed or not, and is kept once, unfollowed.
type resolveKey struct {
	p          string
	followLast bool
	walk       bool // Walk.Path's answer for p, a path that does not exist
}

// resolveEnt caches a resolution: a location (loc.Node is a private pristine
// node; a hit returns a clone), or a definite miss (err), or for a walk key
// the path a missing p ends at. prev and next link it into the cache's
// recency list.
type resolveEnt struct {
	key        resolveKey
	gen        uint64
	stamps     []dirStamp
	loc        Loc
	err        error
	path       string
	prev, next *resolveEnt
}

// resolveCacheMax bounds the cache; past it the least recently used entry is
// evicted. Each Namespace view keeps its own cache, so this is per view.
const resolveCacheMax = 1 << 14

// resolveCache is an LRU map of resolutions. Its zero value is empty and
// ready; the caller holds cacheMu.
type resolveCache struct {
	m    map[resolveKey]*resolveEnt
	list resolveEnt // sentinel: list.next is the most recent entry
}

// get returns key's entry if it was stored at generation gen and no version it
// stamped has moved since, marking it recently used. A stale entry is dropped.
func (c *resolveCache) get(key resolveKey, gen uint64) *resolveEnt {
	e, ok := c.m[key]
	if !ok {
		return nil
	}
	c.unlink(e)
	if e.gen != gen || !e.fresh() {
		delete(c.m, key)
		return nil
	}
	c.front(e)
	return e
}

func (e *resolveEnt) fresh() bool {
	for i := range e.stamps {
		if e.stamps[i].current() != e.stamps[i].gen {
			return false
		}
	}
	return true
}

func (c *resolveCache) put(e *resolveEnt) {
	if c.m == nil {
		c.m = make(map[resolveKey]*resolveEnt)
		c.list.prev, c.list.next = &c.list, &c.list
	}
	if old, ok := c.m[e.key]; ok {
		c.unlink(old)
	} else if len(c.m) >= resolveCacheMax {
		lru := c.list.prev
		c.unlink(lru)
		delete(c.m, lru.key)
	}
	c.m[e.key] = e
	c.front(e)
}

func (c *resolveCache) unlink(e *resolveEnt) {
	e.prev.next, e.next.prev = e.next, e.prev
	e.prev, e.next = nil, nil
}

func (c *resolveCache) front(e *resolveEnt) {
	e.prev, e.next = &c.list, c.list.next
	c.list.next.prev = e
	c.list.next = e
}

// Policy decides what operation op may do at the resolved absolute path:
//   - return ("", nil) to allow it,
//   - return a non-nil error to deny it (resolution fails with that error),
//   - return (other, nil) to redirect the operation to the path other instead.
//
// It is the agent-sandbox chokepoint: every operation that resolves through the
// Namespace passes its fully-resolved path here, so a symlink or ".." cannot
// smuggle an access past it. op is "" for a bare Resolve; routed syscalls name
// theirs ("open", "unlink", ...).
type Policy func(op, path string) (redirect string, err error)

// SetPolicy installs (or clears, with nil) the policy consulted on every
// resolution.
func (ns *Namespace) SetPolicy(p Policy) { ns.policy = p }

// Whiteouted reports whether the namespace's root filesystem hides a lower layer
// at gp — an overlay whiteout on gp or an ancestor. It is false for a root that
// is not an overlay (nothing to hide).
func (ns *Namespace) Whiteouted(gp string) bool {
	if o, ok := ns.root.(interface{ Whiteouted(string) bool }); ok {
		return o.Whiteouted(gp)
	}
	return false
}

// NewNamespace starts a namespace whose root ("/") is root.
func NewNamespace(root FileSystem) *Namespace {
	ns := &Namespace{root: root, mounts: map[string]FileSystem{}, srcs: map[string]*genSrc{}}
	if g, ok := root.(Generational); ok {
		ns.genOf = g.Gen
		ns.touch = g.Touch
		ns.rootSrc = &genSrc{}
	}
	if g, ok := root.(DirGenerational); ok {
		ns.genOf = g.Epoch
		ns.rootSrc.dirGen = g.DirGen
	}
	return ns
}

// setMount attaches mfs at the clean absolute point at, or detaches what is
// there when mfs is nil, and drops every cached walk.
func (ns *Namespace) setMount(at string, mfs FileSystem) {
	delete(ns.srcs, at)
	if pt, ok := ns.held[at]; ok {
		delete(ns.held, at)
		ns.heldFS[pt.FS] = slices.DeleteFunc(ns.heldFS[pt.FS], func(mp string) bool { return mp == at })
		if len(ns.heldFS[pt.FS]) == 0 {
			delete(ns.heldFS, pt.FS)
		}
	}
	if mfs == nil {
		delete(ns.mounts, at)
	} else {
		ns.mounts[at] = mfs
		if o, ok := mfs.(OwnedNames); ok {
			src := &genSrc{mp: strings.TrimSuffix(at, "/"), whole: o.Gen}
			if d, ok := mfs.(DirGenerational); ok {
				src.whole, src.dirGen = d.Epoch, d.DirGen
			}
			ns.srcs[at] = src
		}
	}
	ns.cacheMu.Lock()
	ns.cache = resolveCache{}
	ns.cacheMu.Unlock()
}

// srcOf is the versions of the filesystem mounted at mp, as MountOf names it,
// or nil when that filesystem keeps none a walk can rely on.
func (ns *Namespace) srcOf(mp string) *genSrc {
	if _, ok := ns.mounts["/"]; mp == "/" && !ok {
		return ns.rootSrc
	}
	return ns.srcs[mp]
}

// Invalidate marks the resolve cache stale, for a mutation made to the
// underlying filesystem outside the overlay's own methods (e.g. a whiteout
// written straight to the top layer). It bumps the root's generation, so every
// cached resolution taken before now is discarded.
func (ns *Namespace) Invalidate() {
	if ns.touch != nil {
		ns.touch()
	}
}

// cloneNode returns an independent copy of an overlay node, so a cache hit never
// hands out a node another caller might mutate in place (copy-up rewrites a
// node's layer and owner). It returns nil for any other node type, which tells
// the caller the result is not cacheable.
func cloneNode(n Node) Node {
	if c, ok := n.(Cloner); ok {
		return c.CloneNode()
	}
	return nil
}

// Mount attaches fs at the absolute directory at, which must already resolve to
// a directory. A later resolution that reaches at enters fs at its root.
func (ns *Namespace) Mount(at string, mfs FileSystem) error {
	at = "/" + clean(at)
	if _, err := ns.Resolve(at, true); err != nil {
		return err
	}
	ns.setMount(at, mfs)
	return nil
}

// MountOn attaches mfs on the directory pt, a location this namespace
// resolved. The mount stays on that directory: when pt's filesystem can
// change beside the namespace, a walk that meets the directory under another
// name enters the mount there, a walk of the old point no longer does, and
// either calls the function OnMountMoved set.
func (ns *Namespace) MountOn(pt Loc, mfs FileSystem) {
	at := "/" + clean(pt.Path)
	ns.setMount(at, mfs)
	if pt.Node == nil || ns.owned(pt.FS) {
		return
	}
	if ns.held == nil {
		ns.held, ns.heldFS = map[string]Loc{}, map[FileSystem][]string{}
	}
	pt.Path = at
	ns.held[at] = pt
	ns.heldFS[pt.FS] = append(ns.heldFS[pt.FS], at)
}

// OnMountMoved sets what a walk calls when it finds a mount made with
// MountOn away from its mount point.
func (ns *Namespace) OnMountMoved(f func()) { ns.moved = f }

// owned is whether only this namespace's own operations change the names of
// fsys, so a mount point's path stays its directory's.
func (ns *Namespace) owned(fsys FileSystem) bool {
	if fsys == ns.root {
		return ns.rootSrc != nil
	}
	_, ok := fsys.(OwnedNames)
	return ok
}

// mountMoved reports a mount found away from its mount point.
func (ns *Namespace) mountMoved() {
	if ns.moved != nil {
		ns.moved()
	}
}

// stillOn is whether the mount at cur/name is still on its directory.
func (ns *Namespace) stillOn(cur Loc, name string, pt Loc) bool {
	if cur.FS != pt.FS || cur.Node == nil || cur.Node.Kind() != Dir {
		return false
	}
	c, err := cur.FS.Lookup(cur.Node, name)
	return err == nil && sameLoc(Loc{FS: cur.FS, Node: c}, pt)
}

// heldOn is the mount point of a MountOn mount on the directory child of
// fsys, when it has one.
func (ns *Namespace) heldOn(fsys FileSystem, child Node) (string, bool) {
	for _, mp := range ns.heldFS[fsys] {
		if sameLoc(Loc{FS: fsys, Node: child}, ns.held[mp]) {
			return mp, true
		}
	}
	return "", false
}

// MountShadow attaches fs at the absolute directory at without requiring at to
// already resolve: the mount shadows whatever is (or is not) at that path, so a
// bind the embedder declares works even where the backing filesystem has no
// such directory. walk enters the mount by path, so no mount point is needed.
func (ns *Namespace) MountShadow(at string, mfs FileSystem) {
	ns.setMount("/"+clean(at), mfs)
}

// Unmount removes the mount at the given point and reports whether one was
// there. A path that is not a mount point is left untouched.
func (ns *Namespace) Unmount(at string) bool {
	at = "/" + clean(at)
	if _, ok := ns.mounts[at]; !ok {
		return false
	}
	ns.setMount(at, nil)
	return true
}

// Loc is a resolved location: the filesystem reached and the node within it,
// plus the absolute path it resolved to (for "..", cwd and mount crossing).
type Loc struct {
	FS   FileSystem
	Node Node
	Path string // clean absolute, no trailing slash ("" means "/")
	// Dir is the directory, in FS, that the final name was looked up in:
	// for a missing name the walk reached a name at a time, and for any
	// plain final name of a Parent walk that is not a mount point.
	Dir Node
}

const maxSymlinkHops = 40

// Resolve walks p from the namespace root to a location. followLast controls
// whether a trailing symlink is followed (stat follows, lstat/readlink/unlink do
// not). An absolute symlink target restarts at the namespace root, never the
// host root, so resolution cannot escape the namespace.
func (ns *Namespace) Resolve(p string, followLast bool) (Loc, error) {
	return ns.ResolveOp("", p, followLast)
}

// ResolveOp is Resolve naming the operation for the policy hook: it resolves p,
// then (if a policy is set) consults it with the fully-resolved path, so the
// check sees the real target, not the symlink or "." / ".." the caller passed.
func (ns *Namespace) ResolveOp(op, p string, followLast bool) (Loc, error) {
	loc, err := ns.resolve(p, followLast, 0)
	if err != nil {
		return Loc{}, err
	}
	if ns.policy != nil {
		redirect, err := ns.policy(op, loc.Path)
		if err != nil {
			return Loc{}, err
		}
		if redirect != "" && redirect != loc.Path {
			// Resolve the redirect target once; the policy is not re-applied to it,
			// so a redirect cannot loop.
			return ns.resolve(redirect, followLast, 0)
		}
	}
	return loc, nil
}

// resolve is walk with a result cache, consulted only for a top-level call
// (hops == 0) so the cache key need not carry the symlink-hop budget. A cached
// entry is reused only while the root's mutation generation is unchanged; a
// result that raced a concurrent mutation (generation moved during the walk) is
// not stored. Only a success or a not-exist miss is cached.
func (ns *Namespace) resolve(p string, followLast bool, hops int) (Loc, error) {
	if ns.genOf == nil || hops != 0 {
		var st walkState
		return ns.walk(p, followLast, hops, &st, "", nil)
	}
	g := ns.genOf()
	if loc, err, ok := ns.cached(p, followLast, g); ok {
		return loc, err
	}
	st := walkState{track: true}
	st.stamps = st.buf[:0]
	loc, err := ns.walk(p, followLast, 0, &st, "", nil)
	// Cache only a result that stayed within versioned filesystems. Skip it if
	// the walk crossed into any other mount (a dynamic fs like /proc is covered
	// by no generation, and a /proc/self/fd link can resolve back into the
	// overlay), or if a mutation bumped the generation during the walk. Of
	// the errors only a definite miss is kept: a lookup that failed for another
	// reason reads as a miss too, and must not stick as one.
	if st.crossed || ns.genOf() != g {
		return loc, err
	}
	key := resolveKey{p: p, followLast: st.lastLink}
	switch {
	case err == nil:
		if cn := cloneNode(loc.Node); cn != nil {
			stored := loc
			stored.Node = cn
			ns.store(&resolveEnt{key: key, gen: g, stamps: st.kept(), loc: stored})
		}
	case DefinitelyNotExist(err):
		ns.store(&resolveEnt{key: key, gen: g, stamps: st.kept(), err: err})
	}
	return loc, err
}

// cached is the cached resolution of p at generation g. The unfollowed entry
// answers a following walk too unless it ends at a symlink: a final component
// that is missing or not a link resolves the same either way.
func (ns *Namespace) cached(p string, followLast bool, g uint64) (Loc, error, bool) {
	ns.cacheMu.Lock()
	e := ns.cache.get(resolveKey{p: p}, g)
	if e != nil && followLast && e.err == nil && e.loc.Node.Kind() == Symlink {
		e = nil
	}
	if e == nil && followLast {
		e = ns.cache.get(resolveKey{p: p, followLast: true}, g)
	}
	ns.cacheMu.Unlock()
	if e == nil {
		return Loc{}, nil, false
	}
	if e.err != nil {
		return Loc{}, e.err, true
	}
	loc := e.loc
	loc.Node = cloneNode(loc.Node) // a fresh node per hit: copy-up mutates the node in place, so hits must not share one
	return loc, nil, true
}

func (ns *Namespace) store(e *resolveEnt) {
	ns.cacheMu.Lock()
	ns.cache.put(e)
	ns.cacheMu.Unlock()
}

// walkState is what a walk learns besides its result: whether it crossed into
// a mount no generation covers or read a version while a change was under way
// (its walk may have seen the names before or after the change, so it is not
// kept), whether it followed a symlink as its final
// component, and with track set the versions it read, each before the lookup
// it covers: of each directory it looked a name up in, and of each owned
// mounted filesystem it entered. src is the versions of the filesystem the
// walk is in.
type walkState struct {
	anchor   Loc // a held directory the walk began or jumped at, whose path may be stale
	crossed  bool
	lastLink bool
	track    bool
	src      *genSrc
	stamps   []dirStamp
	buf      [8]dirStamp
}

func (st *walkState) lookIn(dir string) {
	if st.track && st.src != nil && st.src.dirGen != nil {
		g := st.src.dirGen(dir[len(st.src.mp):])
		st.crossed = st.crossed || g == ChangingGen
		st.stamps = append(st.stamps, dirStamp{src: st.src, dir: dir, gen: g})
	}
}

// enter moves the walk into the filesystem whose versions are src (nil for one
// that keeps none) mounted at mp, as srcOf found them.
func (ns *Namespace) enter(st *walkState, mp string, src *genSrc) {
	st.src = src
	switch {
	case src == nil:
		if _, on := ns.mounts["/"]; mp != "/" || on {
			st.crossed = true
		}
	case st.track && src != ns.rootSrc:
		st.stamps = append(st.stamps, dirStamp{src: src, gen: src.whole(), whole: true})
	}
}

func (st *walkState) kept() []dirStamp { return append([]dirStamp(nil), st.stamps...) }

// walkMiss is the cached Walk.Loc answer for p, a path that did not exist:
// the missing name's path and the directory it was looked up in.
func (ns *Namespace) walkMiss(p string, followLast bool) (Loc, error, bool) {
	if ns.genOf == nil {
		return Loc{}, nil, false
	}
	g := ns.genOf()
	ns.cacheMu.Lock()
	e := ns.cache.get(resolveKey{p: p, followLast: followLast, walk: true}, g)
	ns.cacheMu.Unlock()
	if e == nil {
		return Loc{}, nil, false
	}
	if e.err != nil {
		return Loc{}, e.err, true
	}
	return Loc{FS: e.loc.FS, Path: e.path, Dir: cloneNode(e.loc.Dir)}, nil, true
}

// Locate is where the held location l is now: l while its path still reaches
// its node, else where its filesystem (a Locator) finds the node now, below a
// point that filesystem is mounted at. false when no path reaches the node.
func (ns *Namespace) Locate(l Loc) (Loc, bool) {
	if l.Node == nil {
		return l, true
	}
	if r, err := ns.Resolve(l.Path, false); err == nil && SameObject(r, l) {
		r.Path = absPath(r.Path)
		return r, true
	}
	lc, ok := l.FS.(Locator)
	if !ok {
		return Loc{}, false
	}
	rel, ok := lc.Locate(l.Node)
	if !ok {
		return Loc{}, false
	}
	var at []string
	if ns.root == l.FS {
		at = append(at, "")
	}
	for mp, m := range ns.mounts {
		if m == l.FS {
			at = append(at, strings.TrimSuffix(mp, "/"))
		}
	}
	for _, mp := range at {
		p := mp + "/" + rel
		if r, err := ns.Resolve(p, false); err == nil && SameObject(r, l) {
			r.Path = absPath(strings.TrimSuffix(r.Path, "/"))
			return r, true
		}
	}
	return Loc{}, false
}

// up is where ".." goes from the held directory cur that no path reaches (it
// was removed, or moved where its filesystem cannot find it): the directory
// its filesystem says it was last in (a Parenter), wherever that directory is
// now, as Linux's follow_dotdot takes a dentry's d_parent, which a rename
// moves and a removal leaves. A parent itself removed is gone to as it is.
// false where the filesystem does not know the parent, for the walk to climb
// from the path cur had.
func (ns *Namespace) up(cur Loc) (Loc, bool) {
	pr, ok := cur.FS.(Parenter)
	if !ok {
		return Loc{}, false
	}
	pn, ok := pr.Parent(cur.Node)
	if !ok {
		return Loc{}, false
	}
	pl := Loc{FS: cur.FS, Node: pn, Path: "/" + clean(parent(cur.Path))}
	if at, ok := ns.Locate(pl); ok {
		at.Path = strings.TrimSuffix(at.Path, "/")
		return at, true
	}
	if removedDir(pn) {
		pl.Path = strings.TrimSuffix(pl.Path, "/")
		return pl, true
	}
	return Loc{}, false
}

// sameLoc is whether a reaches the object held at b.
func sameLoc(a, b Loc) bool {
	return a.Node != nil && (b.FS == nil || a.FS == b.FS) && a.Node.ID() == b.Node.ID()
}

// SameObject is whether a reaches the object held at b, by its ID or as a's
// filesystem knows (a Samer).
func SameObject(a, b Loc) bool {
	if sameLoc(a, b) {
		return true
	}
	s, ok := a.FS.(Samer)
	return ok && a.Node != nil && (b.FS == nil || a.FS == b.FS) && s.Same(a.Node, b.Node)
}

// A Jumper is a magic link to a held object (a process's root or working
// directory, an open directory): a walk through it continues at that object,
// wherever it is now, rather than walking a path to it. Without a node, the
// location is the namespace root.
type Jumper interface {
	Jump() (Loc, bool)
}

// A Walk is how a process resolves a path: under its root, from a starting
// directory, within the limits openat2 can ask for. Both directories are held
// locations: the walk begins at their nodes, wherever the objects are now, and
// their paths are where ".." and mount crossing go by. Walk.Loc resolves with
// it.
type Walk struct {
	Root       Loc  // the process root: ".." stops there and an absolute path or symlink restarts there (the namespace root without a node)
	Start      Loc  // the directory a relative path starts from (Root without a node)
	InRoot     bool // resolve as if Start were the root (RESOLVE_IN_ROOT)
	Beneath    bool // fail with ErrCrossDevice on leaving Start (RESOLVE_BENEATH)
	NoSymlinks bool // fail with ErrLoop on any symlink (RESOLVE_NO_SYMLINKS)
	NoMagic    bool // fail with ErrLoop on a magic link (RESOLVE_NO_MAGICLINKS)
	FollowLast bool // follow a symlink in the final component
	Parent     bool // look the final name up in its directory and report that directory (Loc.Dir)
}

// walkOpts carries a Walk into walk; a nil one is a plain Resolve.
type walkOpts struct {
	root       Loc  // where ".." stops and an absolute name restarts; its Path is "" for "/"
	top        bool // root is the namespace root
	scoped     bool // root is an openat2 scope: magic links are refused
	beneath    bool
	noSymlinks bool
	noMagic    bool
	missingOK  bool // a missing final component ends the walk at its path
}

// plain is whether o resolves as Resolve does: from the namespace root, with
// no openat2 limit, so the cached resolution answers for it.
func (o *walkOpts) plain() bool { return o.top && !o.scoped && !o.noSymlinks && !o.noMagic }

// atRoot is whether cur is the walk's root, which ".." does not leave.
func (o *walkOpts) atRoot(cur Loc) bool {
	if o.top && !o.scoped {
		return cur.Path == ""
	}
	return sameLoc(cur, o.root)
}

// top is the namespace root's location.
func (ns *Namespace) top() Loc {
	best, bestFS := ns.MountOf("/")
	return ns.atFrom("/", best, bestFS)
}

// RootLoc is the namespace root's location, a Walk's Start for a path from
// it under a process root that is not.
func (ns *Namespace) RootLoc() Loc {
	l := ns.top()
	l.Path = "/"
	return l
}

// begin is the held location l as a walk starts from it, the namespace root
// for one without a node.
func (ns *Namespace) begin(l Loc) Loc {
	if l.Node == nil {
		return ns.top()
	}
	l.Path = strings.TrimSuffix("/"+clean(l.Path), "/")
	return l
}

// Path resolves p as w says and returns the symlink-free absolute path it
// names, "/" for the root. The final component need not exist (its path is
// returned for a create); every directory before it must. A procfs magic link
// resolves to the object it names: a path in the namespace whatever the root,
// or the link itself.
func (w Walk) Path(ns *Namespace, p string) (string, error) {
	loc, err := w.Loc(ns, p)
	if err != nil {
		return "", err
	}
	return loc.Path, nil
}

// Loc is Path's answer with the location it found, whose Node is nil when the
// final component does not exist.
func (w Walk) Loc(ns *Namespace, p string) (Loc, error) {
	root := ns.begin(w.Root)
	start := root
	if w.Start.Node != nil {
		start = ns.begin(w.Start)
	}
	o := &walkOpts{root: root, top: w.Root.Node == nil || root.Path == "" && sameLoc(root, ns.top()), noSymlinks: w.NoSymlinks, noMagic: w.NoMagic, missingOK: true}
	if w.InRoot || w.Beneath {
		o.root, o.top, o.scoped, o.beneath = start, false, true, w.Beneath
	}
	if t := strings.TrimRight(p, "/"); t != "" || !path.IsAbs(p) {
		p = t
	} else {
		p = "/"
	}
	if w.Parent {
		if loc, err, ok := w.parentLoc(ns, o, start, p); ok {
			return loc, err
		}
	}
	if path.IsAbs(p) {
		if o.beneath {
			return Loc{}, &fs.PathError{Op: "resolve", Path: p, Err: ErrCrossDevice}
		}
		if !o.plain() {
			return ns.walkFrom(o, o.root, strings.TrimLeft(p, "/"), w.FollowLast)
		}
	} else {
		if !o.plain() || start.Path != "" || !sameLoc(start, root) {
			return ns.walkFrom(o, start, p, w.FollowLast)
		}
		// From the namespace root a relative walk is the walk of the
		// absolute path, so it shares that key.
		p = "/" + p
	}
	// The common case: the cached Resolve answers whenever the path exists,
	// and the walk cache when it does not.
	var g uint64
	if ns.genOf != nil {
		g = ns.genOf()
	}
	loc, err := ns.resolve(p, w.FollowLast, 0)
	if err == nil {
		loc.Path = absPath(loc.Path)
		return loc, nil
	}
	if loc, err, ok := ns.walkMiss(p, w.FollowLast); ok {
		return loc, err
	}
	// keep is whether the walk's answer may be cached: a path Resolve found
	// definitely missing, so the walk ends at the same missing name (a
	// doubtful miss reads as missing to the walk too).
	keep := ns.genOf != nil && DefinitelyNotExist(err)
	st := walkState{track: keep}
	if keep {
		st.stamps = st.buf[:0]
	}
	loc, err = ns.walk(p, w.FollowLast, 0, &st, "", o)
	if err == nil {
		loc.Path = absPath(loc.Path)
	}
	if keep && !st.crossed && ns.genOf() == g && (err == nil && loc.Node == nil || DefinitelyNotExist(err)) {
		e := &resolveEnt{key: resolveKey{p: p, followLast: w.FollowLast, walk: true}, gen: g, stamps: st.kept(), path: loc.Path, err: err}
		if err == nil {
			e.loc = Loc{FS: loc.FS, Dir: cloneNode(loc.Dir)}
		}
		if err != nil || e.loc.Dir != nil {
			ns.store(e)
		}
	}
	if err != nil {
		return Loc{}, err
	}
	return loc, nil
}

// parentLoc is Loc for a Parent walk: it walks to the directory of p's final
// name and looks the name up there, so the caller acts in the directory the
// name was found in. ok is false when the final name is not a plain name, or
// is a symlink to follow; the ordinary walk answers then.
func (w Walk) parentLoc(ns *Namespace, o *walkOpts, start Loc, p string) (Loc, error, bool) {
	dir, name := ".", p
	if i := strings.LastIndexByte(p, '/'); i >= 0 {
		dir, name = p[:i], p[i+1:]
		if dir == "" {
			dir = "/"
		}
	}
	if name == "" || name == "." || name == ".." {
		return Loc{}, nil, false
	}
	dw := w
	dw.Parent, dw.FollowLast = false, true
	dl, err := dw.Loc(ns, dir)
	if err != nil {
		return Loc{}, err, true
	}
	if dl.Node == nil {
		return Loc{}, &fs.PathError{Op: "resolve", Path: p, Err: fs.ErrNotExist}, true
	}
	childPath := strings.TrimSuffix(dl.Path, "/") + "/" + name
	if mfs, ok := ns.mounts[childPath]; ok {
		return Loc{FS: mfs, Node: mfs.Root(), Path: childPath}, nil, true
	}
	if dl.Node.Kind() != Dir {
		return Loc{}, &fs.PathError{Op: "resolve", Path: p, Err: ErrNotDir}, true
	}
	if (sameLoc(dl, start) || sameLoc(dl, o.root)) && removedDir(dl.Node) {
		return Loc{}, &fs.PathError{Op: "resolve", Path: p, Err: fs.ErrNotExist}, true
	}
	child, err := dl.FS.Lookup(dl.Node, name)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return Loc{FS: dl.FS, Path: childPath, Dir: dl.Node}, nil, true
	case err != nil:
		return Loc{}, err, true
	case w.FollowLast && child.Kind() == Symlink:
		return Loc{}, nil, false
	}
	return Loc{FS: dl.FS, Node: child, Path: childPath, Dir: dl.Node}, nil, true
}

func absPath(p string) string {
	if p == "" {
		return "/"
	}
	return p
}

// removedDir is whether n is a directory no name reaches any more.
func removedDir(n Node) bool {
	a, err := n.Stat()
	return err == nil && a.Kind == Dir && a.Nlink == 0
}

// walkFrom is Loc for the relative p from the held directory from: the walk
// begins at the node, wherever the object is now. A resolution of a path
// joined to from's cannot stand in for it, since the directory may be renamed
// between the lookup of its path and that of the rest.
func (ns *Namespace) walkFrom(o *walkOpts, from Loc, p string, followLast bool) (Loc, error) {
	if o.plain() && !IsPathBound(from.Node) {
		// For a path-bound directory a miss would walk the joined path
		// through the host as well, so only the walk from the node runs.
		if loc, ok := ns.heldFast(from, from.Path, p, followLast); ok {
			loc.Path = absPath(loc.Path)
			return loc, nil
		}
	}
	if removedDir(from.Node) {
		// A removed directory: no name below it resolves, "." is the
		// directory itself and ".." leaves it for the parent it had, or
		// stays at a removed root.
		first, rest := "", p
		for {
			if rest == "" {
				return from, nil
			}
			first, rest, _ = strings.Cut(rest, "/")
			switch {
			case first == "" || first == ".":
				continue
			case first == ".." && o.atRoot(from):
				if o.beneath {
					return Loc{}, &fs.PathError{Op: "resolve", Path: p, Err: ErrCrossDevice}
				}
				continue
			case first == "..":
				to, ok := ns.up(from)
				if !ok {
					par := "/" + clean(parent(from.Path))
					best, bestFS := ns.MountOf(par)
					to = ns.atFrom(par, best, bestFS)
				}
				if rest == "" {
					rest = "."
				}
				return ns.walkFrom(o, to, rest, followLast)
			}
			return Loc{}, &fs.PathError{Op: "resolve", Path: p, Err: fs.ErrNotExist}
		}
	}
	st := walkState{anchor: from}
	loc, err := ns.walkIn(from, p, followLast, 0, &st, "", o)
	if err != nil {
		return Loc{}, err
	}
	loc.Path = absPath(loc.Path)
	return loc, nil
}

// heldFast is the cached resolution of the joined path start/p, when it can
// stand for the walk of p from the held directory from: the cached walk of
// start reached from's object, and the walk of start/p saw every directory on
// the way to start at the versions that walk did, so it went through the same
// object, and its answer has not moved since. Only an existing object is
// answered; a miss, or a joined walk that cannot be cached, takes the walk
// from the node.
func (ns *Namespace) heldFast(from Loc, start, p string, followLast bool) (Loc, bool) {
	if ns.genOf == nil {
		return Loc{}, false
	}
	joined := start + "/" + p
	if loc, ok := ns.heldHit(from, start, joined, followLast); ok {
		return loc, true
	}
	if _, err := ns.resolve(start, false, 0); err != nil {
		return Loc{}, false
	}
	if _, err := ns.resolve(joined, followLast, 0); err != nil {
		return Loc{}, false
	}
	return ns.heldHit(from, start, joined, followLast)
}

func (ns *Namespace) heldHit(from Loc, start, joined string, followLast bool) (Loc, bool) {
	g := ns.genOf()
	ns.cacheMu.Lock()
	defer ns.cacheMu.Unlock()
	// start's entry need not be fresh: the joined entry is, and holds its
	// versions.
	se := ns.cache.m[resolveKey{p: start}]
	if se == nil || se.gen != g || se.err != nil || !sameLoc(se.loc, from) {
		return Loc{}, false
	}
	je := ns.cache.get(resolveKey{p: joined}, g)
	if je != nil && followLast && je.err == nil && je.loc.Node.Kind() == Symlink {
		je = nil
	}
	if je == nil && followLast {
		je = ns.cache.get(resolveKey{p: joined, followLast: true}, g)
	}
	if je == nil || je.err != nil || !covers(je.stamps, se.stamps) {
		return Loc{}, false
	}
	loc := je.loc
	loc.Node = cloneNode(loc.Node)
	return loc, true
}

// covers is whether every version in sub is in all, at the same value.
func covers(all, sub []dirStamp) bool {
	if len(sub) <= len(all) && slices.Equal(all[:len(sub)], sub) {
		return true
	}
	for _, s := range sub {
		if !slices.Contains(all, s) {
			return false
		}
	}
	return true
}

func (ns *Namespace) walk(p string, followLast bool, hops int, st *walkState, floor string, o *walkOpts) (Loc, error) {
	best, bestFS := ns.MountOf("/")
	ns.enter(st, best, ns.srcOf(best))
	return ns.walkIn(ns.atFrom("/", best, bestFS), p, followLast, hops, st, floor, o)
}

// walkIn walks p from cur, which a relative p starts at.
func (ns *Namespace) walkIn(cur Loc, p string, followLast bool, hops int, st *walkState, floor string, o *walkOpts) (Loc, error) {
	if cur.Path != "" {
		mp := ns.mountPointOf(cur.Path)
		if mp == "" {
			mp = "/"
		}
		ns.enter(st, mp, ns.srcOf(mp))
	}
	// trail is every location the walk has been at, so ".." returns to one it
	// passed instead of walking down to it again.
	var trailBuf [16]Loc
	trail := append(trailBuf[:0], cur)
	// Split raw, not cleaned: path.Clean collapses "a/link/.." to "a" lexically,
	// which skips following link. POSIX resolves ".." against the symlink target,
	// so the walk must see each "." / ".." / "" component (handled below) rather
	// than a pre-cleaned path.
	parts := strings.Split(p, "/")
	last := len(parts) - 1
	for last > 0 && parts[last] == "" {
		last-- // a trailing slash leaves the final name the last component
	}
	// tried is whether the filesystem the walk is in was asked to look up the
	// rest of the path in one step; off is where parts[i] starts in p.
	tried, off := false, 0
	for i, name := range parts {
		if i > 0 {
			off += len(parts[i-1]) + 1
		}
		switch name {
		case "", ".":
			continue
		case "..":
			if o != nil && o.atRoot(cur) {
				if o.beneath {
					return Loc{}, &fs.PathError{Op: "resolve", Path: p, Err: ErrCrossDevice}
				}
				continue // ".." at the process root stays there
			}
			if cur.Path != "" && cur.Path == st.anchor.Path && sameLoc(cur, st.anchor) {
				// The held directory the walk began or jumped at goes up
				// from wherever it is now.
				st.anchor = Loc{}
				if l, ok := ns.Locate(cur); ok {
					cur.Path = strings.TrimSuffix(l.Path, "/")
				} else if to, ok := ns.up(cur); ok {
					cur = to
					mp := ns.mountPointOf(cur.Path)
					if mp == "" {
						mp = "/"
					}
					ns.enter(st, mp, ns.srcOf(mp))
					if removedDir(cur.Node) {
						st.anchor = cur
					}
					trail = append(trail[:0], cur)
					tried = false
					continue
				}
				trail = append(trail[:0], cur)
			}
			par := parent(cur.Path)
			if floor != "" && len(par) < len(floor) {
				par = floor // a confined symlink's "../" cannot climb above the instance root
			}
			abs := "/" + clean(par)
			best, bestFS := ns.MountOf(abs)
			ns.enter(st, best, ns.srcOf(best))
			tried = false
			if l, ok := passed(trail, par); ok {
				cur = l // its walk here stamped the directories it looked in
				continue
			}
			for d, top := par, strings.TrimSuffix(best, "/"); len(d) > len(top); {
				d = parent(d)
				st.lookIn(d) // atFrom walks down to par from the mount's root
			}
			cur = ns.atFrom(abs, best, bestFS)
			trail = append(trail, cur)
			continue
		}
		childPath := fastJoin(cur.Path, name)
		// A mount point shadows whatever is at its path: enter the mounted
		// filesystem's root without requiring the point to exist underneath, so
		// a bind at a path the backing fs lacks still resolves (a mount point
		// that does exist ends up here too, with the same result).
		if mfs, ok := ns.mounts[childPath]; ok {
			if pt, held := ns.held[childPath]; held && !ns.stillOn(cur, name, pt) {
				ns.mountMoved()
				goto look
			}
			ns.enter(st, childPath, ns.srcs[childPath])
			cur = Loc{FS: mfs, Node: mfs.Root(), Path: childPath}
			trail = append(trail, cur)
			tried = false
			continue
		}
	look:
		if cur.Node.Kind() != Dir {
			return Loc{}, &fs.PathError{Op: "resolve", Path: p, Err: ErrNotDir}
		}
		if !tried {
			tried = true
			if loc, err, done := ns.lookupRest(p, parts, i, last, off, cur, followLast, st, o); done {
				return loc, err
			}
		}
		st.lookIn(cur.Path)
		child, err := cur.FS.Lookup(cur.Node, name)
		if err != nil {
			if o != nil && o.missingOK && i >= last && errors.Is(err, fs.ErrNotExist) {
				return Loc{FS: cur.FS, Path: childPath, Dir: cur.Node}, nil
			}
			return Loc{}, err
		}
		isLast := i >= last
		if child.Kind() == Symlink && (!isLast || followLast) {
			if o != nil && o.noSymlinks {
				return Loc{}, &fs.PathError{Op: "resolve", Path: p, Err: ErrLoop}
			}
			if hops++; hops > maxSymlinkHops {
				return Loc{}, &fs.PathError{Op: "resolve", Path: p, Err: ErrLoop}
			}
			if j, ok := child.(Jumper); ok {
				if l, ok := j.Jump(); ok {
					switch {
					case o != nil && o.noMagic:
						return Loc{}, &fs.PathError{Op: "resolve", Path: p, Err: ErrLoop}
					case o != nil && o.scoped:
						return Loc{}, &fs.PathError{Op: "resolve", Path: p, Err: ErrCrossDevice}
					}
					cur = ns.begin(l)
					mp := ns.mountPointOf(cur.Path)
					if mp == "" {
						mp = "/"
					}
					ns.enter(st, mp, ns.srcOf(mp))
					st.anchor, st.lastLink = cur, isLast
					trail = append(trail[:0], cur)
					tried = false
					continue
				}
			}
			// A magic link names an object (an absolute target, or a token); a
			// relative target on a MagicLinker is an ordinary symlink (/proc/self).
			if m, ok := child.(MagicLinker); ok && o != nil {
				if tgt, isPath := m.MagicLink(); !isPath || path.IsAbs(tgt) {
					switch {
					case o.noMagic:
						return Loc{}, &fs.PathError{Op: "resolve", Path: p, Err: ErrLoop}
					case o.scoped:
						return Loc{}, &fs.PathError{Op: "resolve", Path: p, Err: ErrCrossDevice}
					case !isPath:
						if !isLast {
							return Loc{}, &fs.PathError{Op: "resolve", Path: p, Err: ErrNotDir}
						}
						st.lastLink = true
						cur = Loc{FS: cur.FS, Node: child, Path: childPath}
						continue
					}
					next, err := ns.walk(tgt, true, hops, st, "", o.forLink(isLast))
					st.lastLink = isLast
					if err != nil {
						return Loc{}, err
					}
					cur, tried = next, false
					continue
				}
			}
			tgt, err := child.Readlink()
			if err != nil {
				return Loc{}, err
			}
			// A confined filesystem (HardenFS with WithConfinedLinks) is a symlink
			// boundary: its links resolve relative to its own mount point, so an
			// absolute target restarts there and "../" cannot climb out. Any other
			// filesystem keeps Linux semantics — an absolute target restarts at the
			// process root — which is what a guest tmpfs needs.
			symFloor := floor
			if c, ok := cur.FS.(Confined); ok && c.Confined() {
				symFloor = ns.mountPointOf(cur.Path)
			}
			var next Loc
			switch {
			case !path.IsAbs(tgt):
				next, err = ns.walkIn(cur, tgt, true, hops, st, symFloor, o.forLink(isLast))
			case symFloor != "":
				// Walk the uncleaned path so the walk's clamped "../"
				// handling resolves it, instead of join collapsing "../"
				// lexically, which would let the target climb out.
				next, err = ns.walk(symFloor+"/"+tgt, true, hops, st, symFloor, o.forLink(isLast))
			case o != nil && o.beneath:
				return Loc{}, &fs.PathError{Op: "resolve", Path: p, Err: ErrCrossDevice}
			case o != nil:
				next, err = ns.walkIn(o.root, tgt, true, hops, st, "", o.forLink(isLast))
			default:
				// Resolve the target with walk, not resolve: hops>0 never
				// caches, and passing st through propagates a mount a
				// symlink target traverses (e.g. a /proc/self/fd link) so
				// the outer result is not cached.
				next, err = ns.walk(join("", tgt), true, hops, st, "", nil)
			}
			// The target's walk set lastLink for its own final name; this
			// frame's link is what counts here, also for a dangling one.
			st.lastLink = isLast
			if err != nil {
				return Loc{}, err
			}
			cur, tried = next, false
			trail = append(trail, cur)
			continue
		}
		if ns.heldFS != nil && child.Kind() == Dir {
			if mp, ok := ns.heldOn(cur.FS, child); ok && mp != childPath {
				ns.mountMoved()
				mfs := ns.mounts[mp]
				ns.enter(st, mp, ns.srcs[mp])
				cur = Loc{FS: mfs, Node: mfs.Root(), Path: childPath}
				trail = append(trail, cur)
				tried = false
				continue
			}
		}
		cur = Loc{FS: cur.FS, Node: child, Path: childPath}
		trail = append(trail, cur)
	}
	return cur, nil
}

// passed is the location at path p the walk has already been at.
func passed(trail []Loc, p string) (Loc, bool) {
	for i := len(trail) - 1; i >= 0; i-- {
		if trail[i].Path == p {
			return trail[i], true
		}
	}
	return Loc{}, false
}

// lookupRest asks cur's filesystem, when it is a PathLooker, to look up in one
// step what is left of p from parts[i] (at byte off) to the last name. That
// needs every one of those parts to be a plain name and no mount point at or
// below any of them; done is false when the walk must go on a component at a
// time, as it must too for a final symlink to follow.
func (ns *Namespace) lookupRest(p string, parts []string, i, last, off int, cur Loc, followLast bool, st *walkState, o *walkOpts) (Loc, error, bool) {
	pl, ok := cur.FS.(PathLooker)
	if !ok || i >= last || ns.heldFS[cur.FS] != nil {
		return Loc{}, nil, false
	}
	end := off - 1
	for _, name := range parts[i : last+1] {
		if name == "" || name == "." || name == ".." {
			return Loc{}, nil, false
		}
		end += len(name) + 1
	}
	rest := p[off:end]
	for mp := range ns.mounts {
		if len(mp) <= len(cur.Path) || mp[len(cur.Path)] != '/' || mp[:len(cur.Path)] != cur.Path {
			continue
		}
		if m := mp[len(cur.Path)+1:]; strings.HasPrefix(rest, m) && (len(rest) == len(m) || rest[len(m)] == '/') {
			return Loc{}, nil, false
		}
	}
	full := cur.Path + "/" + rest
	took := len(st.stamps)
	if st.track {
		st.lookIn(cur.Path)
		for j := len(cur.Path) + 1; j < len(full); j++ {
			if full[j] == '/' {
				st.lookIn(full[:j])
			}
		}
	}
	n, err := pl.LookupPath(cur.Node, rest)
	switch {
	case err == nil:
		if followLast && n.Kind() == Symlink {
			return Loc{}, nil, false
		}
		return Loc{FS: cur.FS, Node: n, Path: full}, nil, true
	case errors.Is(err, ErrStepwise):
		st.stamps = st.stamps[:took] // the stepwise walk takes its own
		return Loc{}, nil, false
	case o != nil && o.missingOK && errors.Is(err, fs.ErrNotExist):
		// The last name is the one missing: the walk reports the
		// directory it is missing from.
		dir := cur.Node
		if j := strings.LastIndexByte(rest, '/'); j >= 0 {
			if dir, err = pl.LookupPath(cur.Node, rest[:j]); err != nil || dir.Kind() != Dir {
				st.stamps = st.stamps[:took]
				return Loc{}, nil, false
			}
		}
		return Loc{FS: cur.FS, Path: full, Dir: dir}, nil, true
	}
	return Loc{}, err, true
}

// forLink is o for the walk of a symlink's target: its final component may be
// missing only when the link was the path's last (a create through a dangling
// link makes the target).
func (o *walkOpts) forLink(last bool) *walkOpts {
	if o == nil || !o.missingOK || last {
		return o
	}
	c := *o
	c.missingOK = false
	return &c
}

// IsMount is whether a filesystem is mounted at the absolute path p.
func (ns *Namespace) IsMount(p string) bool {
	_, ok := ns.mounts["/"+clean(p)]
	return ok
}

// MountOf returns the mount point covering the clean absolute path p (the
// longest at or above it, "/" for the root) and the filesystem mounted there:
// at "/", one mounted on the root (a root moved there) over the root's own.
func (ns *Namespace) MountOf(p string) (string, FileSystem) {
	best, bestFS := "/", ns.root
	if mfs, ok := ns.mounts["/"]; ok {
		bestFS = mfs
	}
	for mp, mfs := range ns.mounts {
		if (p == mp || strings.HasPrefix(p, mp+"/")) && len(mp) > len(best) {
			best, bestFS = mp, mfs
		}
	}
	return best, bestFS
}

// at returns the location for an absolute path already known to resolve, used
// for "/" and ".." where no lookup or symlink handling is needed.
// atFrom is that location for the clean absolute abs, which is in bestFS
// mounted at best as MountOf found them.
func (ns *Namespace) atFrom(abs, best string, bestFS FileSystem) Loc {
	// Walk from bestFS root to abs without symlink/mount handling (callers use
	// this only for "/" and parent of an already-resolved path).
	cur := Loc{FS: bestFS, Node: bestFS.Root(), Path: strings.TrimSuffix(best, "/")}
	for _, name := range splitPath(strings.TrimPrefix(abs, best)) {
		if name == "" || name == "." {
			continue
		}
		child, err := cur.FS.Lookup(cur.Node, name)
		if err != nil {
			return cur // best effort; parent of a resolved path exists
		}
		cur = Loc{FS: cur.FS, Node: child, Path: fastJoin(cur.Path, name)}
	}
	return cur
}

// mountPointOf returns the longest mount point at or above the absolute path p,
// or "" if p is in the root filesystem. It is the instance root a confined mount
// confines its symlinks to.
func (ns *Namespace) mountPointOf(p string) string {
	best := ""
	for mp := range ns.mounts {
		if (p == mp || strings.HasPrefix(p, mp+"/")) && len(mp) > len(best) {
			best = mp
		}
	}
	return best
}

func splitPath(p string) []string { return strings.Split(clean(p), "/") }

func parent(abs string) string {
	if i := strings.LastIndexByte(abs, '/'); i > 0 {
		return abs[:i]
	}
	return ""
}

func join(base, name string) string { return "/" + clean(base+"/"+name) }

// fastJoin appends one already-clean component to a clean absolute base (""
// means root), skipping the path.Clean that join does. The caller guarantees
// base is clean with no trailing slash and name is a single component — not "",
// ".", ".." and no "/". The resolve walk meets that for every component and is
// the hot path, so this drops a path.Clean per component. For base "/a" and
// name "b" it yields "/a/b", matching join; for base "" it yields "/b".
func fastJoin(base, name string) string { return base + "/" + name }

func clean(p string) string { return strings.Trim(path.Clean("/"+p), "/") }
